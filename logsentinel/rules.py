"""Rule-based detection. Every rule is a clear, documented condition (see RuleConfig for thresholds).

R1 Brute force            >= N failures, same IP + same user, within a short window
R2 Password spraying      one IP fails against >= N distinct users within a window
R3 Distributed brute force one user, >= N failures from >= M distinct IPs within a window
R4 Success after failures successful login right after many failures (possible compromise)
R5 Impossible travel      two logins for one user from different countries faster than a plane could fly
R6 Off-hours new-IP login successful login 00-05h from an IP never seen for that user
R7 Privileged targeted    >= N failures against root/admin/administrator from one IP
R8 Low-and-slow           >= N failures, same IP + user, spread over hours
"""
from collections import Counter, deque

import pandas as pd

from .config import RuleConfig
from .geo import haversine_km
from .models import Alert
from .profiles import Profiles
from .timeutil import epoch_seconds

RULE_INFO = {
    "R1": ("Brute-force login attempts", "Block the source IP, review the targeted account, enforce MFA / lockout."),
    "R2": ("Password spraying", "Block the source IP; force password reset on any account that later logged in; enable MFA."),
    "R3": ("Distributed brute force", "Lock or step-up-authenticate the targeted account; add the attacking IPs to a blocklist."),
    "R4": ("Successful login after repeated failures", "Treat the account as compromised: reset credentials, revoke sessions, review activity after the login."),
    "R5": ("Impossible travel", "Contact the user, revoke active sessions, reset credentials, check for MFA fatigue / token theft."),
    "R6": ("Off-hours login from a new IP", "Verify with the user; if unexpected, revoke the session and reset credentials."),
    "R7": ("Privileged account targeted", "Disable remote login for privileged accounts, restrict by IP / jump host, block the source."),
    "R8": ("Low-and-slow brute force", "Block the source IP; add long-window failure thresholds to account lockout policy."),
}


def sliding_flags(times, keys, window_s, threshold, distinct=False):
    """Two-pointer sliding window over time-sorted events.

    Returns (flags, triggers): flags[i] is True if event i lies inside a window that met the threshold,
    triggers[i] is True for the event at which the threshold was (re)met.
    """
    n = len(times)
    flags, trig = [False] * n, [False] * n
    cnt, left, hi = Counter(), 0, -1
    for i in range(n):
        cnt[keys[i]] += 1
        while times[i] - times[left] > window_s:
            cnt[keys[left]] -= 1
            if cnt[keys[left]] == 0:
                del cnt[keys[left]]
            left += 1
        size = len(cnt) if distinct else i - left + 1
        if size >= threshold:
            trig[i] = True
            for j in range(max(left, hi + 1), i + 1):
                flags[j] = True
            hi = i
    return flags, trig


def clusters(flags, times, gap_s):
    """Group flagged indices into clusters whose consecutive members are <= gap_s apart."""
    out, cur, prev = [], [], None
    for i, f in enumerate(flags):
        if not f:
            continue
        if prev is not None and times[i] - times[prev] > gap_s:
            out.append(cur)
            cur = []
        cur.append(i)
        prev = i
    if cur:
        out.append(cur)
    return out


def _fmt(ts):
    return pd.Timestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _reasons(g):
    return ", ".join(f"{k}×{v}" for k, v in g["reason"].value_counts().items())


def _burst_rule(df, rule_id, group_cols, key_col, window_s, threshold, distinct, min_events, describe, entity_col, entity_type,
                exclude_ids=None):
    alerts = []
    for gkey, g in df.groupby(group_cols, sort=False):
        g = g.sort_values("timestamp")
        if len(g) < threshold:
            continue
        times = epoch_seconds(g["timestamp"])
        keys = g[key_col].tolist()
        flags, trig = sliding_flags(times, keys, window_s, threshold, distinct)
        for idx in clusters(flags, times, window_s):
            c = g.iloc[idx]
            if len(c) < min_events:
                continue
            if exclude_ids is not None and len(set(c["event_id"]) & exclude_ids) >= 0.5 * len(c):
                continue
            first_trig = next(i for i in idx if trig[i])
            ent = c[entity_col].iloc[0] if entity_col in group_cols or entity_col in c else gkey
            text, stats = describe(c, window_s, threshold)
            alerts.append(Alert(rule_id, RULE_INFO[rule_id][0], "rule", entity_type, str(ent), c["timestamp"].min(),
                                c["timestamp"].max(), g["timestamp"].iloc[first_trig], c["event_id"].tolist(),
                                reason=text, stats=stats, recommendation=RULE_INFO[rule_id][1]))
    return alerts


def run_rules(df: pd.DataFrame, profiles: Profiles, cfg: RuleConfig):
    """Run all rules over (time-sorted) events. Returns list[Alert]."""
    df = df.sort_values(["timestamp", "event_id"]).reset_index(drop=True)
    fails = df[df["result"] == "FAILURE"]
    oks = df[df["result"] == "SUCCESS"]
    alerts = []

    # R1 --------------------------------------------------------------------------------------------
    def d1(c, w, t):
        dur = (c["timestamp"].max() - c["timestamp"].min()).total_seconds()
        txt = (f"{len(c)} failed logins for user '{c['user'].iloc[0]}' from {c['src_ip'].iloc[0]} "
               f"({c['country'].iloc[0]}) between {_fmt(c['timestamp'].min())} and {_fmt(c['timestamp'].max())} "
               f"({dur:.0f}s). Condition: >= {cfg.brute_force_failures} failures per {cfg.brute_force_window_s}s "
               f"for one IP+user. Failure reasons: {_reasons(c)}.")
        return txt, {"failures": len(c), "duration_s": round(dur), "src_ip": c["src_ip"].iloc[0], "user": c["user"].iloc[0]}
    r1 = _burst_rule(fails, "R1", ["src_ip", "user"], "event_id", cfg.brute_force_window_s, cfg.brute_force_failures,
                     False, cfg.brute_force_failures, d1, "src_ip", "src_ip")
    alerts += r1
    r1_ids = {e for a in r1 for e in a.event_ids}

    # R2 --------------------------------------------------------------------------------------------
    def d2(c, w, t):
        users = c["user"].nunique()
        unk = int((c["reason"] == "unknown_user").sum())
        txt = (f"{len(c)} failed logins from {c['src_ip'].iloc[0]} ({c['country'].iloc[0]}) across {users} distinct users "
               f"between {_fmt(c['timestamp'].min())} and {_fmt(c['timestamp'].max())}; {unk} attempts used non-existent usernames. "
               f"Condition: one IP failing against >= {cfg.spray_users} distinct users within {cfg.spray_window_s}s "
               f"(few attempts per user = spraying rather than brute force).")
        return txt, {"failures": len(c), "distinct_users": users, "unknown_user_attempts": unk, "src_ip": c["src_ip"].iloc[0]}
    r2 = _burst_rule(fails, "R2", ["src_ip"], "user", cfg.spray_window_s, cfg.spray_users, True,
                     cfg.spray_users, d2, "src_ip", "src_ip")
    ok_by_ip = {ip: g["timestamp"] for ip, g in oks.groupby("src_ip")}
    for a in r2:  # drop busy NAT gateways: many users failing *and* succeeding is normal office traffic
        ts = ok_by_ip.get(a.entity)
        n_ok = int(((ts >= a.first_seen) & (ts <= a.last_seen)).sum()) if ts is not None else 0
        ratio = n_ok / (n_ok + len(a.event_ids))
        a.stats["success_ratio"] = round(ratio, 2)
        if ratio <= cfg.spray_max_success_ratio:
            alerts.append(a)

    # R3 --------------------------------------------------------------------------------------------
    def d3(c, w, t):
        ips = c["src_ip"].nunique()
        txt = (f"{len(c)} failed logins against user '{c['user'].iloc[0]}' from {ips} distinct IPs "
               f"between {_fmt(c['timestamp'].min())} and {_fmt(c['timestamp'].max())}; countries: "
               f"{', '.join(sorted(c['country'].unique()))}. Condition: >= {cfg.distributed_failures} failures from "
               f">= {cfg.distributed_ips} IPs within {cfg.distributed_window_s}s (each IP stays below per-IP thresholds).")
        return txt, {"failures": len(c), "distinct_ips": ips, "user": c["user"].iloc[0]}
    r3 = _burst_rule(fails, "R3", ["user"], "src_ip", cfg.distributed_window_s, cfg.distributed_ips, True,
                     cfg.distributed_failures, d3, "user", "user")
    alerts += r3

    # R7 --------------------------------------------------------------------------------------------
    priv = fails[fails["user"].isin(cfg.privileged_users)]

    def d7(c, w, t):
        txt = (f"{len(c)} failed logins against privileged account(s) {sorted(c['user'].unique())} from "
               f"{c['src_ip'].iloc[0]} ({c['country'].iloc[0]}) in {(c['timestamp'].max() - c['timestamp'].min()).total_seconds():.0f}s. "
               f"Condition: >= {cfg.privileged_failures} failures within {cfg.privileged_window_s}s on root/admin/administrator.")
        return txt, {"failures": len(c), "src_ip": c["src_ip"].iloc[0]}
    alerts += _burst_rule(priv, "R7", ["src_ip"], "event_id", cfg.privileged_window_s, cfg.privileged_failures,
                          False, cfg.privileged_failures, d7, "src_ip", "src_ip")

    # R8 --------------------------------------------------------------------------------------------
    def d8(c, w, t):
        span_h = (c["timestamp"].max() - c["timestamp"].min()).total_seconds() / 3600
        rate = len(c) / max(span_h, 0.01)
        txt = (f"{len(c)} failed logins for user '{c['user'].iloc[0]}' from {c['src_ip'].iloc[0]} ({c['country'].iloc[0]}) "
               f"spread over {span_h:.1f}h (~{rate:.1f}/hour), too slow for per-minute thresholds. "
               f"Condition: >= {cfg.slow_failures} failures within {cfg.slow_window_s // 3600}h for one IP+user.")
        return txt, {"failures": len(c), "span_hours": round(span_h, 2), "src_ip": c["src_ip"].iloc[0], "user": c["user"].iloc[0]}
    alerts += _burst_rule(fails, "R8", ["src_ip", "user"], "event_id", cfg.slow_window_s, cfg.slow_failures, False,
                          cfg.slow_failures, d8, "src_ip", "src_ip", exclude_ids=r1_ids)

    # R4 --------------------------------------------------------------------------------------------
    last_r4 = {}
    byuser_fail = {u: g for u, g in fails.groupby("user")}
    for s in oks.itertuples():
        g = byuser_fail.get(s.user)
        if g is None:
            continue
        w = g[(g["timestamp"] >= s.timestamp - pd.Timedelta(seconds=cfg.success_after_window_s)) & (g["timestamp"] <= s.timestamp)]
        same = w[w["src_ip"] == s.src_ip]
        distributed = len(w) >= cfg.distributed_failures and s.src_ip in set(w["src_ip"])
        if len(same) < cfg.success_after_failures and not distributed:
            continue
        ev = w if distributed else same
        if s.src_ip in profiles.get(s.user).known_ips and len(ev) < cfg.success_after_known_ip_failures:
            continue  # familiar device after a few typos: not suspicious enough
        key = (s.user, s.src_ip)
        if key in last_r4 and (s.timestamp - last_r4[key]).total_seconds() < cfg.success_after_window_s:
            continue
        last_r4[key] = s.timestamp
        txt = (f"User '{s.user}' logged in successfully from {s.src_ip} ({s.country}) at {_fmt(s.timestamp)} after "
               f"{len(ev)} failed attempts in the preceding {cfg.success_after_window_s // 60} minutes"
               f"{' from ' + str(ev['src_ip'].nunique()) + ' IPs' if distributed else ' from the same IP'}. "
               f"Condition: success following >= {cfg.success_after_failures} failures (same IP) or a distributed failure burst. "
               f"The attacker probably guessed the password.")
        alerts.append(Alert("R4", RULE_INFO["R4"][0], "rule", "user", s.user, ev["timestamp"].min(), s.timestamp, s.timestamp,
                            ev["event_id"].tolist() + [s.event_id],
                            reason=txt, stats={"failures_before_success": len(ev), "src_ip": s.src_ip, "user": s.user},
                            recommendation=RULE_INFO["R4"][1]))

    # R5 --------------------------------------------------------------------------------------------
    alerted_suspects = set()
    oks = oks[~oks["src_ip"].isin(cfg.allowlist_ips)]
    for user, g in oks.groupby("user"):
        g = g.sort_values("timestamp")
        prof = profiles.get(user)
        rows = list(g.itertuples())
        for a, b in zip(rows, rows[1:]):
            if a.country == b.country or "UNK" in (a.country, b.country):
                continue
            km = haversine_km(a.country, b.country)
            if km is None or km < cfg.impossible_travel_min_km:
                continue
            hrs = max((b.timestamp - a.timestamp).total_seconds() / 3600, 1 / 60)
            speed = km / hrs
            if speed < cfg.impossible_travel_kmh:
                continue
            # the suspect is the login from the country this user has never used before
            suspect = a if (a.country not in prof.known_countries and b.country in prof.known_countries) else b
            if suspect.event_id in alerted_suspects:
                continue
            other = b if suspect is a else a
            alerted_suspects.add(suspect.event_id)
            txt = (f"User '{user}' logged in from {a.country} ({a.src_ip}) at {_fmt(a.timestamp)} and from {b.country} "
                   f"({b.src_ip}) at {_fmt(b.timestamp)}: {km:,.0f} km in {hrs * 60:.0f} min = {speed:,.0f} km/h "
                   f"(limit {cfg.impossible_travel_kmh:.0f} km/h). Suspect login: {suspect.src_ip} ({suspect.country}).")
            alerts.append(Alert("R5", RULE_INFO["R5"][0], "rule", "user", user, a.timestamp, b.timestamp, b.timestamp,
                                [suspect.event_id], [other.event_id], reason=txt,
                                stats={"distance_km": round(km), "minutes": round(hrs * 60), "speed_kmh": round(speed),
                                       "countries": f"{a.country}->{b.country}", "src_ip": suspect.src_ip},
                                recommendation=RULE_INFO["R5"][1]))

    # R6 --------------------------------------------------------------------------------------------
    last_r6 = {}
    for s in oks.itertuples():
        h = s.timestamp.hour
        if not (cfg.offhours_start <= h < cfg.offhours_end):
            continue
        if s.src_ip in profiles.get(s.user).known_ips:
            continue
        if (s.user, s.src_ip) in last_r6 and (s.timestamp - last_r6[(s.user, s.src_ip)]).total_seconds() < 72 * 3600:
            continue  # one alert per (user, IP) pair per 3 days
        last_r6[(s.user, s.src_ip)] = s.timestamp
        txt = (f"User '{s.user}' logged in successfully at {_fmt(s.timestamp)} (off-hours window {cfg.offhours_start:02d}:00-"
               f"{cfg.offhours_end:02d}:00) from {s.src_ip} ({s.country}), an IP never seen for this user in the baseline period.")
        alerts.append(Alert("R6", RULE_INFO["R6"][0], "rule", "user", s.user, s.timestamp, s.timestamp, s.timestamp,
                            [s.event_id], reason=txt, stats={"hour": h, "src_ip": s.src_ip, "country": s.country},
                            recommendation=RULE_INFO["R6"][1]))
    return alerts
