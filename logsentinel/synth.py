"""Synthetic authentication-log generator with ground-truth labels.

Produces a realistic benign background (office/home/mobile logins, mistyped passwords, service accounts,
travellers, VPN hops, a mis-configured cron job) and injects labelled attack scenarios:

  brute_force | password_spraying | distributed_brute_force | impossible_travel |
  offhours_takeover | low_and_slow

The first `baseline_days` are attack-free and are used to learn normal behaviour; attacks are injected only
afterwards. Everything is seeded, so results are reproducible.

CLI:  python -m logsentinel.synth --out data --seed 7
"""
import argparse
import json
import os
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pandas as pd

ATTACK_TYPES = ["brute_force", "password_spraying", "distributed_brute_force",
                "impossible_travel", "offhours_takeover", "low_and_slow"]
DEFAULT_ATTACKS = {"brute_force": 4, "password_spraying": 3, "distributed_brute_force": 3,
                   "impossible_travel": 4, "offhours_takeover": 4, "low_and_slow": 3}

# first octets are disjoint between benign and attacker pools so IPs never collide
BENIGN_POOLS = {"IN": [49, 106, 117, 152], "US": [73, 98], "GB": [82], "DE": [84], "SG": [101], "AE": [94], "NL": [145]}
ATTACK_POOLS = {"RU": [45, 91, 176], "CN": [111, 218], "BR": [177, 187], "US": [34, 104, 159],
                "NL": [185, 193], "VN": [14, 113], "ID": [36, 182], "UA": [194], "RO": [89]}
TZ_SHIFT = {"US": 10, "GB": -5, "DE": -4.5, "SG": 2.5, "AE": -1.5}
FIRST = ["asha", "ravi", "meera", "arjun", "priya", "karthik", "divya", "vikram", "sneha", "rahul", "anita", "suresh"]
LAST = ["kumar", "nair", "iyer", "reddy", "sharma", "menon", "rao", "das", "patel", "singh", "pillai", "shah"]
INVALID_NAMES = ["test", "oracle", "ubuntu", "postgres", "guest", "git", "ftp", "user", "pi", "deploy", "jenkins", "tomcat"]


@dataclass
class User:
    name: str
    country: str
    home_ip: str
    office_ip: str
    start_hour: float
    travel: tuple = None  # (day_from, day_to, country, ip)


def _ip(r, pool):
    return f"{r.choice(pool)}.{r.randint(1, 254)}.{r.randint(1, 254)}.{r.randint(1, 254)}"


def _attacker(r):
    cc = r.choice(list(ATTACK_POOLS))
    return _ip(r, ATTACK_POOLS[cc]), cc


def _ev(ts, user, ip, cc, result, reason, method="password", host="auth-01", service="sshd",
        attack_id=None, attack_type=None):
    return {"ts": ts, "user": user, "ip": ip, "cc": cc, "result": result, "reason": reason, "method": method,
            "host": host, "service": service, "malicious": attack_id is not None,
            "attack_id": attack_id or "", "attack_type": attack_type or ""}


# ----------------------------------------------------------------------------- benign background
def _make_users(r, n_users, days, baseline_days, benign_noise):
    offices = {cc: [_ip(r, BENIGN_POOLS[cc]) for _ in range(3 if cc == "IN" else 1)] for cc in ("IN", "US", "GB", "DE")}
    combos = [f"{a}.{b}" for a in FIRST for b in LAST]
    r.shuffle(combos)
    users = []
    for i in range(n_users):
        cc = r.choices(["IN", "US", "GB", "DE"], [0.85, 0.05, 0.05, 0.05])[0]
        users.append(User(combos[i], cc, _ip(r, BENIGN_POOLS[cc]), r.choice(offices[cc]), r.gauss(9, 0.7)))
    if benign_noise:  # travellers: 1 in baseline, 3 in the test period
        home = [u for u in users if u.country == "IN"]
        r.shuffle(home)
        for k, u in enumerate(home[:4]):
            d0 = r.randint(1, baseline_days - 4) if k == 0 else r.randint(baseline_days + 1, days - 4)
            tc = r.choice(list(TZ_SHIFT))
            u.travel = (d0, d0 + 3, tc, _ip(r, BENIGN_POOLS[tc]))
    return users


def _login_failures(r):
    x = r.random()
    if x < 0.80:
        return 0
    if x < 0.92:
        return 1
    if x < 0.96:
        return 2
    if x < 0.985:
        return 3
    if x < 0.995:
        return r.randint(4, 5)
    return r.randint(6, 7)  # genuinely forgotten password


def _benign(r, users, start, days, baseline_days, noise):
    ev = []
    for d in range(days):
        day = start + timedelta(days=d)
        weekend = day.weekday() >= 5
        for u in users:
            if weekend and r.random() > 0.1:
                continue
            for s in range(r.choice([1, 1, 2, 2, 3])):
                ip, cc, shift = u.office_ip, u.country, 0.0
                if r.random() < 0.3 or s > 0:
                    ip = u.home_ip
                if r.random() < 0.04:
                    ip = _ip(r, BENIGN_POOLS[u.country])  # mobile hotspot / new device
                if u.travel and u.travel[0] <= d <= u.travel[1]:
                    ip, cc, shift = u.travel[3], u.travel[2], TZ_SHIFT[u.travel[2]]
                hour = u.start_hour + (0 if s == 0 else r.uniform(2, 8)) + shift + r.gauss(0, 0.4)  # may spill into the next day
                if not u.travel or not (u.travel[0] <= d <= u.travel[1]):
                    hour = min(max(hour, 6.5), 22)
                t = day + timedelta(seconds=int(hour * 3600))
                host = "vpn-gw" if r.random() < 0.15 else "auth-01"
                nf = _login_failures(r)
                name = u.name
                if r.random() < 0.01:  # typo in username
                    ev.append(_ev(t - timedelta(seconds=20), name[:-1], ip, cc, "FAILURE", "unknown_user", host=host))
                for k in range(nf):
                    ev.append(_ev(t - timedelta(seconds=(nf - k) * r.randint(6, 25)), name, ip, cc, "FAILURE",
                                  "mfa_failed" if r.random() < 0.2 else "bad_password", host=host))
                ev.append(_ev(t, name, ip, cc, "SUCCESS", "ok", method="password+mfa", host=host))
        # service accounts
        ev.append(_ev(day + timedelta(hours=2, seconds=r.randint(0, 120)), "svc_backup", "10.0.5.20", "IN",
                      "SUCCESS", "ok", method="publickey", host="backup-01"))
        for m in range(0, 24 * 60, 30):
            ev.append(_ev(day + timedelta(minutes=m, seconds=r.randint(0, 20)), "svc_monitor", "10.0.5.30", "IN",
                          "SUCCESS", "ok", method="publickey", host="mon-01"))
        for h in range(8, 21):
            ev.append(_ev(day + timedelta(hours=h, seconds=r.randint(0, 30)), "svc_report", "10.0.5.40", "IN",
                          "SUCCESS", "ok", method="publickey", host="app-01"))
    if noise:
        # mis-configured cron job hammering with a stale credential (benign but looks like brute force)
        for d in (2, baseline_days + 3):
            t = start + timedelta(days=d, hours=11, minutes=r.randint(0, 50))
            n = r.randint(12, 25)
            for k in range(n):
                ev.append(_ev(t + timedelta(seconds=k * r.randint(8, 14)), "svc_report", "10.0.5.40", "IN",
                              "FAILURE", "bad_password", method="publickey", host="app-01"))
        # corporate VPN exit in another country shortly after a normal login (benign "impossible travel")
        cands = [u for u in users if u.country == "IN" and not u.travel]
        for u in r.sample(cands, 2):
            d = r.randint(baseline_days + 1, days - 2)
            t = start + timedelta(days=d, hours=r.randint(10, 16), minutes=r.randint(0, 59))
            ev.append(_ev(t, u.name, u.office_ip, "IN", "SUCCESS", "ok", method="password+mfa"))
            ev.append(_ev(t + timedelta(minutes=r.randint(10, 30)), u.name, "145.40.12.9", "NL", "SUCCESS", "ok",
                          method="password+mfa", host="vpn-gw"))
    return ev


# ----------------------------------------------------------------------------- attacks
def _atk_brute_force(r, t0, users, aid):
    ip, cc = _attacker(r)
    target = r.choice(["root", "admin"]) if r.random() < 0.5 else r.choice(users).name
    out, t = [], t0
    for _ in range(r.randint(25, 120)):
        out.append(_ev(t, target, ip, cc, "FAILURE", "bad_password", attack_id=aid, attack_type="brute_force"))
        t += timedelta(seconds=r.uniform(0.4, 3))
    if r.random() < 0.4:
        out.append(_ev(t, target, ip, cc, "SUCCESS", "ok", attack_id=aid, attack_type="brute_force"))
    return out, {"src_ips": [ip], "target": target}


def _atk_spray(r, t0, users, aid):
    ip, cc = _attacker(r)
    real = [u.name for u in r.sample(users, r.randint(15, 50))]
    names = real + r.sample(INVALID_NAMES, 6)
    seq = [n for n in names for _ in range(r.randint(1, 2))]
    r.shuffle(seq)
    out, t = [], t0
    for n in seq:
        out.append(_ev(t, n, ip, cc, "FAILURE", "unknown_user" if n in INVALID_NAMES else "bad_password",
                       attack_id=aid, attack_type="password_spraying"))
        t += timedelta(seconds=r.uniform(3, 12))
    if r.random() < 0.3:
        out.append(_ev(t, r.choice(real), ip, cc, "SUCCESS", "ok", attack_id=aid, attack_type="password_spraying"))
    return out, {"src_ips": [ip], "target": "many"}


def _atk_distributed(r, t0, users, aid):
    target = r.choice(users).name
    ips = [_attacker(r) for _ in range(r.randint(8, 25))]
    out = []
    for ip, cc in ips:
        for _ in range(r.randint(1, 3)):
            out.append(_ev(t0 + timedelta(seconds=r.uniform(0, 780)), target, ip, cc, "FAILURE", "bad_password",
                           attack_id=aid, attack_type="distributed_brute_force"))
    while len(out) < 18:
        ip, cc = r.choice(ips)
        out.append(_ev(t0 + timedelta(seconds=r.uniform(0, 780)), target, ip, cc, "FAILURE", "bad_password",
                       attack_id=aid, attack_type="distributed_brute_force"))
    out.sort(key=lambda e: e["ts"])
    if r.random() < 0.5:
        ip, cc = r.choice(ips)
        out.append(_ev(out[-1]["ts"] + timedelta(seconds=r.randint(5, 60)), target, ip, cc, "SUCCESS", "ok",
                       attack_id=aid, attack_type="distributed_brute_force"))
    return out, {"src_ips": [e[0] for e in ips], "target": target}


def _atk_impossible_travel(r, t0, users, aid, benign_ctx):
    u = r.choice([x for x in users if x.country == "IN" and not x.travel])
    t = t0.replace(hour=r.randint(10, 17), minute=r.randint(0, 59))
    benign_ctx.append(_ev(t, u.name, u.office_ip, "IN", "SUCCESS", "ok", method="password+mfa"))
    ip, cc = _attacker(r)
    ta = t + timedelta(minutes=r.uniform(8, 45))
    out = [_ev(ta, u.name, ip, cc, "SUCCESS", "ok", method="password+mfa", attack_id=aid, attack_type="impossible_travel")]
    if r.random() < 0.5:
        out.append(_ev(ta + timedelta(minutes=r.uniform(4, 15)), u.name, ip, cc, "SUCCESS", "ok",
                       method="password+mfa", attack_id=aid, attack_type="impossible_travel"))
    return out, {"src_ips": [ip], "target": u.name}


def _atk_offhours(r, t0, users, aid):
    u = r.choice([x for x in users if x.country == "IN" and not x.travel])
    ip, cc = _attacker(r)
    t = t0.replace(hour=r.randint(1, 4), minute=r.randint(0, 59))
    out = []
    if r.random() < 0.5:
        out.append(_ev(t - timedelta(seconds=15), u.name, ip, cc, "FAILURE", "bad_password",
                       attack_id=aid, attack_type="offhours_takeover"))
    out.append(_ev(t, u.name, ip, cc, "SUCCESS", "ok", method="password+mfa", attack_id=aid, attack_type="offhours_takeover"))
    if r.random() < 0.5:
        out.append(_ev(t + timedelta(minutes=r.uniform(10, 40)), u.name, ip, cc, "SUCCESS", "ok",
                       method="password+mfa", attack_id=aid, attack_type="offhours_takeover"))
    return out, {"src_ips": [ip], "target": u.name}


def _atk_slow(r, t0, users, aid):
    ip, cc = _attacker(r)
    target = r.choice(users).name
    out, t = [], t0
    for _ in range(r.randint(25, 45)):
        out.append(_ev(t, target, ip, cc, "FAILURE", "bad_password", attack_id=aid, attack_type="low_and_slow"))
        t += timedelta(minutes=r.uniform(7, 12))
    return out, {"src_ips": [ip], "target": target}


_ATTACKS = {"brute_force": _atk_brute_force, "password_spraying": _atk_spray,
            "distributed_brute_force": _atk_distributed, "offhours_takeover": _atk_offhours,
            "low_and_slow": _atk_slow}


def generate(seed=7, days=14, baseline_days=7, n_users=100, attacks="default", benign_noise=True,
             start=datetime(2026, 11, 23, tzinfo=timezone.utc)):
    """Return dict(lines, labels, attacks, meta). attacks: 'default' | dict(type->count) | None"""
    r = random.Random(seed)
    counts = DEFAULT_ATTACKS if attacks == "default" else (attacks or {})
    users = _make_users(r, n_users, days, baseline_days, benign_noise)
    events = _benign(r, users, start, days, baseline_days, benign_noise)
    attack_rows, k = [], 0
    end = start + timedelta(days=days)
    test_start = start + timedelta(days=baseline_days)
    for atype, n in counts.items():
        for _ in range(n):
            k += 1
            aid = f"ATK-{k:03d}"
            span = (end - test_start).total_seconds() - (14 * 3600 if atype == "low_and_slow" else 3600)
            t0 = test_start + timedelta(seconds=r.uniform(0, span))
            if atype == "impossible_travel":
                evs, meta = _atk_impossible_travel(r, t0, users, aid, events)
            else:
                evs, meta = _ATTACKS[atype](r, t0, users, aid)
            events.extend(evs)
            attack_rows.append({"attack_id": aid, "attack_type": atype, "start": min(e["ts"] for e in evs),
                                "end": max(e["ts"] for e in evs), "n_events": len(evs),
                                "src_ips": ";".join(meta["src_ips"][:5]), "target": meta["target"]})
    events.sort(key=lambda e: (e["ts"], e["user"]))
    lines, labels = [], []
    for i, e in enumerate(events, start=1):
        ts = e["ts"].replace(microsecond=0)
        lines.append(f"{ts:%Y-%m-%dT%H:%M:%SZ} host={e['host']} service={e['service']} result={e['result']} "
                     f"user={e['user']} src_ip={e['ip']} country={e['cc']} method={e['method']} reason={e['reason']}")
        labels.append({"event_id": i, "malicious": e["malicious"], "attack_id": e["attack_id"], "attack_type": e["attack_type"]})
    meta = {"seed": seed, "days": days, "baseline_days": baseline_days, "start": start.isoformat(),
            "baseline_end": test_start.isoformat(), "n_events": len(lines), "n_users": n_users,
            "attack_counts": counts}
    return {"lines": lines, "labels": pd.DataFrame(labels), "attacks": pd.DataFrame(attack_rows, columns=["attack_id", "attack_type", "start", "end", "n_events", "src_ips", "target"]),
            "meta": meta}


def write_dataset(out_dir, **kw):
    os.makedirs(out_dir, exist_ok=True)
    d = generate(**kw)
    with open(os.path.join(out_dir, "auth.log"), "w") as fh:
        fh.write("\n".join(d["lines"]) + "\n")
    d["labels"].to_csv(os.path.join(out_dir, "labels.csv"), index=False)
    d["attacks"].to_csv(os.path.join(out_dir, "attacks.csv"), index=False)
    with open(os.path.join(out_dir, "meta.json"), "w") as fh:
        json.dump(d["meta"], fh, indent=2)
    return d


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Generate a labelled synthetic authentication-log dataset")
    ap.add_argument("--out", default="data")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--baseline-days", type=int, default=7)
    ap.add_argument("--users", type=int, default=100)
    a = ap.parse_args()
    d = write_dataset(a.out, seed=a.seed, days=a.days, baseline_days=a.baseline_days, n_users=a.users)
    print(f"wrote {d['meta']['n_events']} events, {len(d['attacks'])} attacks -> {a.out}/")
