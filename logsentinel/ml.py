"""Machine-learning anomaly detection (unsupervised Isolation Forests, trained on an attack-free baseline).

ML1  Burst model  - one sample per (source IP, 5-minute window): volume, failure ratio, #users targeted, ...
ML2  Login model  - one sample per successful login: hour-of-day deviation, new IP / country for the user,
                    country rarity, recent failures against the account.

Explainability: for every flagged sample we rank features by how many baseline standard deviations they deviate
and report value vs. baseline median / 99th percentile, so the analyst sees *why* the model fired.
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .config import MLConfig
from .models import Alert
from .profiles import Profiles, circ_dist, hour_of
from .timeutil import epoch_seconds

SCALE = 0.15  # score distance above threshold that maps to ml_norm = 1

BURST_FEATURES = {
    "n_events": ("Events in window", True),
    "n_fail": ("Failed logins", True),
    "fail_ratio": ("Failure ratio", False),
    "n_users": ("Distinct users targeted", True),
    "max_fail_per_user": ("Max failures on one user", True),
    "unknown_user_ratio": ("Share of non-existent usernames", False),
    "n_privileged": ("Attempts on privileged accounts", True),
    "is_night": ("Night-time (00-05h) activity", False),
}
LOGIN_FEATURES = {
    "hour_dev": ("Hours away from user's usual login time", False),
    "is_night": ("Night-time login (00-05h)", False),
    "ip_new_user": ("IP never used by this user", False),
    "ip_new_global": ("IP never seen in baseline at all", False),
    "country_new_user": ("Country never used by this user", False),
    "country_rarity": ("Rarity of source country", False),
    "fails_1h": ("Failed logins on this account (previous hour)", True),
}


class _IFModel:
    """Isolation Forest + baseline statistics used for thresholding and explanations."""

    def __init__(self, features, quantile, cfg: MLConfig):
        self.features, self.quantile, self.cfg = features, quantile, cfg
        self.model = None
        self.threshold = None
        self.mean = self.std = self.median = self.p99 = None

    def _x(self, f: pd.DataFrame):
        x = f[list(self.features)].astype(float).copy()
        for k, (_, logt) in self.features.items():
            if logt:
                x[k] = np.log1p(x[k])
        return x

    def fit(self, f: pd.DataFrame):
        x = self._x(f)
        self.model = IsolationForest(n_estimators=self.cfg.n_estimators, contamination="auto",
                                     random_state=self.cfg.random_state).fit(x.values)
        s = -self.model.score_samples(x.values)
        self.threshold = float(np.quantile(s, self.quantile))
        self.mean, self.std = x.mean(), x.std().fillna(0).clip(lower=0.05)
        self.median, self.p99 = f[list(self.features)].median(), f[list(self.features)].quantile(0.99)
        self.n_train = len(f)
        return self

    def score(self, f: pd.DataFrame):
        s = -self.model.score_samples(self._x(f).values)
        return s, np.clip((s - self.threshold) / SCALE, 0, 1)

    def explain(self, row: pd.Series, top=4):
        x = self._x(row.to_frame().T).iloc[0]
        z = ((x - self.mean) / self.std)
        out = []
        for k in z.abs().sort_values(ascending=False).index[:top]:
            out.append({"feature": k, "label": self.features[k][0], "value": round(float(row[k]), 3),
                        "baseline_median": round(float(self.median[k]), 3), "baseline_p99": round(float(self.p99[k]), 3),
                        "z": round(float(z[k]), 1)})
        return out


def _fmt_drivers(drivers):
    return "; ".join(f"{d['label']} = {d['value']:g} (baseline median {d['baseline_median']:g}, 99th pct {d['baseline_p99']:g})"
                     for d in drivers)


# ----------------------------------------------------------------------------------------------- ML1
def burst_windows(df: pd.DataFrame, window_s: int, priv_users):
    d = df.copy()
    d["win"] = (epoch_seconds(d["timestamp"]) // window_s).astype("int64")
    d["is_fail"] = (d["result"] == "FAILURE").astype(int)
    d["is_unknown"] = (d["reason"] == "unknown_user").astype(int)
    d["is_priv"] = d["user"].isin(priv_users).astype(int)
    g = d.groupby(["src_ip", "win"])
    f = g.agg(n_events=("event_id", "size"), n_fail=("is_fail", "sum"), n_users=("user", "nunique"),
              n_unknown=("is_unknown", "sum"), n_privileged=("is_priv", "sum"), first=("timestamp", "min"),
              last=("timestamp", "max"), country=("country", "first"))
    f["fail_ratio"] = f["n_fail"] / f["n_events"]
    f["unknown_user_ratio"] = f["n_unknown"] / f["n_events"]
    f["max_fail_per_user"] = d[d["is_fail"] == 1].groupby(["src_ip", "win", "user"]).size().groupby(level=[0, 1]).max()
    f["max_fail_per_user"] = f["max_fail_per_user"].fillna(0)
    f["is_night"] = ((f["first"].dt.hour < 5)).astype(int)
    ids = g["event_id"].apply(list)
    f["event_ids"] = ids
    return f.reset_index()


class BurstModel:
    def __init__(self, cfg: MLConfig, priv_users):
        self.cfg, self.priv = cfg, tuple(priv_users)
        self.m = _IFModel(BURST_FEATURES, cfg.burst_quantile, cfg)

    def fit(self, baseline: pd.DataFrame):
        w = burst_windows(baseline, self.cfg.window_s, self.priv)
        w = w[w["n_events"] >= self.cfg.min_events]
        if len(w) >= 10:  # too few busy windows to learn "normal": rules still run
            self.m.fit(w)
        return self

    def detect(self, df: pd.DataFrame):
        if self.m.model is None:
            return []
        w = burst_windows(df, self.cfg.window_s, self.priv)
        w = w[w["n_events"] >= self.cfg.min_events].reset_index(drop=True)
        if w.empty:
            return []
        w["score"], w["norm"] = self.m.score(w)
        hit = w[w["score"] > self.m.threshold].sort_values(["src_ip", "win"])
        alerts = []
        for ip, g in hit.groupby("src_ip"):
            cur = []
            for r in g.itertuples():
                if cur and r.win - cur[-1].win > 1:
                    alerts.append(self._alert(ip, cur, w))
                    cur = []
                cur.append(r)
            if cur:
                alerts.append(self._alert(ip, cur, w))
        return alerts

    def _alert(self, ip, rows, w):
        best = max(rows, key=lambda r: r.score)
        row = w[(w["src_ip"] == ip) & (w["win"] == best.win)].iloc[0]
        drivers = self.m.explain(row)
        ids = [e for r in rows for e in r.event_ids]
        n_fail = int(sum(r.n_fail for r in rows))
        txt = (f"Traffic from {ip} ({best.country}) between {pd.Timestamp(rows[0].first):%Y-%m-%d %H:%M:%S} and "
               f"{pd.Timestamp(rows[-1].last):%H:%M:%S} is statistically abnormal compared with the baseline "
               f"(anomaly score {best.score:.2f} > threshold {self.m.threshold:.2f}; {len(ids)} events, {n_fail} failures). "
               f"Main drivers: {_fmt_drivers(drivers)}.")
        return Alert("ML1", "Anomalous authentication burst", "ml", "src_ip", ip, pd.Timestamp(rows[0].first),
                     pd.Timestamp(rows[-1].last), pd.Timestamp(rows[0].last), ids, reason=txt,
                     stats={"events": len(ids), "failures": n_fail, "anomaly_score": round(float(best.score), 3),
                            "threshold": round(self.m.threshold, 3), "src_ip": ip},
                     ml_score=float(best.norm), ml_features=drivers,
                     recommendation="Review the source IP's activity; block it if the burst is not explained by a known job or NAT gateway.")


# ----------------------------------------------------------------------------------------------- ML2
def login_features(df: pd.DataFrame, profiles: Profiles, expanding: bool, warmup_frac: float = 0.0):
    """Features for successful logins. expanding=True builds per-user history online (used for training)."""
    df = df.sort_values(["timestamp", "event_id"])
    fails = {u: epoch_seconds(g["timestamp"]) for u, g in df[df["result"] == "FAILURE"].groupby("user")}
    ok = df[df["result"] == "SUCCESS"]
    cutoff = ok["timestamp"].min() + (ok["timestamp"].max() - ok["timestamp"].min()) * warmup_frac if len(ok) else None
    seen_ip, seen_cc, seen_glob = {}, {}, set()
    rows = []
    for r in ok.itertuples():
        p = profiles.get(r.user)
        ips, ccs = (seen_ip.setdefault(r.user, set()), seen_cc.setdefault(r.user, set())) if expanding else (p.known_ips, p.known_countries)
        glob = seen_glob if expanding else profiles.global_ips
        h = r.timestamp.hour + r.timestamp.minute / 60
        t = r.timestamp.timestamp()
        fa = fails.get(r.user)
        nf = int(np.searchsorted(fa, t, side="right") - np.searchsorted(fa, t - 3600, side="left")) if fa is not None else 0
        row = {"event_id": r.event_id, "user": r.user, "src_ip": r.src_ip, "timestamp": r.timestamp,
               "hour_dev": circ_dist(h, p.mean_hour) if r.user in profiles.users else 6.0,
               "is_night": int(r.timestamp.hour < 5), "ip_new_user": int(r.src_ip not in ips),
               "ip_new_global": int(r.src_ip not in glob), "country_new_user": int(r.country not in ccs),
               "country_rarity": -np.log(profiles.country_freq.get(r.country, 0.0) + 1e-3), "fails_1h": nf}
        if not expanding or r.timestamp >= cutoff:
            rows.append(row)
        if expanding:
            ips.add(r.src_ip); ccs.add(r.country); seen_glob.add(r.src_ip)
    return pd.DataFrame(rows)


class LoginModel:
    def __init__(self, cfg: MLConfig):
        self.cfg = cfg
        self.m = _IFModel(LOGIN_FEATURES, cfg.login_quantile, cfg)

    def fit(self, baseline: pd.DataFrame, profiles: Profiles):
        # history for the first 40% of the baseline is used only to warm up the "seen before" sets
        f = login_features(baseline, profiles, expanding=True, warmup_frac=0.4)
        self.m.fit(f)
        return self

    def detect(self, df: pd.DataFrame, profiles: Profiles):
        f = login_features(df, profiles, expanding=False)
        if f.empty:
            return []
        f["score"], f["norm"] = self.m.score(f)
        hit = f[f["score"] > self.m.threshold].sort_values("timestamp")
        alerts, open_ = [], {}
        for r in hit.itertuples():
            key = (r.user, r.src_ip)
            if key in open_ and (r.timestamp - open_[key]["last"]).total_seconds() < 72 * 3600:  # one alert per (user, IP) pair per 3 days
                a = open_[key]
                a["rows"].append(r); a["last"] = r.timestamp
                continue
            open_[key] = {"rows": [r], "last": r.timestamp}
            alerts.append(open_[key])
        out = []
        for a in alerts:
            best = max(a["rows"], key=lambda r: r.score)
            row = f[f["event_id"] == best.event_id].iloc[0]
            drivers = self.m.explain(row)
            txt = (f"Login by '{best.user}' from {best.src_ip} at {a['rows'][0].timestamp:%Y-%m-%d %H:%M:%S} deviates from this "
                   f"user's learnt behaviour (anomaly score {best.score:.2f} > threshold {self.m.threshold:.2f}). "
                   f"Main drivers: {_fmt_drivers(drivers)}.")
            out.append(Alert("ML2", "Anomalous login behaviour", "ml", "user", best.user, a["rows"][0].timestamp,
                             a["rows"][-1].timestamp, a["rows"][0].timestamp, [r.event_id for r in a["rows"]],
                             reason=txt, stats={"anomaly_score": round(float(best.score), 3), "threshold": round(self.m.threshold, 3),
                                                "src_ip": best.src_ip, "user": best.user},
                             ml_score=float(best.norm), ml_features=drivers,
                             recommendation="Confirm the login with the user (new device / travel?). If unexpected, revoke sessions and reset credentials."))
        return out
