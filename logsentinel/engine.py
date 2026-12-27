"""LogSentinel engine: fit on a baseline, detect on new events, correlate rule + ML alerts, score severity."""
import hashlib

import pandas as pd

from .config import Config
from .ml import BurstModel, LoginModel
from .profiles import Profiles
from .rules import run_rules
from .severity import score_alert

MODES = ("rules", "ml", "hybrid")


class LogSentinel:
    def __init__(self, cfg: Config = None):
        self.cfg = cfg or Config()
        self.profiles = None
        self.burst = None
        self.login = None

    def fit(self, baseline: pd.DataFrame):
        self.profiles = Profiles.build(baseline)
        self.burst = BurstModel(self.cfg.ml, self.cfg.rules.privileged_users).fit(baseline)
        self.login = LoginModel(self.cfg.ml).fit(baseline, self.profiles)
        return self

    def detect(self, df: pd.DataFrame, mode: str = "hybrid"):
        assert mode in MODES
        df = df.sort_values(["timestamp", "event_id"]).reset_index(drop=True)
        rule_alerts = run_rules(df, self.profiles, self.cfg.rules) if mode in ("rules", "hybrid") else []
        ml_alerts = []
        if mode in ("ml", "hybrid"):
            ml_alerts = self.burst.detect(df) + self.login.detect(df, self.profiles)
        alerts = self._correlate(rule_alerts, ml_alerts) if mode == "hybrid" else rule_alerts + ml_alerts
        ev = df.set_index("event_id")
        for a in alerts:
            score_alert(a, ev, self.cfg.rules)
            a.alert_id = "A-" + hashlib.sha1(f"{a.rule_id}|{a.entity}|{a.first_seen}|{min(a.event_ids)}".encode()).hexdigest()[:8].upper()
            a.history.insert(0, (a.detected_at.tz_convert("UTC").isoformat(), "detected",
                                 f"{'Rule ' + a.rule_id if a.source != 'ml' else 'Model ' + a.rule_id}: {a.title}"))
            if a.source == "rule+ml":
                a.history.append((a.detected_at.tz_convert("UTC").isoformat(), "corroborated", "Anomaly model independently flagged the same activity"))
        alerts.sort(key=lambda a: (-a.risk_score, a.first_seen))
        return alerts

    @staticmethod
    def _correlate(rule_alerts, ml_alerts):
        """An ML alert sharing events with a rule alert corroborates it; otherwise it stays as an ML-only alert."""
        keep = []
        for m in ml_alerts:
            mids = set(m.event_ids)
            merged = False
            for r in rule_alerts:
                if mids & (set(r.event_ids) | set(r.context_event_ids)):
                    if r.ml_score is None or m.ml_score > r.ml_score:
                        r.ml_score, r.ml_features = m.ml_score, m.ml_features
                    r.source = "rule+ml"
                    r.stats["ml_reason"] = m.reason
                    merged = True
            if not merged:
                keep.append(m)
        return rule_alerts + keep
