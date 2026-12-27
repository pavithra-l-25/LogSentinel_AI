"""Risk scoring and low / medium / high severity assignment. Every point is recorded for the analyst."""
import math

import pandas as pd

from .config import RuleConfig
from .geo import is_private_ip

BASE = {"R1": 50, "R2": 55, "R3": 55, "R4": 80, "R5": 60, "R6": 45, "R7": 40, "R8": 40, "ML1": 15, "ML2": 15}
HIGH, MEDIUM = 70, 40


def severity_of(score: float) -> str:
    return "high" if score >= HIGH else ("medium" if score >= MEDIUM else "low")


def score_alert(a, events: pd.DataFrame, rcfg: RuleConfig):
    """events must be indexed by event_id."""
    ev = events.loc[[e for e in a.event_ids if e in events.index]]
    bd = [(f"Base score for {a.rule_id} ({a.title})", BASE[a.rule_id])]
    if a.rule_id.startswith("ML") and a.ml_score is not None:
        bd.append((f"ML anomaly strength ({a.ml_score:.2f} × 55)", round(55 * a.ml_score, 1)))
    elif a.ml_score is not None:
        bd.append((f"ML corroboration: anomaly model also flagged this ({a.ml_score:.2f} × 15)", round(15 * a.ml_score, 1)))
    if len(ev):
        if ev["user"].isin(rcfg.privileged_users).any() and a.rule_id in ("R1", "R7", "R2", "R8", "R4"):
            bd.append(("Privileged account involved (root/admin)", 15))
        if a.rule_id in ("R1", "R2", "R3", "R8", "ML1") and (ev["result"] == "SUCCESS").any():
            bd.append(("Attack ended with a successful login (access gained)", 20))
        ips = ev["src_ip"].unique()
        if len(ips) and all(is_private_ip(i) for i in ips):
            bd.append(("Source is an internal / private address", -10))
        elif len(ips):
            bd.append(("Source is an external address", 5))
        n = len(ev)
        if n >= 10:
            bd.append((f"Volume: {n} suspicious events", round(min(10, 3 * math.log10(n)), 1)))
    score = max(0.0, min(100.0, sum(p for _, p in bd)))
    a.base_score = BASE[a.rule_id]
    a.score_breakdown = bd
    a.risk_score = round(score, 1)
    a.severity = severity_of(score)
    return a
