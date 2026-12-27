"""Shared data structures."""
from dataclasses import dataclass, field, asdict
from typing import Optional

import pandas as pd


@dataclass
class Alert:
    rule_id: str                 # R1..R8 or ML1 / ML2
    title: str
    source: str                  # 'rule' | 'ml' | 'rule+ml'
    entity_type: str             # 'src_ip' | 'user'
    entity: str
    first_seen: pd.Timestamp
    last_seen: pd.Timestamp
    detected_at: pd.Timestamp    # moment the detection condition was first satisfied
    event_ids: list              # primary suspect events (used for scoring)
    context_event_ids: list = field(default_factory=list)  # supporting context shown to the analyst
    reason: str = ""             # human-readable "why did this fire"
    stats: dict = field(default_factory=dict)
    base_score: float = 0.0
    ml_score: Optional[float] = None       # normalised 0..1 anomaly strength
    ml_features: Optional[list] = None     # top contributing features
    risk_score: float = 0.0
    severity: str = "low"
    score_breakdown: list = field(default_factory=list)
    recommendation: str = ""
    alert_id: str = ""
    history: list = field(default_factory=list)  # [(timestamp, action, detail)]

    def to_dict(self):
        d = asdict(self)
        for k in ("first_seen", "last_seen", "detected_at"):
            d[k] = pd.Timestamp(d[k]).isoformat()
        return d
