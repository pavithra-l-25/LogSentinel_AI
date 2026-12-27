"""Baseline behaviour profiles learnt from an attack-free reference period."""
from dataclasses import dataclass, field
import math

import pandas as pd


@dataclass
class UserProfile:
    known_ips: set = field(default_factory=set)
    known_countries: set = field(default_factory=set)
    mean_hour: float = 12.0       # circular mean of successful-login hour
    n_success: int = 0


def _circ_mean_hour(hours):
    if len(hours) == 0:
        return 12.0
    s = sum(math.sin(h / 24 * 2 * math.pi) for h in hours)
    c = sum(math.cos(h / 24 * 2 * math.pi) for h in hours)
    return (math.atan2(s, c) / (2 * math.pi) * 24) % 24


def hour_of(ts: pd.Series):
    return ts.dt.hour + ts.dt.minute / 60.0


def circ_dist(h1, h2):
    d = abs(h1 - h2) % 24
    return min(d, 24 - d)


class Profiles:
    """Per-user profiles + global knowledge (all IPs ever seen in the baseline)."""

    def __init__(self):
        self.users = {}
        self.global_ips = set()
        self.country_freq = {}

    @classmethod
    def build(cls, baseline: pd.DataFrame):
        p = cls()
        ok = baseline[baseline["result"] == "SUCCESS"]
        for user, g in ok.groupby("user"):
            p.users[user] = UserProfile(set(g["src_ip"]), set(g["country"]),
                                        _circ_mean_hour(list(hour_of(g["timestamp"]))), len(g))
        p.global_ips = set(baseline["src_ip"])
        freq = ok["country"].value_counts(normalize=True)
        p.country_freq = freq.to_dict()
        return p

    def get(self, user) -> UserProfile:
        return self.users.get(user, UserProfile())
