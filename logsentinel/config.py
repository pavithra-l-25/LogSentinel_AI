"""All tunable thresholds in one place (every rule condition is explicit and documented)."""
from dataclasses import dataclass, asdict, field


@dataclass
class RuleConfig:
    # R1 brute force: N failures, same source IP + same user, within window
    brute_force_failures: int = 10
    brute_force_window_s: int = 300
    # R2 password spraying: one IP fails against >= N distinct users within window
    spray_users: int = 8
    spray_window_s: int = 600
    spray_max_success_ratio: float = 0.3       # NAT / office rush has many successes; spraying has almost none
    # R3 distributed brute force: one user, >= N failures from >= M distinct IPs
    distributed_ips: int = 5
    distributed_failures: int = 15
    distributed_window_s: int = 600
    # R4 success after failures (possible account compromise)
    success_after_failures: int = 6
    success_after_window_s: int = 600
    success_after_known_ip_failures: int = 15  # from an IP the user has used before, require more failures (forgotten password)
    # R5 impossible travel
    impossible_travel_kmh: float = 900.0
    impossible_travel_min_km: float = 500.0
    # R6 off-hours login from an IP never seen for that user
    offhours_start: int = 0   # inclusive, hour of day (log timestamps are org-local/UTC)
    offhours_end: int = 5     # exclusive
    # R7 privileged account targeted
    privileged_failures: int = 5
    privileged_window_s: int = 600
    privileged_users: tuple = ("root", "admin", "administrator")
    # R8 low-and-slow brute force
    slow_failures: int = 20
    slow_window_s: int = 6 * 3600
    # IPs excluded from travel / off-hours rules (e.g. corporate VPN egress). Empty by default.
    allowlist_ips: tuple = ()


@dataclass
class MLConfig:
    window_s: int = 300              # burst model: tumbling window per source IP
    min_events: int = 3              # ignore tiny windows (single logins are handled by the login model)
    n_estimators: int = 300
    burst_quantile: float = 0.995    # baseline score quantile used as alert threshold
    login_quantile: float = 0.998
    random_state: int = 42


@dataclass
class Config:
    timezone: str = "UTC"  # time zone of the server that wrote the log
    rules: RuleConfig = field(default_factory=RuleConfig)
    ml: MLConfig = field(default_factory=MLConfig)

    def to_dict(self):
        return asdict(self)
