import os
import sys

import pandas as pd
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logsentinel import synth
from logsentinel.config import Config, RuleConfig
from logsentinel.evaluate import run_dataset
from logsentinel.parser import parse_lines
from logsentinel.profiles import Profiles
from logsentinel.rules import clusters, run_rules, sliding_flags

T0 = pd.Timestamp("2026-12-01 10:00:00", tz="UTC")


def mk(rows):
    """rows: (offset_seconds, user, ip, country, result[, reason])"""
    recs = []
    for i, r in enumerate(rows, 1):
        off, user, ip, cc, res = r[:5]
        recs.append({"event_id": i, "timestamp": T0 + pd.Timedelta(seconds=off), "host": "h", "service": "s", "user": user,
                     "src_ip": ip, "country": cc, "result": res, "reason": r[5] if len(r) > 5 else ("ok" if res == "SUCCESS" else "bad_password"),
                     "method": "password", "raw": ""})
    return pd.DataFrame(recs)


def ids(alerts):
    return sorted(a.rule_id for a in alerts)


EMPTY = Profiles()


# ---------------------------------------------------------------- parser
def test_parse_kv_and_sshd():
    lines = ["2026-12-01T10:00:00Z host=a service=sshd result=FAILURE user=bob src_ip=1.2.3.4 country=IN method=password reason=bad_password",
             "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2",
             "Dec 10 07:08:28 LabSZ sshd[24208]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2",
             "garbage line"]
    df, bad = parse_lines(lines, default_year=2026)
    assert bad == 1 and len(df) == 3
    assert set(df["result"]) == {"FAILURE", "SUCCESS"}
    assert df[df["user"] == "webmaster"]["reason"].iloc[0] == "unknown_user"


# ---------------------------------------------------------------- windows
def test_sliding_window_and_clusters():
    times = [0, 1, 2, 3, 4, 1000, 1001]
    flags, trig = sliding_flags(times, ["k"] * 7, 10, 5)
    assert flags == [True] * 5 + [False] * 2 and trig[4]
    assert clusters(flags, times, 10) == [[0, 1, 2, 3, 4]]
    flags, _ = sliding_flags(times, list("abcdefg"), 10, 5, distinct=True)
    assert sum(flags) == 5


# ---------------------------------------------------------------- rules
def test_r1_threshold_boundary():
    nine = mk([(i, "bob", "9.9.9.9", "RU", "FAILURE") for i in range(9)])
    ten = mk([(i, "bob", "9.9.9.9", "RU", "FAILURE") for i in range(10)])
    assert "R1" not in ids(run_rules(nine, EMPTY, RuleConfig()))
    a = [x for x in run_rules(ten, EMPTY, RuleConfig()) if x.rule_id == "R1"]
    assert len(a) == 1 and len(a[0].event_ids) == 10 and "10 failed logins" in a[0].reason


def test_r2_spraying_and_nat_suppression():
    spray = mk([(i * 5, f"u{i}", "8.8.8.8", "CN", "FAILURE") for i in range(10)])
    assert "R2" in ids(run_rules(spray, EMPTY, RuleConfig()))
    nat = mk([(i * 5, f"u{i}", "8.8.8.8", "CN", "FAILURE") for i in range(10)] +
             [(i * 5 + 1, f"w{i}", "8.8.8.8", "CN", "SUCCESS") for i in range(30)])
    assert "R2" not in ids(run_rules(nat, EMPTY, RuleConfig()))


def test_r3_distributed():
    rows = [(i * 10, "bob", f"7.7.7.{i % 6}", "RU", "FAILURE") for i in range(20)]
    assert "R3" in ids(run_rules(mk(rows), EMPTY, RuleConfig()))


def test_r4_success_after_failures():
    rows = [(i, "bob", "9.9.9.9", "RU", "FAILURE") for i in range(6)] + [(10, "bob", "9.9.9.9", "RU", "SUCCESS")]
    a = [x for x in run_rules(mk(rows), EMPTY, RuleConfig()) if x.rule_id == "R4"]
    assert len(a) == 1 and a[0].event_ids[-1] == 7


def test_r4_ignores_familiar_ip_with_few_failures():
    base = mk([(0, "bob", "1.1.1.1", "IN", "SUCCESS")])
    prof = Profiles.build(base)
    rows = [(i, "bob", "1.1.1.1", "IN", "FAILURE") for i in range(6)] + [(10, "bob", "1.1.1.1", "IN", "SUCCESS")]
    assert "R4" not in ids(run_rules(mk(rows), prof, RuleConfig()))


def test_r5_impossible_travel_and_plausible_flight():
    base = mk([(0, "bob", "1.1.1.1", "IN", "SUCCESS")])
    prof = Profiles.build(base)
    fast = mk([(0, "bob", "1.1.1.1", "IN", "SUCCESS"), (1200, "bob", "5.5.5.5", "US", "SUCCESS")])
    a = [x for x in run_rules(fast, prof, RuleConfig()) if x.rule_id == "R5"]
    assert len(a) == 1 and a[0].event_ids == [2] and a[0].context_event_ids == [1]
    slow = mk([(0, "bob", "1.1.1.1", "IN", "SUCCESS"), (20 * 3600, "bob", "5.5.5.5", "US", "SUCCESS")])
    assert "R5" not in ids(run_rules(slow, prof, RuleConfig()))


def test_r6_offhours_new_ip_only():
    prof = Profiles.build(mk([(0, "bob", "1.1.1.1", "IN", "SUCCESS")]))
    night = pd.DataFrame(mk([(0, "bob", "6.6.6.6", "RU", "SUCCESS"), (60, "bob", "1.1.1.1", "IN", "SUCCESS")]))
    night["timestamp"] = pd.Timestamp("2026-12-02 03:00:00", tz="UTC") + pd.to_timedelta([0, 60], unit="s")
    a = [x for x in run_rules(night, prof, RuleConfig()) if x.rule_id == "R6"]
    assert len(a) == 1 and a[0].stats["src_ip"] == "6.6.6.6"


def test_allowlist_suppresses_travel_alert():
    prof = Profiles.build(mk([(0, "bob", "1.1.1.1", "IN", "SUCCESS")]))
    df = mk([(0, "bob", "1.1.1.1", "IN", "SUCCESS"), (600, "bob", "145.40.12.9", "NL", "SUCCESS")])
    assert "R5" in ids(run_rules(df, prof, RuleConfig()))
    assert "R5" not in ids(run_rules(df, prof, RuleConfig(allowlist_ips=("145.40.12.9",))))


# ---------------------------------------------------------------- end to end
@pytest.fixture(scope="module")
def hybrid_run():
    d = synth.generate(seed=11)
    alerts, metrics, test = run_dataset(d, "hybrid")
    return alerts, metrics


def test_end_to_end_quality(hybrid_run):
    _, m = hybrid_run
    assert m["recall"] >= 0.9
    assert m["precision"] >= 0.6
    assert m["f1"] >= 0.75


def test_every_alert_is_explained_and_scored(hybrid_run):
    alerts, _ = hybrid_run
    assert alerts
    for a in alerts:
        assert a.reason and a.event_ids and a.alert_id
        assert a.severity in ("low", "medium", "high")
        assert a.score_breakdown and 0 <= a.risk_score <= 100
        assert a.history and a.history[0][1] == "detected"
        if a.source != "rule":
            assert a.ml_features, "ML-backed alerts must list their driving features"


def test_benign_only_has_no_high_severity_flood():
    d = synth.generate(seed=12, attacks=None)
    alerts, m, _ = run_dataset(d, "hybrid")
    assert m["false_alarms_per_day"] < 4
