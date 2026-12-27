"""End-to-end pipeline: parse logs -> learn baseline -> detect -> explain/score -> save to SQLite for the dashboard.

Examples
  python run_pipeline.py                                  # generate demo data and analyse it
  python run_pipeline.py --input my_auth.log --baseline-fraction 0.5   # your own log (key=value or OpenSSH syslog)
"""
import argparse
import json
import os

import pandas as pd

from logsentinel import synth
from logsentinel.config import Config
from logsentinel.engine import LogSentinel
from logsentinel.parser import parse_file
from logsentinel.storage import save_run

ROOT = os.path.dirname(os.path.abspath(__file__))


def run(input_path=None, baseline_fraction=None, mode="hybrid", db=None, seed=7, verbose=True, tz="UTC"):
    db = db or os.path.join(ROOT, "data", "logsentinel.db")
    if input_path is None:
        d = synth.write_dataset(os.path.join(ROOT, "data"), seed=seed)
        input_path = os.path.join(ROOT, "data", "auth.log")
        split = pd.Timestamp(d["meta"]["baseline_end"])
    df, bad = parse_file(input_path, tz=tz)
    if bad and verbose:
        print(f"[warn] {bad} unparsable lines skipped")
    if df.empty:
        raise ValueError("No readable log lines found.")
    if baseline_fraction is not None:
        split = df["timestamp"].min() + (df["timestamp"].max() - df["timestamp"].min()) * baseline_fraction
    baseline, test = df[df["timestamp"] < split], df[df["timestamp"] >= split]
    if baseline.empty or test.empty or (baseline["result"] == "SUCCESS").sum() < 20:
        raise ValueError("Not enough data: the baseline period needs at least 20 successful logins and there must be later events to analyse.")
    cfg = Config(timezone=tz)
    engine = LogSentinel(cfg).fit(baseline)
    alerts = engine.detect(test, mode)
    run_id = save_run(db, test, alerts, mode, os.path.basename(input_path), cfg.to_dict())
    if verbose:
        sev = pd.Series([a.severity for a in alerts]).value_counts().to_dict()
        print(f"run #{run_id}: baseline {len(baseline)} events, analysed {len(test)} events -> {len(alerts)} alerts {sev}")
        for a in alerts[:10]:
            print(f"  [{a.severity.upper():6}] {a.risk_score:5.1f} {a.alert_id} {a.rule_id:3} {a.entity:<22} {a.title}")
    return run_id, alerts


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--input")
    ap.add_argument("--baseline-fraction", type=float, help="fraction of the time span used as attack-free baseline (required with --input)")
    ap.add_argument("--mode", default="hybrid", choices=["rules", "ml", "hybrid"])
    ap.add_argument("--db")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--timezone", default="UTC", help="e.g. Asia/Kolkata")
    a = ap.parse_args()
    if a.input and a.baseline_fraction is None:
        ap.error("--baseline-fraction is required with --input")
    run(a.input, a.baseline_fraction, a.mode, a.db, a.seed, tz=a.timezone)
