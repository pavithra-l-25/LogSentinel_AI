"""Evaluation harness: precision, recall, F1 and false alarms on labelled datasets.

Definitions (stated explicitly so the numbers are auditable)
  * Alert is a TRUE POSITIVE if >= 50% of its suspect events are ground-truth malicious, otherwise a FALSE ALARM.
  * Attack is DETECTED if at least one alert's suspect events contain one of the attack's events.
  * Precision = TP alerts / all alerts         Recall = detected attacks / all attacks     F1 = harmonic mean
  * False alarms = number of false-alarm alerts (also reported per day of analysed traffic)
  * Event-level precision/recall/F1 are reported too (events flagged vs. malicious events).
  * Detection delay = detected_at - attack start (median over detected attacks).
"""
import json
import os
import statistics

import numpy as np
import pandas as pd

from . import synth
from .config import Config
from .engine import LogSentinel
from .parser import parse_lines


def _prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f


def score(alerts, labels: pd.DataFrame, attacks: pd.DataFrame, test_events: pd.DataFrame):
    lab = labels.set_index("event_id")
    mal = lab["malicious"].to_dict()
    aid_of = lab["attack_id"].to_dict()
    tp_alerts = fa = 0
    flagged = set()
    detected, delay = {}, {}
    for a in alerts:
        ids = a.event_ids
        frac = sum(mal.get(i, False) for i in ids) / max(len(ids), 1)
        if frac >= 0.5:
            tp_alerts += 1
        else:
            fa += 1
        flagged |= set(ids)
        for i in ids:
            at = aid_of.get(i, "")
            if at:
                row = attacks[attacks["attack_id"] == at].iloc[0]
                d = (a.detected_at - pd.Timestamp(row["start"])).total_seconds()
                detected[at] = True
                delay[at] = min(delay.get(at, 1e12), max(d, 0))
    n_alerts = len(alerts)
    n_att = len(attacks)
    n_det = len(detected)
    p = tp_alerts / n_alerts if n_alerts else 0.0
    r = n_det / n_att if n_att else float("nan")
    f1 = 2 * p * r / (p + r) if (p + r) and n_att else float("nan")
    test_ids = set(test_events["event_id"])
    mal_ids = {i for i in test_ids if mal.get(i, False)}
    tp_e, fp_e, fn_e = len(flagged & mal_ids), len(flagged & test_ids - mal_ids), len(mal_ids - flagged)
    ep, er, ef = _prf(tp_e, fp_e, fn_e)
    days = max((test_events["timestamp"].max() - test_events["timestamp"].min()).total_seconds() / 86400, 1e-9)
    per_type = {}
    for t, g in attacks.groupby("attack_type"):
        per_type[t] = {"attacks": len(g), "detected": int(sum(x in detected for x in g["attack_id"])),
                       "median_delay_s": (statistics.median([delay[x] for x in g["attack_id"] if x in delay])
                                          if any(x in delay for x in g["attack_id"]) else None)}
    return {"alerts": n_alerts, "tp_alerts": tp_alerts, "false_alarms": fa, "false_alarms_per_day": round(fa / days, 2),
            "attacks": n_att, "attacks_detected": n_det, "precision": round(p, 3), "recall": round(r, 3) if n_att else None,
            "f1": round(f1, 3) if n_att else None, "event_precision": round(ep, 3), "event_recall": round(er, 3),
            "event_f1": round(ef, 3), "median_delay_s": (statistics.median(delay.values()) if delay else None),
            "per_attack_type": per_type}


def run_dataset(d, mode="hybrid", cfg=None):
    df, _ = parse_lines(d["lines"], default_year=2026)
    split = pd.Timestamp(d["meta"]["baseline_end"])
    base, test = df[df["timestamp"] < split], df[df["timestamp"] >= split]
    eng = LogSentinel(cfg or Config()).fit(base)
    alerts = eng.detect(test, mode)
    return alerts, score(alerts, d["labels"], d["attacks"], test), test


def evaluate_all(seeds=(1, 2, 3, 4, 5), out_dir="reports"):
    """Main benchmark (3 detector modes x seeds), per-scenario controlled tests and benign-only false-alarm test."""
    res = {"seeds": list(seeds), "modes": {}, "scenarios": {}, "benign_only": {}}
    keys = ["precision", "recall", "f1", "false_alarms", "false_alarms_per_day", "event_precision", "event_recall",
            "event_f1", "median_delay_s"]
    for mode in ("rules", "ml", "hybrid"):
        runs = []
        for s in seeds:
            d = synth.generate(seed=s)
            _, m, _ = run_dataset(d, mode)
            runs.append(m)
        res["modes"][mode] = {k: {"mean": round(float(np.nanmean([r[k] if r[k] is not None else np.nan for r in runs])), 3),
                                  "std": round(float(np.nanstd([r[k] if r[k] is not None else np.nan for r in runs])), 3)}
                              for k in keys}
        agg = {}
        for r in runs:
            for t, v in r["per_attack_type"].items():
                a = agg.setdefault(t, {"attacks": 0, "detected": 0})
                a["attacks"] += v["attacks"]; a["detected"] += v["detected"]
        res["modes"][mode]["per_attack_type"] = {t: {**v, "recall": round(v["detected"] / v["attacks"], 3)} for t, v in agg.items()}
    # controlled scenarios: one attack type at a time (hybrid), 5 instances each
    for atype in synth.ATTACK_TYPES:
        runs = []
        for s in seeds:
            d = synth.generate(seed=100 + s, attacks={atype: 5})
            _, m, _ = run_dataset(d, "hybrid")
            runs.append(m)
        res["scenarios"][atype] = {
            "attacks": sum(r["attacks"] for r in runs), "detected": sum(r["attacks_detected"] for r in runs),
            "recall": round(sum(r["attacks_detected"] for r in runs) / sum(r["attacks"] for r in runs), 3),
            "precision": round(float(np.mean([r["precision"] for r in runs])), 3),
            "false_alarms": int(sum(r["false_alarms"] for r in runs)),
            "median_delay_s": float(np.nanmedian([r["median_delay_s"] if r["median_delay_s"] is not None else np.nan for r in runs]))}
    # benign only: every alert is a false alarm
    fas, perday = [], []
    for s in seeds:
        d = synth.generate(seed=200 + s, attacks=None)
        alerts, m, _ = run_dataset(d, "hybrid")
        fas.append(m["false_alarms"]); perday.append(m["false_alarms_per_day"])
        res["benign_only"].setdefault("by_rule", {})
        for a in alerts:
            res["benign_only"]["by_rule"][a.rule_id] = res["benign_only"]["by_rule"].get(a.rule_id, 0) + 1
    res["benign_only"].update({"false_alarms_per_seed": fas, "mean_false_alarms_per_day": round(float(np.mean(perday)), 2)})
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "evaluation.json"), "w") as fh:
        json.dump(res, fh, indent=2)
    with open(os.path.join(out_dir, "evaluation.md"), "w") as fh:
        fh.write(render_markdown(res))
    return res


def render_markdown(res):
    L = ["# LogSentinel AI - evaluation report", "",
         f"Seeds: {res['seeds']} (mean ± std). Test period = 7 days of traffic with injected attacks after a 7-day attack-free baseline.", "",
         "## Detector comparison", "", "| Mode | Precision | Recall | F1 | False alarms (per run) | False alarms/day | Median delay (s) |",
         "|---|---|---|---|---|---|---|"]
    for m, v in res["modes"].items():
        f = lambda k: f"{v[k]['mean']:.3f} ± {v[k]['std']:.3f}"
        L.append(f"| {m} | {f('precision')} | {f('recall')} | {f('f1')} | {v['false_alarms']['mean']:.1f} | "
                 f"{v['false_alarms_per_day']['mean']:.2f} | {v['median_delay_s']['mean']:.0f} |")
    L += ["", "Event-level (events flagged vs. malicious events):", "", "| Mode | Precision | Recall | F1 |", "|---|---|---|---|"]
    for m, v in res["modes"].items():
        L.append(f"| {m} | {v['event_precision']['mean']:.3f} | {v['event_recall']['mean']:.3f} | {v['event_f1']['mean']:.3f} |")
    L += ["", "## Recall by attack type (all seeds)", "", "| Attack type | " + " | ".join(res["modes"]) + " |", "|---|" + "---|" * len(res["modes"])]
    for t in synth.ATTACK_TYPES:
        L.append(f"| {t} | " + " | ".join(f"{res['modes'][m]['per_attack_type'][t]['recall']:.2f}" for m in res["modes"]) + " |")
    L += ["", "## Controlled scenarios (single attack type, hybrid mode)", "",
          "| Scenario | Attacks | Detected | Recall | Precision | False alarms | Median delay (s) |", "|---|---|---|---|---|---|---|"]
    for t, v in res["scenarios"].items():
        L.append(f"| {t} | {v['attacks']} | {v['detected']} | {v['recall']:.2f} | {v['precision']:.2f} | {v['false_alarms']} | {v['median_delay_s']:.0f} |")
    b = res["benign_only"]
    L += ["", "## Benign-only traffic (no attacks injected)", "",
          f"Mean false alarms per day: **{b['mean_false_alarms_per_day']}**; per seed: {b['false_alarms_per_seed']}; by rule: {b['by_rule']}", ""]
    return "\n".join(L)


if __name__ == "__main__":
    r = evaluate_all()
    print(render_markdown(r))
