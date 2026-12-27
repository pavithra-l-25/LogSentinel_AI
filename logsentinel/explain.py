"""Turn an alert + its evidence into an analyst-friendly explanation."""
import pandas as pd


def evidence_table(alert, events: pd.DataFrame, limit=200):
    ev = events.set_index("event_id") if "event_id" in events.columns else events
    ids = list(dict.fromkeys(alert.event_ids + alert.context_event_ids))
    t = ev.loc[[i for i in ids if i in ev.index]].reset_index()
    t["role"] = t["event_id"].map(lambda i: "suspect" if i in set(alert.event_ids) else "context")
    return t.sort_values("timestamp").head(limit)


def to_markdown(alert) -> str:
    lines = [f"### {alert.title}  —  {alert.severity.upper()} (risk {alert.risk_score:.0f}/100)",
             f"**Why it fired:** {alert.reason}", ""]
    if alert.ml_features:
        lines.append("**Model evidence (top drivers):**")
        lines += [f"- {d['label']}: {d['value']:g} (baseline median {d['baseline_median']:g}, 99th pct {d['baseline_p99']:g}, z={d['z']:+.1f})"
                  for d in alert.ml_features]
        lines.append("")
    lines.append("**Risk score breakdown:**")
    lines += [f"- {l}: {p:+g}" for l, p in alert.score_breakdown]
    lines += ["", f"**Recommended action:** {alert.recommendation}"]
    return "\n".join(lines)
