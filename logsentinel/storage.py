"""SQLite persistence: runs, events, alerts and per-alert detection history (audit trail)."""
import json
import os
import sqlite3
from datetime import datetime, timezone

import pandas as pd

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(run_id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, source TEXT, mode TEXT,
  n_events INTEGER, n_alerts INTEGER, n_high INTEGER, n_medium INTEGER, n_low INTEGER, config_json TEXT);
CREATE TABLE IF NOT EXISTS events(run_id INTEGER, event_id INTEGER, timestamp TEXT, host TEXT, service TEXT, user TEXT,
  src_ip TEXT, country TEXT, result TEXT, reason TEXT, method TEXT, raw TEXT);
CREATE INDEX IF NOT EXISTS ix_events ON events(run_id, event_id);
CREATE TABLE IF NOT EXISTS alerts(run_id INTEGER, alert_id TEXT, rule_id TEXT, title TEXT, source TEXT, severity TEXT,
  risk_score REAL, entity_type TEXT, entity TEXT, first_seen TEXT, last_seen TEXT, detected_at TEXT, n_events INTEGER,
  status TEXT DEFAULT 'open', analyst_note TEXT DEFAULT '', payload TEXT, PRIMARY KEY(run_id, alert_id, rule_id));
CREATE TABLE IF NOT EXISTS history(run_id INTEGER, alert_id TEXT, ts TEXT, action TEXT, detail TEXT);
"""


def connect(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    return con


def save_run(path, events: pd.DataFrame, alerts, mode, source, config: dict):
    con = connect(path)
    sev = {s: sum(a.severity == s for a in alerts) for s in ("high", "medium", "low")}
    cur = con.execute("INSERT INTO runs(created_at,source,mode,n_events,n_alerts,n_high,n_medium,n_low,config_json) VALUES(?,?,?,?,?,?,?,?,?)",
                      (datetime.now(timezone.utc).isoformat(timespec="seconds"), source, mode, len(events), len(alerts),
                       sev["high"], sev["medium"], sev["low"], json.dumps(config, default=str)))
    run_id = cur.lastrowid
    e = events.copy()
    e["timestamp"] = e["timestamp"].astype(str)
    e.insert(0, "run_id", run_id)
    e[["run_id", "event_id", "timestamp", "host", "service", "user", "src_ip", "country", "result", "reason", "method", "raw"]] \
        .to_sql("events", con, if_exists="append", index=False)
    for a in alerts:
        d = a.to_dict()
        con.execute("INSERT OR REPLACE INTO alerts(run_id,alert_id,rule_id,title,source,severity,risk_score,entity_type,entity,"
                    "first_seen,last_seen,detected_at,n_events,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (run_id, a.alert_id, a.rule_id, a.title, a.source, a.severity, a.risk_score, a.entity_type, a.entity,
                     d["first_seen"], d["last_seen"], d["detected_at"], len(a.event_ids), json.dumps(d, default=str)))
        for ts, action, detail in a.history:
            con.execute("INSERT INTO history VALUES(?,?,?,?,?)", (run_id, a.alert_id, ts, action, detail))
    con.commit()
    con.close()
    return run_id


def update_status(path, run_id, alert_id, rule_id, status, note, user="unknown"):
    con = connect(path)
    con.execute("UPDATE alerts SET status=?, analyst_note=? WHERE run_id=? AND alert_id=? AND rule_id=?",
                (status, note, run_id, alert_id, rule_id))
    con.execute("INSERT INTO history VALUES(?,?,?,?,?)", (run_id, alert_id, datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                                           "analyst", f"{user}: status set to '{status}'" + (f": {note}" if note else "")))
    con.commit()
    con.close()
