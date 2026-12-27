"""LogSentinel AI - investigation dashboard.   Run:  streamlit run dashboard/app.py"""
import json
import os
import re
import sys
import tempfile
import time
from zoneinfo import available_timezones

import altair as alt
import pandas as pd
import streamlit as st

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from logsentinel.auth import authenticate  # noqa: E402
from logsentinel.parser import parse_file  # noqa: E402
from logsentinel.storage import connect, update_status  # noqa: E402

DB = os.path.join(ROOT, "data", "logsentinel.db")
EVAL = os.path.join(ROOT, "reports", "evaluation.json")
SEV_COLORS = {"high": "#ff6b6b", "medium": "#ffb020", "low": "#4cc38a"}
SEV_ICON = {"high": "🔴 High", "medium": "🟠 Medium", "low": "🟢 Low"}
STATUSES = ["open", "investigating", "true_positive", "false_positive", "resolved"]
SEV_SCALE = alt.Scale(domain=list(SEV_COLORS), range=list(SEV_COLORS.values()))

ICON = os.path.join(ROOT, "assets", "new_icon.png")
LOGO = os.path.join(ROOT, "assets", "new_logo.png")
st.set_page_config(page_title="LogSentinel AI", page_icon=ICON, layout="wide")
st.logo(LOGO, size="large")
def md_safe(text):
    """Log values are attacker-controlled: stop them rendering as Markdown links or images."""
    return re.sub(r"([\\`*_{}\[\]()<>#!|~$:])", r"\\\1", str(text))


def to_csv(df):
    """CSV for spreadsheets: neutralise cells that would run as formulas."""
    safe = df.apply(lambda c: c.map(lambda v: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v))
    return safe.to_csv(index=False).encode("utf-8")


# ---------------------------------------------------------------------------------------------- data access
def _q(sql, params=()):
    con = connect(DB)
    try:
        return pd.read_sql_query(sql, con, params=params)
    finally:
        con.close()


@st.cache_data(show_spinner=False)
def load_runs(_v):
    return _q("SELECT * FROM runs ORDER BY run_id DESC")


@st.cache_data(show_spinner=False)
def load_alerts(run_id, _v):
    a = _q("SELECT alert_id,rule_id,title,source,severity,risk_score,entity_type,entity,first_seen,last_seen,detected_at,"
           "n_events,status,analyst_note FROM alerts WHERE run_id=?", (run_id,))
    for c in ("first_seen", "last_seen", "detected_at"):
        a[c] = pd.to_datetime(a[c], utc=True, format="ISO8601")
    return a.sort_values(["risk_score", "first_seen"], ascending=[False, True]).reset_index(drop=True)


@st.cache_data(show_spinner=False)
def load_events(run_id, _v):
    e = _q("SELECT * FROM events WHERE run_id=?", (run_id,))
    e["timestamp"] = pd.to_datetime(e["timestamp"], utc=True, format="ISO8601")
    return e


def payload(run_id, alert_id, rule_id):
    con = connect(DB)
    row = con.execute("SELECT payload FROM alerts WHERE run_id=? AND alert_id=? AND rule_id=?", (run_id, alert_id, rule_id)).fetchone()
    hist = pd.read_sql_query("SELECT ts,action,detail FROM history WHERE run_id=? AND alert_id=? ORDER BY ts", con, params=(run_id, alert_id))
    con.close()
    return json.loads(row[0]), hist


def db_version():
    return os.path.getmtime(DB) if os.path.exists(DB) else 0


# ---------------------------------------------------------------------------------------------- login
IDLE_LIMIT_S = 30 * 60
ss = st.session_state
if "user" in ss and time.time() - ss["seen"] > IDLE_LIMIT_S:
    ss.clear()
if "user" not in ss:
    st.image(LOGO, width=450)
    st.subheader("Sign in")
    with st.form("login"):
        name = st.text_input("Username")
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Sign in"):
            role = authenticate(name, password)
            if role:
                ss.update(user=name.strip().lower(), role=role, seen=time.time())
                st.rerun()
            st.error("Sign-in failed. After 5 wrong attempts an account is locked for 5 minutes.")
    st.caption("No account yet? Run: python manage_users.py")
    st.stop()
ss["seen"] = time.time()
IS_ADMIN = ss["role"] == "admin"

# ---------------------------------------------------------------------------------------------- sidebar
st.sidebar.caption("AI-powered security log analysis and threat detection")
st.sidebar.write(f"Signed in as {md_safe(ss['user'])} ({ss['role']})")
if st.sidebar.button("Sign out"):
    ss.clear()
    st.rerun()
if IS_ADMIN and st.sidebar.button("⚙️ Generate demo data & run detection", help="Creates a labelled synthetic auth log and analyses it"):
    from run_pipeline import run
    with st.spinner("Generating logs, training models, detecting…"):
        run(verbose=False)
    st.cache_data.clear()
    st.rerun()

if IS_ADMIN:
    with st.sidebar.expander("Analyse your own log"):
        up = st.file_uploader("OpenSSH or key=value log", type=["log", "txt"])
        frac = st.slider("Share of time span used as normal baseline", 0.2, 0.8, 0.5,
                         help="This period must be free of attacks, or detection will treat them as normal.")
        zones = ["Asia/Kolkata", "UTC"] + sorted(available_timezones() - {"Asia/Kolkata", "UTC"})
        tz = st.selectbox("Time zone of the server that wrote the log", zones)
        if up and st.button("Run detection"):
            from run_pipeline import run
            try:
                with tempfile.TemporaryDirectory() as tmp, st.spinner("Analysing…"):
                    path = os.path.join(tmp, re.sub(r"[^\w.-]", "_", up.name))
                    with open(path, "wb") as fh:
                        fh.write(up.getvalue())
                    _, bad = parse_file(path)
                    run(path, frac, verbose=False, tz=tz)
                st.session_state["notice"] = f"Analysis finished. {bad} unreadable lines were skipped."
                st.cache_data.clear()
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
if "notice" in st.session_state:
    st.success(st.session_state.pop("notice"))

if not os.path.exists(DB) or load_runs(db_version()).empty:
    st.title("🛡️ LogSentinel AI")
    st.info("No analysis found yet. Click **Generate demo data & run detection** in the sidebar, or run `python run_pipeline.py`.")
    st.stop()

runs = load_runs(db_version())
run_id = int(st.sidebar.selectbox("Analysis run", runs["run_id"].tolist(),
                                  format_func=lambda r: f"#{r} · {runs.set_index('run_id').loc[r, 'created_at'][:16]} · "
                                                        f"{runs.set_index('run_id').loc[r, 'mode']}"))
V = db_version()
alerts, events = load_alerts(run_id, V), load_events(run_id, V)
TZ = json.loads(runs.set_index("run_id").loc[run_id, "config_json"]).get("timezone", "UTC")
for frame, cols in ((alerts, ("first_seen", "last_seen", "detected_at")), (events, ("timestamp",))):
    for col in cols:
        frame[col] = frame[col].dt.tz_convert(TZ)

st.sidebar.markdown("### Filters")
f_sev = st.sidebar.multiselect("Severity", list(SEV_COLORS), default=list(SEV_COLORS))
f_src = st.sidebar.multiselect("Detection source", ["rule", "ml", "rule+ml"], default=["rule", "ml", "rule+ml"])
f_rule = st.sidebar.multiselect("Rule / model", sorted(alerts["rule_id"].unique()), default=sorted(alerts["rule_id"].unique()))
f_stat = st.sidebar.multiselect("Status", STATUSES, default=STATUSES)
f_min = st.sidebar.slider("Minimum risk score", 0, 100, 0)
f_txt = st.sidebar.text_input("Search entity (IP / user)")
flt = alerts[alerts["severity"].isin(f_sev) & alerts["source"].isin(f_src) & alerts["rule_id"].isin(f_rule) &
             alerts["status"].isin(f_stat) & (alerts["risk_score"] >= f_min)]
if f_txt:
    flt = flt[flt["entity"].str.contains(f_txt, case=False, regex=False)]

st.title("Security investigations")
st.caption(f"Run #{run_id}: {md_safe(runs.set_index('run_id').loc[run_id, 'source'])}")
tab_over, tab_alerts, tab_hist, tab_eval = st.tabs(["📊 Overview", "🚨 Alerts & investigation", "🕒 Detection history", "🧪 Model evaluation"])

# ---------------------------------------------------------------------------------------------- overview
with tab_over:
    c = st.columns(6)
    c[0].metric(border=True, label="Events analysed", value= f"{len(events):,}")
    c[1].metric(border=True, label="Alerts", value= len(alerts))
    c[2].metric(border=True, label="High", value= int((alerts["severity"] == "high").sum()))
    c[3].metric(border=True, label="Medium", value= int((alerts["severity"] == "medium").sum()))
    c[4].metric(border=True, label="Low", value= int((alerts["severity"] == "low").sum()))
    c[5].metric(border=True, label="Open", value= int((alerts["status"] == "open").sum()))
    urgent = alerts[(alerts["severity"] == "high") & (alerts["status"] == "open")].head(5)
    st.subheader("Needs attention")
    if urgent.empty:
        st.success("No open high-severity alerts in this run.")
    else:
        st.dataframe(urgent[["risk_score", "title", "entity", "first_seen", "alert_id"]], hide_index=True, column_config={
            "risk_score": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.0f"),
            "title": "Alert", "entity": "IP or user", "first_seen": "First seen", "alert_id": "ID"})
    st.subheader("Alert timeline")
    if flt.empty:
        st.warning("No alerts match the current filters.")
    else:
        tl = alt.Chart(flt).mark_circle(opacity=0.85).encode(
            x=alt.X("detected_at:T", title="Detected at"), y=alt.Y("rule_id:N", title="Rule / model"),
            color=alt.Color("severity:N", scale=SEV_SCALE), size=alt.Size("risk_score:Q", scale=alt.Scale(range=[60, 600]), legend=None),
            tooltip=["alert_id", "title", "entity", "severity", "risk_score", "detected_at", "source"]).properties(height=280, width="container")
        st.altair_chart(tl)
        l, r = st.columns(2)
        with l:
            st.subheader("Alerts by rule / model")
            by = flt.groupby(["rule_id", "severity"]).size().reset_index(name="alerts")
            st.altair_chart(alt.Chart(by).mark_bar().encode(x="alerts:Q", y=alt.Y("rule_id:N", sort="-x"),
                                                            color=alt.Color("severity:N", scale=SEV_SCALE)).properties(height=240, width="container"))
        with r:
            st.subheader("Top entities by risk")
            top = flt.groupby(["entity", "entity_type"]).agg(alerts=("alert_id", "size"), max_risk=("risk_score", "max")).reset_index()
            st.dataframe(top.sort_values(["max_risk", "alerts"], ascending=False).head(10), hide_index=True)
    st.subheader("Authentication activity")
    act = events.set_index("timestamp").groupby([pd.Grouper(freq="1h"), "result"]).size().reset_index(name="events")
    st.altair_chart(alt.Chart(act).mark_area(opacity=0.8).encode(
        x=alt.X("timestamp:T", title=None), y="events:Q",
        color=alt.Color("result:N", scale=alt.Scale(domain=["SUCCESS", "FAILURE"], range=["#4c78a8", "#e45756"]))).properties(height=200, width="container"))

# ---------------------------------------------------------------------------------------------- alerts
with tab_alerts:
    if flt.empty:
        st.warning("No alerts match the current filters.")
    else:
        show = flt.assign(severity=flt["severity"].map(SEV_ICON))[
            ["severity", "risk_score", "alert_id", "rule_id", "title", "source", "entity", "first_seen", "last_seen", "n_events", "status"]]
        st.caption(f"{len(flt)} alerts (sorted by risk). Pick one below to investigate.")
        st.dataframe(show, hide_index=True, height=300)
        st.download_button("Download filtered alerts (CSV)", to_csv(flt), f"alerts_run{run_id}.csv", "text/csv")
        labels = {f"{SEV_ICON[r.severity]} · {r.risk_score:.0f} · {r.rule_id} · {r.entity} · {r.first_seen:%m-%d %H:%M} · {r.alert_id}": i
                  for i, r in flt.iterrows()}
        choice = st.selectbox("Investigate alert", list(labels))
        row = flt.loc[labels[choice]]
        a, hist = payload(run_id, row["alert_id"], row["rule_id"])

        st.markdown(f"## {SEV_ICON[a['severity']]} — {a['title']}")
        m = st.columns(5)
        m[0].metric("Risk score", f"{a['risk_score']:.0f}/100")
        m[1].metric("Detected by", {"rule": "Rule " + a["rule_id"], "ml": "ML model", "rule+ml": f"Rule {a['rule_id']} + ML"}[a["source"]])
        m[2].metric("Entity", a["entity"])
        m[3].metric("First seen", pd.Timestamp(a["first_seen"]).strftime("%H:%M:%S"))
        m[4].metric("Last seen", pd.Timestamp(a["last_seen"]).strftime("%H:%M:%S"))

        st.markdown("#### Why this alert fired")
        st.info(md_safe(a["reason"]))
        if a["stats"].get("ml_reason"):
            st.caption("ML corroboration: " + md_safe(a["stats"]["ml_reason"]))
        l, r = st.columns(2)
        with l:
            st.markdown("#### Severity reasoning")
            st.dataframe(pd.DataFrame(a["score_breakdown"], columns=["Factor", "Points"]), hide_index=True)
            st.markdown(f"**Recommended action:** {a['recommendation']}")
        with r:
            if a["ml_features"]:
                st.markdown("#### What the ML model found unusual")
                mf = pd.DataFrame(a["ml_features"])
                st.altair_chart(alt.Chart(mf).mark_bar(color="#7b61ff").encode(
                    x=alt.X("z:Q", title="Deviation from baseline (std devs)"), y=alt.Y("label:N", sort="-x", title=None),
                    tooltip=["label", "value", "baseline_median", "baseline_p99", "z"]).properties(height=170, width="container"))
                st.dataframe(mf[["label", "value", "baseline_median", "baseline_p99"]].rename(
                    columns={"label": "Feature", "value": "Observed", "baseline_median": "Baseline median", "baseline_p99": "Baseline 99th pct"}),
                    hide_index=True)
            else:
                st.markdown("#### Statistics")
                st.json(a["stats"])

        st.markdown("#### Log evidence")
        ids, ctx = set(a["event_ids"]), set(a["context_event_ids"])
        ev = events[events["event_id"].isin(ids | ctx)].copy()
        ev["role"] = ev["event_id"].map(lambda i: "suspect" if i in ids else "context")
        ev = ev.sort_values("timestamp")
        st.dataframe(ev[["timestamp", "role", "result", "reason", "user", "src_ip", "country", "method", "host", "event_id"]].head(500),
                     hide_index=True, height=260)
        with st.expander("Raw log lines"):
            st.code("\n".join(ev["raw"].head(300)), language="text")

        st.markdown("#### Entity activity around the alert (±30 min)")
        col = "src_ip" if a["entity_type"] == "src_ip" else "user"
        lo, hi = pd.Timestamp(a["first_seen"]) - pd.Timedelta(minutes=30), pd.Timestamp(a["last_seen"]) + pd.Timedelta(minutes=30)
        near = events[(events[col] == a["entity"]) & (events["timestamp"] >= lo) & (events["timestamp"] <= hi)]
        if len(near) > 1500:
            near = near.sample(1500, random_state=1)
        ycol = "user" if col == "src_ip" else "src_ip"
        st.altair_chart(alt.Chart(near).mark_circle(size=70, opacity=0.8).encode(
            x=alt.X("timestamp:T", title=None), y=alt.Y(f"{ycol}:N", title=ycol),
            color=alt.Color("result:N", scale=alt.Scale(domain=["SUCCESS", "FAILURE"], range=["#4c78a8", "#e45756"])),
            tooltip=["timestamp", "user", "src_ip", "country", "result", "reason"]).properties(height=min(60 + 14 * near[ycol].nunique(), 420), width="container"))

        st.markdown("#### Analyst triage")
        with st.form(f"triage-{row['alert_id']}-{row['rule_id']}"):
            s1, s2 = st.columns([1, 3])
            status = s1.selectbox("Status", STATUSES, index=STATUSES.index(row["status"]))
            note = s2.text_input("Note", value=row["analyst_note"] or "")
            if st.form_submit_button("Save"):
                update_status(DB, run_id, row["alert_id"], row["rule_id"], status, note, ss["user"])
                st.cache_data.clear()
                st.rerun()
        st.markdown("#### Detection history for this alert")
        st.dataframe(hist.rename(columns={"ts": "Time", "action": "Action", "detail": "Detail"}), hide_index=True)

# ---------------------------------------------------------------------------------------------- history
with tab_hist:
    st.subheader("Analysis runs")
    st.dataframe(runs.drop(columns=["config_json"]), hide_index=True)
    if len(runs) > 1:
        long = runs.melt(id_vars=["run_id"], value_vars=["n_high", "n_medium", "n_low"], var_name="severity", value_name="alerts")
        long["severity"] = long["severity"].str.replace("n_", "")
        st.altair_chart(alt.Chart(long).mark_bar().encode(x="run_id:O", y="alerts:Q", color=alt.Color("severity:N", scale=SEV_SCALE)).properties(height=220, width="container"))
    st.subheader("Audit trail (all alert events in this run)")
    h = _q("SELECT h.ts, h.alert_id, a.rule_id, a.entity, a.severity, h.action, h.detail FROM history h "
           "JOIN alerts a ON a.run_id=h.run_id AND a.alert_id=h.alert_id WHERE h.run_id=? ORDER BY h.ts DESC", (run_id,))
    act = st.multiselect("Action", sorted(h["action"].unique()), default=sorted(h["action"].unique()))
    st.dataframe(h[h["action"].isin(act)].drop_duplicates(), hide_index=True, height=420)
    with st.expander("Detection configuration used in this run"):
        st.json(json.loads(runs.set_index("run_id").loc[run_id, "config_json"]))

# ---------------------------------------------------------------------------------------------- evaluation
with tab_eval:
    st.subheader("Detection quality on labelled synthetic data")
    if not os.path.exists(EVAL):
        st.info("Run `python -m logsentinel.evaluate` to produce reports/evaluation.json.")
    else:
        ev_ = json.load(open(EVAL))
        st.caption(f"Seeds {ev_['seeds']} · 7-day attack-free baseline, 7-day test period with injected attacks. "
                   "Alert-level precision/recall: an alert is a true positive if ≥50% of its suspect events are malicious; "
                   "an attack is detected if any alert covers it.")
        rows = []
        for mode, v in ev_["modes"].items():
            rows.append({"Mode": mode, **{k.replace("_", " ").title(): f"{v[k]['mean']:.3f} ± {v[k]['std']:.3f}" for k in ("precision", "recall", "f1")},
                         "False alarms / run": round(v["false_alarms"]["mean"], 1), "False alarms / day": round(v["false_alarms_per_day"]["mean"], 2),
                         "Median delay (s)": round(v["median_delay_s"]["mean"])})
        st.dataframe(pd.DataFrame(rows), hide_index=True)
        bars = pd.DataFrame([{"mode": m, "metric": k, "value": v[k]["mean"]} for m, v in ev_["modes"].items() for k in ("precision", "recall", "f1")])
        st.altair_chart(alt.Chart(bars).mark_bar().encode(x=alt.X("metric:N", title=None), y=alt.Y("value:Q", scale=alt.Scale(domain=[0, 1])),
                                                          color="mode:N", xOffset="mode:N").properties(height=260, width="container"))
        st.markdown("**Recall by attack type**")
        rec = pd.DataFrame([{"attack": t, "mode": m, "recall": x["recall"]} for m, v in ev_["modes"].items() for t, x in v["per_attack_type"].items()])
        st.altair_chart(alt.Chart(rec).mark_bar().encode(y=alt.Y("attack:N", title=None), x=alt.X("recall:Q", scale=alt.Scale(domain=[0, 1])),
                                                         color="mode:N", yOffset="mode:N").properties(height=300, width="container"))
        st.markdown("**Controlled single-attack scenarios (hybrid)**")
        st.dataframe(pd.DataFrame(ev_["scenarios"]).T.reset_index().rename(columns={"index": "scenario"}), hide_index=True)
        b = ev_["benign_only"]
        st.markdown(f"**Benign-only traffic:** {b['mean_false_alarms_per_day']} false alarms/day on average · by rule: `{b['by_rule']}`")
