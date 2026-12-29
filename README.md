<img src="assets/new_icon.png" width="90" alt="LogSentinel AI logo">

# LogSentinel AI
**An AI-powered security log analysis and threat detection system**, focused first on **authentication logs**
(repeated failed logins, unusual login patterns).

## Screenshots
![Overview](screenshots/overview.png)
![Alert investigation](screenshots/alert.png)

## Features
| Requirement | Where it lives |
|---|---|
| Rule-based detection with clear conditions | `logsentinel/rules.py` (R1–R8), thresholds in `logsentinel/config.py` |
| ML anomaly detection | `logsentinel/ml.py` (two Isolation Forest models, trained on an attack-free baseline) |
| Every alert explained with log evidence and reasoning | `Alert.reason`, ML feature drivers, evidence table, score breakdown (`explain.py`, dashboard) |
| Low / medium / high prioritisation | `logsentinel/severity.py` (0–100 risk score, every point itemised) |
| Investigation dashboard with admin and analyst sign-in | `dashboard/app.py` (alerts, event details, detection history, triage) |
| Testing, precision, recall, F1 and false alarms | `logsentinel/synth.py`, `logsentinel/evaluate.py`, `tests/` |

## Quick start (Windows PowerShell)
```powershell
python -m venv venv
venv\Scripts\python -m pip install -r requirements.txt
venv\Scripts\python manage_users.py                    # create your account
venv\Scripts\python run_pipeline.py                    # demo log, baseline, detection
venv\Scripts\python -m streamlit run dashboard/app.py  # open the dashboard
```
Optional:
```powershell
venv\Scripts\python -m logsentinel.evaluate   # full benchmark (about 2 min)
venv\Scripts\python -m pytest -q              # unit and end-to-end tests
```

**Your own logs:** use **Analyse your own log** in the dashboard, or
`venv\Scripts\python run_pipeline.py --input my_auth.log --baseline-fraction 0.5`
(first half of the time span is the "normal" baseline, second half is analysed). The baseline needs at least 20
successful logins. Supported formats: LogSentinel `key=value` lines and **OpenSSH syslog**
(`Failed password for … from …`, `Accepted password for …`). Add another format by adding a parser function in
`logsentinel/parser.py`.

## Architecture
```mermaid
flowchart LR
  L[Auth logs] --> P[Parser / normaliser]
  P --> B[(Baseline period)]
  B --> PR[User and IP profiles]
  B --> M1[ML1 burst model]
  B --> M2[ML2 login model]
  P --> T[Analysed period]
  T --> R[Rules R1-R8]
  T --> M1
  T --> M2
  PR --> R
  PR --> M2
  R --> C[Correlation rule+ML]
  M1 --> C
  M2 --> C
  C --> S[Severity scoring]
  S --> DB[(SQLite: alerts, events, history)]
  DB --> D[Streamlit dashboard]
```

## Detections
| ID | Detects | Condition (defaults) |
|---|---|---|
| R1 | Brute force | ≥10 failures, same IP and user, within 5 min |
| R2 | Password spraying | one IP fails against ≥8 users within 10 min, with <30% of its events succeeding |
| R3 | Distributed brute force | ≥15 failures on one user from ≥5 IPs within 10 min |
| R4 | Success after failures | success after ≥6 failures (same IP, or a distributed burst); familiar IP needs ≥15 |
| R5 | Impossible travel | consecutive logins in different countries implying >900 km/h (and >500 km) |
| R6 | Off-hours new-IP login | success 00–05h from an IP never seen for that user; one alert per user/IP per 3 days |
| R7 | Privileged account targeted | ≥5 failures on root/admin/administrator within 10 min |
| R8 | Low-and-slow brute force | ≥20 failures, same IP and user, within 6 h (not already covered by R1) |
| ML1 | Anomalous burst | Isolation Forest on (source IP, 5-min window): volume, failure ratio, users targeted |
| ML2 | Anomalous login | Isolation Forest per successful login: hour, new IP or country, country rarity, recent failures |

**Explainability.** Rule alerts state the exact numbers and the threshold crossed. ML alerts list the features that
deviate most from the baseline. When a rule and a model flag the same events they are merged into one `rule+ml` alert.

**Severity.** `risk = base(rule) ± modifiers`, clipped to 0–100: privileged account (+15), access gained (+20),
external source (+5) / internal (−10), volume (≤+10), ML strength (≤+15 corroboration, ≤+55 ML-only).
`≥70 high`, `40–69 medium`, `<40 low`.

## Evaluation (synthetic, labelled)
100 users plus service accounts over 14 days (7 attack-free baseline, 7 test), with 21 injected attacks of 6 types and
deliberate hard cases (forgotten passwords, office NAT rush, travellers, VPN hops, a broken cron job).
Mean ± std over 5 seeds:

| Mode | Precision | Recall | F1 | False alarms/day |
|---|---|---|---|---|
| Rules only | 0.841 ± 0.024 | 1.000 | 0.913 ± 0.014 | 0.83 |
| ML only | 0.688 ± 0.065 | 0.686 ± 0.078 | 0.686 ± 0.064 | 1.12 |
| Hybrid | 0.768 ± 0.021 | 1.000 | 0.869 ± 0.014 | 1.32 |

## Test with real SSH logs
I generated SSH logins on my own Kali Linux virtual machine and uploaded the logs. All attempts came from
`127.0.0.1`, which the baseline had learned as a familiar IP.

| Test | Result |
|---|---|
| 8 failed logins, then a success | No alerts (below the thresholds) |
| 16 failed logins, then a success | 2 alerts: 1 high (success after failures), 1 medium |

Lesson: allowing more mistakes from a familiar IP reduces false alarms but can miss a small attack from that device.
The parser now reads both `sshd` and `sshd-session` lines. (For the tests above, I renamed them by hand.)

## Limitations
- Benchmark data is synthetic, and the rules and attacks share one author, so 100% recall is optimistic.
- The real-log test is small: one machine, one user, one source IP.
- ML alone misses most distributed and all low-and-slow attacks; rules cover these.
- Logs are uploaded as files. There is no live collection or email alerting yet.

## Project layout
```
logsentinel/    detection code
dashboard/      Streamlit investigation UI
tests/          unit and end-to-end tests
reports/        evaluation results
manage_users.py account setup
run_pipeline.py parse, fit baseline, detect, save
```

## Next steps
More log sources (web server, firewall, cloud audit), GeoIP enrichment, learning from analyst verdicts and alert
export (email, Slack, SIEM).
