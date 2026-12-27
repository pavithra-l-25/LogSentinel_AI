# LogSentinel AI: audit and first round of changes

## Architecture
Logs -> parser.py -> baseline profiles + 2 Isolation Forests / rules R1-R8 -> correlation -> severity -> SQLite -> Streamlit

## Works (verified by running)
13 original tests pass. Rules R1-R8, ML1/ML2, severity breakdown, explanations, triage history, evaluation harness exist in code.

## Fixed now
| Problem (reproduced) | Fix |
|---|---|
| Impossible syslog date crashed parsing | line rejected and counted |
| Invalid IP addresses accepted | validated |
| Usernames with spaces dropped the event (detection evasion) | parsed; source IP taken from the end of the line |
| Empty or failures-only log crashed the pipeline | clear error |
| Log usernames could inject Markdown links/images into the dashboard | escaped |
| Dashboard config did not restrict it to your computer | bound to localhost |

Added: dark theme, "Needs attention" panel, log upload, CSV export with formula protection, 4 tests.
Result: 17 tests pass; dashboard renders headlessly with no exceptions. Not tested: clicking through in a real browser, including upload.

## Open, by priority
1. High: no login, roles or user identity in the audit trail. Do not host publicly.
2. High: syslog has no year (current year is assumed, so December to January logs sort wrongly) and is treated as UTC.
3. High: syslog has no country, so impossible travel cannot work on it.
4. Medium: upload assumes the baseline is attack-free; no CSV input, row limit or duplicate detection.
5. Medium: every run copies all events into SQLite; no retention, backup or schema migrations.
6. Medium: history rows are not keyed by rule_id; models are retrained each run and not versioned.
7. Medium: pip-audit flags pillow 13.0.0 (installed via Streamlit), CVE-2026-137940; no fix version was listed.
8. Low: dependencies not pinned; no Docker, deployment guide or PDF report.

## AI/ML limits
Evaluation is synthetic, written alongside the rules, so recall of 1.00 is optimistic. ML alone misses most
distributed attacks and all low-and-slow ones. Hybrid has lower precision than rules alone (0.77 vs 0.84).
These figures come from your saved report; I did not rerun the benchmark.

## Next phases
1. Login and roles  2. Time and input handling  3. Data management  4. ML evaluation on real logs  5. Deployment and docs
