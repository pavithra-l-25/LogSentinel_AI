# LogSentinel AI - evaluation report

Seeds: [1, 2, 3, 4, 5] (mean ± std). Test period = 7 days of traffic with injected attacks after a 7-day attack-free baseline.

## Detector comparison

| Mode | Precision | Recall | F1 | False alarms (per run) | False alarms/day | Median delay (s) |
|---|---|---|---|---|---|---|
| rules | 0.841 ± 0.024 | 1.000 ± 0.000 | 0.913 ± 0.014 | 5.8 | 0.83 | 15 |
| ml | 0.688 ± 0.065 | 0.686 ± 0.078 | 0.686 ± 0.064 | 7.8 | 1.12 | 25 |
| hybrid | 0.768 ± 0.021 | 1.000 ± 0.000 | 0.869 ± 0.014 | 9.2 | 1.32 | 15 |

Event-level (events flagged vs. malicious events):

| Mode | Precision | Recall | F1 |
|---|---|---|---|
| rules | 0.966 | 0.992 | 0.979 |
| ml | 0.926 | 0.595 | 0.704 |
| hybrid | 0.956 | 0.992 | 0.974 |

## Recall by attack type (all seeds)

| Attack type | rules | ml | hybrid |
|---|---|---|---|
| brute_force | 1.00 | 0.85 | 1.00 |
| password_spraying | 1.00 | 1.00 | 1.00 |
| distributed_brute_force | 1.00 | 0.13 | 1.00 |
| impossible_travel | 1.00 | 0.90 | 1.00 |
| offhours_takeover | 1.00 | 1.00 | 1.00 |
| low_and_slow | 1.00 | 0.00 | 1.00 |

## Controlled scenarios (single attack type, hybrid mode)

| Scenario | Attacks | Detected | Recall | Precision | False alarms | Median delay (s) |
|---|---|---|---|---|---|---|
| brute_force | 25 | 25 | 1.00 | 0.51 | 56 | 8 |
| password_spraying | 25 | 25 | 1.00 | 0.41 | 57 | 54 |
| distributed_brute_force | 25 | 25 | 1.00 | 0.42 | 57 | 71 |
| impossible_travel | 25 | 25 | 1.00 | 0.36 | 56 | 0 |
| offhours_takeover | 25 | 25 | 1.00 | 0.39 | 56 | 0 |
| low_and_slow | 25 | 25 | 1.00 | 0.32 | 57 | 10826 |

## Benign-only traffic (no attacks injected)

Mean false alarms per day: **1.55**; per seed: [10, 14, 8, 13, 9]; by rule: {'R5': 11, 'R6': 9, 'ML2': 26, 'R1': 5, 'R4': 1, 'ML1': 2}
