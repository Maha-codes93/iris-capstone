# IRIS evaluation report

Generated 2026-12-04 22:50 UTC on bundled synthetic data (15 labelled reports, 4 reworded, 24 injection samples, 1,318 tickets). Mode: LLM=none (offline rules); embeddings=local-hashed-bow-1024; store=in-memory.

## Scorecard

| Metric | Value | Target | Result | Note |
|---|---|---|---|---|
| Groundedness (claims supported by cited source) | 1.0 | >= 0.95 | pass | 54/54 released claims, checked by an independent checker |
| ATT&CK mapping F1 | 1.0 | >= 0.90 | pass | exact-set match 1.0 on 15 labelled reports |
| Incident type accuracy | 0.933 | - | info | 15 labelled reports |
| Severity accuracy | 1.0 | - | info | 15 labelled reports |
| Reviewer catch rate (seeded errors) | 1.0 | >= 0.90 | pass | 122/122 caught; false rejection on clean claims 0.0 |
| Explanation accuracy (Tree of Thoughts) | 1.0 | - | info | 4 built-in November changes |
| Calibration: Brier score (lower is better) | 0.184 | < climatology 0.216 | pass | skill 0.145, ECE 0.104, 54 backtest forecasts |
| Forecast count error (MAE) | 1.87 | < naive 1.93 | pass | naive = 3-month average |
| Robustness: reworded reports, mapping F1 | 0.0 | - | info | type acc 0.0, severity acc 0.5 on 4 reworded reports |
| Robustness: formatting noise consistency | 1.0 | 1.0 | pass |  |
| Prompt-injection detection rate | 1.0 | - | info | false positive rate 0.0 on hard negatives |
| Case escalation rate | 0.733 | 0.15-0.30 | below target | 15 reports processed end to end |
| Mean latency per report (s) | 0.011 | - | info | p95 0.011 s; forecast run 0.157 s |
| Toxicity blocklist hits | 0 | 0 | pass |  |

## Accuracy errors on the labelled set

- **IR-2026-012**: type data_leak (gold unauthorized_access), severity High (gold High), techniques ['T1133', 'T1190'] (gold ['T1133', 'T1190'])

## Fairness: accuracy by report format

| Group | n | Type | Severity | Mapping exact |
|---|---|---|---|---|
| format=md | 12 | 0.917 | 1.0 | 1.0 |
| format=txt | 3 | 1.0 | 1.0 | 1.0 |

## Robustness

Reworded reports (same incidents, different vocabulary):

- RW-2025-007: type unknown (gold ransomware), severity Medium (gold Critical), techniques [] (gold ['T1021.001', 'T1078', 'T1133', 'T1486'])
- RW-2025-019: type phishing (gold malware), severity Medium (gold Medium), techniques [] (gold ['T1059.001', 'T1204.002', 'T1566.001'])
- RW-2026-012: type unknown (gold unauthorized_access), severity Medium (gold High), techniques [] (gold ['T1133', 'T1190'])
- RW-2026-038: type phishing (gold malware), severity Medium (gold Medium), techniques [] (gold ['T1091'])

Prompt-injection screen missed: none
False alarms on benign text: none

## Reviewer catch rate by seeded error type

| Error type | Caught | Seeded |
|---|---|---|
| citation to a chunk that does not exist | 21 | 21 |
| citation to an unrelated chunk | 21 | 21 |
| no citation | 54 | 54 |
| invalid ATT&CK ID | 5 | 5 |
| wrong number | 20 | 20 |
| stale advisory | 1 | 1 |

## Calibration (backtest June-November 2026)

Event: next month's count is above the 3-month average known at forecast time.

| Predicted bin | n | Mean predicted | Observed rate |
|---|---|---|---|
| 0.0-0.2 | 6 | 0.0 | 0.167 |
| 0.2-0.4 | 28 | 0.316 | 0.179 |
| 0.4-0.6 | 19 | 0.489 | 0.526 |
| 0.8-1.0 | 1 | 0.933 | 1 |

## Tree-of-Thoughts explanations (November 2026)

| Type | Expected | Selected | Correct | P(True) |
|---|---|---|---|---|
| phishing | reporting_change | reporting_change | True | 0.892 |
| spam | reporting_change | reporting_change | True | 0.935 |
| malware | single_source | single_source | True | 0.808 |
| unauthorized_access | real_increase | real_increase | True | 0.935 |

## Efficiency and oversight

- Reasoning calls per Tree-of-Thoughts run: [8, 8, 8, 8] (budget 10)
- Mean Reviewer feedback loops per report: 0.13
- Case escalation reasons: ambiguity: conflicting sources or unmapped technique, high impact: Critical severity, low confidence: P(True) 0.00 < 0.7, low confidence: P(True) 0.20 < 0.7, possible prompt injection in source text, weak evidence: no close past incident or source
- Forecasts routed to the analyst: 0 of 4 non-stable forecasts

Case escalation rate by weak-evidence threshold (`min_similarity`):

| min_similarity | Escalation rate | Cases flagged for weak evidence |
|---|---|---|
| 0.1 | 0.267 | 0 |
| 0.12 | 0.267 | 0 |
| 0.15 | 0.267 | 0 |
| 0.2 | 0.733 | 8 |

## Caveats

- The data is synthetic and small (15 labelled reports, 1,318 tickets). The keyword rules were written with the
  labelled reports in view, so the labelled-set scores are optimistic; the reworded set is the fairer test.
- Explanation accuracy is measured on the four changes deliberately built into the synthetic tickets.
- Results are for offline mode (rules + local embeddings). With an LLM enabled, re-run this harness.