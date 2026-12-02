# CyberKavach baseline training — 17 November 2026

Trained from the eight CSVs in:
`C:\Users\bansa\Downloads\MachineLearningCSV\MachineLearningCVE`

## Data and method

- Input records: 2,830,743.
- Excluded unsupported labels: Infiltration (36), Heartbleed (11).
- Removed duplicate or conflicting feature rows: 332,638.
- Retained unique supported flows: 2,498,058.
- Training: 1,998,446 flows; held-out testing: 499,612 flows.
- Features: 78 numeric columns, in `manifest.json` order. This does not reproduce
  the report's unspecified 66-feature selection.
- Stratified random 80/20 split, seed 42; duplicates removed before splitting.
- Training-only median imputation; two Random Forest pipelines, each 100 trees,
  maximum depth 24, minimum leaf size 2, balanced subsample weights, four workers.

## Holdout results

| Metric | Value |
| --- | ---: |
| Binary accuracy | 99.9235% |
| Binary attack precision | 99.6853% |
| Binary attack recall | 99.8659% |
| Binary attack F1 | 99.7756% |
| End-to-end accuracy | 99.9189% |
| End-to-end macro F1 (seven labels including benign) | 96.5752% |

Binary confusion matrix: 414,324 correctly benign; 268 false alarms;
84,906 detected attacks; 114 missed attacks.

| End-to-end category | Precision | Recall | F1 | Test samples |
| --- | ---: | ---: | ---: | ---: |
| BENIGN | 99.97% | 99.94% | 99.95% | 414,592 |
| DoS | 99.80% | 99.88% | 99.84% | 38,716 |
| DDoS | 99.98% | 99.97% | 99.98% | 25,603 |
| PortScan | 99.54% | 99.92% | 99.73% | 18,051 |
| BruteForce | 99.95% | 100.00% | 99.97% | 1,830 |
| WebAttack | 97.24% | 98.37% | 97.80% | 429 |
| Bot | 74.21% | 83.89% | 78.75% | 391 |

Bot detection is the weakest category and needs further work. These scores are
from a random holdout within CIC-IDS2017; they do not establish effectiveness on
live traffic or another network. Correlations across capture days and hosts may
remain despite deduplication. No external captured-traffic evaluation was run.

## Artifacts and use

`binary.joblib` and `multiclass.joblib` contain fitted preprocessing and models.
`manifest.json` records ordered features and scikit-learn version.
`evaluation.json` contains full metrics and confusion matrices.
`sample_flow.json` contains one held-out feature row with documentation-only IPs,
a placeholder protocol and byte count for API smoke testing; its metadata is not
an actual observed connection.

`run.py` auto-loads this directory unless `CYBERKAVACH_MODEL_DIR` is supplied.
`GET /api/model/evaluation` exposes this evaluation. Live `/api/stats` accuracy
remains null because no live ground-truth labels are available.

The API smoke test uses a temporary database and does not populate the dashboard
with fabricated live traffic. Live capture and firewall enforcement remain disabled.
