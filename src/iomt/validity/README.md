# validity/ (Person A)

Checks that the false-alarm rate we claim is the one we get.

| Planned file | Does |
|---|---|
| `run_length.py` | Runs each calibrated detector on benign-only streams; reports measured vs nominal average run length per configuration (detector × selector × k) |
| `run_length_k.py` | Amendment A9: gate 5 audit at every k < 39 and seeds 0 to 4, seed pooling and the matched-pair table. Refuses to run until `protocol/analysis_plan_A9.md` is hashed in the A9 changelog row |
| `self_audit.py` | Amendment A10, RQ6 (section d, open): a self-audit on the saved block scores. `blind` decides reject or not. `compare` counts the second-half alarms after the blind file is committed |
| `score_quantiles.py` | A9 section 9: block-score quantiles of the tuning and audit parts at k = 39 and seed 0, with their ratios. Descriptive only |
| `testability.py` | A9 section 7: counts the attacks of the matched devices in each primary cell, before any delay. It only prints |

**Outputs:** `results/aggregated/run_length.csv`, `run_length_k.csv`, `run_length_k_pairs.csv`, `rq6_self_audit.csv`, `rq6_second_half.csv` and `score_quantiles.csv`.

The run order is in `RUNBOOK.md`, section 5.

Seeds other than 0 and k < 39 run only through run_length_k (run_length.py's --seed is not A9-guarded).

Rules:

- Report every configuration, including those outside tolerance.
- We claim a nominal level with an audited run length, not a guarantee.
