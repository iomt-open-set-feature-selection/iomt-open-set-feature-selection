# info/ (Person B)

RQ2: is the delay caused by information loss or by unused signal?

| File | Does |
|---|---|
| `kl.py` | KL_S and KL_score of one attack (A12) |
| `predict.py` | The 30 KL predictions, before any delay (A12) |
| `compare.py` | The predictions beside the measured delays (A12, section 7), after `iomt.analysis.stats` |
| `addback.py` (planned) | Adds back the dropped features with the highest KL contribution; calls A's `measure_delay` to check whether delay recovers |

**Outputs:** `results/aggregated/kl_*.csv`, `results/aggregated/addback.csv`.

Rules:

- KL in many dimensions is noisy. A12 states the estimators, and why they have no intervals.
- Until A's `measure_delay` lands, `addback.py` runs against the stub with the same inputs and outputs.
- No causal claim beyond what the add-back ablation shows.
