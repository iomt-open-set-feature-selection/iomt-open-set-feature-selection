# validity/ (Person A)

Checks that the false-alarm rate we claim is the one we get.

| Planned file | Does |
|---|---|
| `run_length.py` | Runs each calibrated detector on benign-only streams; reports measured vs nominal average run length per configuration (detector × selector × k) |
| `run_length_k.py` | Amendment A9: gate 5 audit at every k < 39 and seeds 0 to 4, seed pooling and the matched-pair table. Refuses to run until `protocol/analysis_plan_A9.md` is hashed in the A9 changelog row |

**Outputs:** `results/aggregated/run_length.csv`, `run_length_k.csv` and `run_length_k_pairs.csv`.

Seeds other than 0 and k < 39 run only through run_length_k (run_length.py's --seed is not A9-guarded).

Rules:

- Report every configuration, including those outside tolerance.
- We claim a nominal level with an audited run length, not a guarantee.
