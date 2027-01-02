# experiments/ (Person A)

The headline: delay against feature count.

| Planned file | Does |
|---|---|
| `delay.py` | Delay of every attack under every saved pass. `run` reads the passes of `run_length_k`. `reference` reads the reference subsets. It writes tables. `measure_delay` (`ARCHITECTURE.md` §4.5) is not implemented |
| `sweep.py` | RQ1. For every selector × held-out family × k × detector × seed, cuts the ranking at k and calls `measure_delay`; logs CPU latency per k |
| `harm.py` | Case study. Detection-before-harm margin on fixed-rate captures that have a measured harm point |
| `harm_points.py` | Case study: the harm point of each counted attack (`protocol/harm_rules.md`) |

**Outputs** in `results/aggregated/`: `delay.csv`, `delay_placebo.csv`, `delay_placebo_rho.csv`, `delay_reference.csv`, `delay_placebo_reference.csv`, `harm_streams.csv` and `harm_families.csv`. The files in `results/raw/` are not committed.

The run order is in `RUNBOOK.md`, section 5.

Rules:

- Misses stay in the data as misses. Never drop them to make averages look better.
- Floods are reported separately as a floor.
- RQ5 (lifecycle phases) lives here only if `protocol.extended.rq5_lifecycle_phases` is true.
