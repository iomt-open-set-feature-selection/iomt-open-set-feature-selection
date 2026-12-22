# audit/ (Person B)

Checks the data before anyone trusts a delay number. These outputs form contribution 3, the audited benchmark.

| Planned file | Does | Output |
|---|---|---|
| `leakage.py` | Audits the released CSVs: duplicate rows across splits, identifier-like columns, constant columns, label-correlated artefacts | `results/audit/leakage.json` + a one-page summary |
| `splice_classifier.py` | Tests, per attack capture, whether the end of Benign_train can be told from the attack stream before the first attacker packet; ranks the mean AUC among 19 placebo splices and reports power | `results/audit/splice_classifier.json` |
| `autocorr.py` | Measures within-stream autocorrelation on benign windows per device; picks the block size | `results/audit/block_size.json` |

**Done when:** gate items 3 and 4 pass, closed by A. The splice check in `tests/checks/` passes.

Rules:

- If a group is `not_at_chance`, keep its streams in the primary analysis and report a second row without that capture file (proposed for A10 section e, not yet signed). Don't tune features to make it pass.
- `block_size.json` is the only place block size comes from. A's detectors read it; nobody hard-codes a number.
