# audit/ (Person B)

Checks the data before anyone trusts a delay number. These outputs form contribution 3, the audited benchmark.

| Planned file | Does | Output |
|---|---|---|
| `leakage.py` | Audits the released CSVs: duplicate rows across splits, identifier-like columns, constant columns, label-correlated artefacts | `results/audit/leakage.json` + a one-page summary |
| `splice_classifier.py` | Tests, per attack capture, whether the end of Benign_train can be told from the attack stream before the first attacker packet; ranks the mean AUC among 19 placebo splices and reports power | `results/audit/splice_classifier.json` |
| `autocorr.py` | Measures within-stream autocorrelation on benign windows per device; picks the block size | `results/audit/block_size.json` |

**Done when:** gate items 3 and 4 pass, closed by A. The splice check in `tests/checks/` passes.

Rules:

- If the splice classifier beats chance on a stream group, drop those streams and list them in the JSON. Don't tune features to make it pass.
- Proposed for A10 section e, not yet signed: if a group is `not_at_chance`, keep its streams in the primary analysis and report a second row without that capture file.
- Proposed for A10 section e, not yet signed: each group also reports a session reference (the mean AUC with the attack side taken from the start of other benign sessions, and how many of them reach the real value). It is descriptive: no p-value, no effect on the status.
- `block_size.json` is the only place block size comes from. A's detectors read it; nobody hard-codes a number.
