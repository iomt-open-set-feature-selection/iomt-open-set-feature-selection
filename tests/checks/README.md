# Checks

Run in CI on committed files once code exists. Unlike gates, they never close; they guard every later PR.

| Planned test | Guards | Fails when |
|---|---|---|
| `test_holdout_isolation.py` | The held-out rule in `selection/` | Any ranking file lists its `held_out_family` inside `trained_on_families` |
| `test_splice_chance.py` | Splice artefacts | Proposed for A10 section e, not yet signed: a p, power or status in `results/audit/splice_classifier.json` does not follow from the stored AUCs and its rule, or its tags name no commit or not the committed rule file |
| `test_protocol.py` | The freeze | `protocol.yaml` no longer matches `protocol.sha256` |
| `test_contracts.py` | The four schemas | Stub or real outputs don't match `ARCHITECTURE.md` §4 |
