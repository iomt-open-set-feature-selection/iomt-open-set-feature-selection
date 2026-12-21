"""Splice artefacts: no stream that stayed in is detectably off chance, or underpowered, in results/audit/splice_classifier.json."""
from conftest import ROOT, load_artifact

ART = ROOT / "results" / "audit" / "splice_classifier.json"


def test_kept_streams_are_at_chance_and_powered():
    art = load_artifact(ART)
    rule = art["rule"]
    dropped = {d["stream_id"] for d in art["drops"]}
    for r in art["rows"]:
        if r["stream_id"] in dropped:
            continue
        assert r["status"] != "dropped_not_at_chance", r["stream_id"]
        if r["status"] == "kept":
            assert not (r["reject"] and r["auc"] >= rule["auc_bound"]), r["stream_id"]
            assert r["power"] >= rule["min_power"], r["stream_id"]
