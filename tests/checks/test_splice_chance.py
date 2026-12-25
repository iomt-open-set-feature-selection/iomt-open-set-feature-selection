"""Splice artefacts: p, power and status in results/audit/splice_classifier.json follow from its stored AUCs and its rule.

The tags name a commit and the committed rule file. Recomputed here, not by calling the module: p is the one-sided rank of the group-mean AUC among the placebo values; power is the
share of placebos that would be above all others after adding the effect; status follows from p, the forest p and power. The
session reference is recomputed too: each session's mean AUC and how many reach the real one."""
import statistics

import pytest
from conftest import ROOT, load_artifact

from iomt import protocol as P

ART = ROOT / "results" / "audit" / "splice_classifier.json"
RULE = ROOT / "protocol" / "splice_classifier_rule.yaml"


def check_tags(art, rule_file=RULE):
    assert art["tags"]["git_sha"], "the artefact names no commit"
    assert rule_file.is_file() and art["tags"]["rule_sha256"] == P.sha256(rule_file), "not made under the committed rule file"


def check(art):
    rule = art["rule"]
    for name, g in art["groups"].items():
        res = {}
        for clf, stored in (("lr", g), ("rf", g["rf"])):
            assert [s["stream_id"] for s in g["streams"]] == [s["stream_id"] for s in g["streams"] if clf in s], name
            T = statistics.fmean(s[clf]["auc"] for s in g["streams"])
            q = [statistics.fmean(s[clf]["placebos"][j] for s in g["streams"]) for j in range(rule["n_placebos"])]
            p = (1 + sum(v >= T - 1e-9 for v in q)) / (len(q) + 1)
            assert stored["T"] == pytest.approx(T) and stored["placebos"] == pytest.approx(q), (name, clf)
            assert stored["p"] == pytest.approx(p), (name, clf)
            res[clf] = (q, p <= rule["alpha"])
        q, reject = res["lr"]
        power = 0.0
        if statistics.fmean(q) + rule["effect"] <= 1:
            power = sum(v + rule["effect"] > max(q[:j] + q[j + 1:]) + 1e-9 for j, v in enumerate(q)) / len(q)
        assert g["power"] == pytest.approx(power), name
        if reject:
            status = "not_at_chance"
        elif not res["rf"][1] and power >= rule["min_power"]:
            status = "at_chance"
        else:
            status = "not_assessable"
        assert g["status"] == status, name
        ids = {s["stream_id"] for s in g["streams"]}
        assert [r["session"] for r in g["sessions"]] == rule["sessions"], name
        for r in g["sessions"]:
            assert set(r["aucs"]) == ids and r["T"] == pytest.approx(statistics.fmean(r["aucs"].values())), (name, r["session"])
        T = statistics.fmean(s["lr"]["auc"] for s in g["streams"])
        assert g["n_sessions_at_or_above_T"] == sum(r["T"] >= T - 1e-9 for r in g["sessions"]), name


def test_tags_name_a_commit_and_the_committed_rule():
    check_tags(load_artifact(ART))


def test_status_follows_from_the_stored_aucs():
    check(load_artifact(ART))
