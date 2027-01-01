"""RQ4: the random sets of A14 section 8, on made-up measures."""
import numpy as np
import pytest

from iomt.contracts import features_for
from iomt.selection import delay_score as S
from iomt.selection import random_sets as R
from iomt.selection import search as Q

FIXED = [("fin_flag_number", "syn_flag_number", "rst_flag_number", "cwr_flag_number", "fin_count", "HTTPS"),
         ("Header_Length", "ack_count", "fin_count", "HTTP", "DNS", "IAT")]


def row(features, first=0):
    return Q.Scored(tuple(features), S.Score(first, 0, {}, {}, True, 0.0), "search", 1)


def test_the_first_sets_are_fixed(cfg):
    """Written down before any real run, so a change of the rule or of numpy's generator shows here."""
    assert [R.random_set(i, cfg) for i in (1, 2)] == FIXED


def test_a_random_set_follows_the_rule_of_section_8(cfg):
    pool = Q.candidates(cfg)
    for i in (1, 2, 200):
        want = np.random.default_rng(np.random.SeedSequence([20260101, 7, i])).permutation(pool)[:6]
        got = R.random_set(i, cfg)
        assert set(got) == set(want) and len(got) == 6 and not {"Rate", "AVG"} & set(got)
        assert list(got) == [f for f in features_for(cfg) if f in got]
    with pytest.raises(ValueError):
        R.random_set(0, cfg)


def test_as_many_random_sets_as_the_search_scored_up_to_size_6(cfg):
    pool = Q.candidates(cfg)
    scored = [row(pool[:n]) for n in (1, 2, 6, 6, 7, 12)]
    assert R.trials(scored) == 4
    asked = []
    rows = R.random_search("recon", scored, lambda sets: asked.extend(sets) or [row(s).score for s in sets], cfg)
    assert asked == [r.features for r in rows] == [R.random_set(i, cfg) for i in (1, 2, 3, 4)]
    assert [(r.source, r.step) for r in rows] == [("random", i) for i in (1, 2, 3, 4)]


def test_a_set_that_is_drawn_twice_is_scored_once(cfg, monkeypatch):
    sets = {1: ("IAT",), 2: ("ARP",), 3: ("IAT",)}
    monkeypatch.setattr(R, "random_set", lambda i, cfg: sets[i])
    rows = R.random_search("recon", [row(["DNS"])] * 3, lambda s: [row(x).score for x in s], cfg)
    assert [(r.features, r.step) for r in rows] == [(("IAT",), 1), (("ARP",), 2)]


@pytest.mark.parametrize("exam", ["arp_spoofing", "malformed_mqtt"])
def test_only_recon_has_random_sets(cfg, exam):
    with pytest.raises(SystemExit, match="recon"):
        R.random_search(exam, [], lambda sets: [], cfg)


def test_a_wrong_number_of_scores_stops_the_program(cfg):
    with pytest.raises(ValueError, match="one score for each set"):
        R.random_search("recon", [row(["IAT"])] * 2, lambda sets: [row(["IAT"]).score], cfg)


def test_the_best_random_set_is_chosen_like_s_star(cfg):
    """Five of eight sets are measured again, and the winner with seed 0 was lucky."""
    practice = S.Practice("recon", {"arp": {"family": "arp_spoofing", "device_id": "x"},
                                    "mqtt": {"family": "malformed_mqtt", "device_id": "broker"}}, {}, {})
    rows = [row(R.random_set(i, cfg), first=i) for i in range(1, 9)]
    speed = {R.random_set(1, cfg): [0.1, 3, 3, 3, 3], R.random_set(4, cfg): [0.5] * 5, R.random_set(7, cfg): [0.1] * 5}
    jobs = []

    def measure(asked):
        jobs.extend(asked)
        return [S.Measure(s, (seed,), dict.fromkeys(practice.attacks, 100 * speed.get(s, [1] * 5)[seed]),
                          {"x": 20, "broker": 20}, {(d, seed): (1.0, True) for d in ("x", "broker")})
                for s, seed in asked]
    best, finals = R.random_choice(rows, measure, lambda features, attacks: 0.0, practice, cfg)
    assert best.features == R.random_set(4, cfg) and best.measure.seeds == (0, 1, 2, 3, 4)
    assert [f.features for f in finals] == [R.random_set(i, cfg) for i in range(1, 6)]
    assert len(jobs) == 5 * (1 + 5)
