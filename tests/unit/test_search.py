"""RQ4: the floating search of A14 section 5, on made-up scores and on the synthetic repository."""
import hashlib
import json
from math import log

import pytest

import delay_world as W
from iomt.contracts import features_for
from iomt.selection import delay_score as S
from iomt.selection import search as Q
from iomt.validity import run_length_k as K

NO_SELECTORS = {k: [] for k in Q.SIZES}


def made(first, second=0, ratio=1.0, allowed=True):
    return S.Score(first, second, {}, {}, allowed, abs(log(ratio)))


def scored(features, *args, **kwargs):
    return Q.Scored(tuple(features), made(*args, **kwargs), "search", 1)


def no_kl(features):
    raise AssertionError("KL_score is computed without a tie")


def number(features, salt=""):
    """A fixed number from 0 to 1 that looks random."""
    return int(hashlib.sha256(f"{salt}{features}".encode()).hexdigest()[:12], 16) / 16 ** 12


def run(cfg, value, selectors=NO_SELECTORS, kl=lambda features: 0.0):
    """value: set of features -> Score or a first score. Returns the result and the batches that were measured."""
    batches = []

    def measure(sets):
        batches.append(sets)
        return [v if isinstance(v := value(s), S.Score) else made(v) for s in sets]
    return Q.floating_search(measure, kl, selectors, cfg, report=lambda line: None), batches


# --- which set is better ------------------------------------------------------------------------

def test_the_scores_decide_in_the_order_of_section_4(cfg):
    a, b = scored(["IAT"], 3, 0), scored(["Number"], 2, 9)
    assert Q.best_of([a, b], no_kl, cfg) is b                                   # the first score
    a, b = scored(["IAT"], 2, 1), scored(["Number"], 2, 9)
    assert Q.best_of([a, b], no_kl, cfg) is a                                   # then the second score
    a, b = scored(["IAT"], 2, 1), scored(["Number"], 2, 1)
    assert Q.best_of([a, b], {("IAT",): 1.0, ("Number",): 1.5}.get, cfg) is b   # then KL_score, higher is better
    a, b = scored(["IAT"], 2, 1), scored(["Number"], 2, 1)
    assert Q.best_of([b, a], lambda f: 1.0, cfg) is a                           # then the order of protocol.yaml


def test_an_allowed_set_beats_a_faster_set_that_is_not_allowed(cfg):
    slow, fast = scored(["IAT"], 10), scored(["Number"], -40, ratio=1.3, allowed=False)
    assert Q.best_of([fast, slow], no_kl, cfg) is slow


def test_without_an_allowed_set_the_ratio_nearest_to_1_wins(cfg):
    near, far = scored(["IAT"], 10, ratio=0.7, allowed=False), scored(["Number"], -40, ratio=1.6, allowed=False)
    assert Q.best_of([far, near], no_kl, cfg) is near


def test_kl_is_computed_once_and_only_for_the_tied_sets(cfg):
    asked = []
    a, b, c = scored(["IAT"], 2), scored(["Number"], 2), scored(["ARP"], 3)
    kl = lambda features: asked.append(features) or 1.0
    for _ in range(2):
        Q.best_of([a, b, c], kl, cfg)
    assert sorted(asked) == [("IAT",), ("Number",)] and c.kl is None
    alone = scored(["IAT"], 2)
    assert Q.best_of([alone, alone], no_kl, cfg) is alone                       # a set does not tie with itself


# --- the search ---------------------------------------------------------------------------------

def test_37_candidates_and_about_460_sets_without_a_removal(cfg):
    """A14 section 5 gives about 460 sets, with up to 15 selector sets. Here no removal can help: fixed gains.

    378 sets come from the additions. A drop check at size k has k - 1 sets, and one of them was an addition before."""
    pool = Q.candidates(cfg)
    assert len(pool) == 37 and not {"Rate", "AVG"} & set(pool)
    gain = {f: 2 ** (len(pool) - i) for i, f in enumerate(pool)}
    got, batches = run(cfg, lambda s: -sum(gain[f] for f in s), kl=no_kl)
    assert got.best[12].features == tuple(pool[:12]) and len(got.path) == 12
    assert sum(len(b) for b in batches) == len(got.scored) == 378 + sum(range(1, 11)) == 433


def test_a_feature_that_was_chosen_early_is_removed_later(cfg):
    """IAT is the best single feature. DNS and ARP together know all that IAT knows, and more."""
    def value(s):
        s = set(s)
        return -(50 if {"DNS", "ARP"} <= s else 30 if "IAT" in s else 20 if s & {"DNS", "ARP"} else 0) \
            - 5 * bool(s & {"DNS", "ARP"}) + len(s - {"IAT", "DNS", "ARP"})
    got, _ = run(cfg, value)
    assert [p["action"] for p in got.path[:4]] == ["add IAT", "add DNS", "add ARP", "remove IAT"]
    assert got.best[1].features == ("IAT",) and got.best[2].features == ("DNS", "ARP")


def test_two_removals_in_a_row_before_the_next_addition(cfg):
    """IAT and Number are chosen first. DNS, ARP and TCP together know more, so both of them go, one after the other."""
    gain, good = {"IAT": 40, "Number": 30, "DNS": 20, "ARP": 15, "TCP": 10}, {"DNS", "ARP", "TCP"}
    value = lambda s: len(set(s) - good) + ("IAT" in s) - 900 if good <= set(s) else -sum(gain.get(f, 0) for f in s)
    got, _ = run(cfg, value)
    assert [p["action"] for p in got.path[:7]] == ["add IAT", "add Number", "add DNS", "add ARP", "add TCP",
                                                   "remove IAT", "remove Number"]
    assert [p["k"] for p in got.path[:8]] == [1, 2, 3, 4, 5, 4, 3, 4]           # it adds again only after both
    assert set(got.best[3].features) == good and set(got.path[7]["features"]) > good


def test_the_newest_feature_is_not_tried_in_the_drop_check(cfg):
    got, batches = run(cfg, lambda s: -int(1000 * number(s)))
    added = next(p for p in got.path if p["k"] == 3)
    before = next(p for p in got.path if p["k"] == 2)
    drop = batches[3]                                   # batches: k = 1, k = 2, k = 3, then the first drop check
    assert all(len(s) == 2 for s in drop) and before["features"] not in drop
    newest = (set(added["features"]) - set(before["features"])).pop()
    assert all(newest in s for s in drop)


@pytest.mark.parametrize("salt", range(30))
def test_rules_that_hold_for_every_score(cfg, salt):
    """Random scores with many ties and sets that are not allowed: the search ends, and its result is the best set."""
    def value(s):
        ratio = 0.5 + number(s, f"r{salt}")
        return made(int(8 * number(s, f"a{salt}")), int(4 * number(s, f"b{salt}")), ratio, 0.8 <= ratio <= 1.25)
    kl = lambda s: int(3 * number(s, f"k{salt}"))
    order = features_for(cfg)
    selectors = {k: [tuple(f for f in order if f in set(sorted(order, key=lambda f: number(f, f"{salt}{j}"))[:k]))
                     for j in range(5)] for k in Q.SIZES}
    got, batches = run(cfg, value, selectors, kl)
    every = [s for b in batches for s in b]
    assert len(every) == len(set(every)) == len(got.scored)                     # no set is measured twice
    assert set(got.best) == set(range(1, 13))
    for k, best in got.best.items():
        size = [Q.Scored(s.features, s.score, "", 0) for s in got.scored if len(s.features) == k]
        assert best.features == Q.best_of(size, kl, cfg).features               # the best set that was scored
    for k in Q.SIZES:
        assert set(selectors[k]) <= set(every)
    for s in every:
        assert list(s) == [f for f in order if f in s]                          # protocol order
    last = got.path[-1]["features"]
    assert last == got.best[12].features
    for f in last:                                                              # the last set passes its drop check
        smaller = tuple(g for g in last if g != f)
        if smaller in every:
            pair = [Q.Scored(x, value(x), "", 0) for x in (got.best[11].features, smaller)]
            assert Q.best_of(pair, kl, cfg).features == got.best[11].features
    assert sum(smaller in every for smaller in (tuple(g for g in last if g != f) for f in last)) >= 11


def test_the_search_goes_on_from_a_selector_set_that_is_better(cfg):
    order, pool = features_for(cfg), Q.candidates(cfg)
    gain = {f: len(pool) - i for i, f in enumerate(pool)}
    special = tuple(f for f in order if f in {"Rate", "Min", "Max", "Std", "IAT", "Variance"})
    value = lambda s: -sum(gain.get(f, 0) for f in s) - 500 * (set(special) <= set(s))
    got, batches = run(cfg, value, NO_SELECTORS | {6: [special]})
    step = next(p for p in got.path if p["k"] == 6)
    assert step["features"] == special and step["action"].endswith("change to a selector set")
    assert next(s for s in got.scored if s.features == special).source == "selector"
    assert set(special) < set(got.best[7].features)
    # Rate is in the set, so its equal feature Number is not tried
    assert not [s for b in batches for s in b if {"Rate", "Number"} <= set(s)]


def test_every_feature_of_a_selector_set_is_tried_in_the_drop_check(cfg):
    """Also the feature that the search was about to add at this size."""
    pool = Q.candidates(cfg)
    gain = {f: len(pool) - i for i, f in enumerate(pool)}
    good, sixth = {"Min", "Max", "Std", "IAT", "Variance"}, pool[5]
    special = tuple(f for f in features_for(cfg) if f in good | {sixth})
    value = lambda s: -sum(gain[f] for f in s) - (0 if not good <= set(s) else 500 if sixth in s else 900)
    got, _ = run(cfg, value, NO_SELECTORS | {6: [special]})
    step = next(p for p in got.path if p["k"] == 6)
    assert step["action"] == f"add {sixth}, then change to a selector set"
    assert got.path[step["step"]]["action"] == f"remove {sixth}" and set(got.best[5].features) == good


def test_a_worse_selector_set_changes_nothing(cfg):
    gain = {f: 2 ** (40 - i) for i, f in enumerate(features_for(cfg))}
    value = lambda s: -sum(gain[f] for f in s)
    alone, _ = run(cfg, value)
    got, _ = run(cfg, value, NO_SELECTORS | {6: [tuple(features_for(cfg)[-6:])]})
    assert got.path == alone.path and len(got.scored) == len(alone.scored) + 1


def test_a_step_without_an_allowed_set_is_in_the_path(cfg):
    value = lambda s: made(0, 0, 1.3 + number(s), False) if len(s) == 4 else made(-len(s), 0)
    got, _ = run(cfg, value)
    bad = [p for p in got.path if not p["allowed"]]
    assert bad and {p["k"] for p in bad} == {4}
    size = [s for s in got.scored if len(s.features) == 4]
    assert got.best[4].score.distance == min(s.score.distance for s in size)


def test_a_wrong_number_of_scores_stops_the_search(cfg):
    with pytest.raises(ValueError, match="one score for each set"):
        Q.floating_search(lambda sets: [made(0)], no_kl, NO_SELECTORS, cfg)


# --- the sets of the selectors ------------------------------------------------------------------

@pytest.mark.parametrize("exam", ["recon", "arp_spoofing", "malformed_mqtt"])
def test_selector_sets_come_from_the_rankings_that_hold_out_the_exam_family(cfg, exam):
    got = Q.selector_sets(exam, cfg)
    want = [json.loads(p.read_text(encoding="utf-8"))["ranking"] for p in sorted(K.RANKINGS.glob(f"*__holdout-{exam}.json"))]
    assert set(got) == set(Q.SIZES) and len(want) == 5
    for k, sets in got.items():
        assert [set(s) for s in sets] == [set(r[:k]) for r in want]


def test_selector_sets_refuses_an_unknown_family(cfg):
    with pytest.raises(SystemExit, match="reconn"):
        Q.selector_sets("reconn", cfg)


# --- with the real score on synthetic streams ---------------------------------------------------

def test_the_search_runs_on_the_real_score(tmp_path, monkeypatch):
    root = W.build(tmp_path)
    W.patch(monkeypatch, root)
    cfg = W.test_cfg()
    practice = S.load_practice("HEAD", "recon", cfg)
    full = S.measure(practice, features_for(cfg), 0, cfg, W.CALIB)
    full.alarms = {dev: n + 1 for dev, n in full.alarms.items()}                # this small world can have 0 alarms
    monkeypatch.setattr(Q, "SIZES", (2, 3))
    monkeypatch.setattr(Q, "candidates", lambda cfg: ["Min", "Max", "IAT", "Number"])
    measure = lambda sets: [S.score(S.measure(practice, s, 0, cfg, W.CALIB), full, practice, cfg) for s in sets]
    got = Q.floating_search(measure, lambda s: 0.0, {2: [("Rate", "ARP")], 3: []}, cfg, report=lambda line: None)
    assert set(got.best) == {1, 2, 3} and ("Rate", "ARP") in [s.features for s in got.scored]
    for s in got.scored:
        assert measure([s.features]) == [s.score]
