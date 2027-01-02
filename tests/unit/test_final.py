"""RQ4: the final choice of A14 section 6, on made-up measures and on the synthetic repository."""
from math import log

import pytest

import delay_world as W
from iomt.contracts import features_for
from iomt.selection import delay_score as S
from iomt.selection import final as F
from iomt.selection import search as Q
from iomt.validity import run_length_k as K

# four arp attacks on three devices, two mqtt attacks on the broker
ATTACKS = {"arp1": ("arp_spoofing", "x"), "arp2": ("arp_spoofing", "y"), "arp3": ("arp_spoofing", "z"),
           "arp4": ("arp_spoofing", "z"), "mqtt1": ("malformed_mqtt", "broker"), "mqtt2": ("malformed_mqtt", "broker")}
DEVICES = ("x", "y", "z", "broker")
SEEDS = (0, 1, 2, 3, 4)


@pytest.fixture
def hand():
    return S.Practice("recon", {a: {"family": f, "device_id": d} for a, (f, d) in ATTACKS.items()}, {}, {})


def no_kl(features, attacks):
    raise AssertionError("KL_score is computed without a tie")


def made(features, slow=1.0, alarms=(100, 100, 100, 100), seeds=SEEDS, failed=(), mqtt=None):
    """slow: the delay of the arp attacks as a multiple of 39 features. mqtt: the same for the mqtt attacks."""
    delay = {a: 100.0 * (slow if f == "arp_spoofing" or mqtt is None else mqtt) for a, (f, _) in ATTACKS.items()}
    return S.Measure(tuple(features), tuple(seeds), delay, dict(zip(DEVICES, alarms)),
                     {(d, s): (1.0, (d, s) not in failed) for d in DEVICES for s in seeds})


def settled(cfg, hand, features, names=(), **kwargs):
    return F.settle(features, names, made(features, **kwargs), made(features_for(cfg)), hand, cfg)


# --- which attacks count ------------------------------------------------------------------------

@pytest.mark.parametrize("alarms, want", [(80, "matched"), (125, "matched"), (79, "unmatched_band"),
                                          (126, "unmatched_band"), (0, "unmatched_zero_alarms")])
def test_the_matching_rule_of_a9_section_5(cfg, hand, alarms, want):
    """The broker too has the narrow band here, not the wider band of the search."""
    got = settled(cfg, hand, ["IAT"], alarms=(100, 100, 100, alarms)).status
    assert got == {a: want if d == "broker" else "matched" for a, (_, d) in ATTACKS.items()}


def test_one_seed_without_calibration_is_enough_to_lose_the_device(cfg, hand):
    got = settled(cfg, hand, ["IAT"], failed=[("x", 3)])
    assert got.status["arp1"] == "unmatched_calibration" and len(got.matched) == 5
    full = made(features_for(cfg), failed=[("x", 3)])                           # the same on the side of 39 features
    assert F.match_status(made(["IAT"]), full, hand, cfg)["arp1"] == "unmatched_calibration"


@pytest.mark.parametrize("alarms, matched, enough", [
    ((100, 100, 200, 100), 4, True),                                            # 2 of 4 arp: exactly half
    ((200, 100, 200, 100), 3, False),                                           # 1 of 4
    ((100, 100, 100, 200), 4, False),                                           # all arp, but no mqtt
    ((200, 200, 200, 200), 0, False)])
def test_half_of_each_family(cfg, hand, alarms, matched, enough):
    got = settled(cfg, hand, ["IAT"], alarms=alarms)
    assert (len(got.matched), got.enough, got.score is None) == (matched, enough, matched == 0)


def test_only_the_matched_attacks_are_scored(cfg, hand):
    one = made(["IAT"], slow=0.5, mqtt=2.0, alarms=(100, 300, 100, 100))
    one.delay["arp2"] = 9000.0                                                  # device y is not matched
    got = F.settle(["IAT"], (), one, made(features_for(cfg)), hand, cfg)
    assert got.score.value == pytest.approx({"arp_spoofing": log(0.5), "malformed_mqtt": log(2)})
    assert got.score.allowed


# --- the best set of a group --------------------------------------------------------------------

def test_enough_matches_come_before_a_faster_set(cfg, hand):
    fast = settled(cfg, hand, ["IAT"], slow=0.1, alarms=(100, 100, 100, 200))
    slow = settled(cfg, hand, ["ARP"], slow=3.0, alarms=(100, 100, 200, 100))
    assert len(fast.matched) == len(slow.matched) == 4
    assert F.choose([fast, slow], no_kl, cfg) is slow


def test_without_enough_matches_the_most_matched_attacks_win(cfg, hand):
    more = settled(cfg, hand, ["IAT"], slow=3.0, alarms=(100, 100, 100, 200))   # 4 arp, 0 mqtt
    less = settled(cfg, hand, ["ARP"], slow=0.1, alarms=(100, 200, 200, 100))   # 1 arp, 2 mqtt
    assert not more.enough and not less.enough
    assert F.choose([less, more], no_kl, cfg) is more


def test_at_equal_numbers_both_families_come_before_one(cfg, hand):
    one = settled(cfg, hand, ["IAT"], slow=0.1, alarms=(100, 200, 100, 200))    # 3 arp, 0 mqtt
    two = settled(cfg, hand, ["ARP"], slow=3.0, alarms=(100, 200, 200, 100))    # 1 arp, 2 mqtt
    assert len(one.matched) == len(two.matched) == 3 and not one.enough and not two.enough
    assert F.choose([one, two], no_kl, cfg) is two


def test_no_match_at_all_gives_no_choice(cfg, hand):
    assert F.choose([settled(cfg, hand, ["IAT"], alarms=(0, 0, 0, 0))], no_kl, cfg) is None


def test_a_tie_asks_kl_on_the_matched_attacks_of_each_set(cfg, hand):
    a = settled(cfg, hand, ["IAT"], alarms=(100, 100, 200, 100))
    b = settled(cfg, hand, ["ARP"])
    c = settled(cfg, hand, ["DNS"], slow=2.0)
    asked = {}
    kl = lambda features, attacks: asked.setdefault(features, attacks) and {"IAT": 2.0, "ARP": 1.0}[features[0]]
    assert F.choose([b, a, c], kl, cfg) is a
    assert asked == {("IAT",): ("arp1", "arp2", "mqtt1", "mqtt2"), ("ARP",): tuple(sorted(ATTACKS))}
    assert (a.kl, b.kl, c.kl) == (2.0, 1.0, None)


# --- the five best sets of the search -----------------------------------------------------------

def row(features, first, allowed=True, second=0):
    return Q.Scored(tuple(features), S.Score(first, second, {}, {}, allowed, 0.0 if allowed else 0.5), "search", 1)


def test_top_sets_are_in_the_order_of_section_4(cfg):
    rows = [row([f], first) for f, first in zip(Q.candidates(cfg)[:8], (5, 1, 4, 0, 7, 3, 2, 6))]
    rows[3].score.allowed, rows[3].score.distance = False, 0.5                  # fast, but too many false alarms
    got = F.top_sets(rows + [row(["IAT", "Number"], -9)], 1, no_kl, cfg)
    assert [s.score.first for s in got] == [1, 2, 3, 4, 5]
    assert F.top_sets(rows[:2], 1, no_kl, cfg) == [rows[1], rows[0]]            # fewer than 5 sets


# --- the whole step -----------------------------------------------------------------------------

@pytest.fixture
def small(monkeypatch):
    monkeypatch.setattr(Q, "SIZES", (1, 2))


def world(cfg, speed):
    """speed: features -> delay as a multiple of 39 features, for each seed."""
    jobs = []

    def measure(asked):
        jobs.extend(asked)
        return [made(s, speed.get(s, [1.0] * 5)[seed], alarms=(20, 20, 20, 20), seeds=(seed,)) for s, seed in asked]
    return measure, jobs


def test_final_choice_uses_all_seeds_and_each_set_once(cfg, hand, small):
    singles = [(f,) for f in ("IAT", "ARP", "DNS", "TCP", "UDP", "Min", "Max")]
    scored = [row(f, i) for i, f in enumerate(singles)] + [row(["Min", "Max"], 0)]
    selectors = {1: {"mi": ("Std",), "binary_mi": ("Std",), "lgbm_importance": ("ARP",)}, 2: {"mi": ("Min", "Max")}}
    # IAT won with seed 0 by luck. TCP is the best one over five seeds. Min is better still, but it is not in the top 5
    measure, jobs = world(cfg, {("IAT",): [0.2, 3, 3, 3, 3], ("TCP",): [0.5] * 5, ("Min",): [0.1] * 5,
                                ("Std",): [0.8] * 5})
    got = F.final_choice(scored, selectors, measure, no_kl_but_ties, hand, cfg)
    assert got[1].star.features == ("TCP",) and [f.features for f in got[1].search] == singles[:5]
    assert got[1].opponent.features == ("Std",) and got[1].opponent.names == ("mi", "binary_mi")
    assert not got[1].same and len(got[1].selectors) == 2
    assert got[1].star.measure.seeds == SEEDS and got[1].star.measure.alarms["x"] == 100
    assert got[2].same and got[2].star.features == ("Min", "Max")
    assert len(jobs) == len(set(jobs)) == 5 * (1 + 5 + 1 + 1)                   # 39, the top 5, Std, and the pair


def no_kl_but_ties(features, attacks):
    return 0.0


def test_final_choice_stops_on_wrong_measures(cfg, hand, small):
    measure, _ = world(cfg, {})
    selectors = {1: {"mi": ("Std",)}, 2: {"mi": ("Min", "Max")}}
    scored = [row(["IAT"], 0), row(["Min", "Max"], 0)]
    with pytest.raises(ValueError, match="sets and seeds"):
        F.final_choice(scored, selectors, lambda jobs: measure(jobs)[::-1], no_kl, hand, cfg)
    with pytest.raises(SystemExit, match="no set of 2"):
        F.final_choice(scored[:1], selectors, measure, no_kl, hand, cfg)


@pytest.mark.parametrize("exam", ["recon", "arp_spoofing", "malformed_mqtt"])
def test_named_sets_are_the_committed_rankings(cfg, exam):
    rankings = {r["selector"]: r["ranking"] for r in K.load_rankings(cfg) if r["held_out_family"] == exam}
    got = F.named_sets(exam, cfg)
    assert len(rankings) == 5
    assert got == {k: {n: tuple(K.subset(r, k, cfg)) for n, r in rankings.items()} for k in Q.SIZES}


def test_the_final_choice_runs_on_real_measures(tmp_path, monkeypatch, small):
    W.patch(monkeypatch, W.build(tmp_path))
    cfg = W.test_cfg()                                                          # two seeds
    practice = S.load_practice("HEAD", "recon", cfg)
    measure = lambda jobs: [S.measure(practice, s, seed, cfg, W.CALIB) for s, seed in jobs]
    scored = [row(["IAT"], 0), row(["ARP"], 1), row(["Min", "Max"], 0)]
    selectors = {1: {"mi": ("Std",)}, 2: {"mi": ("Min", "Max")}}
    got = F.final_choice(scored, selectors, measure, no_kl_but_ties, practice, cfg)
    for choice in got.values():
        for f in choice.search + choice.selectors:
            assert f.measure.seeds == (0, 1) and set(f.status) == set(practice.attacks)
            again = S.pool(measure([(f.features, 0), (f.features, 1)]))
            assert f.measure == again
