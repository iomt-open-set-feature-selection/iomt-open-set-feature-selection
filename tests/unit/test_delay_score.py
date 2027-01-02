"""RQ4: the delay score and the false alarm rule of A14 section 4, on synthetic data only."""
import copy
from math import inf, log

import numpy as np
import pytest

import delay_world as W
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.selection import delay_score as S
from iomt.validity import run_length_k as K

EXAM = "recon"
DEVICE = {"arp1": "x", "arp2": "y", "mqtt": "broker"}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    return W.build(tmp_path_factory.mktemp("built"))


@pytest.fixture
def root(built, monkeypatch):
    W.patch(monkeypatch, built)
    return built


@pytest.fixture
def practice(root):
    return S.load_practice("HEAD", EXAM, W.test_cfg())


# --- the exam family stays hidden ---------------------------------------------------------------

def test_no_stream_of_the_exam_family_is_opened(root, monkeypatch):
    opened = []
    real = D.read_stream
    monkeypatch.setattr(D, "read_stream", lambda path, *a: opened.append(path.name) or real(path, *a))
    got = S.load_practice("HEAD", EXAM, W.test_cfg())
    assert sorted(got.attacks) == ["arp_spoofing__c__b", "malformed_mqtt__c__a"]
    assert len(opened) == 6 and not [name for name in opened if EXAM in name]
    # the place among all 40 counted attacks in sorted order, not among the practice attacks
    assert [got.attacks[a]["index"] for a in sorted(got.attacks)] == [0, 1]
    other = S.load_practice("HEAD", "arp_spoofing", W.test_cfg())
    assert [other.attacks[a]["index"] for a in sorted(other.attacks)] == [1, 2, 3]


def test_an_exam_attack_in_the_practice_data_stops_the_program(practice):
    cfg = W.test_cfg()
    bad = copy.copy(practice)
    bad.attacks = practice.attacks | {"extra": practice.attacks["arp_spoofing__c__b"] | {"family": EXAM}}
    with pytest.raises(SystemExit, match="exam family"):
        S.measure(bad, ["IAT"], 0, cfg, W.CALIB)
    wrong = practice.attacks["arp_spoofing__c__b"]
    hidden = wrong | {"capture": wrong["capture"].assign(family=EXAM)}          # a wrong label around an exam stream
    with pytest.raises(SystemExit, match="exam family"):
        S.check_practice(practice.attacks | {"arp_spoofing__c__b": hidden}, EXAM, cfg)
    with pytest.raises(SystemExit, match="not an attack family"):
        S.load_practice("HEAD", "reconn", cfg)


# --- the same numbers as the audited code -------------------------------------------------------

@pytest.mark.parametrize("seed", [0, 1])
@pytest.mark.parametrize("k", [39, 6])
def test_threshold_and_alarms_are_those_of_run_length_k(practice, seed, k):
    """Both devices, so the order of the random numbers is checked too."""
    cfg = W.test_cfg()
    saved = K.read_pass(*(("none", "none", 39, seed) if k == 39 else ("mi", EXAM, 6, seed)), folder=K.RAW)
    got = S.measure(practice, saved["features"], seed, cfg, W.CALIB)
    assert got.threshold == {(d, seed): (s["detectors"]["conformal_e"]["h"], True) for d, s in saved["devices"].items()}
    audit = D.committed_csv("HEAD", D.AUDIT_CSV)
    audit = audit[(audit.k == k) & (audit.seed == seed) & (audit.detector == "conformal_e")
                  & (audit.threshold_mode == "calibrated") & audit.held_out_family.isin(["none", EXAM])]
    rng = np.random.default_rng(seed)
    for dev, want in audit.set_index("device_id").alarms.sort_index().items():
        fitted, blocks = S.fit_device(practice.segments[dev], saved["features"], seed, cfg)
        assert S.audit_device(blocks, rng, W.CALIB, cfg, use_all=True)[3] == want
        assert got.alarms[dev] <= want


def test_only_the_first_half_of_the_audit_blocks_counts(cfg):
    rng = np.random.default_rng(3)
    blocks = {"ref": [rng.normal(size=300)], "tune": [rng.normal(size=400)],
              "audit": [rng.normal(size=250), rng.normal(size=351)]}            # 601 blocks: the first half is 300
    calib = {"method": "mbb", "mbb_len_blocks": 10}
    run = lambda b: (g := np.random.default_rng(0), S.audit_device(b, g, calib, cfg)[1:], g.random())[1:]
    want, after = run(blocks)
    changed = copy.deepcopy(blocks)
    changed["audit"][1][50:] = 50.0                                             # blocks 300 to 600
    assert run(changed) == (want, after)                                        # the same alarms, the same next number
    changed["audit"][1][20:50] = 50.0
    assert run(changed)[0][2] > want[2]
    g = np.random.default_rng(0)
    S.audit_device(blocks, g, calib, cfg, use_all=True)
    assert g.random() == after


def test_delay_is_the_mean_of_20_keyed_draws_with_misses_at_the_limit(practice):
    cfg = W.test_cfg()
    attack, feats = practice.attacks["arp_spoofing__c__b"], features_for(cfg)
    fitted, blocks = S.fit_device(practice.segments["b"], feats, 1, cfg)
    det = S.make("conformal_e", cfg).fit_reference(np.concatenate(blocks["ref"]))
    joined = D.join_blocks((fitted, feats), practice.benign_train["b"], attack["capture"], cfg)
    hit, miss = 0, 0
    for h in (150.0, 1e12, inf):
        want = []
        for draw in range(20):
            rng = np.random.default_rng(np.random.SeedSequence([20260101, 6, 1, attack["index"], draw]))
            row = D.first_delay(det, h, joined, 5, 2, 148, rng)                 # origin 52, 200 windows
            want.append(148.0 if row["censored"] else row["delay_s"])
            hit, miss = hit + (not row["censored"]), miss + row["censored"]
        assert S.attack_delay(fitted, det, h, attack, practice.benign_train["b"], feats, 1, cfg) == np.mean(want)
    assert hit and miss


def test_measure_uses_protocol_order_and_refuses_bad_sets(practice):
    cfg = W.test_cfg()
    assert S.measure(practice, ["IAT", "Number"], 0, cfg, W.CALIB) == S.measure(practice, ["Number", "IAT"], 0, cfg,
                                                                               W.CALIB)
    for bad in ([], ["IAT", "IAT"], ["IAT", "nothing"]):
        with pytest.raises(ValueError):
            S.measure(practice, bad, 0, cfg, W.CALIB)


def test_changed_streams_stop_the_program(root, monkeypatch):
    real = D.committed_csv

    def changed(rev, path):
        table = real(rev, path)
        return table.assign(sha256="0" * 64) if path == D.BENIGN_INDEX else table
    monkeypatch.setattr(D, "committed_csv", changed)
    with pytest.raises(SystemExit, match="SHA-256"):
        S.load_practice("HEAD", EXAM, W.test_cfg())


# --- the score by hand --------------------------------------------------------------------------

def case(cfg, delay, alarms, seeds=(0,), full=False):
    features = tuple(features_for(cfg)) if full else ("IAT",)
    return S.Measure(features, seeds, dict(zip(DEVICE, delay)), dict(zip(DEVICE.values(), alarms)), {})


@pytest.fixture
def hand():
    family = {"arp1": "arp_spoofing", "arp2": "arp_spoofing", "mqtt": "malformed_mqtt"}
    return S.Practice(EXAM, {a: {"family": family[a], "device_id": d} for a, d in DEVICE.items()}, {}, {})


def test_the_slowest_family_decides_before_the_mean(cfg, hand):
    full = case(cfg, (100, 200, 50), (40, 60, 35), full=True)
    a = S.score(case(cfg, (100, 200, 100), (40, 60, 35)), full, hand, cfg)      # 1.0 and 2.0 times the delay
    b = S.score(case(cfg, (150, 300, 75), (40, 60, 35)), full, hand, cfg)       # 1.5 and 1.5
    assert a.value == pytest.approx({"arp_spoofing": 0, "malformed_mqtt": log(2)})
    assert (a.first, a.second) == (14, 7) and (b.first, b.second) == (8, 8)     # 0.69, 0.35; 0.41, 0.41
    assert b.first < a.first and a.second < b.second


def test_a_family_value_is_the_mean_log_ratio_of_its_attacks(cfg, hand):
    full = case(cfg, (100, 200, 50), (40, 60, 35), full=True)
    got = S.score(case(cfg, (200, 100, 50), (40, 60, 35)), full, hand, cfg)     # 2 times and 0.5 times: 0
    assert got.value["arp_spoofing"] == pytest.approx(0) and got.first == 0


@pytest.mark.parametrize("x, want", [(0, 0), (0.024, 0), (0.025, 1), (0.05, 1), (0.074, 1), (0.075, 2), (0.175, 4),
                                     (-0.02, 0), (-0.06, -1), (-0.69, -14)])
def test_steps(x, want):
    assert S.steps(x) == want


@pytest.mark.parametrize("arp, broker, allowed", [
    ((40, 60), 35, True), ((50, 75), 35, True), ((30, 50), 35, True),           # 1.25 and 0.8 are inside
    ((50, 76), 35, False), ((30, 49), 35, False),
    ((20, 80), 35, True),                                                       # the sum counts, not each device
    ((40, 60), 24, True), ((40, 60), 52, True),                                 # one device: 2/3 to 3/2
    ((40, 60), 23, False), ((40, 60), 53, False), ((40, 60), 0, False)])
def test_false_alarm_rule(cfg, hand, arp, broker, allowed):
    full = case(cfg, (100, 200, 50), (40, 60, 35), full=True)
    got = S.score(case(cfg, (100, 200, 50), (*arp, broker)), full, hand, cfg)
    assert got.allowed is allowed
    assert got.ratio == pytest.approx({"arp_spoofing": sum(arp) / 100, "malformed_mqtt": broker / 35})
    far = max(abs(log(r)) if r else inf for r in got.ratio.values())
    assert got.distance == pytest.approx(far)


def test_two_ratios_that_are_equally_far_from_1_tie():
    """25 and 64 alarms against 40: the scores decide, not the last digits of the logarithm."""
    a, b = S.distance({"arp_spoofing": 25 / 40}), S.distance({"arp_spoofing": 64 / 40})
    assert a == b == pytest.approx(log(1.6)) and S.distance({"arp_spoofing": 1.0, "malformed_mqtt": 0.0}) == inf


def test_score_refuses_what_it_cannot_compare(cfg, hand):
    full = case(cfg, (100, 200, 50), (40, 60, 35), full=True)
    with pytest.raises(ValueError):
        S.score(case(cfg, (1, 1, 1), (1, 1, 1), seeds=(1,)), full, hand, cfg)
    with pytest.raises(ValueError):
        S.score(full, case(cfg, (1, 1, 1), (1, 1, 1)), hand, cfg)
    with pytest.raises(SystemExit, match="no false alarm"):
        S.score(case(cfg, (1, 1, 1), (1, 1, 1)), case(cfg, (1, 1, 1), (40, 60, 0), full=True), hand, cfg)


def test_pool(cfg):
    a, b = case(cfg, (100, 200, 50), (4, 6, 3)), case(cfg, (200, 200, 70), (1, 0, 2), seeds=(1,))
    got = S.pool([a, b])
    assert got.seeds == (0, 1) and got.delay == {"arp1": 150, "arp2": 200, "mqtt": 60}
    assert got.alarms == {"x": 5, "y": 6, "broker": 5}
    with pytest.raises(ValueError):
        S.pool([a, a])


def test_all_features_against_themselves_score_zero(practice):
    cfg = W.test_cfg()
    full = S.measure(practice, features_for(cfg), 0, cfg, W.CALIB)
    full.alarms = {dev: n + 1 for dev, n in full.alarms.items()}                # this small world can have 0 alarms
    got = S.score(full, full, practice, cfg)
    assert (got.first, got.second, got.allowed, got.distance) == (0, 0, True, 0)
