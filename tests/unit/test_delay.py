"""Module 2 delay code on synthetic arrays and small frames only."""
import copy
import math

import numpy as np
import pandas as pd
import pytest

from iomt.contracts import DelayRecord
from iomt.detectors.conformal_e import ConformalE
from iomt.detectors.cusum import Cusum
from iomt.detectors.threshold import Threshold
from iomt.experiments import delay as D
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity.run_length_k import families

LEAD = 359              # written out, not read from the module, so that a changed constant fails
N_BENIGN = 79_395       # windows of the real Benign_train stream (a public count, no data)


def thr():
    return Threshold().fit_reference(np.zeros(3))       # mu 0, sigma 1


def capture_case(cfg, origin, n_windows, alarm_blocks, lead_alarms=()):
    """first_delay with the threshold detector firing exactly at the given capture blocks."""
    blocks = np.zeros(LEAD + n_windows // 10)
    for a in alarm_blocks:
        blocks[LEAD + a] = 10.0
    for i in lead_alarms:
        blocks[i] = 10.0
    return D.first_delay(thr(), 5.0, blocks, origin // 10, origin % 10, D.censor_seconds(n_windows, origin, cfg),
                         np.random.default_rng(0))


# --- hand cases --------------------------------------------------------------------------------

@pytest.mark.parametrize("origin, n, block, delay, c", [
    (851, 863, 85, 9, 12),
    (2214, 2611, 260, 396, 397),
    (24, 150, 14, 126, 126),        # detected exactly at the limit
    (12, 2611, 180, 1798, 1800),
])
def test_hand_case_detected(cfg, origin, n, block, delay, c):
    assert capture_case(cfg, origin, n, [block]) == {
        "delay_s": delay, "censored": False, "censoring_value_s": c, "alarm_block": block, "pre_origin_alarms": 0}


@pytest.mark.parametrize("origin, n, alarms, c", [
    (851, 863, [], 12),
    (12, 2611, [181], 1800),        # 1808 s: an alarm after the limit is a miss
    (851, 857, [], 6),              # origin in the dropped partial block: no eligible block
])
def test_hand_case_miss(cfg, origin, n, alarms, c):
    r = capture_case(cfg, origin, n, alarms)
    assert r["censored"] is True and r["censoring_value_s"] == c
    assert math.isnan(r["delay_s"]) and math.isnan(r["alarm_block"])


def test_one_false_alarm_then_the_delay(cfg):
    r = capture_case(cfg, 851, 863, [84, 85])
    assert (r["pre_origin_alarms"], r["delay_s"], r["alarm_block"]) == (1, 9, 85)


def test_lead_in_alarms_are_not_pre_origin_alarms(cfg):
    r = capture_case(cfg, 851, 863, [84, 85], lead_alarms=[0, LEAD - 1])
    assert r["pre_origin_alarms"] == 1


def cusum_delay(blocks, origin_block):
    det = Cusum(0.5).fit_reference(np.zeros(3))
    return D.first_delay(det, 10.0, blocks, origin_block, 3, 1800, np.random.default_rng(0))


def test_no_restart_at_the_splice(cfg):
    blocks = np.zeros(LEAD + 5)
    blocks[LEAD - 4:LEAD] = 2.5             # C = 8 at the end of the lead-in
    blocks[LEAD:LEAD + 2] = 1.5             # 9, then 10: alarm at capture block 1
    r = cusum_delay(blocks, origin_block=1)
    assert (r["alarm_block"], r["delay_s"]) == (1, 7)
    assert cusum_delay(np.r_[np.zeros(LEAD), blocks[LEAD:]], 1)["censored"]     # none without the lead-in state


def test_no_restart_at_the_origin():
    blocks = np.zeros(LEAD + 6)
    blocks[LEAD:LEAD + 4] = 2.5             # C = 8 before the origin block
    blocks[LEAD + 4] = 3.0
    r = cusum_delay(blocks, origin_block=4)
    assert (r["alarm_block"], r["delay_s"], r["pre_origin_alarms"]) == (4, 7, 0)


def test_one_prepare_call_over_the_whole_sequence(cfg):
    calls = []

    class Spy(Threshold):
        def prepare(self, scores, rng):
            calls.append(len(scores))
            return super().prepare(scores, rng)

    D.first_delay(Spy().fit_reference(np.zeros(3)), 5.0, np.zeros(LEAD + 20), 3, 0, 100, np.random.default_rng(0))
    assert calls == [LEAD + 20]


# --- censoring and lead-in ---------------------------------------------------------------------

def test_censoring_counts_windows_from_the_origin(cfg):
    assert D.censor_seconds(863, 851, cfg) == 12
    assert D.censor_seconds(150, 24, cfg) == 126
    assert D.censor_seconds(9000, 10, cfg) == 1800


def test_lead_in_rows_on_the_block_grid(cfg):
    assert D.lead_in_rows(N_BENIGN, cfg) == slice(75_800, 79_390)


def test_lead_in_refuses_a_stream_shorter_than_the_reserve(cfg):
    with pytest.raises(SystemExit, match="shorter"):
        D.lead_in_rows(3599, cfg)


class WindowValue:
    """A score that returns the first feature, so block scores show which rows were read."""

    def block_scores(self, X, b):
        return load.block_means(X[:, 0], b)


def test_join_reads_the_reserve_of_the_full_stream_then_the_capture(cfg):
    benign = pd.DataFrame({"w": np.arange(N_BENIGN, dtype=float)})
    capture = pd.DataFrame({"w": -np.arange(27, dtype=float)})
    blocks = D.join_blocks((WindowValue(), ["w"]), benign, capture, cfg)
    assert len(blocks) == LEAD + 2                          # the partial last block of the capture is dropped
    np.testing.assert_array_equal(blocks[:LEAD], np.arange(75_800, 79_390, 10) + 4.5)
    np.testing.assert_array_equal(blocks[LEAD:], [-4.5, -14.5])


# --- rng keys ----------------------------------------------------------------------------------

def draws(rng):
    return rng.random(5).tolist()


def spec(*key):
    return draws(np.random.default_rng(np.random.SeedSequence(list(key))))


def test_rng_keys_are_the_written_ones():
    assert draws(D.delay_rng(2, 7, 1, 3, 12)) == spec(20260101, 3, 2, 7, 1, 3, 12)
    assert draws(D.placebo_rng(2, 7, 1, 3, 12, 4, 369)) == spec(20260101, 4, 2, 7, 1, 3, 12, 4, 369)


def test_k_is_in_the_key():
    assert draws(D.delay_rng(0, 0, 0, 0, 30)) != draws(D.delay_rng(0, 0, 0, 0, 39))


def test_pass_indexes(cfg):
    sel = cfg["selection"]["selectors"]
    fam = families(cfg)
    assert D.pass_indexes({"selector": sel[2], "held_out_family": fam[1], "k": 12}, cfg) == (2, 1)
    assert D.pass_indexes({"selector": "none", "held_out_family": "none", "k": 39}, cfg) == (0, 0)


def state(*key):
    return np.random.default_rng(np.random.SeedSequence(list(key))).bit_generator.state


def record_calls(monkeypatch):
    """(blocks, generator state on entry) of every first_delay call made through the module."""
    calls, real = [], D.first_delay

    def spy(det, h, blocks, origin_block, offset, censor_s, rng):
        calls.append((blocks, rng.bit_generator.state))
        return real(det, h, blocks, origin_block, offset, censor_s, rng)

    monkeypatch.setattr(D, "first_delay", spy)
    return calls


# --- fit_score ---------------------------------------------------------------------------------

FEATS = ["IAT", "Rate", "Header_Length"]        # the saved order, unlike the frame's column order
COLUMNS = ["Header_Length", "Max", "IAT", "Rate"]


def frame(rng, n, **meta):
    return pd.DataFrame(rng.lognormal(size=(n, len(COLUMNS))), columns=COLUMNS).assign(**meta)


@pytest.fixture(scope="module")
def world(cfg):
    """One synthetic device: benign segments, a full Benign_train stream and a saved pass as read_pass returns it."""
    rng = np.random.default_rng(5)
    segments = [frame(rng, 20_000), frame(rng, 2000)]
    bs = RL.device_block_scores("d", segments, FEATS, 10, cfg, seed=1)
    det = lambda h, reached: {"h": h, "reached": reached}
    run_pass = {"features": FEATS,
                "tags": {"selector": cfg["selection"]["selectors"][2], "held_out_family": families(cfg)[1],
                         "k": 3, "seed": 1},
                "devices": {"d": {"ref": bs["ref"], "tune": bs["tune"], "audit": bs["audit"],
                                  "detectors": {"conformal_e": det(30.0, True), "cusum": det(8.0, False),
                                                "threshold": det(0.0, True)}}}}
    benign = frame(rng, 5000, device_id="d", source_capture=load.RAMP_BASE_CAPTURE)
    fitted = D.fit_score(segments, run_pass, "d", cfg)
    return segments, run_pass, benign, fitted, rng.integers(2**31)


def test_fit_score_returns_the_audited_score_and_its_features(cfg, world):
    segments, run_pass, _, (score, features), _ = world
    assert features == FEATS
    audit = segments[0][FEATS].to_numpy(float)[16_000:]
    np.testing.assert_array_equal(score.block_scores(audit, 10), run_pass["devices"]["d"]["audit"][0])


@pytest.mark.parametrize("part", ["ref", "tune", "audit"])
def test_fit_score_stops_on_one_changed_saved_value(cfg, world, part):
    segments, run_pass = world[0], copy.deepcopy(world[1])
    saved = run_pass["devices"]["d"][part][-1]
    saved[-1] = np.nextafter(saved[-1], 1.0)
    with pytest.raises(SystemExit, match=part):
        D.fit_score(segments, run_pass, "d", cfg)


def test_fit_score_stops_on_a_missing_segment_or_reordered_features(cfg, world):
    segments, run_pass = world[0], copy.deepcopy(world[1])
    with pytest.raises(SystemExit):
        D.fit_score(segments, run_pass | {"features": FEATS[::-1]}, "d", cfg)
    del run_pass["devices"]["d"]["audit"][-1]
    with pytest.raises(SystemExit, match="audit"):
        D.fit_score(segments, run_pass, "d", cfg)


def test_join_uses_the_saved_feature_order(cfg, world):
    _, _, benign, (score, features), _ = world
    capture = frame(np.random.default_rng(1), 100)
    got = D.join_blocks((score, features), benign, capture, cfg)
    want = [score.block_scores(df[FEATS].to_numpy(float), 10) for df in (benign.iloc[1400:4990], capture)]
    np.testing.assert_array_equal(got, np.concatenate(want))


# --- placebos ----------------------------------------------------------------------------------

DRAW = (7, 4, 2, 1, 12)        # five different values, so that a swap changes the key


def placebo_setup():
    rng = np.random.default_rng(9)
    det = ConformalE().fit_reference(rng.normal(size=200))
    origin_block, offset, c = 3, 4, 126
    L, after = LEAD + origin_block, 13          # (4 + 126) // 10
    audit = [rng.normal(size=L + after), rng.normal(size=L + after - 1), rng.normal(size=L + after + 20)]
    audit[2][L + 2:L + 6] = 8.0
    return det, audit, origin_block, offset, c, L, after


def test_placebo_is_first_delay_on_each_onset_slice(monkeypatch):
    calls = record_calls(monkeypatch)
    det, audit, origin_block, offset, c, L, after = placebo_setup()
    out = D.placebo_delays(det, 20.0, audit, origin_block, offset, c, 50.0, DRAW)
    onsets = [(0, L), (2, L), (2, L + 10), (2, L + 20)]
    assert [(o["segment"], o["t"]) for o in out["onsets"]] == onsets
    assert [used for _, used in calls] == [state(20260101, 4, *DRAW, s, t) for s, t in onsets]
    want = [D.first_delay(det, 20.0, audit[s][t - L:t + after], origin_block, offset, c,
                          np.random.default_rng(np.random.SeedSequence([20260101, 4, *DRAW, s, t])))
            for s, t in onsets]
    for got, w, (s, t) in zip(out["onsets"], want, onsets):
        np.testing.assert_equal(got, {"segment": s, "t": t} | w)
    hit = [not w["censored"] for w in want]
    assert 0 < sum(hit) < len(hit)              # the case has both a detection and a miss
    assert out["alarm_share"] == np.mean(hit)
    delays = [c if w["censored"] else w["delay_s"] for w in want]
    assert out["share_le_real"] == np.mean([d <= 50.0 for d in delays])
    missed = D.placebo_delays(det, 20.0, audit, origin_block, offset, c, np.nan, DRAW)
    assert missed["share_le_real"] == 1.0       # a real miss counts as c


def test_placebo_with_no_possible_onset():
    det, audit, origin_block, offset, c, _, _ = placebo_setup()
    out = D.placebo_delays(det, 20.0, audit[1:2], origin_block, offset, c, 50.0, DRAW)
    assert out["onsets"] == [] and math.isnan(out["alarm_share"]) and math.isnan(out["share_le_real"])


# --- one attack under one pass -----------------------------------------------------------------

IDS = ["recon__c__d", "a1", "z", "a2", "a3", "a4"]      # recon__c__d: index 0 as listed, 4 when sorted
ORIGIN = 34


def attack(cfg, seed=2, **meta):
    cap = frame(np.random.default_rng(seed), 200, device_id="d", family=families(cfg)[1], attack_id=IDS[0])
    cap.loc[ORIGIN:, COLUMNS] *= 1000.0         # large shift from the origin window
    return cap.assign(**meta)


def test_attack_delays(cfg, world, monkeypatch):
    _, run_pass, benign, fitted, _ = world
    run_pass = copy.deepcopy(run_pass)
    run_pass["tags"]["seed"] = 7        # the score is already fitted; here the seed only enters the rng key
    saved = run_pass["devices"]["d"]
    capture = attack(cfg)
    blocks = D.join_blocks(fitted, benign, capture, cfg)
    quiet = Threshold().fit_reference(np.concatenate(saved["ref"]))
    h = float(quiet.prepare(blocks[:LEAD + 3], None).max()) + 1e-9      # no alarm before the origin block
    saved["detectors"]["threshold"]["h"] = h
    calls = record_calls(monkeypatch)
    out = D.attack_delays(run_pass, fitted, benign, capture, ORIGIN, IDS, cfg)
    used = [s for b, s in calls if np.array_equal(b, blocks)]     # the real delays, not the placebo slices

    assert list(out) == ["conformal_e", "cusum", "threshold"]
    assert out["threshold"]["delay_s"] == 6                             # 10 - offset
    assert out["threshold"]["censoring_value_s"] == 166 and out["threshold"]["pre_origin_alarms"] == 0
    assert [out[n]["calibration_reached"] for n in out] == [True, False, True]
    assert [n for n in out if "placebo" in out[n]] == ["conformal_e"]
    # (seed, attack, selector, family, k), and a new generator for each detector
    assert used == [state(20260101, 3, 7, 4, 2, 1, 3)] * 3

    det = ConformalE().fit_reference(np.concatenate(saved["ref"]))
    want = D.first_delay(det, 30.0, blocks, 3, 4, 166, np.random.default_rng(np.random.SeedSequence(
        [20260101, 3, 7, 4, 2, 1, 3])))
    got = out["conformal_e"]
    np.testing.assert_equal({k: got[k] for k in want}, want)
    np.testing.assert_equal(got["placebo"], D.placebo_delays(det, 30.0, saved["audit"], 3, 4, 166, got["delay_s"],
                                                             (7, 4, 2, 1, 3)))
    assert got["placebo"]["onsets"]


@pytest.mark.parametrize("held_out", ["other", "none"])
def test_a_ranking_scores_only_its_held_out_family(cfg, world, held_out):
    _, run_pass, benign, fitted, _ = world
    run_pass = copy.deepcopy(run_pass)
    run_pass["tags"]["held_out_family"] = families(cfg)[0] if held_out == "other" else "none"
    with pytest.raises(SystemExit, match="holds out"):
        D.attack_delays(run_pass, fitted, benign, attack(cfg), ORIGIN, IDS, cfg)


def test_full_feature_pass_scores_every_family(cfg, world):
    _, run_pass, benign, fitted, _ = world
    run_pass = copy.deepcopy(run_pass)
    run_pass["tags"] |= {"selector": "none", "held_out_family": "none", "k": 39}
    assert D.attack_delays(run_pass, fitted, benign, attack(cfg), ORIGIN, IDS, cfg)["threshold"]["delay_s"] >= 0


@pytest.mark.parametrize("wrong", [{"device_id": "e"}, {"source_capture": "attacks/test/Benign_test"}])
def test_lead_in_must_be_the_devices_benign_train(cfg, world, wrong):
    _, run_pass, benign, fitted, _ = world
    with pytest.raises(SystemExit, match="lead-in"):
        D.attack_delays(run_pass, fitted, benign.assign(**wrong), attack(cfg), ORIGIN, IDS, cfg)


def test_delay_record_keeps_the_stage_1_fields_first():
    r = DelayRecord("s", "a", "recon", "mi", 12, "cusum", 0, 5.0, math.nan, math.nan, False, 1, 2.0)
    assert list(r.to_dict())[12] == "benign_hours"
    assert r.device_id == "" and math.isnan(r.censoring_value_s) and r.calibration_reached is False
