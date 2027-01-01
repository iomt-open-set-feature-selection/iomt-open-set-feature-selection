"""Known answers for iomt.analysis.stats, on synthetic tables only."""
import hashlib
import json
import subprocess
from itertools import product

import numpy as np
import pandas as pd
import pytest
from scipy.stats import wilcoxon

from iomt import protocol as P
from iomt.analysis import primary_test
from iomt.analysis import stats as S
from iomt.validity import run_length_k as K

DEVICES = ["broker", "Blink_Camera", "Ecobee_Camera", "M1T_Camera", "Owltron_Camera", "SenseU", "Pager", "Singcall"]
NOT_CONFIRMED = {"broker", "Singcall"}
RECON_SIZES = [8, 8, 6, 3, 3, 2, 1]
PLAN, A10 = "p" * 64, "a" * 64
REQUIREMENTS = K.REPO_ROOT / "requirements.txt"


def direct(d, method, alternative="two-sided"):
    return wilcoxon(d, zero_method="pratt", correction=False, method=method, alternative=alternative).pvalue


def table(ratios, num=(), den=(), devices=None):
    """One cell's admitted attacks; num and den are the positions censored in that arm."""
    n = len(ratios)
    return pd.DataFrame({"attack_id": [f"a{i:02d}" for i in range(n)],
                         "device_id": devices or [DEVICES[i % 8] for i in range(n)], "ratio": np.asarray(ratios, float),
                         "cens_num": [i in num for i in range(n)], "cens_den": [i in den for i in range(n)],
                         "not_confirmed": False})


def world(cfg, effect="planted"):
    """(delays, pairs, attacks). planted: every k < 39 delay is doubled; null: log rho is symmetric about 0."""
    rng = np.random.default_rng(5)
    detectors, selectors, ks = S._grid(cfg)
    attacks = []
    for c, size in enumerate(RECON_SIZES):
        attacks += [("recon", f"attacks/train/recon_{c}", d) for d in DEVICES[:size]]
    attacks += [("arp_spoofing", "attacks/train/arp", d) for d in DEVICES[1:6]]
    attacks += [("malformed_mqtt", f"attacks/{s}/mqtt", "broker") for s in ("train", "test")]
    attacks = pd.DataFrame([{"attack_id": f"{f}__{c.replace('/', '_')}__{d}", "family": f, "capture_id": c,
                             "device_id": d, "first_attacker_packet_after_capture_start_s": 100.5,
                             "attacker_active_s": 900.0, "counts": True} for f, c, d in attacks])
    base = {a: int(rng.integers(3, 30)) * 10.0 for a in attacks.attack_id}
    half = {a: (-1) ** i * (i // 2 + 1) * 0.005 for i, a in enumerate(attacks.attack_id)}
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": PLAN, "a10_sha256": A10, "git_sha": "g" * 40}
    delays = []
    for a in attacks.itertuples():
        for det, (s, k), seed in product(detectors, [("none", 39)] + list(product(selectors, ks)),
                                         cfg["selection"]["seeds"]):
            delay = base[a.attack_id]
            if k < 39:
                delay *= 2.0 if effect == "planted" else float(np.exp(half[a.attack_id]))
            delays.append({"attack_id": a.attack_id, "family": a.family, "device_id": a.device_id, "detector": det,
                           "selector": s, "held_out_family": a.family if k < 39 else "none", "k": k, "seed": seed,
                           "delay_s": delay, "detected_within_horizon": True, "censoring_value_s": 1800.0,
                           "delay_origin_t": 100.0, "attacker_active_s": 900.0, "observable_s": 2000.0} | tags)
    pairs = []
    for dev, det, s, fam, k in product(DEVICES, detectors, selectors, K.families(cfg), ks):
        pairs.append({"device_id": dev, "detector": det, "selector": s, "held_out_family": fam, "k": k,
                      "alarms": 100, "alarms_39": 100, "ratio": 1000 / 100 / 180, "ratio_39": 1000 / 100 / 180,
                      "false_alarms_per_hour": float(rng.uniform(1, 3)), "false_alarms_per_hour_39": 2.0,
                      "not_confirmed": dev in NOT_CONFIRMED, "status": "matched"} | tags)
    return pd.DataFrame(delays), pd.DataFrame(pairs), attacks


@pytest.fixture(scope="module")
def planted(cfg):
    delays, pairs, attacks = world(cfg)
    return delays, pairs, attacks, S.attack_rho(delays, pairs, attacks, cfg)


def set_alarms(pairs, where, alarms, band):
    """Give the selected pairs another alarm count, with the ratio and status that go with it."""
    pairs = pairs.copy()
    pairs.loc[where, "alarms"] = alarms
    pairs.loc[where, "ratio"] = 1000 / alarms / 180
    pairs.loc[where, "status"] = "matched" if K.in_band(100, alarms, band) else "unmatched_band"
    return pairs


# --- the test itself ---------------------------------------------------------------------------

def test_signed_rank_paths_against_scipy():
    d = np.log(np.linspace(1.01, 2.0, 12))
    assert S.signed_rank(d) == direct(d, "exact") == 2 / 2 ** 12
    mixed = d * np.r_[-1, -1, np.ones(10)]
    assert S.signed_rank(mixed) == direct(mixed, "exact")
    assert S.signed_rank(mixed, "greater") == direct(mixed, "exact", "greater")
    ties = np.round(np.r_[mixed, mixed[:3], 0.0], 12)
    assert S.signed_rank(ties) == direct(ties, "approx") != direct(ties, "exact")
    long = np.arange(1, 52) * np.where(np.arange(51) % 3 == 0, -0.001, 0.001)
    assert S.signed_rank(long) == direct(long, "approx")


def test_hand_computed():
    assert S.signed_rank([1, 2, 3, 4, 5]) == 0.0625                      # 2 of the 32 sign patterns
    assert S.hodges_lehmann(np.array([1.0, 2.0, 4.0])) == 2.25           # Walsh 1, 1.5, 2, 2.5, 3, 4
    # ascending .005 .01 .03 .04, times 4 3 2 1, then the running maximum
    assert S.holm([0.01, 0.04, 0.03, 0.005], 4) == pytest.approx([0.03, 0.06, 0.06, 0.02])
    assert S.holm([0.001, np.nan, 0.5], 30) == pytest.approx([0.03, np.nan, 1.0], nan_ok=True)


def test_hl_interval_equals_plain_resampling():
    d = np.random.default_rng(1).normal(size=11)
    devices = np.array(list("aaabbccddde"))
    names = np.unique(devices)
    draws = np.random.default_rng(S.SEED).integers(len(names), size=(200, len(names)))
    medians = [S.hodges_lehmann(np.concatenate([d[devices == names[i]] for i in row])) for row in draws]
    assert S.hl_interval(d, devices, 200) == pytest.approx(np.percentile(medians, [5, 95]))


@pytest.mark.parametrize("devices, num, den, has_interval", [
    (["a"] * 6, (), (), False),
    (["a", "b"] * 3, (), (), True),
    (["a"] * 6 + ["b"], (6,), (), True),    # censored in one arm only, so the attack of b stays
    (["a"] * 6 + ["b"], (6,), (6,), False),  # the attack of b is censored in both arms, so it is dropped
])
def test_no_hl_interval_for_a_cell_on_one_device(devices, num, den, has_interval):
    t = table([1.1, 1.3, 1.6, 2.0, 2.5, 3.0, 4.0][:len(devices)], num, den, devices)
    row = S.cell(t, 0.05 / 30, n_boot=200)
    assert (row["n_censored_both"], row["n_devices"]) == (len(set(num) & set(den)), 2 if has_interval else 1)
    assert np.isfinite([row["hl_ratio"], row["p_diff"], row["p_tost"]]).all()
    assert [np.isfinite(row["hl_ci_low"]), np.isfinite(row["hl_ci_high"])] == [has_interval] * 2


def test_equal_ratios_tie_and_the_margin_is_a_zero():
    assert S.zeros_ties(S._r(np.log([1.5, 2 / 3, 2.0]))) == (0, 2)
    for margin in (1.25, 0.8):
        row = S.cell(table([12.5 / 10 if margin > 1 else 8 / 10] * 13), 0.05 / 30, n_boot=0)
        assert row["p_tost"] == 1.0
        assert row["tost_zeros_high" if margin > 1 else "tost_zeros_low"] == 13


def test_worst_case_rounds_like_the_test():
    row = S.cell(table([2.0, np.nextafter(2.0, 3)] + list(2.1 + 0.1 * np.arange(11))), 0.05 / 30, n_boot=0)
    assert row["ties"] == 2 and row["p_diff_worst"] == row["p_diff"]


def test_all_zero_pairs_are_equivalent_and_not_testable_for_a_difference():
    row = S.cell(table([1.0] * 11), 0.05 / 30, n_boot=0)
    assert (row["zeros"], row["share_rho_1"], row["p_diff"], row["min_p_diff"]) == (11, 1.0, 1.0, 1.0)
    assert (row["tost_zeros_low"], row["tost_zeros_high"]) == (0, 0)
    out = S.correct([row], 30, P.load()).iloc[0]
    assert out.diff_result == "not testable at this n" and out.tost_result == "equivalent"


@pytest.mark.parametrize("n, zeros, diff, equivalence", [(10, 0, False, True), (11, 0, True, True),
                                                       (13, 0, True, True), (13, 3, False, True)])
def test_testability_of_each_test(n, zeros, diff, equivalence):
    ratios = [1.0] * zeros + list(1.01 + 0.01 * np.arange(n - zeros))
    row = S.cell(table(ratios), 0.05 / 30, n_boot=0)
    assert (row["testable_diff"], row["testable_tost"]) == (diff, equivalence)
    if not zeros:
        assert row["min_p_diff"] == 2 / 2 ** n and row["min_p_tost"] == 1 / 2 ** n


def test_tost_inside_the_margin():
    out = S.correct([S.cell(table(1.01 + 0.01 * np.arange(13)), 0.05 / 30, n_boot=0)], 30, P.load()).iloc[0]
    assert out.p_tost == 1 / 2 ** 13 and out.tost_result == "equivalent" and out.diff_result == "H0 rejected"


def test_censoring():
    ratios = 2.0 + 0.1 * np.arange(14)
    row = S.cell(table(ratios, num={0, 1, 2}, den={0, 3}), 0.05 / 30, n_boot=0)
    assert (row["n_admitted"], row["n_censored_both"], row["n_censored_num_only"], row["n_censored_den_only"],
            row["n"]) == (14, 1, 2, 1, 13)
    assert row["p_diff"] == 2 / 2 ** 13
    # worst case: the one 39-censored pair (position 2 once pair 0 is gone) gets the most negative value
    d = np.log(ratios[1:])
    d[2] = -10.0
    assert row["p_diff_worst"] == direct(d, "exact") > row["p_diff"]
    assert row["p_diff_no_num_censored"] == 2 / 2 ** 11 and row["p_diff_no_den_censored"] == 2 / 2 ** 12


def test_worst_case_earlier_result_moves_the_k_censored_pairs_up():
    ratios = 0.40 + 0.02 * np.arange(16)
    row = S.cell(table(ratios, num={0, 1, 2, 3}), 0.05 / 30, n_boot=0)
    moved = np.log(ratios)
    moved[:4] = 10 + np.arange(4)                       # they understate rho: the highest ranks work against "earlier"
    assert row["p_diff_worst"] == 2 * direct(moved, "exact", "less") > row["p_diff"]


def test_worst_case_longer_result_does_not_count_a_reversal_as_significant():
    ratios = 2.0 + 0.1 * np.arange(16)
    row = S.cell(table(ratios, den=set(range(13))), 0.05 / 30, n_boot=0)
    moved = np.log(ratios)
    moved[:13] = -(10 + np.arange(13))
    assert direct(moved, "exact") < 0.01                # strongly "earlier": two-sided, it would still look significant
    assert row["p_diff_worst"] == 1.0 == min(1.0, 2 * direct(moved, "exact", "greater"))


def test_minimum_p_has_the_exact_floor():
    one = lambda ratios: S.correct([S.cell(table(ratios), 0.05 / 30, n_boot=0)], 30, P.load()).iloc[0]
    nine, ten = one([1.0] * 9), one([1.0] * 10)             # all tied: the normal approximation alone passes at 9
    assert nine.min_p_tost == 1 / 2 ** 9 and nine.tost_result == "not testable at this n"
    assert ten.testable_tost and ten.tost_result == "equivalent"
    tied_ten, tied_eleven = one([2.0] * 10), one([2.0] * 11)
    assert tied_ten.min_p_diff == 2 / 2 ** 10 and tied_ten.diff_result == "not testable at this n"
    assert tied_eleven.testable_diff
    none = S.cell(table([1.0] * 11), 0.05 / 30, n_boot=0)   # no non-zero pair: the minimum p stays 1
    assert none["min_p_diff"] == 1.0


def test_worst_case_tost_ranks_the_opposing_group_highest():
    ratios = 1.01 + 0.01 * np.arange(13)
    row = S.cell(table(ratios, num={0}, den={1}), 0.05 / 30, n_boot=0)
    # each one-sided test: the pair against the claim holds the largest rank, so p = P(T+ <= 91 - 13)
    against = np.arange(1, 14.0)
    against[-1] *= -1
    assert row["p_tost"] == 1 / 2 ** 13
    assert row["p_tost_worst"] == direct(against, "exact", "greater") > row["p_tost"]


def test_fewer_than_five_attacks_and_min_nonzero():
    row = S.cell(table([2.0, 3.0, 4.0, 5.0]), 0.05 / 30)
    assert not (row["tested_diff"] or row["tested_tost"]) and np.isnan(row["p_diff"]) and row["ratio_median"] == 3.5
    ten = S.cell(table(1.01 + 0.01 * np.arange(10)), 0.05 / 30, n_boot=0, min_nonzero=11)
    assert (ten["tested_diff"], ten["tested_tost"]) == (False, False)
    same = S.cell(table([1.0] * 11), 0.05 / 30, n_boot=0, min_nonzero=11)      # counted for each test on its own
    assert (same["tested_diff"], same["tested_tost"]) == (False, True) and np.isnan(same["p_diff"])


@pytest.mark.parametrize("test", ["diff", "tost"])
def test_a_cell_that_is_not_testable_uses_no_holm_step(cfg, test):
    step = 0.01 * np.arange(1, 13)
    if test == "diff":
        weak, edge = np.exp(step[:10]), np.exp(np.where(np.arange(12) == 4, -step, step))        # p = 20/4096
    else:
        weak = np.exp(step[:9])
        edge = 1.25 * np.exp(np.where(np.arange(11) == 4, step[:11], -step[:11]))                 # p = 10/2048
    cells = [np.exp(0.001 * np.arange(1, 32))] * 19 + [weak, edge] + [[2, 3, 4, 5]] * 9
    out = S.correct([S.cell(table(r), 0.05 / 30, n_boot=0) for r in cells], 30, cfg)
    one, at_edge = out.iloc[19], out.iloc[20]
    assert not one[f"testable_{test}"] and at_edge[f"testable_{test}"] and at_edge[f"p_{test}"] == 20 / 4096
    assert one[f"p_{test}_holm"] == 1 and one[f"{test}_result"] == "not testable at this n"
    assert at_edge[f"p_{test}_holm"] == pytest.approx(11 * 20 / 4096)          # 10 p would pass, 11 p does not
    assert at_edge[f"{test}_result"] == {"diff": "H0 not rejected", "tost": "equivalence not shown"}[test]
    assert out[f"p_{test}_holm"].iloc[21:].isna().all() and (out[f"{test}_result"].iloc[21:] == "descriptive").all()


def test_each_holm_column_uses_the_testability_of_its_own_pairs(cfg):
    rows = [S.cell(table(1.01 + 0.01 * np.arange(14), num={0, 1, 2, 3}), 0.05 / 30, n_boot=0),
            S.cell(table(1.01 + 0.01 * np.arange(10)), 0.05 / 30, n_boot=0),
            S.cell(table(1.01 + 0.01 * np.arange(9)), 0.05 / 30, n_boot=0)]
    out = S.correct(rows, 30, cfg)
    one, ten, nine = out.iloc[0], out.iloc[1], out.iloc[2]
    assert ten.p_diff_worst_holm == 1 == nine.p_tost_worst_holm                # the worst case has the flag of its cell
    assert one.p_diff_holm == pytest.approx(30 * one.p_diff)
    assert one.min_p_diff_no_num_censored == 2 / 2 ** 10 and one.p_diff_no_num_censored_holm == 1
    assert one.min_p_device == 2 / 2 ** 8 and one.p_device_holm == 1 > 30 * one.p_device
    assert one.min_p_tost_no_num_censored == 1 / 2 ** 10 and one.p_tost_no_num_censored_holm < 0.05
    assert (one.min_p_diff_no_den_censored, one.min_p_tost_no_den_censored) == (2 / 2 ** 14, 1 / 2 ** 14)
    lone = S.correct([S.cell(table(1.01 + 0.01 * np.arange(14), den={0}), 0.05 / 30, n_boot=0)], 30, cfg).iloc[0]
    assert lone.p_diff_worst_holm == pytest.approx(30 * lone.p_diff_worst)     # testable: its real p, not 1
    assert lone.p_tost_worst_holm == pytest.approx(30 * lone.p_tost_worst)


def test_holm_over_all_cells_has_its_own_threshold(cfg, planted):
    rho = planted[3]
    few = rho[rho.capture_id.isin([f"attacks/train/recon_{c}" for c in (0, 3, 6)])]        # 8 + 3 + 1 attacks
    out = S.rq1(few, cfg, n_boot=0).iloc[:30]
    assert out.testable_diff.all() and (out.n == 12).all()
    assert np.allclose(out.p_diff_holm, 30 * out.p_diff)
    assert (out.p_diff_holm_all == 1).all()                  # p is under 0.05/30 and above 0.05/270


# --- the 30 cells come from primary_test -------------------------------------------------------

@pytest.mark.parametrize("min_nonzero, captures", [(0, range(7)), (11, [0])])       # recon_0 alone: 8 attacks
def test_primary_takes_the_columns_of_primary_test(cfg, planted, monkeypatch, min_nonzero, captures):
    rho = planted[3][planted[3].capture_id.isin([f"attacks/train/recon_{c}" for c in captures])]
    theirs = primary_test.primary(rho, cfg, n_boot=20, min_nonzero=min_nonzero).drop(columns=["claim", "method"])
    monkeypatch.setattr(S, "hl_interval", lambda *a: pytest.fail("a second interval was computed"))
    ours = S.primary(rho, cfg, n_boot=20, min_nonzero=min_nonzero)
    pd.testing.assert_frame_equal(ours[theirs.columns], theirs, check_exact=True)
    assert not {"claim", "method"} & set(ours)        # a claim needs the splice check (A10 e)
    assert theirs.tested_diff.sum() == theirs.hl_ci_low.notna().sum() == (0 if min_nonzero else 30)


def test_no_primary_pair_gives_30_descriptive_cells(cfg, planted):
    out = S.primary(planted[3][planted[3].family != "recon"], cfg, n_boot=20)
    assert len(out) == 30 and (out.n == 0).all() and (out.diff_result == "descriptive").all()
    assert out[["p_diff", "p_tost_holm", "hl_ci_low"]].isna().all().all()


def test_primary_test_and_cell_agree(cfg, planted):
    """Two implementations check each other. The columns that primary_test does not have stay those of cell()."""
    from test_statistics_reference import random_world

    _, selectors, ks = S._grid(cfg)
    base = world(cfg)
    shared = ["n", "zeros", "hl_ratio", "p_diff", "p_tost", "min_p_diff", "min_p_tost", "testable_diff",
              "testable_tost", "p_diff_holm", "p_tost_holm", "diff_result", "tost_result"]
    for rho in [planted[3], *(S.attack_rho(*random_world(cfg, base, seed), cfg) for seed in range(8))]:
        own = S.correct([{"detector": S.PRIMARY_DETECTOR, "selector": s, "family": S.PRIMARY_FAMILY, "k": k}
                         | S.cell(S.rq1_cell(rho, S.PRIMARY_DETECTOR, s, S.PRIMARY_FAMILY, k), 0.05 / 30, n_boot=0)
                         for s, k in product(selectors, ks)], 30, cfg)
        theirs = primary_test.primary(rho, cfg, n_boot=0)
        pd.testing.assert_frame_equal(theirs[shared], own[shared], check_dtype=False, rtol=1e-9)
        rest = [c for c in own if c not in theirs]
        pd.testing.assert_frame_equal(S.primary(rho, cfg, n_boot=0)[rest], own[rest])


@pytest.mark.parametrize("change", [lambda t: t.iloc[1:], lambda t: pd.concat([t, t.iloc[:1]])])
def test_primary_stops_unless_the_cells_join_one_to_one(cfg, planted, monkeypatch, change):
    real = primary_test.primary
    monkeypatch.setattr(primary_test, "primary", lambda *a, **kw: change(real(*a, **kw)))
    with pytest.raises(ValueError, match="one row for each cell|not unique"):
        S.primary(planted[3], cfg, n_boot=0)


# --- rho and the tables ------------------------------------------------------------------------

def test_rho_seed_average_and_censoring(cfg):
    delays, pairs, attacks = world(cfg)
    a = attacks.attack_id.iloc[0]
    one = (delays.attack_id == a) & (delays.detector == "conformal_e")
    k6 = one & (delays.selector == "mi") & (delays.k == 6)
    delays.loc[k6, "delay_s"] = [10.0, 20.0, 30.0, 40.0, np.nan]
    delays.loc[k6 & (delays.seed == 4), "detected_within_horizon"] = False
    delays.loc[one & (delays.k == 39), "delay_s"] = 190.0
    rho = S.attack_rho(delays, pairs, attacks, cfg)
    row = rho[(rho.attack_id == a) & (rho.detector == "conformal_e") & (rho.selector == "mi") & (rho.k == 6)].iloc[0]
    assert row.delay_k_s == (10 + 20 + 30 + 40 + 1800) / 5 and row.delay_39_s == 190
    assert row.rho == 380 / 190 and row.ceiling == 2000 / 190
    assert row.censored_k and row.n_seeds_missed_k == 1 and not row.censored_39


def test_bad_rows_raise(cfg):
    delays, pairs, attacks = world(cfg)
    with pytest.raises(ValueError, match="missing"):
        S.attack_rho(delays.drop(index=7), pairs, attacks, cfg)
    with pytest.raises(ValueError, match="duplicate delay"):
        S.attack_rho(pd.concat([delays, delays.iloc[[7]]]), pairs, attacks, cfg)
    with pytest.raises(ValueError, match="duplicate rows in the pairs"):
        S.attack_rho(delays, pd.concat([pairs, pairs.iloc[[0]]]), attacks, cfg)
    with pytest.raises(ValueError, match="status"):
        S.attack_rho(delays, pairs.assign(status="unmatched_band"), attacks, cfg)


def test_planted_effect_is_found_and_a_null_is_not(cfg, planted):
    found = S.primary(planted[3], cfg, n_boot=0)
    assert len(found) == 30 and (found.diff_result == "H0 rejected").all() and np.allclose(found.hl_ratio, 2)
    assert (found.tost_result == "equivalence not shown").all()
    null = S.primary(S.attack_rho(*world(cfg, "null"), cfg), cfg, n_boot=0)
    assert (null.diff_result == "H0 not rejected").all() and (null.tost_result == "equivalent").all()


def test_row_order_does_not_change_the_result(cfg):
    delays, pairs, attacks = world(cfg, "null")
    mixed = [t.sample(frac=1, random_state=3).reset_index(drop=True) for t in (delays, pairs, attacks)]
    a, b = S.attack_rho(delays, pairs, attacks, cfg), S.attack_rho(*mixed, cfg)
    pd.testing.assert_frame_equal(a, b)
    pd.testing.assert_frame_equal(S.primary(a, cfg, 50), S.primary(b.sample(frac=1, random_state=4), cfg, 50))


def test_rq1_holm_families(cfg, planted):
    out = S.rq1(planted[3], cfg, n_boot=0)
    assert out.analysis.value_counts().to_dict() == {"secondary": 240, "primary": 30}
    assert out.analysis.iloc[:30].eq("primary").all()
    first, later = out.iloc[0], out[(out.analysis == "secondary") & (out.family == "recon")].iloc[0]
    assert first.p_diff_holm == pytest.approx(30 * first.p_diff)
    assert later.p_diff_holm == pytest.approx(6 * later.p_diff)
    arp = out[(out.analysis == "secondary") & (out.family == "arp_spoofing")].iloc[0]
    assert arp.p_diff_holm == 1                                  # 5 attacks: 2/2^5 is above 0.05/6
    assert first.p_diff_holm_all == pytest.approx(270 * first.p_diff)
    assert (out[out.family == "malformed_mqtt"].diff_result == "descriptive").all()
    # the device-level row cannot reach 0.05/30 on 8 devices, but is reported
    assert first.p_device == direct(np.full(8, 0.693147180560), "approx") > 0.05 / 30


def test_rq3(cfg, planted):
    delays, pairs, attacks, _ = planted
    where = (pairs.selector == "random") & (pairs.k == 6)
    pairs = set_alarms(pairs, where, 90, K.band_from(cfg))                      # r(mi)/r(random) = 0.9
    pairs = set_alarms(pairs, (pairs.selector == "mi") & (pairs.k == 6), 120, K.band_from(cfg))   # 0.75: outside
    out = S.rq3(S.attack_rho(delays, pairs, attacks, cfg), cfg, n_boot=0)
    assert len(out) == 3 * 3 * 60
    cellof = lambda s1, s2, k: out[(out.detector == "conformal_e") & (out.family == "recon") & (out.selector_1 == s1)
                                   & (out.selector_2 == s2) & (out.k == k)].iloc[0]
    assert cellof("mi", "random", 6).n_admitted == 0
    assert cellof("lgbm_importance", "random", 6).n_admitted == 31
    same = cellof("mi", "lgbm_importance", 9)
    assert same.zeros == 31 and same.p_diff == 1


def test_wider_band_and_other_sensitivities(cfg, planted):
    delays, pairs, attacks, _ = planted
    where = (pairs.detector == "conformal_e") & (pairs.selector == "mi") & (pairs.k == 6)
    pairs = set_alarms(pairs, where, 140, K.band_from(cfg))          # r_k/r_39 = 5/7: inside [2/3, 3/2] only
    rho = S.attack_rho(delays, pairs, attacks, cfg)
    out = S.sensitivities(delays, pairs, attacks, rho, cfg, n_boot=0)
    n = out.set_index(["analysis", "selector", "k"]).n
    assert n["band_two_thirds", "mi", 6] == 31 and S.primary(rho, cfg, 0).set_index(["selector", "k"]).n["mi", 6] == 0
    assert n["without_not_confirmed", "mi", 9] == 31 - rho.drop_duplicates("attack_id").query(
        "family == 'recon' and not_confirmed").shape[0]
    assert n["matched_at_every_k", "mi", 9] == 0 and n["matched_at_every_k", "random", 9] == 31


def test_activity_censoring(cfg):
    delays, pairs, attacks = world(cfg)
    delays["attacker_active_s"], attacks["attacker_active_s"] = 5.0, 5.0
    rho = S.attack_rho(delays, pairs, attacks, cfg, activity=True)
    assert (rho.censoring_value_s == 15.5).all()                     # 100.5 + 5 - 100 + 10
    assert rho.censored_k.all() and rho.censored_39.all()            # every delay is 30 s or more
    out = S.primary(rho, cfg, n_boot=0)
    assert (out.n_censored_both == 31).all() and (out.diff_result == "descriptive").all()


def test_activity_censoring_lowers_the_ceiling(cfg):
    delays, pairs, attacks = world(cfg)
    delays["delay_s"] = 10.0
    short, unseen, enough = attacks.attack_id[:3]
    delays.loc[delays.attack_id == short, "attacker_active_s"] = 9.6     # activity limit 19.6 s: ceiling 1
    delays.loc[delays.attack_id == enough, "attacker_active_s"] = 10.0   # activity limit 20 s: ceiling 2, not low
    delays.loc[delays.attack_id == unseen, "observable_s"] = 15.0        # capture limit: ceiling 1, with both rules
    rho = S.attack_rho(delays, pairs, attacks, cfg)
    assert set(rho.attack_id[rho.low_ceiling]) == {unseen}
    active = S.attack_rho(delays, pairs, attacks, cfg, activity=True)
    assert set(active.attack_id[active.low_ceiling]) == {short, unseen}
    out = S.sensitivities(delays, pairs, attacks, rho, cfg, n_boot=0).set_index("analysis")
    assert (out.loc["activity_censoring", "n_low_ceiling"] == 2).all()
    assert (out.loc["band_two_thirds", "n_low_ceiling"] == 1).all()


def test_second_analysis(cfg, planted):
    rho = planted[3]
    first = S.primary(rho, cfg, n_boot=0)
    out = S.second_analysis(rho, first, cfg, ["attacks/train/recon_0"], n_boot=0)
    assert (out.n == 23).all() and (out.diff_claim == "holds in both").all()
    assert (out.tost_claim == "no primary claim").all()
    assert (out.primary_n == 31).all() and (out.primary_diff_result == "H0 rejected").all()
    few = S.second_analysis(rho, first, cfg, [f"attacks/train/recon_{c}" for c in (0, 1, 2)], n_boot=0)
    assert (few.n == 9).all() and (few.diff_result == "descriptive").all()
    assert (few.diff_claim == "primary claim not confirmed").all()
    assert (few.tost_claim == "no primary claim").all()                   # untested, but nothing was claimed
    turned = S.second_analysis(rho, first.assign(hl_ratio=0.5), cfg, ["attacks/train/recon_0"], n_boot=0)
    assert (turned.diff_claim == "primary claim not confirmed").all()     # same test, other direction
    drop = lambda *c: S.second_analysis(rho, first, cfg, [f"attacks/train/recon_{i}" for i in c], n_boot=0)
    assert (drop(0, 1, 3, 6).n == 11).all() and drop(0, 1, 3, 6).tested_diff.all()
    assert (drop(0, 1, 3, 5).n == 10).all() and not drop(0, 1, 3, 5).tested_diff.any()


@pytest.mark.parametrize("first_hl, second, claim", [
    (2.0, 1.1, "primary claim not confirmed"), (2.0, 1.25, "primary claim not confirmed"),
    (0.5, 0.8, "primary claim not confirmed"), (2.0, 2.0, "holds in both"), (0.5, 0.5, "holds in both"),
    (1.1, 1.1, "holds in both"), (1.1, 2.0, "holds in both"),
    (1.25, 1.25, "holds in both"), (0.8, 0.8, "holds in both")])
def test_second_analysis_later_and_earlier_need_both_outside_the_margin(cfg, planted, first_hl, second, claim):
    first = S.primary(planted[3], cfg, n_boot=0).assign(hl_ratio=first_hl)
    out = S.second_analysis(planted[3].assign(rho=second), first, cfg, ["attacks/train/recon_0"], n_boot=0)
    assert (out.diff_result == "H0 rejected").all() and (out.diff_claim == claim).all()


def test_leave_one_capture_out_miss_rates_unmatched(cfg, planted):
    delays, pairs, attacks, rho = planted
    out = S.leave_one_capture_out(rho, S.primary(rho, cfg, n_boot=0), cfg)
    assert len(out) == 30 and (out.n_runs == 7).all() and (out.n_diff_changes == 0).all()
    assert np.allclose(out.hl_ratio_min, 2) and np.allclose(out.hl_ratio_max, 2)
    rates = S.miss_rates(rho).set_index(["detector", "selector", "family", "k"])
    row = rates.loc["cusum", "none", "recon", 39]
    assert (row.n_missed, row.n_attacks, row.ci_low) == (0, 31, 0)
    assert row.ci_high == pytest.approx(1 - 0.025 ** (1 / 31))
    assert S.unmatched(pairs).empty
    assert S.unmatched(pairs.assign(status="unmatched_band")).n_pairs.sum() == len(pairs)


def test_low_ceiling_is_a_ceiling_under_1_25(cfg):
    delays, pairs, attacks = world(cfg)
    delays["delay_s"] = 1000.0
    delays["observable_s"] = 1250.0                                    # ceiling exactly 1.25: not low
    a = attacks.attack_id[0]
    delays.loc[delays.attack_id == a, "observable_s"] = 1240.0
    rho = S.attack_rho(delays, pairs, attacks, cfg)
    assert set(rho.attack_id[rho.low_ceiling]) == {a}


@pytest.mark.parametrize("column", ["censoring_value_s", "delay_origin_t", "attacker_active_s", "observable_s"])
def test_an_attack_has_one_value_per_fixed_column(cfg, column):
    delays, pairs, attacks = world(cfg)
    delays.loc[0, column] += 10
    with pytest.raises(ValueError, match="one value per attack"):
        S.attack_rho(delays, pairs, attacks, cfg)


@pytest.mark.parametrize("k, held_out", [(6, "arp_spoofing"), (39, "recon")])
def test_another_family_s_ranking_is_refused(cfg, k, held_out):
    delays, pairs, attacks = world(cfg)
    delays.loc[(delays.family == "recon") & (delays.k == k), "held_out_family"] = held_out
    with pytest.raises(ValueError, match="another family's ranking"):
        S.attack_rho(delays, pairs, attacks, cfg)


def test_the_device_level_row_takes_the_median_of_each_device():
    # median ratio 1.10 ... 1.17 on every device; the mean of the logs changes sign from device to device
    ratios = [r for i in range(8) for r in (1.1 + 0.01 * i, 1.1 + 0.01 * i, 0.2 if i % 2 else 5.0)]
    devices = [f"d{i}" for i in range(8) for _ in range(3)]
    assert S.cell(table(ratios, devices=devices), 0.05 / 30, n_boot=0)["p_device"] == 2 / 2 ** 8


def censor(rho, arm, attack, **where):
    """rho with one arm censored for one attack in the rows that match where."""
    hit = rho.attack_id == attack
    for column, value in where.items():
        hit &= rho[column] == value
    out = rho.copy()
    out.loc[hit, arm] = True
    return out


def test_censored_arms_reach_their_own_columns(cfg, planted):
    rho = planted[3]
    a = rho.attack_id[rho.family == "recon"].iloc[0]
    for arm, num, den in (("censored_k", 1, 0), ("censored_39", 0, 1)):
        row = S.primary(censor(rho, arm, a), cfg, n_boot=0).iloc[0]
        assert (row.n_censored_num_only, row.n_censored_den_only) == (num, den)
    out = S.rq3(censor(rho, "censored_k", a, selector="lgbm_importance"), cfg, n_boot=0)
    pick = lambda s1, s2: out[(out.detector == "conformal_e") & (out.family == "recon") & (out.selector_1 == s1)
                              & (out.selector_2 == s2) & (out.k == 6)].iloc[0]
    second, first = pick("mi", "lgbm_importance"), pick("lgbm_importance", "binary_mi")
    assert (second.n_censored_num_only, second.n_censored_den_only) == (0, 1)
    assert (first.n_censored_num_only, first.n_censored_den_only) == (1, 0)


def test_miss_rates_take_each_rate_from_its_own_arm(cfg, planted):
    rho = planted[3]
    a = rho.attack_id[rho.family == "recon"].iloc[0]
    for arm, k_rows, full_rows in (("censored_k", 1, 0), ("censored_39", 0, 1)):
        rates = S.miss_rates(censor(rho, arm, a)).set_index(["detector", "selector", "family", "k"]).n_missed
        assert rates["conformal_e", "mi", "recon", 6] == k_rows and rates["conformal_e", "none", "recon", 39] == full_rows


def test_activity_censoring_never_exceeds_the_capture_value(cfg):
    delays, pairs, attacks = world(cfg)
    delays["censoring_value_s"] = 20.0                        # the attacker is active far longer than 20 s
    assert (S.attack_rho(delays, pairs, attacks, cfg, activity=True).censoring_value_s == 20.0).all()


def test_rq3_holm_family_is_pairs_times_k(cfg, planted):
    rho = planted[3].copy()
    rho.loc[rho.selector == "mi", "delay_k_s"] *= 2
    out = S.rq3(rho, cfg, n_boot=0)
    row = out[(out.detector == "conformal_e") & (out.family == "recon") & (out.selector_1 == "mi")].iloc[0]
    assert row.p_diff_holm == pytest.approx(60 * row.p_diff) and row.p_diff_holm < 0.05


def test_leave_one_capture_out_names_the_captures_that_change_a_decision(cfg, planted):
    rho = planted[3]
    few = rho[rho.capture_id.isin(["attacks/train/recon_0", "attacks/train/recon_2"])]     # 8 + 6 attacks
    out = S.leave_one_capture_out(few, S.primary(few, cfg, n_boot=0), cfg)
    assert (out.n_diff_changes == 2).all()
    assert (out.diff_changed_by == "attacks/train/recon_0;attacks/train/recon_2").all()


# --- the run -----------------------------------------------------------------------------------

CAPTURES = [f"attacks/train/recon_{c}" for c in (0, 1, 2)]
RULE = "test: far_placebo_lr_one_sided\ngroups:\n" + "".join(f"  {c}: [broker]\n" for c in CAPTURES)
RULE_SHA = hashlib.sha256(RULE.encode()).hexdigest()
AUDIT = "results/aggregated/run_length_k.csv"


def splice(*rejected, status="at_chance", rule_sha=RULE_SHA):
    groups = {c: {"status": "not_at_chance" if i in rejected else status} for i, c in enumerate(CAPTURES)}
    return json.dumps({"tags": {"protocol_sha256": P.sha256(), "rule_sha256": rule_sha}, "groups": groups})


STATS = "src/iomt/analysis/stats.py"
STATS_CODE = "# the statistics code of the synthetic repository\n"
STATS_SHA = hashlib.sha256(STATS_CODE.encode()).hexdigest()


def stats_row(sha=STATS_SHA, approved="A, B"):
    return f"| 2027-01-02 | 2 | Statistics code, {sha} | y | {approved} | none |\n"


PRIMARY = "src/iomt/analysis/primary_test.py"
PRIMARY_CODE = "# the primary test of the synthetic repository\n"
PRIMARY_SHA = hashlib.sha256(PRIMARY_CODE.encode()).hexdigest()


def primary_row(sha=PRIMARY_SHA, approved="A, B"):
    return f"| 2027-01-02 | 2 | Primary test code, {sha} | y | {approved} | none |\n"


def changelog(sha, approved="A, B", stats=stats_row(), primary=primary_row()):
    return ("| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n"
            f"| 2027-01-02 | 2 | A10 splice rule, {sha} | y | {approved} | none |\n" + stats + primary)


@pytest.fixture
def repo(cfg, tmp_path, monkeypatch):
    """A committed synthetic repository; A9, A10, readiness and versions are stubbed, the commit guards are real.

    As in a real run, the per-k tables are committed first, and delay.csv names that commit."""
    delays, pairs, attacks = world(cfg)
    rq6 = pd.DataFrame([{"device_id": "broker", "a10_sha256": A10, "passes_git_sha": "g" * 40}])
    for rel, t in zip((*S.INPUTS, K.RQ6), (delays, pairs, attacks, rq6)):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        t.to_csv(tmp_path / rel, index=False)
    (tmp_path / AUDIT).write_text("device_id,alarms\nbroker,10\n", encoding="utf-8")
    for rel, text in ((S.SPLICE, splice(0)), (S.SPLICE_RULE, RULE), ("protocol/CHANGELOG.md", changelog(RULE_SHA)),
                      (STATS, STATS_CODE), (PRIMARY, PRIMARY_CODE)):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(text.encode())

    def git(*a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], cwd=tmp_path,
                       check=True, capture_output=True, env=K._git_env())

    def commit():
        git("add", "-A")
        git("commit", "-q", "--allow-empty", "-m", "x")

    git("init", "-q")
    commit()
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)
    delays.assign(git_sha=K._git("rev-parse", "HEAD")).to_csv(tmp_path / S.INPUTS[0], index=False)
    commit()
    monkeypatch.setattr(K, "AGG", tmp_path / "results" / "aggregated")
    monkeypatch.setattr(K, "CHANGELOG", tmp_path / "protocol" / "CHANGELOG.md")
    monkeypatch.setattr(K, "plan_sha", lambda rev: PLAN)
    monkeypatch.setattr(K, "check_ready", lambda rev, need_rankings=False: None)
    monkeypatch.setattr(K, "require_signed", lambda rev: A10)
    monkeypatch.setattr(S, "require_versions", lambda requirements: None)
    monkeypatch.setattr(S, "mixed_model", lambda rho, n_boot, jobs: pd.DataFrame({"term": ["stub"]}))
    return tmp_path, commit


def tables():
    return {p.name: p.read_bytes() for p in K.AGG.glob("stats_*")}


def test_run_drops_the_rejected_captures(repo, monkeypatch):
    asked = []
    monkeypatch.setattr(K, "check_ready", lambda rev, need_rankings=False: asked.append(need_rankings))
    S.run(n_boot=0)
    names = ["rho", "rq1", "rq3", "sensitivity", "second", "leave_one_capture_out", "miss_rates", "unmatched", "mixed"]
    assert sorted(tables()) == sorted(f"stats_{n}.csv" for n in names) and asked == [True]      # rankings pinned
    assert set(pd.read_csv(K.AGG / "stats_rq1.csv").a10_sha256) == {A10}
    second = pd.read_csv(K.AGG / "stats_second.csv")
    assert set(second.dropped_captures) == {"attacks/train/recon_0"} and (second.n == 23).all()


@pytest.mark.parametrize("rel, content, message", [
    (S.SPLICE, None, "not committed"),
    (S.SPLICE, splice(status="not at chance"), "status other than"),
    (S.SPLICE, splice().replace(P.sha256(), "0" * 64), "another protocol"),
    (S.SPLICE, splice(rule_sha="0" * 64), "not made under the signed rule"),
    (S.SPLICE, splice().replace(f'"{CAPTURES[2]}"', '"attacks/train/recon_9"'), "groups of the signed rule"),
    (S.SPLICE_RULE, None, "missing at HEAD"),
    (S.SPLICE_RULE, RULE + "# edited\n", "A10 splice rule row"),
    ("protocol/CHANGELOG.md", changelog(RULE_SHA, approved="A"), "not approved"),
])
def test_run_stops_on_the_splice_check(repo, rel, content, message):
    root, commit = repo
    if content is None:
        (root / rel).unlink()
    else:
        (root / rel).write_bytes(content.encode())
    commit()
    with pytest.raises(SystemExit, match=message):
        S.run(n_boot=0)
    assert not tables()


@pytest.mark.parametrize("rows, message", [
    (dict(stats=""), "needs exactly one Statistics code row"),
    (dict(stats=stats_row(approved="A")), "Statistics code row is not approved"),
    (dict(stats=stats_row(sha="0" * 64)), "Statistics code row must hold exactly one hash"),
    (dict(primary=""), "needs exactly one Primary test code row"),
    (dict(primary=primary_row(approved="A")), "Primary test code row is not approved"),
    (dict(primary=primary_row(sha="0" * 64)), "Primary test code row must hold exactly one hash"),
])
def test_run_stops_without_a_signed_code_row_before_any_delay(repo, monkeypatch, rows, message):
    root, commit = repo
    (root / "protocol/CHANGELOG.md").write_bytes(changelog(RULE_SHA, **rows).encode())
    commit()
    monkeypatch.setattr(S.pd, "read_csv", lambda *a, **kw: pytest.fail("a table was read before the stop"))
    with pytest.raises(SystemExit, match=message):
        S.run(n_boot=0)
    assert not tables()


def test_run_stops_when_a_rejected_capture_has_no_attack(repo):
    root, commit = repo
    rule = RULE.replace(CAPTURES[2], "attacks/train/recon_9")
    sha = hashlib.sha256(rule.encode()).hexdigest()
    out = splice(2, rule_sha=sha).replace(f'"{CAPTURES[2]}"', '"attacks/train/recon_9"')
    for rel, text in ((S.SPLICE_RULE, rule), ("protocol/CHANGELOG.md", changelog(sha)), (S.SPLICE, out)):
        (root / rel).write_bytes(text.encode())
    commit()
    with pytest.raises(SystemExit, match="without a counted recon"):
        S.run(n_boot=0)


@pytest.mark.parametrize("rel, column, value, message", [
    (0, "protocol_sha256", "0" * 64, "delay.csv: protocol_sha256"),
    (0, "plan_sha256", "0" * 64, "delay.csv: plan_sha256"),
    (0, "a10_sha256", "0" * 64, "delay.csv: a10_sha256"),
    (0, "git_sha", "h" * 40, "delay.csv mixes commits"),
    (0, "git_sha", None, "delay.csv mixes commits"),
    (1, "plan_sha256", "0" * 64, "run_length_k_pairs.csv: plan_sha256"),
])
def test_run_stops_on_a_wrong_tag(repo, rel, column, value, message):
    root, commit = repo
    t = pd.read_csv(root / S.INPUTS[rel])
    t.loc[0, column] = value
    t.to_csv(root / S.INPUTS[rel], index=False)
    commit()
    with pytest.raises(SystemExit, match=message):
        S.run(n_boot=0)


def test_run_stops_on_an_rq6_output_of_other_passes(repo):
    root, commit = repo
    t = pd.read_csv(root / K.RQ6)
    t.assign(passes_git_sha="h" * 40).to_csv(root / K.RQ6, index=False)
    commit()
    with pytest.raises(SystemExit, match="passes_git_sha"):
        S.run(n_boot=0)


def edit(path, change):
    change(pd.read_csv(path)).to_csv(path, index=False)


def passes_again(root):
    """New passes under the same A10: both per-k tables and the RQ6 output change, delay.csv stays."""
    edit(root / AUDIT, lambda t: t.assign(alarms=11))
    edit(root / S.INPUTS[1], lambda t: t.assign(git_sha="h" * 40))
    edit(root / K.RQ6, lambda t: t.assign(passes_git_sha="h" * 40))


@pytest.mark.parametrize("change, message", [
    (lambda root: edit(root / AUDIT, lambda t: t.assign(alarms=11)), "not made from run_length_k.csv at HEAD"),
    (lambda root: edit(root / S.INPUTS[1], lambda t: t.assign(note="x")), "not made from run_length_k_pairs.csv at"),
    (passes_again, "not made from run_length_k.csv and run_length_k_pairs.csv at HEAD: do not repeat a run, see RUNBOOK.md"),
    (lambda root: edit(root / S.INPUTS[0], lambda t: t.assign(git_sha="h" * 40)), "git_sha h{40} is not a commit in"),
    (lambda root: edit(root / S.INPUTS[0], lambda t: t.assign(git_sha="HEAD")), "git_sha HEAD is not a commit in"),
])
def test_run_stops_on_delays_of_other_per_k_tables(repo, change, message):
    root, commit = repo
    change(root)
    commit()
    with pytest.raises(SystemExit, match=f"delay.csv.*{message}"):
        S.run(n_boot=0)
    assert not tables()


def test_run_stops_when_a_per_k_table_is_in_neither_commit(repo):
    root, commit = repo
    (root / AUDIT).unlink()
    commit()
    rev = K._git("rev-parse", "HEAD")
    edit(root / S.INPUTS[0], lambda t: t.assign(git_sha=rev))
    commit()
    with pytest.raises(SystemExit, match="not made from run_length_k.csv at HEAD"):
        S.run(n_boot=0)


def test_run_stops_on_delays_of_a_branch_that_is_not_merged(repo):
    """The other branch holds equal per-k tables, so only the history check stops the run."""
    root, commit = repo
    run_branch = K._git("branch", "--show-current")
    K._git("checkout", "-q", "-b", "other")
    commit()
    other = K._git("rev-parse", "HEAD")
    K._git("checkout", "-q", run_branch)
    edit(root / S.INPUTS[0], lambda t: t.assign(git_sha=other))
    commit()
    with pytest.raises(SystemExit, match=f"git_sha {other} is not a commit in the history of HEAD"):
        S.run(n_boot=0)
    assert not tables()


def test_run_passes_after_a_merge_into_the_run_branch(repo):
    """The run branch merges main after the delays: delay.csv then names an older commit of the history."""
    root, commit = repo
    run_branch, made = K._git("branch", "--show-current"), K._git("rev-parse", "HEAD~1")
    K._git("checkout", "-q", "-b", "other", made)
    (root / "code.py").write_text("", encoding="utf-8")
    commit()
    K._git("checkout", "-q", run_branch)
    K._git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "merge", "-q", "--no-ff", "-m", "x", "other")
    assert len(K._git("rev-list", "--parents", "-1", "HEAD").split()) == 3
    S.run(n_boot=0)
    assert len(tables()) == 9


@pytest.mark.parametrize("rel", [*S.INPUTS, S.SPLICE, K.RQ6])
def test_run_needs_committed_inputs(repo, rel):
    with open(repo[0] / rel, "a", encoding="utf-8") as f:
        f.write("\n")
    with pytest.raises(SystemExit, match="not committed"):
        S.run(n_boot=0)


@pytest.mark.parametrize("name", ["stats_rho.csv", "stats_mixed.csv"])      # the first and the last table written
def test_run_stops_on_a_committed_table_before_any_table(repo, monkeypatch, name):
    root, commit = repo
    K.AGG.mkdir(parents=True, exist_ok=True)
    (K.AGG / name).write_bytes(b"old")
    commit()
    monkeypatch.setattr(S.pd, "read_csv", lambda *a, **kw: pytest.fail("a table was read before the stop"))
    with pytest.raises(SystemExit, match=f"{name} is at HEAD: a repeat needs a new dated amendment"):
        S.run(n_boot=0)
    assert tables() == {name: b"old"}


def test_run_repeats_on_tables_that_are_not_committed(repo):
    S.run(n_boot=0)
    S.run(n_boot=0)
    assert len(tables()) == 9


def test_a_failed_write_leaves_the_old_tables(repo, monkeypatch):
    S.run(n_boot=0)
    for name in tables():
        (K.AGG / name).write_text("old", encoding="utf-8")
    real, calls = pd.DataFrame.to_csv, []

    def full_disk(self, *a, **kw):
        calls.append(1)
        if len(calls) == 3:
            raise OSError("disk full")
        return real(self, *a, **kw)

    monkeypatch.setattr(pd.DataFrame, "to_csv", full_disk)
    with pytest.raises(SystemExit, match="no table was replaced"):
        S.run(n_boot=0)
    assert set(tables().values()) == {b"old"} and len(tables()) == 9       # and no .tmp file is left


def test_versions_must_be_the_pinned_ones(monkeypatch):
    have = {"statsmodels": "1", "patsy": "2", "numpy": "3", "pandas": "4", "scipy": "5"}
    pins = "# a comment\n" + "".join(f"{n}=={v}\n" for n, v in have.items())

    def version(name):
        if name not in have:
            raise S.importlib.metadata.PackageNotFoundError(name)
        return have[name]

    monkeypatch.setattr(S.importlib.metadata, "version", version)
    S.require_versions(pins)
    with pytest.raises(SystemExit, match="numpy 3 .requirements.txt: 9"):
        S.require_versions(pins.replace("numpy==3", "numpy==9"))
    with pytest.raises(SystemExit, match="scipy 5 .requirements.txt: None"):
        S.require_versions(pins.replace("scipy==5\n", ""))
    del have["statsmodels"]
    with pytest.raises(SystemExit, match="statsmodels not installed"):
        S.require_versions(pins)


def test_requirements_pin_every_checked_package():
    pinned = {line.split("==")[0] for line in (REQUIREMENTS).read_text(encoding="utf-8").split() if "==" in line}
    assert set(S.PINNED) <= pinned


def test_wrong_versions_stop_the_run_before_any_table(monkeypatch):
    def differ(requirements):
        raise SystemExit("versions differ")

    monkeypatch.setattr(S, "require_versions", differ)
    monkeypatch.setattr(K, "plan_sha", lambda rev: pytest.fail("the run went on"))
    with pytest.raises(SystemExit, match="versions differ"):
        S.run()


# --- 8 (a) -------------------------------------------------------------------------------------

PLANTED = {"C(k)[T.9]": -0.30, "C(k)[T.12]": -0.40, "C(k)[T.30]": -0.60, "C(selector)[T.random]": 0.20,
           "C(detector)[T.cusum]": 0.10, "C(k)[T.9]:C(selector)[T.random]": 0.25, "fa_per_hour": 0.05}


def mixed_world(cfg, families):
    """A rho table with the PLANTED effects (reference levels: k 6, selector benign_variance, detector conformal_e)."""
    rng = np.random.default_rng(3)
    detectors, selectors, ks = S._grid(cfg)
    devices = dict(zip(DEVICES, rng.normal(0, 0.1, len(DEVICES))))
    attacks = [(f, d) for f in families for d in (["broker"] * 2 if f == "malformed_mqtt" else DEVICES)]
    attacks += [("recon", d) for d in DEVICES[:5]]
    rows = []
    for i, (family, device) in enumerate(attacks):
        own = devices[device] + rng.normal(0, 0.1)
        for det, s, k in product(detectors, selectors, ks):
            fa = rng.uniform(1, 3)
            y = (own + {9: -0.30, 12: -0.40, 30: -0.60}.get(k, 0) + 0.20 * (s == "random") + 0.10 * (det == "cusum")
                 + 0.25 * (s == "random" and k == 9) + 0.05 * fa + rng.normal(0, 0.1))
            rows.append({"device_id": device, "attack_id": f"{family}{i}", "family": family, "detector": det,
                         "selector": s, "k": k, "rho": np.exp(y), "censored_k": False, "censored_39": False,
                         "false_alarms_per_hour": fa})
    return pd.DataFrame(rows)


def test_mixed_model_recovers_the_planted_effects(cfg):
    pytest.importorskip("statsmodels")
    rho = mixed_world(cfg, ["recon", "arp_spoofing"])
    out = S.mixed_model(rho, n_boot=40)
    every = out[out.model == "all"].set_index("term")
    assert every.n_refit_failed.iloc[0] + every.n_refit_lost_level.iloc[0] == 0
    for term, value in PLANTED.items():
        assert every.estimate[term] == pytest.approx(value, abs=0.05), term
        assert every.ci_low[term] < every.estimate[term] < every.ci_high[term]
        assert every.ci_low[term] - 0.02 < value < every.ci_high[term] + 0.02, term
    assert every.p["lr_k_by_selector"] < 1e-6
    assert 0 < every.estimate["variance_device"] < 0.05 and every.estimate["variance_residual"] < 0.015
    for column, level in (("reference_k", 6), ("reference_selector", "benign_variance"),
                          ("reference_detector", "conformal_e"), ("reference_family", "arp_spoofing")):
        assert (out[column] == level).all(), column              # both models, every row
    pooled = S.mixed_model(rho, n_boot=40, jobs=2)
    pd.testing.assert_frame_equal(out, pooled, check_exact=False, rtol=1e-4, atol=1e-6)


def test_reference_levels_come_from_the_fit(cfg):
    pytest.importorskip("statsmodels")
    rho = mixed_world(cfg, ["recon", "arp_spoofing"])
    data = rho[(rho.k != 6) & (rho.selector != "benign_variance")]
    data = data.assign(log_rho=np.log(data.rho), fa_per_hour=data.false_alarms_per_hour)
    levels = S.reference_levels(S._fit_mixed(data))
    assert levels == {"k": 9, "selector": "binary_mi", "detector": "conformal_e", "family": "arp_spoofing"}
    out = S.mixed_model(rho.assign(censored_k=rho.k == 6), n_boot=0)      # detected_only loses every k = 6 pair
    assert out.groupby("model").reference_k.agg(set).to_dict() == {"all": {6}, "detected_only": {9}}


TERMS = ["Intercept", "C(family)[T.malformed_mqtt]", "C(family)[T.recon]", "C(k)[T.9]", "fa_per_hour"]
REFERENCES = {"k": 6, "selector": "binary_mi", "detector": "conformal_e", "family": "arp_spoofing"}


def test_a_lost_level_counts_only_against_the_terms_that_contain_it():
    present = {f: {v} for f, v in REFERENCES.items()}
    without_mqtt = pd.Series(1.0, index=[t for t in TERMS if "malformed" not in t])
    assert np.isnan(S.term_draw(without_mqtt, TERMS, REFERENCES, present)).tolist() == [False, True, False, False, False]
    # without the reference level, the factor's other levels mean something else, and so does the intercept
    present["family"] = {"recon"}
    rebased = pd.Series(1.0, index=["Intercept", "C(family)[T.malformed_mqtt]", "C(k)[T.9]", "fa_per_hour"])
    assert np.isnan(S.term_draw(rebased, TERMS, REFERENCES, present)).tolist() == [True, True, True, False, False]
    # k and selector interact: without the reference selector, a k effect is the effect at another selector
    present = {f: {v} for f, v in REFERENCES.items()} | {"selector": {"mi"}}
    every = pd.Series(1.0, index=TERMS)
    assert np.isnan(S.term_draw(every, TERMS, REFERENCES, present)).tolist() == [True, False, False, True, False]


def test_each_term_has_its_own_ten_percent_rule():
    draws = np.ones((20, 3))
    draws[:7, 1] = np.nan                       # 35% of the refits lost this term
    draws[:2, 2] = np.nan                       # 10%: still allowed
    ci, discarded = S.term_intervals(draws)
    assert discarded.tolist() == [0, 7, 2]
    assert np.isnan(ci[:, 1]).all() and np.isfinite(ci[:, [0, 2]]).all()


def test_mixed_model_gives_no_interval_for_a_lost_level_only(cfg):
    pytest.importorskip("statsmodels")
    out = S.mixed_model(mixed_world(cfg, ["recon", "arp_spoofing", "malformed_mqtt"]), n_boot=40)
    every = out[out.model == "all"].set_index("term")
    assert every.n_refit_lost_level.iloc[0] > 4                    # the broker-only family is often not drawn
    mqtt = "C(family)[T.malformed_mqtt]"
    assert np.isnan(every.ci_low[mqtt]) and every.n_refit_discarded[mqtt] == every.n_refit_lost_level.iloc[0]
    for term in ("fa_per_hour", "C(k)[T.9]", "C(family)[T.recon]"):
        assert np.isfinite(every.ci_low[term]) and every.n_refit_discarded[term] == 0, term
