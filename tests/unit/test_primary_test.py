"""The primary test (A9 section 7) on made-up data. The right answers come from arithmetic."""
import numpy as np
import pandas as pd
import pytest

from iomt import protocol as P
from iomt.analysis.primary_test import prepare, primary

CFG = P.load()
SELECTORS = CFG["selection"]["selectors"]
KS = [k for k in CFG["selection"]["k_grid"] if k < 39]
CELL = (SELECTORS[0], KS[0])            # the cell that each test looks at


def table(rho, devices=4, others=1.0, **columns):
    """All 30 cells: `rho` in CELL, and `others` in the other cells with the same attacks."""
    rows = [{"detector": "conformal_e", "family": "recon", "selector": s, "k": k, "attack_id": f"a{i:02d}",
             "device_id": f"d{i % devices}", "matched": True, "censored_k": False, "censored_39": False,
             "rho": r if (s, k) == CELL else others}
            for s in SELECTORS for k in KS for i, r in enumerate(rho)]
    return pd.DataFrame(rows).assign(**columns)


def result(rho, **options):
    return primary(rho, CFG, **{"n_boot": 200} | options).set_index(["selector", "k"]).loc[CELL]


def runs(delay_k=40.0, limit=100.0):
    """Delays per seed of 6 attacks: 20 s with 39 features and `delay_k` with fewer."""
    arms = [(s, k) for s in SELECTORS for k in KS] + [("none", 39)]
    return pd.DataFrame([{"detector": "conformal_e", "selector": s, "family": "recon", "k": k, "attack_id": f"a{i}",
                          "device_id": f"d{i}", "capture_id": "c", "seed": seed, "matched": True,
                          "delay_s": 20.0 if k == 39 else delay_k, "censoring_value_s": limit, "observable_s": limit}
                         for s, k in arms for i in range(6) for seed in range(5)])


def test_twelve_longer_delays():
    """12 different ratios above 1: the exact p is 2 / 2^12, and Holm multiplies it by 30."""
    row = result(table(np.linspace(1.5, 3, 12)))
    assert (row.n, row.zeros, row.ties, row.method) == (12, 0, 0, "exact")
    assert row.p_diff == row.min_p_diff == 2 / 2 ** 12
    assert row.p_diff_holm == pytest.approx(30 * 2 / 2 ** 12)
    assert (row.diff_result, row.tost_result, row.claim) == ("H0 rejected", "equivalence not shown", "later")
    assert 1.5 < row.hl_ci_low < row.hl_ratio < row.hl_ci_high < 3


def test_a_test_that_is_not_testable_enters_holm_with_1():
    """10 pairs give 2 / 2^10 at best, which is above 0.05 / 30."""
    row = result(table(np.linspace(1.5, 3, 10)))
    assert row.p_diff == 2 / 2 ** 10 and not row.testable_diff
    assert row.p_diff_holm == 1 and row.diff_result == "not testable at this n"


def test_no_change_is_equivalent():
    row = result(table([1.0] * 20))
    assert (row.share_rho_1, row.p_diff, row.claim) == (1, 1, "inside the margin")


def test_four_attacks_have_no_test_and_no_interval():
    row = result(table([2, 2.1, 2.2, 2.3]))
    assert row.n == 4 and row.hl_ratio > 2
    assert row[["p_diff", "p_tost", "p_diff_holm", "p_tost_holm", "hl_ci_low", "hl_ci_high"]].isna().all()
    assert row.diff_result == row.tost_result == "descriptive"


def test_one_device_has_a_test_and_no_interval():
    row = result(table(np.linspace(1.5, 3, 12), devices=1))
    assert row.diff_result == "H0 rejected" and np.isnan(row.hl_ci_low) and np.isnan(row.hl_ci_high)


@pytest.mark.parametrize("n_moved, tested", [(10, False), (11, True)])
def test_minimum_of_non_zero_pairs(n_moved, tested):
    """The second analysis needs 11 non-zero pairs. Five more pairs have rho = 1: they are zeros of the difference
    test only."""
    rho = table([*np.linspace(1.5, 3, n_moved), *[1.0] * 5])
    row = result(rho, min_nonzero=11)
    assert row.tested_diff == tested and np.isnan(row.p_diff) != tested and row.tested_tost
    assert result(rho).tested_diff              # the primary has no such limit


def test_censored_pairs():
    rho = table(np.linspace(1.5, 3, 12))
    rho["censored_k"], rho["censored_39"] = rho.attack_id.isin(["a00", "a01", "a02"]), rho.attack_id == "a00"
    row = result(rho)
    assert (row.n, row.n_censored_both, row.n_censored_num_only, row.n_censored_den_only) == (11, 1, 2, 0)


def test_prepare_then_primary():
    pairs = prepare(runs())
    assert len(pairs) == 180 and (pairs.rho == 2).all() and (pairs.ceiling == 5).all() and not pairs.censored_k.any()
    assert (primary(pairs, CFG, n_boot=0).n == 6).all()


def test_a_delay_after_the_censoring_value_is_a_miss():
    pairs = prepare(runs(delay_k=130.0))
    assert (pairs.delay_k_s == 100).all() and (pairs.n_seeds_missed_k == 5).all() and pairs.censored_k.all()
    assert not prepare(runs(delay_k=100.0)).censored_k.any()        # an alarm at the limit still counts


@pytest.mark.parametrize("drop", ["one k", "all k < 39", "k = 39"])
def test_a_missing_arm_stops(drop):
    t = runs()
    gone = {"one k": (t.k == KS[2]) & (t.selector == SELECTORS[1]), "all k < 39": t.k < 39, "k = 39": t.k == 39}[drop]
    with pytest.raises(ValueError, match="missing|no k = 39 arm"):
        prepare(t[~(gone & (t.attack_id == "a3"))])
