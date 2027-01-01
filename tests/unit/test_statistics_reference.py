"""Known answers by hand, scipy agreement and synthetic cases for statistics_reference, and its comparison with
iomt.analysis.stats on random synthetic worlds."""
import math
import sys
import warnings

import numpy as np
import pandas as pd
import scipy
from scipy.stats import wilcoxon as scipy_wilcoxon

import statistics_reference as ref
from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.validity import run_length_k as K
from test_stats import set_alarms, world


def close(a, b, tol=1e-10):
    return math.isclose(a, b, rel_tol=tol, abs_tol=1e-300)


def normal_two_sided(z):
    return math.erfc(abs(z) / math.sqrt(2))


def test_hand_answers():
    # all positive, n=5: only one of 2^5 sign patterns reaches W+ = 15
    assert ref.wilcoxon([1, 2, 3, 4, 5]) == (2 / 32, "exact")
    assert ref.wilcoxon([1, 2, 3, 4, 5], "greater") == (1 / 32, "exact")
    assert ref.wilcoxon([1, 2, 3, 4, 5], "less") == (1.0, "exact")
    # Pratt zero: ranks 1..5, rank 1 (the zero) left out; W+=14, mean 7, var (330-6)/24
    p, method = ref.wilcoxon([0, 1, 2, 3, 4])
    assert method == "approx" and close(p, normal_two_sided(7 / math.sqrt(13.5)))
    # tie: ranks 1.5, 1.5, 3; W+=6, mean 3, var (84 - 3)/24
    p, method = ref.wilcoxon([1, 1, 2])
    assert method == "approx" and close(p, normal_two_sided(3 / math.sqrt(3.375)))
    assert math.isnan(ref.wilcoxon([0, 0, 0, 0, 0])[0])
    assert np.allclose(ref.holm([0.01, 0.04, 0.03]), [0.03, 0.06, 0.06])
    assert np.allclose(ref.holm([0.5, np.nan, 0.001]), [1.0, 1.0, 0.003])
    # Walsh averages of 0,1,3: 0, .5, 1, 1.5, 2, 3
    assert ref.hodges_lehmann([0, 1, 3]) == 1.25


def test_text_thresholds():
    """Line 102: exact needs 11 pairs at 0.05/30, approx about 13."""
    limit = 0.05 / 30
    assert ref.min_p(np.arange(1.0, 11)) == 2 / 2 ** 10 > limit
    assert ref.min_p(np.arange(1.0, 12)) == 2 / 2 ** 11 <= limit
    for n, testable in ((12, False), (13, True)):      # one tie forces the approximate test
        assert (ref.min_p(np.r_[1.0, np.arange(1.0, n)]) <= limit) is testable


def test_seed_average():
    rows = pd.DataFrame(dict(device_id="d", attack_id="a", censoring_value_s=100.0,
                             delay_s=[10, 20, 30, 40, np.nan]))
    row = ref.arm_table(rows).iloc[0]
    assert row.delay == 40 and row.censored


def test_against_scipy():
    rng = np.random.default_rng(0)
    seen = {"exact": 0, "approx": 0}
    for trial in range(600):
        n = int(rng.integers(5, 80))
        if trial % 2:
            d = rng.normal(rng.normal(0, 0.5), 1, n)
        else:  # integer grid: zeros and ties
            d = rng.integers(-4, 7, n).astype(float)
        if not np.any(d):
            continue
        nz = np.abs(d[d != 0])
        method = "exact" if n <= 50 and len(nz) == n and len(np.unique(nz)) == n else "approx"
        for alternative in ("two-sided", "greater", "less"):
            p, used = ref.wilcoxon(d, alternative)
            theirs = scipy_wilcoxon(d, zero_method="pratt", correction=False,
                                    method=method, alternative=alternative).pvalue
            assert used == method and close(p, theirs, 1e-9), (trial, alternative, p, theirs)
        seen[method] += 1
    assert min(seen.values()) > 100, seen
    print("scipy agreement:", seen)


def make(cells):
    """cells: {(selector, k): [(d_k, d_39) per attack]}; None is a miss. 5 equal seeds."""
    delays, pairs = [], []

    def add(selector, held, k, attack, value, family="recon", detector="conformal_e"):
        for seed in range(5):
            delays.append(dict(device_id="dev", detector=detector, selector=selector,
                               held_out_family=held, k=k, seed=seed, attack_id=attack,
                               family=family, delay_s=np.nan if value is None else value,
                               censoring_value_s=1800.0))

    for (selector, k), values in cells.items():
        for i, (d_k, d_39) in enumerate(values):
            add(selector, "recon", k, f"a{i}", d_k)
        pairs.append(dict(device_id="dev", detector="conformal_e", selector=selector,
                          held_out_family="recon", k=k, matched=True))
    # one shared k=39 arm, so every cell must use the same d_39 per attack
    longest = max(cells.values(), key=len)
    for i, (_, d_39) in enumerate(longest):
        add("none", "none", 39, f"a{i}", d_39)
    return pd.DataFrame(delays), pd.DataFrame(pairs)


def cell(out, selector, k):
    return out[(out.selector == selector) & (out.k == k)].iloc[0]


def test_primary():
    base = [10.0 * (i + 1) for i in range(15)]
    delays, pairs = make({
        ("mi", 30): [(v, v) for v in base],                     # rho = 1
        ("mi", 24): [(2 * v, v) for v in base],                 # rho = 2
        ("mi", 18): [(None, base[0])] + [(v + 10, v) for v in base[1:]],
    })
    # n < 5: a second device with 4 attacks, matched at (mi, 12) only
    small_delays, small_pairs = make({("mi", 12): [(v, v) for v in base[:4]]})
    pairs = pd.concat([pairs, small_pairs.assign(device_id="small")], ignore_index=True)
    # noise that must be ignored: wrong family, wrong detector, unmatched device
    noise = delays.iloc[:5].assign(family="arp_spoofing", attack_id="x", delay_s=999.0)
    other = delays.assign(detector="cusum", delay_s=999.0)
    unmatched = delays.assign(device_id="dev2", delay_s=999.0)
    delays = pd.concat([delays, noise, other, unmatched, small_delays.assign(device_id="small")],
                       ignore_index=True)
    out = ref.primary(delays, pairs)
    assert list(out.columns) == ref.COLUMNS and len(out) == 30

    same = cell(out, "mi", 30)
    assert (same.n, same.n_zeros, same.hodges_lehmann) == (15, 15, 1.0)
    assert math.isnan(same.p_diff) and not same.testable and not same.reject_diff
    assert same.p_tost < 0.001 and same.equivalent

    double = cell(out, "mi", 24)
    assert double.method == "approx" and double.testable
    assert double.n_ties == 15 and close(double.hodges_lehmann, 2.0)
    assert double.reject_diff and not double.equivalent and double.p_tost > 0.99
    assert close(double.p_diff_holm, 29 * double.p_diff)    # second smallest p (after mi,18), m = 30

    miss = cell(out, "mi", 18)     # one-arm miss stays in at the censoring value
    assert (miss.method, miss.p_diff) == ("exact", 2 / 2 ** 15) and miss.testable
    assert close(miss.p_diff_holm, 30 * miss.p_diff) and miss.p_diff < double.p_diff
    assert (miss.n_attacks, miss.n, miss.n_both_censored) == (15, 15, 0)

    small = cell(out, "mi", 12)
    assert small.n == 4 and math.isnan(small.p_diff) and math.isnan(small.p_tost_holm)
    assert not small.testable and not small.equivalent
    assert cell(out, "random", 6).n_attacks == 0

    # both arms censored: dropped and counted; one missed seed is enough to flag an arm
    delays, pairs = make({("mi", 30): [(None, None)] + [(v, v + 10) for v in base[1:]]})
    delays.loc[(delays.k == 30) & (delays.attack_id == "a1") & (delays.seed == 0), "delay_s"] = np.nan
    delays.loc[(delays.k == 39) & (delays.attack_id == "a1") & (delays.seed == 3), "delay_s"] = np.nan
    row = cell(ref.primary(delays, pairs), "mi", 30)
    assert (row.n_attacks, row.n_both_censored, row.n) == (15, 2, 13)

    # empty string is a miss too
    text = delays.assign(delay_s=delays.delay_s.astype(object).where(delays.delay_s.notna(), ""))
    assert cell(ref.primary(text, pairs), "mi", 30).n == 13


def test_primary_against_scipy():
    rng = np.random.default_rng(1)
    delays, pairs = make({
        (s, k): [(float(10 * rng.integers(1, 9)), float(10 * (1 + i % 6))) for i in range(20)]
        for s in ref.SELECTORS for k in ref.KS})
    # make() keeps one d_39 per attack, the same for every cell
    out = ref.primary(delays, pairs)
    for _, row in out.iterrows():
        k_arm = delays[(delays.selector == row.selector) & (delays.k == row.k) & (delays.seed == 0)]
        k39 = delays[(delays.k == 39) & (delays.seed == 0)]
        d = np.log(k_arm.sort_values("attack_id").delay_s.to_numpy()
                   / k39.sort_values("attack_id").delay_s.to_numpy())

        def p(x, alternative="two-sided"):
            exact = len(x) <= 50 and np.all(x != 0) and len(np.unique(np.abs(x))) == len(x)
            return scipy_wilcoxon(x, zero_method="pratt", correction=False,
                                  method="exact" if exact else "approx",
                                  alternative=alternative).pvalue

        assert close(row.p_diff, p(d), 1e-9)
        assert close(row.p_tost, max(p(d + np.log(1.25), "greater"),
                                     p(d - np.log(1.25), "less")), 1e-9)



def random_world(cfg, base, seed):
    """base with random block offsets, censoring values, detection times and unmatched pairs."""
    rng = np.random.default_rng(seed)
    delays, pairs, attacks = (x.copy() for x in base)
    for column, values in (("delay_origin_t", rng.integers(0, 400, len(attacks)) + 0.0),
                           ("censoring_value_s", rng.choice([90.0, 150.0, 600.0, 1800.0], len(attacks)))):
        delays[column] = delays.attack_id.map(dict(zip(attacks.attack_id, values)))
    kind = seed % 4                                        # 0 mostly equal, 1 effect, 2 heavy censoring, 3 noise
    key = delays.attack_id + delays.detector + delays.seed.astype(str)        # one time for every arm of a key
    x = key.map(dict(zip(key.unique(), rng.exponential((30, 60, 1500, 200)[kind], key.nunique())))).to_numpy()
    low = (delays.k < 39).to_numpy()
    if kind == 0:
        x = np.where(low & (rng.random(len(x)) < 0.1), x + 10, x)
    if kind == 1:
        x = np.where(low, x * rng.choice([1.1, 1.5, 3.0]), x)
    if kind == 3:
        x = np.where(low, x * np.exp(rng.normal(0, 0.5, len(x))), x)
    offset = delays.delay_origin_t.to_numpy() % 10
    delay = 10 * np.ceil((x + offset + 1e-9) / 10) - offset                   # the end of the 10 s block
    missed = delay > delays.censoring_value_s.to_numpy()
    delays["delay_s"] = np.where(missed, np.nan, delay)
    delays["detected_within_horizon"] = ~missed
    pairs = set_alarms(pairs, rng.random(len(pairs)) < rng.choice([0, 0.2, 0.5, 0.7]), 300, K.band_from(cfg))
    return delays, pairs, attacks


def test_stats_primary_agrees_with_the_reference(monkeypatch):
    """n, zeros, Hodges-Lehmann, the p of both tests and Holm. Testability follows A10 and is not compared."""
    plain = ref.wilcoxon
    monkeypatch.setattr(ref, "wilcoxon", lambda d, *a: plain(S._r(np.asarray(d, float)), *a))   # as stats rounds
    cfg = P.load()
    base = world(cfg)
    seen = []
    for seed in range(20):
        delays, pairs, attacks = random_world(cfg, base, seed)
        ours = S.primary(S.attack_rho(delays, pairs, attacks, cfg), cfg, n_boot=0, extras=False)
        theirs = ref.primary(delays, pairs.assign(matched=pairs.status == "matched"))
        m = ours.merge(theirs, on=["selector", "k"], suffixes=("", "_ref"), validate="one_to_one")
        assert len(m) == 30
        all_zero = (m.n >= S.MIN_N) & (m.zeros == m.n)                    # the reference gives NaN there, stats 1
        m.loc[all_zero, ["p_diff_ref", "p_diff_holm_ref"]] = 1.0
        # the reference has no A10 testability: take the flags of stats, then its own Holm
        for name in ("diff", "tost"):
            p = m[f"p_{name}_ref"]
            p = p.where(m[f"testable_{name}"].astype(bool) | p.isna(), 1.0)
            m[f"p_{name}_holm_ref"] = np.where(p.isna(), np.nan, ref.holm(p))
        has = m.hodges_lehmann.notna()
        assert (m.n[~has] < S.MIN_N).all()                                # stats gives an estimate below MIN_N too
        for a, b, rows in (("n", "n_ref", m.index), ("zeros", "n_zeros", m.index),
                           ("hl_ratio", "hodges_lehmann", m.index[has]), ("p_diff", "p_diff_ref", m.index),
                           ("p_tost", "p_tost_ref", m.index), ("p_diff_holm", "p_diff_holm_ref", m.index),
                           ("p_tost_holm", "p_tost_holm_ref", m.index)):
            np.testing.assert_allclose(m.loc[rows, a].to_numpy(float), m.loc[rows, b].to_numpy(float), rtol=1e-9,
                                       err_msg=f"world {seed}: {a}")
        seen.append(m)
    every = pd.concat(seen)                                               # the worlds reach the cases that matter
    assert (every.zeros > 0).any() and (every.n_censored_both > 0).any() and (every.n < S.MIN_N).any()
    assert (every.p_diff_holm <= 0.05).any() and (every.p_tost_holm <= 0.05).any()

