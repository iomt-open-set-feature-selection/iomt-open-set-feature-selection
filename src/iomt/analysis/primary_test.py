"""Primary analysis: A9 section 7, with A10 parts M3a and M3b."""
import numpy as np
import pandas as pd
from scipy.stats import wilcoxon

SEEDS = 5
MARGIN = np.log(1.25)  # log(0.8) is -MARGIN
MIN_ATTACKS = 5
ALPHA = 0.05
BOOTSTRAPS = 2000
BOOTSTRAP_SEED = 20260101  # A9 says "fixed seed" but gives no value
CELL = ["detector", "selector", "family", "k"]
ARM39 = ["detector", "attack_id"]
PAIR = ["detector", "selector", "family", "k", "attack_id",
        "device_id", "capture_id", "matched", "observable_s"]


def _arm(rows, keys):
    """Average the 5 seeds. A missed seed takes the censoring value.

    An alarm later than the censoring value is a miss (A8). The delay code
    leaves such a delay blank, so real tables should not have one.
    """
    missed = rows.delay_s.isna() | (rows.delay_s > rows.censoring_value_s)
    rows = rows.assign(d=rows.delay_s.where(~missed, rows.censoring_value_s),
                       missed=missed)
    g = rows.groupby(keys, as_index=False).agg(
        d=("d", "mean"), n_missed=("missed", "sum"),
        n_rows=("seed", "size"), n_seeds=("seed", "nunique"),
        cens=("censoring_value_s", "first"),
        n_cens=("censoring_value_s", "nunique"))
    if ((g.n_rows != SEEDS) | (g.n_seeds != SEEDS) | (g.n_cens != 1)).any():
        raise ValueError("each arm needs 5 distinct seeds and one censoring value")
    return g.drop(columns=["n_rows", "n_seeds", "n_cens"])


def _check_complete(low, base):
    """Stop if an attack has no arm for one of the selectors or values of k."""
    ks, selectors = sorted(low.k.unique()), sorted(low.selector.unique())
    for detector in sorted(set(low.detector) | set(base.detector)):
        rows = low[low.detector == detector]
        attacks = set(base.attack_id[base.detector == detector]) | set(rows.attack_id)
        want = {(a, s, int(k)) for a in attacks for s in selectors for k in ks}
        have = set(zip(rows.attack_id, rows.selector, rows.k))
        if want - have:
            raise ValueError(f"{detector}: {len(want - have)} arms are missing, "
                             f"for example {min(want - have)}")


def prepare(runs):
    """One row per pair (k against 39).

    Input, one row per seed: detector, selector, family, k, attack_id,
    device_id, capture_id, seed, delay_s (NaN = no alarm in time),
    censoring_value_s, observable_s, matched (A9 section 5; ignored on k = 39
    rows). k = 39 rows are given once per detector, attack and seed. Each attack
    needs every selector and every k that the table has.

    Output adds: delay_k_s, delay_39_s, n_seeds_missed_k, n_seeds_missed_39,
    censored_k, censored_39, rho, ceiling, low_ceiling.
    """
    base = _arm(runs[runs.k == 39], ARM39)
    low = _arm(runs[runs.k < 39], PAIR)
    p = low.merge(base, on=ARM39, how="left", suffixes=("_k", "_39"),
                  validate="many_to_one")
    if p.d_39.isna().any():
        raise ValueError("a pair has no k = 39 arm")
    _check_complete(low, base)
    if (p.cens_k != p.cens_39).any():
        raise ValueError("censoring value differs between the two arms")
    p = p.rename(columns={"cens_k": "censoring_value_s", "d_k": "delay_k_s",
                          "d_39": "delay_39_s", "n_missed_k": "n_seeds_missed_k",
                          "n_missed_39": "n_seeds_missed_39"}).drop(columns="cens_39")
    p["censored_k"] = p.n_seeds_missed_k > 0
    p["censored_39"] = p.n_seeds_missed_39 > 0
    p["rho"] = p.delay_k_s / p.delay_39_s
    p["ceiling"] = 10 * np.floor(p.observable_s / 10) / p.delay_39_s
    p["low_ceiling"] = p.ceiling < 1.25
    return p


def _signed_rank(x, alternative="two-sided"):
    """A9 section 7 Wilcoxon signed-rank test of median 0. Returns (p, method)."""
    size = np.abs(x[x != 0])
    zeros = len(x) - len(size)
    ties = len(size) - len(np.unique(size))
    if len(size) == 0:
        return 1.0, "all zero"
    method = "exact" if len(x) <= 50 and zeros == 0 and ties == 0 else "approx"
    res = wilcoxon(x, zero_method="pratt", correction=False,
                   alternative=alternative, method=method)
    return float(res.pvalue), method


def _hodges_lehmann(x):
    """Median of all pairwise averages, each value also paired with itself."""
    i, j = np.triu_indices(len(x))
    return float(np.median((x[i] + x[j]) / 2))

def _n_tied(x):
    """Number of non-zero values that share their size with another one."""
    _, counts = np.unique(np.abs(x[x != 0]), return_counts=True)
    return int(counts[counts > 1].sum())


def _best_p(x, alternative):
    """Smallest p these sizes can give (every non-zero pair points one way)."""
    m = int((x != 0).sum())
    if m == 0:
        return 1.0
    floor = (2 if alternative == "two-sided" else 1) / 2 ** m
    return max(_signed_rank(np.abs(x), alternative)[0], floor)


def _shifted(log_rho):
    # round after shifting, so rho = 0.8 or 1.25 lands exactly on zero
    return np.round(log_rho + MARGIN, 12), np.round(log_rho - MARGIN, 12)


def _tost(log_rho):
    """A9 section 7: two one-sided tests. The p-value is the larger one."""
    low, high = _shifted(log_rho)
    return max(_signed_rank(low, "greater")[0], _signed_rank(high, "less")[0])


def difference(pairs, min_nonzero=0):
    """One row per cell present in `pairs`: both tests, before Holm.

    A test runs with at least 5 attacks and at least `min_nonzero` non-zero
    pairs. Each test counts its own non-zero pairs (A10 section h).
    """
    out = []
    for key, cell in pairs.groupby(CELL):
        used = cell[cell.used]
        raw = used.log_rho.to_numpy(dtype=float)
        # rounding keeps log(30/20) and log(20/30) the same size, so ties are seen
        x = np.round(raw, 12)
        low, high = _shifted(raw)
        matched = cell.matched.astype(bool)
        n, zeros = len(x), int((x == 0).sum())
        zeros_low, zeros_high = int((low == 0).sum()), int((high == 0).sum())
        enough = n >= MIN_ATTACKS
        row = dict(zip(CELL, key))
        row.update(
            n=n,
            n_unmatched=int((~matched).sum()),
            n_censored_both=int((matched & cell.both_censored).sum()),
            zeros=zeros, ties=_n_tied(x),
            share_rho_1=zeros / n if n else np.nan,
            tost_zeros_low=zeros_low, tost_ties_low=_n_tied(low),
            tost_zeros_high=zeros_high, tost_ties_high=_n_tied(high),
            ratio_q25=used.rho.quantile(0.25),
            ratio_median=used.rho.median(),
            ratio_q75=used.rho.quantile(0.75),
            hl_ratio=np.nan, p_diff=np.nan, p_tost=np.nan,
            min_p_diff=np.nan, min_p_tost=np.nan, method="descriptive",
            tested_diff=enough and n - zeros >= min_nonzero,
            tested_tost=enough and n - max(zeros_low, zeros_high) >= min_nonzero)
        if n:
            row["hl_ratio"] = float(np.exp(_hodges_lehmann(x)))
        if row["tested_diff"]:
            row["p_diff"], row["method"] = _signed_rank(x)
            row["min_p_diff"] = _best_p(x, "two-sided")
        if row["tested_tost"]:
            row["p_tost"] = _tost(raw)
            row["min_p_tost"] = max(_best_p(low, "greater"),
                                    _best_p(high, "greater"))
        out.append(row)
    return pd.DataFrame(out)


def _holm(p):
    """Holm-adjusted p-values over the whole array."""
    order = np.argsort(p, kind="stable")
    stepped = np.maximum.accumulate(p[order] * np.arange(len(p), 0, -1))
    adjusted = np.empty(len(p))
    adjusted[order] = np.minimum(stepped, 1.0)
    return adjusted


def _interval(used, n_boot):
    """90% device-cluster bootstrap interval of the Hodges-Lehmann rho.

    No interval for a cell on one device.
    """
    groups = [np.log(g.rho.to_numpy(dtype=float))
              for _, g in used.groupby("device_id")]
    if len(groups) < 2 or not n_boot:
        return np.nan, np.nan
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    draws = [_hodges_lehmann(np.concatenate(
        [groups[i] for i in rng.integers(len(groups), size=len(groups))]))
        for _ in range(n_boot)]
    low, high = np.exp(np.quantile(draws, [0.05, 0.95]))
    return float(low), float(high)


def _claim(row):
    """A10 claim table."""
    if not (row.testable_diff or row.testable_tost):
        return "descriptive only: not testable at this n"
    inside = row.tost_result == "equivalent"
    if row.diff_result == "H0 rejected":
        log_hl = round(float(np.log(row.hl_ratio)), 12)
        if log_hl > round(MARGIN, 12):
            return "later"
        if log_hl < -round(MARGIN, 12):
            return "earlier"
        small = "small difference, not attributed to the features"
        return small + ("; inside the margin" if inside else "")
    return "inside the margin" if inside else "not shown"


def primary(rho, cfg, n_boot=BOOTSTRAPS, min_nonzero=0):
    """The 30 primary cells: conformal_e, recon, 5 selectors x 6 values of k.

    Input `rho`, one row per pair (as prepare() or stats.attack_rho() returns):
    detector, selector, family, k, attack_id, device_id, matched, censored_k,
    censored_39, rho. `cfg` is protocol.yaml as a dict (selection.selectors,
    selection.k_grid).

    n_boot: bootstrap draws of the interval; 0 gives no interval.
    min_nonzero: non-zero pairs that a test needs. The primary uses 0. The
    second analysis of A10 section e uses 11.

    Output, one row per cell: the columns of difference(), then hl_ci_low,
    hl_ci_high, n_censored_num_only (only the k arm), n_censored_den_only (only
    the 39 arm), testable_diff, testable_tost, p_diff_holm, p_tost_holm,
    diff_result, tost_result, claim.
    Holm runs over all 30 cells, separately for each test. A test that is not
    testable stays in the 30 with p = 1. A test that did not run also counts in
    the 30, and its p-values are blank. A cell without a test has no interval.
    """
    ks = [k for k in cfg["selection"]["k_grid"] if k < 39]
    grid = pd.MultiIndex.from_product(
        [["conformal_e"], cfg["selection"]["selectors"], ["recon"], ks],
        names=CELL)
    if len(grid) != 30:
        raise ValueError(f"expected 30 primary cells, got {len(grid)}")
    pairs = rho[(rho.detector == "conformal_e") & (rho.family == "recon")
                & rho.k.isin(ks)].copy()
    if pairs.duplicated(CELL + ["attack_id"]).any():
        raise ValueError("an attack appears twice in one cell")
    pairs["both_censored"] = pairs.censored_k & pairs.censored_39
    pairs["used"] = pairs.matched.astype(bool) & ~pairs.both_censored
    pairs["log_rho"] = np.log(pairs.rho)

    out = difference(pairs, min_nonzero).set_index(CELL).reindex(grid)
    counts = ["n", "n_unmatched", "n_censored_both", "zeros", "ties",
              "tost_zeros_low", "tost_ties_low", "tost_zeros_high",
              "tost_ties_high"]
    out[counts] = out[counts].fillna(0).astype(int)
    out["method"] = out["method"].fillna("descriptive")
    for test in ["diff", "tost"]:
        out[f"tested_{test}"] = out[f"tested_{test}"].eq(True)

    out["hl_ci_low"] = np.nan
    out["hl_ci_high"] = np.nan
    out["n_censored_num_only"] = 0
    out["n_censored_den_only"] = 0
    for key, cell in pairs[pairs.used].groupby(CELL):
        if out.loc[key, "tested_diff"] or out.loc[key, "tested_tost"]:
            out.loc[key, ["hl_ci_low", "hl_ci_high"]] = _interval(cell, n_boot)
        out.loc[key, "n_censored_num_only"] = int(cell.censored_k.sum())
        out.loc[key, "n_censored_den_only"] = int(cell.censored_39.sum())

    words = {"diff": ("H0 rejected", "H0 not rejected"),
             "tost": ("equivalent", "equivalence not shown")}
    for test, (yes, no) in words.items():
        tested = out[f"tested_{test}"]
        testable = tested & (out[f"min_p_{test}"] <= ALPHA / len(grid))
        p = out[f"p_{test}"].where(testable, 1.0).to_numpy(dtype=float)
        holm = pd.Series(_holm(p), index=out.index).where(tested)
        out[f"testable_{test}"] = testable
        out[f"p_{test}_holm"] = holm
        out[f"{test}_result"] = np.select(
            [~tested, ~testable, holm <= ALPHA],
            ["descriptive", "not testable at this n", yes], no)
    out["claim"] = [_claim(row) for row in out.itertuples()]
    return out.reset_index()


def censoring_reruns(rho, cfg, n_boot=BOOTSTRAPS):
    """A9 section 7: the tests again, without each one-arm censored group."""
    only_k = rho.censored_k & ~rho.censored_39
    only_39 = rho.censored_39 & ~rho.censored_k
    return {"without_k_only": primary(rho[~only_k], cfg, n_boot),
            "without_39_only": primary(rho[~only_39], cfg, n_boot)}
