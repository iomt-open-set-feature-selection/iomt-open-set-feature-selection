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
        "device", "capture", "matched", "observable_s"]


def _arm(rows, keys):
    """Average the 5 seeds. A missed seed takes the censoring value."""
    rows = rows.assign(d=rows.delay_s.fillna(rows.censoring_s),
                       missed=rows.delay_s.isna())
    g = rows.groupby(keys, as_index=False).agg(
        d=("d", "mean"), n_missed=("missed", "sum"),
        n_rows=("seed", "size"), n_seeds=("seed", "nunique"),
        cens=("censoring_s", "first"), n_cens=("censoring_s", "nunique"))
    if ((g.n_rows != SEEDS) | (g.n_seeds != SEEDS) | (g.n_cens != 1)).any():
        raise ValueError("each arm needs 5 distinct seeds and one censoring value")
    return g.drop(columns=["n_rows", "n_seeds", "n_cens"])


def prepare(runs):
    """One row per pair (k against 39).

    Input, one row per seed: detector, selector, family, k, attack_id, device,
    capture, seed, delay_s (NaN = no alarm in time), censoring_s, observable_s,
    matched (A9 section 5; ignored on k = 39 rows).
    k = 39 rows are given once per detector, attack and seed.

    Output adds: d_k, d_39, n_missed_k, n_missed_39, cens_k, cens_39,
    both_censored, used, rho, log_rho, ceiling, low_ceiling.
    """
    base = _arm(runs[runs.k == 39], ARM39)
    low = _arm(runs[runs.k < 39], PAIR)
    p = low.merge(base, on=ARM39, how="left", suffixes=("_k", "_39"),
                  validate="many_to_one")
    if p.d_39.isna().any():
        raise ValueError("a pair has no k = 39 arm")
    if (p.cens_k != p.cens_39).any():
        raise ValueError("censoring value differs between the two arms")
    p = p.rename(columns={"cens_k": "censoring_s"}).drop(columns="cens_39")
    p["cens_k"] = p.n_missed_k > 0
    p["cens_39"] = p.n_missed_39 > 0
    p["both_censored"] = p.cens_k & p.cens_39
    p["used"] = p.matched.astype(bool) & ~p.both_censored
    p["rho"] = p.d_k / p.d_39
    p["log_rho"] = np.log(p.rho)
    p["ceiling"] = 10 * np.floor(p.observable_s / 10) / p.d_39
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


def difference(pairs):
    """One row per cell present in `pairs`: both tests, before Holm."""
    out = []
    for key, cell in pairs.groupby(CELL):
        used = cell[cell.used]
        raw = used.log_rho.to_numpy(dtype=float)
        # rounding keeps log(30/20) and log(20/30) the same size, so ties are seen
        x = np.round(raw, 12)
        low, high = _shifted(raw)
        matched = cell.matched.astype(bool)
        row = dict(zip(CELL, key))
        row.update(
            n=len(x),
            n_unmatched=int((~matched).sum()),
            n_both_censored=int((matched & cell.both_censored).sum()),
            n_zero=int((x == 0).sum()), n_tied=_n_tied(x),
            share_rho1=float((x == 0).mean()) if len(x) else np.nan,
            n_zero_equiv=int((low == 0).sum() + (high == 0).sum()),
            n_tied_equiv=max(_n_tied(low), _n_tied(high)),
            median_rho=used.rho.median(),
            q25_rho=used.rho.quantile(0.25),
            q75_rho=used.rho.quantile(0.75),
            hl_rho=np.nan, p_diff=np.nan, p_equiv=np.nan,
            min_p_diff=np.nan, min_p_equiv=np.nan, method="descriptive")
        if len(x):
            row["hl_rho"] = float(np.exp(_hodges_lehmann(x)))
        if len(x) >= MIN_ATTACKS:
            row["p_diff"], row["method"] = _signed_rank(x)
            row["p_equiv"] = _tost(raw)
            row["min_p_diff"] = _best_p(x, "two-sided")
            row["min_p_equiv"] = max(_best_p(low, "greater"),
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


def _interval(used):
    """90% device-cluster bootstrap interval of the Hodges-Lehmann rho."""
    groups = [np.log(g.rho.to_numpy(dtype=float))
              for _, g in used.groupby("device")]
    if len(groups) < 2:
        return np.nan, np.nan
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    draws = [_hodges_lehmann(np.concatenate(
        [groups[i] for i in rng.integers(len(groups), size=len(groups))]))
        for _ in range(BOOTSTRAPS)]
    low, high = np.exp(np.quantile(draws, [0.05, 0.95]))
    return float(low), float(high)


def _claim(row):
    """A10 claim table."""
    if not (row.testable_diff or row.testable_equiv):
        return "descriptive only: not testable at this n"
    if row.reject_diff:
        log_hl = round(float(np.log(row.hl_rho)), 12)
        if log_hl > round(MARGIN, 12):
            return "later"
        if log_hl < -round(MARGIN, 12):
            return "earlier"
        small = "small difference, not attributed to the features"
        return small + ("; inside the margin" if row.reject_equiv else "")
    return "inside the margin" if row.reject_equiv else "not shown"


def primary(rho, cfg):
    """The 30 primary cells: conformal_e, recon, 5 selectors x 6 values of k.

    Input `rho`, one row per pair (as prepare() returns): detector, selector,
    family, k, attack_id, device, matched, both_censored, cens_k, cens_39, rho.
    `cfg` is protocol.yaml as a dict (selection.selectors, selection.k_grid).

    Output, one row per cell: the columns of difference(), then ci_low, ci_high,
    n_cens_k_only, n_cens_39_only, testable_diff, testable_equiv, p_diff_holm,
    p_equiv_holm, reject_diff, reject_equiv, claim.
    Holm runs over all 30 cells, separately for each test. A cell that is not
    testable stays in the 30 with p = 1.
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
    pairs["used"] = pairs.matched.astype(bool) & ~pairs.both_censored
    pairs["log_rho"] = np.log(pairs.rho)

    out = difference(pairs).set_index(CELL).reindex(grid)
    counts = ["n", "n_unmatched", "n_both_censored", "n_zero", "n_tied",
              "n_zero_equiv", "n_tied_equiv"]
    out[counts] = out[counts].fillna(0).astype(int)
    out["method"] = out["method"].fillna("descriptive")

    for column in ["ci_low", "ci_high"]:
        out[column] = np.nan
    out["n_cens_k_only"] = 0
    out["n_cens_39_only"] = 0
    for key, cell in pairs[pairs.used].groupby(CELL):
        out.loc[key, ["ci_low", "ci_high"]] = _interval(cell)
        out.loc[key, "n_cens_k_only"] = int(cell.cens_k.sum())
        out.loc[key, "n_cens_39_only"] = int(cell.cens_39.sum())

    for test in ["diff", "equiv"]:
        testable = out[f"min_p_{test}"] <= ALPHA / len(grid)
        p = out[f"p_{test}"].where(testable, 1.0).to_numpy(dtype=float)
        out[f"testable_{test}"] = testable
        out[f"p_{test}_holm"] = _holm(p)
        out[f"reject_{test}"] = testable & (out[f"p_{test}_holm"] <= ALPHA)
    out["claim"] = [_claim(row) for row in out.itertuples()]
    return out.reset_index()


def censoring_reruns(rho, cfg):
    """A9 section 7: the tests again, without each one-arm censored group."""
    return {
        "without_k_only": primary(rho[~(rho.cens_k & ~rho.cens_39)], cfg),
        "without_39_only": primary(rho[~(rho.cens_39 & ~rho.cens_k)], cfg),
    }