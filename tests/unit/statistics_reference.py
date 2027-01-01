"""Reference of the A9 primary analysis, written from A9 only.

analysis_plan_A9.md sections 5 and 7, values from protocol.yaml. The statistics use
numpy and the standard library; pandas only holds the input and output tables.
"""
import math

import numpy as np
import pandas as pd

DETECTOR = "conformal_e"
FAMILY = "recon"
SELECTORS = ["mi", "lgbm_importance", "binary_mi", "benign_variance", "random"]
KS = [30, 24, 18, 12, 9, 6]
MIN_ATTACKS = 5

COLUMNS = ["selector", "k", "n_attacks", "n_both_censored", "n", "n_zeros", "n_ties", "method",
           "p_diff", "p_tost", "p_diff_holm", "p_tost_holm", "min_p", "testable",
           "hodges_lehmann", "reject_diff", "equivalent"]


def midranks(values):
    """Ranks 1..n, equal values get the mean of the positions they cover."""
    values = np.asarray(values, dtype=float)
    return np.array([(values < v).sum() + ((values == v).sum() + 1) / 2 for v in values])


def exact_counts(n):
    """counts[s] = number of subsets of {1..n} with sum s (the exact null of W+, times 2**n)."""
    counts = [1] + [0] * (n * (n + 1) // 2)
    for rank in range(1, n + 1):
        for s in range(len(counts) - 1, rank - 1, -1):
            counts[s] += counts[s - rank]
    return counts


def wilcoxon(d, alternative="two-sided"):
    """Signed-rank test of median(d) = 0 with Pratt zeros and no continuity correction.

    Exact when n <= 50 and there are no zeros or tied |d|, otherwise normal approximation.
    Returns (p, method). p is NaN when every d is zero (scipy does the same).
    """
    d = np.asarray(d, dtype=float)
    n = len(d)
    if n == 0 or not np.isfinite(d).all():
        raise ValueError("d must be non-empty and finite")
    size = np.abs(d)
    nonzero = d != 0
    zeros = n - int(nonzero.sum())
    ties = len(np.unique(size[nonzero])) < nonzero.sum()
    ranks = midranks(size)  # Pratt: zeros are ranked too, then left out of the sum
    r_plus = float(ranks[d > 0].sum())

    if n <= 50 and zeros == 0 and not ties:
        counts = exact_counts(n)
        w = int(round(r_plus))
        upper = sum(counts[w:]) / 2 ** n        # P(W+ >= w)
        lower = sum(counts[:w + 1]) / 2 ** n    # P(W+ <= w)
        p = {"greater": upper, "less": lower,
             "two-sided": min(1.0, 2 * min(upper, lower))}[alternative]
        return p, "exact"

    mean = n * (n + 1) / 4 - zeros * (zeros + 1) / 4
    _, t = np.unique(size[nonzero], return_counts=True)
    var = (n * (n + 1) * (2 * n + 1) - zeros * (zeros + 1) * (2 * zeros + 1)
           - float((t ** 3 - t).sum()) / 2) / 24
    if var <= 0:
        return float("nan"), "approx"
    z = (r_plus - mean) / math.sqrt(var)
    sf = 0.5 * math.erfc(z / math.sqrt(2))      # P(Z >= z)
    cdf = 0.5 * math.erfc(-z / math.sqrt(2))    # P(Z <= z)
    p = {"greater": sf, "less": cdf, "two-sided": min(1.0, 2 * min(sf, cdf))}[alternative]
    return p, "approx"


def min_p(d):
    """Smallest two-sided p these |d| could give: every non-zero pair on the same side."""
    return wilcoxon(np.abs(d))[0]


def holm(p):
    """Holm step-down adjusted p-values. The family size is len(p); NaN counts as 1."""
    p = np.where(np.isnan(p), 1.0, np.asarray(p, dtype=float))
    adjusted = np.empty(len(p))
    running = 0.0
    for i, j in enumerate(np.argsort(p, kind="stable")):
        running = max(running, min(1.0, (len(p) - i) * p[j]))
        adjusted[j] = running
    return adjusted


def hodges_lehmann(d):
    """Median of the Walsh averages (d_i + d_j) / 2 with i <= j."""
    d = np.asarray(d, dtype=float)
    i, j = np.triu_indices(len(d))
    return float(np.median((d[i] + d[j]) / 2))


def arm_table(rows):
    """One row per (device, attack): seed-averaged delay, censored if any seed missed."""
    rows = rows.copy()
    delay = pd.to_numeric(rows["delay_s"])
    rows["censored"] = delay.isna()
    rows["delay"] = delay.fillna(rows["censoring_value_s"])
    return rows.groupby(["device_id", "attack_id"], as_index=False).agg(
        delay=("delay", "mean"), censored=("censored", "max"))


def primary(delays, pairs, margin=(0.8, 1.25), alpha=0.05):
    """The 30 primary tests: one row per (selector, k), conformal_e, recon held out."""
    # The text tests against -ln(1.25) and +ln(1.25), so the margin must be log-symmetric.
    if not math.isclose(margin[0] * margin[1], 1.0):
        raise ValueError("margin must be [1/m, m]")
    upper = np.log(margin[1])
    lower = -upper

    base = delays[(delays["detector"] == DETECTOR) & (delays["family"] == FAMILY)]
    ref = arm_table(base[base["k"] == 39])
    matched = pairs[(pairs["detector"] == DETECTOR) & (pairs["held_out_family"] == FAMILY)
                    & (pairs["matched"] == True)]  # noqa: E712

    rows = []
    for selector in SELECTORS:
        for k in KS:
            devices = matched[(matched["selector"] == selector) & (matched["k"] == k)]["device_id"]
            arm = arm_table(base[(base["selector"] == selector) & (base["k"] == k)
                                 & (base["held_out_family"] == FAMILY)])
            # outer: an attack present in one arm only is an input error, not a silent drop
            both = arm[arm["device_id"].isin(devices)].merge(
                ref[ref["device_id"].isin(devices)], on=["device_id", "attack_id"],
                how="outer", suffixes=("_k", "_39"))
            if both[["delay_k", "delay_39"]].isna().any().any():
                raise ValueError(f"{selector} k={k}: a matched attack lacks one arm")
            drop = both["censored_k"].astype(bool) & both["censored_39"].astype(bool)
            used = both[~drop]
            d = np.log((used["delay_k"] / used["delay_39"]).to_numpy(dtype=float))
            _, t = np.unique(np.abs(d[d != 0]), return_counts=True)

            row = dict(selector=selector, k=k, n_attacks=len(both), n_both_censored=int(drop.sum()),
                       n=len(d), n_zeros=int((d == 0).sum()),
                       n_ties=int(t[t > 1].sum()),  # non-zero pairs that share their |log rho|
                       method="", p_diff=np.nan, p_tost=np.nan, min_p=np.nan,
                       hodges_lehmann=np.nan)
            if len(d) >= MIN_ATTACKS:
                row["p_diff"], row["method"] = wilcoxon(d)
                row["p_tost"] = max(wilcoxon(d - lower, "greater")[0],
                                    wilcoxon(d - upper, "less")[0])
                row["min_p"] = min_p(d)
                row["hodges_lehmann"] = math.exp(hodges_lehmann(d))
            rows.append(row)

    out = pd.DataFrame(rows)
    # Holm over all 30 cells, untested ones included; difference and TOST separately.
    for name in ("p_diff", "p_tost"):
        p = out[name].to_numpy(dtype=float)
        out[name + "_holm"] = np.where(np.isnan(p), np.nan, holm(p))
    out["testable"] = out["min_p"] <= alpha / len(out)      # NaN compares False
    out["reject_diff"] = out["p_diff_holm"] <= alpha
    out["equivalent"] = out["p_tost_holm"] <= alpha
    return out[COLUMNS]
