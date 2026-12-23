"""Delay statistics: A9 sections 7 and 8 (a)-(d), (f), (g), and the second analysis and part n of A10.

    python -m iomt.analysis.stats [--jobs N]          # -> results/aggregated/stats_*.csv

The command stops unless statsmodels is installed, the A9 plan and A10 are signed, the tree is ready with the pinned
rankings, and the delay, pairs, attack and RQ6 tables and the splice check output are committed and unchanged. The
second analysis drops the capture files that the splice check output calls not_at_chance.

In every test cell, ratio = numerator arm / denominator arm: k / 39 (RQ1) or first / second selector (RQ3).
Comments that start with "Open:" mark a point the plan does not fix; each takes the more cautious reading.
"""
from __future__ import annotations

import argparse
import importlib.util
import io
import json
import os
import warnings
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from itertools import combinations, product

import numpy as np
import pandas as pd
from scipy.stats import binomtest, chi2, wilcoxon

from iomt import protocol as P
from iomt.validity import run_length_k as K

PRIMARY_DETECTOR, PRIMARY_FAMILY = "conformal_e", "recon"
DESCRIPTIVE_FAMILY = "malformed_mqtt"
BLOCK_S = 10                # one block of 10 windows of 1 s
MARGIN = np.log(1.25)       # statistics.equivalence_margin [0.8, 1.25] on log rho
MIN_N = 5                   # attacks a test needs
MIN_NONZERO_SECOND = 11     # second analysis
N_BOOT = 2000
SEED = 20260101             # Open: "fixed seed" without a value
GATE5_FAIL = ("Blink_Camera", "Ecobee_Camera", "M1T_Camera", "Owltron_Camera")     # A9 section 6
FORMULA = "log_rho ~ C(k) + C(selector) + C(detector) + C(family) + C(k):C(selector) + fa_per_hour"
INPUTS = ("results/aggregated/delay.csv", "results/aggregated/run_length_k_pairs.csv", "results/stage1/attacks.csv")
SPLICE = "results/audit/splice_classifier.json"
SPLICE_STATUS = {"not_at_chance", "at_chance", "not_assessable"}
PAIR_KEY = ["device_id", "detector", "selector", "held_out_family", "k"]
P_COLUMNS = ["p_diff", "p_tost", "p_diff_worst", "p_tost_worst", "p_diff_no_num_censored", "p_tost_no_num_censored",
             "p_diff_no_den_censored", "p_tost_no_den_censored", "p_device"]


def _grid(cfg):
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL]
    return P.require(cfg, "detectors.names"), P.require(cfg, "selection.selectors"), ks


# --- per-attack rho ----------------------------------------------------------------------------

def band_ok(rows: pd.DataFrame, band) -> np.ndarray:
    """A9 section 5 on alarm counts: both sides audit the same blocks, so r_k / r_39 = alarms_39 / alarms, exact.

    Open: 8 (b) and the RQ3 band rest on those equal blocks; attack_rho stops if the pairs table contradicts it."""
    return np.array([s in ("matched", "unmatched_band") and K.in_band(int(b), int(a), band)
                     for s, a, b in zip(rows.status, rows.alarms, rows.alarms_39)], bool)


def attack_rho(delays, pairs, attacks, cfg, activity=False) -> pd.DataFrame:
    """One row per (attack, detector, selector, k < 39): seed-averaged delays, rho, censoring flags and its pair.

    activity: censor at the end of attacker activity plus one block, never later than the capture value (8 g)."""
    seeds = P.require(cfg, "selection.seeds")
    detectors, selectors, ks = _grid(cfg)
    counted = attacks[attacks["counts"] & attacks.family.isin(K.families(cfg))].set_index("attack_id")
    unit = ["attack_id", "detector", "selector", "k"]
    if delays.duplicated(unit + ["seed"]).any():
        raise ValueError("duplicate delay rows")
    arms = [("none", K.K_FULL)] + [(s, k) for s in selectors for k in ks]
    want = {(a, d, s, k, seed) for a, d, (s, k), seed in product(counted.index, detectors, arms, seeds)}
    have = set(delays[unit + ["seed"]].itertuples(index=False, name=None))
    if want != have:
        raise ValueError(f"delay rows are not counted attacks x detectors x arms x seeds: "
                         f"{len(want - have)} missing, {len(have - want)} extra")
    listed = counted[["device_id", "family", "capture_id", "first_attacker_packet_after_capture_start_s"]]
    t = delays.join(listed.rename(columns={"device_id": "device_id_listed", "family": "family_listed"}), on="attack_id")
    if ((t.device_id != t.device_id_listed) | (t.family != t.family_listed)
            | (t.held_out_family != t.family.where(t.k < K.K_FULL, "none"))).any():
        raise ValueError("delay rows disagree with attacks.csv, or use another family's ranking")
    if (t.detected_within_horizon != t.delay_s.notna()).any():
        raise ValueError("delay_s and detected_within_horizon disagree")
    fixed = ["censoring_value_s", "delay_origin_t", "attacker_active_s", "observable_s"]
    if (t.groupby("attack_id")[fixed].nunique(dropna=False) != 1).any().any():
        raise ValueError(f"{fixed} must be one value per attack")

    c = t.censoring_value_s
    if activity:
        # Open: the activity end is the last attacker packet (first packet + attacker_active_s), the block is +10 s
        end = t.first_attacker_packet_after_capture_start_s + t.attacker_active_s - t.delay_origin_t
        c = np.minimum(c, end + BLOCK_S)
    missed = ~t.detected_within_horizon | (t.delay_s > c)
    t = t.assign(censoring_value_s=c, missed=missed, value=t.delay_s.where(~missed, c))
    g = t.groupby(unit, sort=True).agg(delay_s=("value", "mean"), n_missed=("missed", "sum")).reset_index()

    meta = t.drop_duplicates("attack_id")[["attack_id", "device_id", "family", "capture_id", *fixed]]
    full = g[g.k == K.K_FULL][["attack_id", "detector", "delay_s", "n_missed"]]
    rows = (g[g.k < K.K_FULL].rename(columns={"delay_s": "delay_k_s", "n_missed": "n_seeds_missed_k"})
            .merge(full.rename(columns={"delay_s": "delay_39_s", "n_missed": "n_seeds_missed_39"}),
                   on=["attack_id", "detector"])
            .merge(meta, on="attack_id"))
    rows["held_out_family"] = rows.family
    rows["rho"] = rows.delay_k_s / rows.delay_39_s
    rows["censored_k"] = rows.n_seeds_missed_k > 0
    rows["censored_39"] = rows.n_seeds_missed_39 > 0
    rows["ceiling"] = BLOCK_S * np.floor(rows.observable_s / BLOCK_S) / rows.delay_39_s
    rows["low_ceiling"] = rows.ceiling < 1.25

    if pairs.duplicated(PAIR_KEY).any():
        raise ValueError("duplicate rows in the pairs table")
    take = pairs[PAIR_KEY + ["status", "alarms", "alarms_39", "ratio", "ratio_39", "false_alarms_per_hour",
                             "false_alarms_per_hour_39", "not_confirmed"]]
    rows = rows.merge(take.rename(columns={"ratio": "audit_ratio", "ratio_39": "audit_ratio_39"}),
                      on=PAIR_KEY, how="left")
    if rows.status.isna().any():
        raise ValueError("a delay unit has no row in the pairs table")
    live = rows.status.isin(["matched", "unmatched_band"])
    rows["matched"] = rows.status == "matched"
    if (not np.allclose((rows.audit_ratio * rows.alarms)[live], (rows.audit_ratio_39 * rows.alarms_39)[live])
            or (band_ok(rows, K.band_from(cfg)) != rows.matched.to_numpy()).any()):
        raise ValueError("pairs table: status is not the one its alarm counts give")
    rows["not_confirmed"] = rows.not_confirmed.astype(bool)
    rows["gate5_fail"] = rows.device_id.isin(GATE5_FAIL)
    return rows.sort_values(unit).reset_index(drop=True)


# --- one test cell -----------------------------------------------------------------------------

def _r(x):
    """Open: log ratios are rounded to 12 decimals, so that equal ratios tie and a pair on the margin is a zero."""
    return np.round(x, 12)


def signed_rank(d, alternative="two-sided") -> float:
    """Wilcoxon signed-rank with Pratt zeros and no correction; exact only for n <= 50 without zeros or ties."""
    d = np.asarray(d, float)
    if not d.any():             # Open: no non-zero pair gives p = 1, without a call to scipy
        return 1.0
    exact = len(d) <= 50 and d.all() and len(np.unique(np.abs(d))) == len(d)
    return float(wilcoxon(d, zero_method="pratt", correction=False, alternative=alternative,
                          method="exact" if exact else "approx").pvalue)


def tost(low_side, high_side) -> float:
    """The larger of the two one-sided p: low_side is tested above -ln 1.25, high_side below +ln 1.25."""
    return max(signed_rank(_r(low_side + MARGIN), "greater"), signed_rank(_r(high_side - MARGIN), "less"))


def extreme(d, high, low, against) -> np.ndarray:
    """Censored pairs take the extreme signed ranks.

    Open: "lowest rank" is read as the most negative value, and the group that works against the claim outranks
    the other group."""
    out, i = d.copy(), np.arange(len(d))
    base = np.abs(d).max(initial=0) + MARGIN + 1
    out[high] = (base + i + len(d) * (against == "high"))[high]
    out[low] = -(base + i + len(d) * (against == "low"))[low]
    return out


def zeros_ties(d) -> tuple[int, int]:
    """(zero pairs, non-zero pairs that share their absolute value)."""
    _, counts = np.unique(np.abs(d[d != 0]), return_counts=True)
    return int((d == 0).sum()), int(counts[counts > 1].sum())


def hodges_lehmann(d) -> float:
    i, j = np.triu_indices(len(d))
    return float(np.median((d[i] + d[j]) / 2))


def hl_interval(d, devices, n_boot) -> np.ndarray:
    """90% interval of the Hodges-Lehmann estimate, devices resampled with replacement.

    Open: the percentile interval."""
    names, code = np.unique(np.asarray(devices, str), return_inverse=True)
    draws = np.random.default_rng(SEED).integers(len(names), size=(n_boot, len(names)))
    times = (draws[:, :, None] == np.arange(len(names))).sum(1)[:, code]        # resample x attack
    i, j = np.triu_indices(len(d))
    walsh = (d[i] + d[j]) / 2
    order = np.argsort(walsh, kind="stable")
    i, j, walsh = i[order], j[order], walsh[order]
    weight = np.where(i == j, times[:, i] * (times[:, i] + 1) // 2, times[:, i] * times[:, j])
    seen = weight.cumsum(1)
    total = seen[:, -1:]
    medians = (walsh[(seen < (total + 1) // 2).sum(1)] + walsh[(seen < total // 2 + 1).sum(1)]) / 2
    return np.percentile(medians, [5, 95])


def cell(t, threshold, test=True, both_ways=False, n_boot=N_BOOT, min_nonzero=0) -> dict:
    """One cell from its admitted attacks: attack_id, device_id, ratio, cens_num, cens_den, not_confirmed.

    threshold: alpha / size of the Holm family. both_ways: no arm is the predeclared inflated one (RQ3)."""
    t = t.sort_values("attack_id")
    u = t[~(t.cens_num & t.cens_den)]
    num = (u.cens_num & ~u.cens_den).to_numpy(bool)
    den = (u.cens_den & ~u.cens_num).to_numpy(bool)
    raw = np.log(u.ratio.to_numpy(float))
    d, n = _r(raw), len(u)
    low, high = _r(raw + MARGIN), _r(raw - MARGIN)          # the two series of the equivalence test
    quartiles = np.quantile(u.ratio, [0.25, 0.5, 0.75]) if n else [np.nan] * 3
    zeros, ties = zeros_ties(d)
    (zeros_low, ties_low), (zeros_high, ties_high) = zeros_ties(low), zeros_ties(high)
    # non-zero pairs are counted for each test as in A10 section h; equivalence needs them against both margins
    enough = bool(test and n >= MIN_N)
    tested_diff = enough and n - zeros >= min_nonzero
    tested_tost = enough and n - max(zeros_low, zeros_high) >= min_nonzero
    row = {"n_admitted": len(t), "n_censored_both": len(t) - n, "n_censored_num_only": int(num.sum()),
           "n_censored_den_only": int(den.sum()), "n": n, "zeros": zeros, "ties": ties,
           "share_rho_1": zeros / n if n else np.nan, "ratio_q25": quartiles[0], "ratio_median": quartiles[1],
           "ratio_q75": quartiles[2], "n_devices": u.device_id.nunique(), "devices": ";".join(sorted(set(u.device_id))),
           "attacks": ";".join(u.attack_id), "n_not_confirmed": int(u.not_confirmed.sum()),
           "n_low_ceiling": int(u.low_ceiling.sum()) if "low_ceiling" in u else np.nan,
           "tested_diff": tested_diff, "tested_tost": tested_tost,
           "hl_ratio": float(np.exp(hodges_lehmann(d))) if n else np.nan, "hl_ci_low": np.nan, "hl_ci_high": np.nan,
           "min_p_diff": np.nan, "min_p_tost": np.nan, "testable_diff": False, "testable_tost": False,
           "tost_zeros_low": zeros_low, "tost_ties_low": ties_low, "tost_zeros_high": zeros_high,
           "tost_ties_high": ties_high, **dict.fromkeys(P_COLUMNS, np.nan)}
    if not (tested_diff or tested_tost):
        return row
    if n_boot:
        row["hl_ci_low"], row["hl_ci_high"] = np.exp(hl_interval(d, u.device_id, n_boot))
    none = np.zeros(n, bool)
    kept = [(name, ~drop) for name, drop in (("num", num), ("den", den)) if (~drop).sum() >= MIN_N]
    if tested_diff:
        row["p_diff"] = signed_rank(d)
        row["min_p_diff"] = signed_rank(np.abs(d))          # the same pairs, all on one side
        worst = [signed_rank(extreme(d, none, den, "low"))]
        if both_ways:       # Open: RQ3 has no predeclared direction, so the larger p of the two is kept
            worst.append(signed_rank(extreme(d, num, none, "high")))
        row["p_diff_worst"] = max(worst)
        for name, keep in kept:
            row[f"p_diff_no_{name}_censored"] = signed_rank(d[keep])
        per_device = pd.Series(raw).groupby(u.device_id.to_numpy()).median()
        if len(per_device) >= MIN_N:    # Open: the device-level row needs as many devices as a test needs attacks
            row["p_device"] = signed_rank(_r(per_device.to_numpy()))
    if tested_tost:
        row["p_tost"] = tost(raw, raw)
        row["min_p_tost"] = max(signed_rank(np.abs(low), "greater"), signed_rank(-np.abs(high), "less"))
        row["p_tost_worst"] = tost(extreme(raw, num, den, "low"), extreme(raw, num, den, "high"))
        for name, keep in kept:
            row[f"p_tost_no_{name}_censored"] = tost(raw[keep], raw[keep])
    # Testability, decided here only. A10 section h (the co-author has still to agree): each test on its own values,
    # so a pair with rho = 1 is a zero for the difference test and not for the equivalence test.
    row["testable_diff"] = row["min_p_diff"] <= threshold
    row["testable_tost"] = row["min_p_tost"] <= threshold
    return row


def holm(p, m) -> np.ndarray:
    """Holm-adjusted p in a family of m tests; a NaN (not run) stays NaN but still counts in m.

    Open: m is the declared family size, also when some of its cells are descriptive."""
    p = np.asarray(p, float)
    order = np.argsort(p)[: np.isfinite(p).sum()]       # NaN sorts last
    out = np.full(len(p), np.nan)
    out[order] = np.minimum(1.0, np.maximum.accumulate(p[order] * (m - np.arange(len(order)))))
    return out


def correct(rows: list, m: int, cfg) -> pd.DataFrame:
    """One Holm family of m cells, each p column separately, and the two results of every cell."""
    alpha = float(P.require(cfg, "statistics.alpha"))
    out = pd.DataFrame(rows)
    for c in P_COLUMNS:
        out[f"{c}_holm"] = holm(out[c], m)
    # Open: a cell that cannot reach alpha / m is never decided, even where a later Holm step would pass it
    for test, yes, no in (("diff", "H0 rejected", "H0 not rejected"), ("tost", "equivalent", "equivalence not shown")):
        out[f"{test}_result"] = np.select(
            [~out[f"tested_{test}"].astype(bool), ~out[f"testable_{test}"].astype(bool), out[f"p_{test}_holm"] <= alpha],
            ["descriptive", "not testable at this n", yes], no)
    return out


def _threshold(cfg, m):
    return float(P.require(cfg, "statistics.alpha")) / m


# --- RQ1 ---------------------------------------------------------------------------------------

def rq1_cell(rho, detector, selector, family, k) -> pd.DataFrame:
    t = rho[rho.matched & (rho.detector == detector) & (rho.selector == selector) & (rho.family == family)
            & (rho.k == k)]
    return t[["attack_id", "device_id", "rho", "censored_k", "censored_39", "not_confirmed", "low_ceiling"]].rename(
        columns={"rho": "ratio", "censored_k": "cens_num", "censored_39": "cens_den"})


def primary(rho, cfg, n_boot=N_BOOT, min_nonzero=0) -> pd.DataFrame:
    """The 30 pre-declared tests: conformal_e, recon, every selector and k < 39. The Holm family is always 30."""
    _, selectors, ks = _grid(cfg)
    m = len(selectors) * len(ks)
    rows = [{"detector": PRIMARY_DETECTOR, "selector": s, "family": PRIMARY_FAMILY, "k": k}
            | cell(rq1_cell(rho, PRIMARY_DETECTOR, s, PRIMARY_FAMILY, k), _threshold(cfg, m), n_boot=n_boot,
                   min_nonzero=min_nonzero)
            for s, k in product(selectors, ks)]
    return correct(rows, m, cfg)


def rq1(rho, cfg, n_boot=N_BOOT) -> pd.DataFrame:
    """The primary cells first, then every other cell with Holm over its k, then Holm over all cells (8 f)."""
    detectors, selectors, ks = _grid(cfg)
    frames = [primary(rho, cfg, n_boot).assign(analysis="primary")]
    for det, s, family in product(detectors, selectors, K.families(cfg)):
        if (det, family) == (PRIMARY_DETECTOR, PRIMARY_FAMILY):
            continue
        rows = [{"detector": det, "selector": s, "family": family, "k": k}
                | cell(rq1_cell(rho, det, s, family, k), _threshold(cfg, len(ks)), test=family != DESCRIPTIVE_FAMILY,
                       n_boot=n_boot) for k in ks]
        frames.append(correct(rows, len(ks), cfg).assign(analysis="secondary"))
    out = pd.concat(frames, ignore_index=True)
    for c in ("p_diff", "p_tost"):
        # Open: "all tests" is read as all RQ1 cells, untested ones included (the larger family); RQ3 is not in it
        out[f"{c}_holm_all"] = holm(out[c], len(out))
    return out


# --- RQ3 ---------------------------------------------------------------------------------------

def rq3(rho, cfg, n_boot=N_BOOT) -> pd.DataFrame:
    """Selector pairs at matched k; Holm over pairs x k within (detector, family), per question."""
    detectors, selectors, ks = _grid(cfg)
    band = K.band_from(cfg)
    by = {key: g.set_index("attack_id") for key, g in rho.groupby(["detector", "family", "k", "selector"])}
    combos = list(combinations(selectors, 2))
    m = len(combos) * len(ks)
    frames = []
    for det, family in product(detectors, K.families(cfg)):
        rows = []
        for (s1, s2), k in product(combos, ks):
            a = by.get((det, family, k, s1), rho.iloc[:0].set_index("attack_id"))
            b = by.get((det, family, k, s2), a).loc[a.index]
            ok = np.array([x and y and K.in_band(int(a2), int(a1), band)       # r(S1) / r(S2) = alarms S2 / S1
                           for x, y, a1, a2 in zip(a.matched, b.matched, a.alarms, b.alarms)], bool)
            t = pd.DataFrame({"attack_id": a.index, "device_id": a.device_id.to_numpy(),
                              "ratio": a.delay_k_s.to_numpy() / b.delay_k_s.to_numpy(),
                              "cens_num": a.censored_k.to_numpy(bool), "cens_den": b.censored_k.to_numpy(bool),
                              "not_confirmed": a.not_confirmed.to_numpy(bool)})[ok]
            rows.append({"detector": det, "family": family, "k": k, "selector_1": s1, "selector_2": s2}
                        | cell(t, _threshold(cfg, m), test=family != DESCRIPTIVE_FAMILY, both_ways=True,
                               n_boot=n_boot))
        frames.append(correct(rows, m, cfg))
    return pd.concat(frames, ignore_index=True)


# --- sensitivity analyses of the primary -------------------------------------------------------

def sensitivities(delays, pairs, attacks, rho, cfg, n_boot=N_BOOT) -> pd.DataFrame:
    """8 (b) band [2/3, 3/2], (c) without not-confirmed devices, (d) devices matched at every k, (g) activity."""
    every_k = rho.groupby(["detector", "selector", "family", "device_id"]).matched.transform("all")
    variants = {"band_two_thirds": rho.assign(matched=band_ok(rho, K.band_from(
                    {"statistics": {"equivalence_margin": ["2/3", "3/2"]}}))),
                "without_not_confirmed": rho[~rho.not_confirmed],
                "matched_at_every_k": rho.assign(matched=every_k),
                "activity_censoring": attack_rho(delays, pairs, attacks, cfg, activity=True)}
    return pd.concat([primary(t, cfg, n_boot).assign(analysis=name) for name, t in variants.items()],
                     ignore_index=True)


def second_analysis(rho, first, cfg, drop_captures, n_boot=N_BOOT) -> pd.DataFrame:
    """The primary without the rejected capture files, and whether each primary claim holds in both (A10 e)."""
    out = primary(rho[~rho.capture_id.isin(drop_captures)], cfg, n_boot, min_nonzero=MIN_NONZERO_SECOND)
    one = first.set_index(["selector", "k"]).loc[list(zip(out.selector, out.k))]
    # Open: "same direction" is the same side of 1 of the Hodges-Lehmann estimate
    side = np.sign(_r(np.log(one.hl_ratio.to_numpy(float))))
    same = (side != 0) & (side == np.sign(_r(np.log(out.hl_ratio.to_numpy(float)))))
    for test, yes, extra in (("diff", "H0 rejected", same), ("tost", "equivalent", True)):
        claimed = one[f"{test}_result"].to_numpy() == yes
        holds = claimed & (out[f"{test}_result"] == yes).to_numpy() & extra
        out[f"{test}_claim"] = np.select(
            [holds, claimed | ~out[f"tested_{test}"].to_numpy(bool)], ["holds in both", "primary claim not confirmed"],
            "no primary claim")
    for c in ("n", "hl_ratio", "diff_result", "tost_result"):       # both results in the same table
        out[f"primary_{c}"] = one[c].to_numpy()
    return out.assign(dropped_captures=";".join(sorted(drop_captures)))


def leave_one_capture_out(rho, first, cfg) -> pd.DataFrame:
    """A10 part n: the primary once per capture file of its family.

    Open: a decision is the three-way result, so a move to or from "not testable at this n" counts as a change."""
    captures = sorted(rho.capture_id[rho.family == PRIMARY_FAMILY].unique())
    runs = {c: primary(rho[rho.capture_id != c], cfg, n_boot=0) for c in captures}
    rows = []
    for i, f in enumerate(first.itertuples()):
        estimates = [r.hl_ratio.iloc[i] for r in runs.values()]
        row = {"selector": f.selector, "k": f.k, "diff_result": f.diff_result, "tost_result": f.tost_result,
               "n_runs": len(runs), "hl_ratio_min": np.nanmin(estimates) if np.isfinite(estimates).any() else np.nan,
               "hl_ratio_max": np.nanmax(estimates) if np.isfinite(estimates).any() else np.nan}
        for test in ("diff", "tost"):
            changed = [c for c, r in runs.items() if r[f"{test}_result"].iloc[i] != getattr(f, f"{test}_result")]
            row |= {f"n_{test}_changes": len(changed), f"{test}_changed_by": ";".join(changed)}
        rows.append(row)
    return pd.DataFrame(rows)


def miss_rates(rho) -> pd.DataFrame:
    """Attacks with a censored arm per (detector, selector, family, k), Clopper-Pearson 95%."""
    # Open: an attack counts as missed if any of its seeds missed; all attacks are counted, not only matched ones
    low = rho.assign(missed=rho.censored_k)
    full = rho.drop_duplicates(["attack_id", "detector"]).assign(selector="none", k=K.K_FULL,
                                                                 missed=lambda t: t.censored_39)
    out = (pd.concat([low, full]).groupby(["detector", "selector", "family", "k"])
           .missed.agg(n_missed="sum", n_attacks="size").reset_index())
    ci = [binomtest(int(x), int(n)).proportion_ci(method="exact") for x, n in zip(out.n_missed, out.n_attacks)]
    return out.assign(miss_rate=out.n_missed / out.n_attacks, ci_low=[c.low for c in ci], ci_high=[c.high for c in ci])


def unmatched(pairs) -> pd.DataFrame:
    return (pairs[pairs.status != "matched"].groupby(["device_id", "detector", "k", "status"])
            .size().rename("n_pairs").reset_index())


# --- 8 (a) -------------------------------------------------------------------------------------

def _fit_mixed(data, formula=FORMULA, reml=True):
    """lbfgs, then powell; None if both raise. The caller reads .converged."""
    import statsmodels.formula.api as smf

    res = None
    for method in ("lbfgs", "powell"):
        try:
            with warnings.catch_warnings():     # convergence is read from res.converged
                warnings.simplefilter("ignore")
                res = smf.mixedlm(formula, data, groups=data.device_id, re_formula="1",
                                  vc_formula={"attack": "0 + C(attack_id)"}).fit(reml=reml, method=method)
        except Exception:       # a failed optimiser: try the next one
            continue
        if res.converged:
            break
    return res


def _refit(by, terms, picked):
    """One device-cluster resample: the fixed effects, or why the refit is discarded."""
    res = _fit_mixed(pd.concat([by[d].assign(device_id=f"{d}#{i}") for i, d in enumerate(picked)], ignore_index=True))
    if res is None or not res.converged:
        return "failed"
    if set(res.fe_params.index) != set(terms):
        return "lost"
    return res.fe_params[terms].to_numpy()


def mixed_model(rho, n_boot=N_BOOT, jobs=1) -> pd.DataFrame:
    """The calibration-adjusted mixed model, on all attacks and on detected ones only (8 f)."""
    rho = rho.sort_values(["device_id", "attack_id", "detector", "selector", "k"])
    if jobs > 1:        # spawned workers inherit these before they import numpy
        os.environ.update(dict.fromkeys(("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"), "1"))
    tables = []
    # Open: "detected attacks only" drops a pair with a missed seed in either arm
    for name, drop in (("all", rho.censored_k & rho.censored_39),
                       ("detected_only", rho.censored_k | rho.censored_39)):
        data = rho[~drop].assign(log_rho=np.log(rho.rho[~drop]), fa_per_hour=rho.false_alarms_per_hour[~drop])
        full = _fit_mixed(data)
        if full is None:
            raise SystemExit(f"mixed model ({name}): no optimiser gave a fit")
        terms = list(full.fe_params.index)
        by = {d: g for d, g in data.groupby("device_id")}
        rng = np.random.default_rng(SEED)
        picks = [rng.choice(sorted(by), len(by)) for _ in range(n_boot)]        # all drawn here, so jobs cannot matter
        if jobs > 1:
            with ProcessPoolExecutor(jobs) as pool:
                results = list(pool.map(partial(_refit, by, terms), picks, chunksize=20))
        else:
            results = [_refit(by, terms, p) for p in picks]
        draws = [r for r in results if not isinstance(r, str)]
        reasons = [r for r in results if isinstance(r, str)]
        failed, lost = reasons.count("failed"), reasons.count("lost")
        # Open: a discarded refit counts against every term, and the interval level is 95%
        ok = draws and failed + lost <= 0.1 * n_boot
        ci = np.percentile(draws, [2.5, 97.5], axis=0) if ok else np.full((2, len(terms)), np.nan)
        rows = [{"term": t, "estimate": full.fe_params[t], "ci_low": lo, "ci_high": hi}
                for t, lo, hi in zip(terms, *ci)]
        rows += [{"term": "variance_device", "estimate": float(np.asarray(full.cov_re)[0, 0])},
                 {"term": "variance_attack", "estimate": float(full.vcomp[0])},
                 {"term": "variance_residual", "estimate": float(full.scale)}]
        a, b = _fit_mixed(data, reml=False), _fit_mixed(data, FORMULA.replace(" + C(k):C(selector)", ""), reml=False)
        if a is not None and b is not None:
            stat, df = 2 * (a.llf - b.llf), len(a.fe_params) - len(b.fe_params)
            rows.append({"term": "lr_k_by_selector", "estimate": stat, "df": df, "p": chi2.sf(stat, df),
                         "converged": a.converged and b.converged})
        tables.append(pd.DataFrame(rows).assign(
            model=name, n_rows=len(data), n_attacks=data.attack_id.nunique(), n_devices=len(by), n_boot=n_boot,
            n_refit_failed=failed, n_refit_lost_level=lost, full_converged=full.converged))
    return pd.concat(tables, ignore_index=True)


# --- the run -----------------------------------------------------------------------------------

def require_statsmodels() -> None:
    """Stop before any table is read if 8 (a) cannot run."""
    missing = [m for m in ("statsmodels", "patsy") if importlib.util.find_spec(m) is None]
    if missing:
        raise SystemExit(f"{', '.join(missing)} not installed (needed for A9 8 (a)): see requirements.txt")


def rejected_captures(data: bytes) -> list[str]:
    """The capture files the splice check (A10 e) rejects, from its output."""
    out = json.loads(data)
    if out["tags"]["protocol_sha256"] != P.sha256():
        raise SystemExit(f"{SPLICE} was made under another protocol")
    status = {capture: group["status"] for capture, group in out["groups"].items()}
    if not status or set(status.values()) - SPLICE_STATUS:
        raise SystemExit(f"{SPLICE}: no groups, or a status other than {sorted(SPLICE_STATUS)}")
    return sorted(c for c, s in status.items() if s == "not_at_chance")


def run(n_boot=N_BOOT, jobs=4) -> None:
    require_statsmodels()
    rev = K._git("rev-parse", "HEAD")
    plan = K.plan_sha(rev)
    K.check_ready(rev, True)            # src, protocol, the pinned rankings, results/audit and results/stage1
    a10 = K.require_signed(rev)
    for rel in (*INPUTS, SPLICE):
        K.require_committed(rev, K.REPO_ROOT / rel)
    K.check_rq6(rev, a10, K.REPO_ROOT / K.RQ6, K.REPO_ROOT / INPUTS[1])
    delays, pairs, attacks = (pd.read_csv(io.BytesIO(K._head(rev, rel))) for rel in INPUTS)
    for name, t in (("delay.csv", delays), ("run_length_k_pairs.csv", pairs)):
        for column, value in (("protocol_sha256", P.sha256()), ("plan_sha256", plan), ("a10_sha256", a10)):
            if column not in t or set(t[column]) != {value}:
                raise SystemExit(f"{name}: {column} is not the current one")
    if delays.git_sha.nunique() != 1:
        raise SystemExit("delay.csv mixes commits")
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": plan, "a10_sha256": a10, "git_sha": rev}
    rejected = rejected_captures(K._head(rev, SPLICE))

    cfg = P.load()
    rho = attack_rho(delays, pairs, attacks, cfg)
    unknown = set(rejected) - set(rho.capture_id[rho.family == PRIMARY_FAMILY])
    if unknown:                         # a name that matches nothing would drop nothing, silently
        raise SystemExit(f"{SPLICE} rejects captures without a counted {PRIMARY_FAMILY} attack: {sorted(unknown)}")
    cells = rq1(rho, cfg, n_boot)
    first = cells[cells.analysis == "primary"].reset_index(drop=True)
    out = {"rho": rho, "rq1": cells, "rq3": rq3(rho, cfg, n_boot),
           "sensitivity": sensitivities(delays, pairs, attacks, rho, cfg, n_boot),
           "second": second_analysis(rho, first, cfg, rejected, n_boot) if rejected else pd.DataFrame(),
           "leave_one_capture_out": leave_one_capture_out(rho, first, cfg),
           "miss_rates": miss_rates(rho), "unmatched": unmatched(pairs),
           "mixed": mixed_model(rho, n_boot, jobs)}
    for name, t in out.items():         # written only once everything is computed
        t.assign(**tags).to_csv(K.AGG / f"stats_{name}.csv", index=False, lineterminator="\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Delay statistics (amendment A9 sections 7 and 8)")
    ap.add_argument("--jobs", type=int, default=4, help="processes for the 8 (a) bootstrap")
    run(jobs=ap.parse_args(argv).jobs)


if __name__ == "__main__":
    main()
