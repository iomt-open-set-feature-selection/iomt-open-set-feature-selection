"""Two versions of the primary test (A9 section 7) on the same synthetic delays. It reads no delay and no score.

    python scripts/primary_test_comparison.py [--jobs 20] [--pilot]  # -> results/synthetic/primary_test_comparison*

A_before and A_after are iomt.analysis.stats at two commits. B is iomt.analysis.primary_test at one commit. Each one
runs from its committed bytes. A difference without a class is "unexplained" and gives exit code 1. One checkpoint per
setting and chunk under results/raw/primary_test_comparison, so a stopped run resumes.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import platform
import sys
import time
import types
from concurrent.futures import ProcessPoolExecutor
from functools import cache, lru_cache
from itertools import product
from pathlib import Path

os.environ.update(dict.fromkeys(("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"), "1"))
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests" / "unit")]

import numpy as np
import pandas as pd
import scipy
from scipy.stats import wilcoxon

from iomt import protocol as P
from iomt.paths import REPO_ROOT, RESULTS, STAGE1
from iomt.validity import run_length_k as K

A_BEFORE = "ecd34c6b7430c18e87944447ccac8a1b2ac9a327"
A_AFTER = "3fa6d5ffcb1aeff3e29add4e86752b50ef481a1c"      # the Holm commit on a/statistics
B_SHA = "70875e373236a7dee7a2c806bffd1d36e4a0607e"
A_PATH, B_PATH = "src/iomt/analysis/stats.py", "src/iomt/analysis/primary_test.py"
PAIRS = (("A_before", "B"), ("A_after", "B"), ("A_before", "A_after"))

OUT = RESULTS / "synthetic" / "primary_test_comparison.md"
COUNTS, DECISIONS = (OUT.with_name(f"{OUT.stem}_{name}.csv") for name in ("counts", "decisions"))
RAW = RESULTS / "raw" / "primary_test_comparison"

SEED = 20260101
TOL = 1e-9                          # relative, floats only
MARGIN = np.log(1.25)
THRESHOLD = 0.05 / 30               # A9 section 7
SIZES = (5, 5, 4, 4, 4, 3, 3, 3)    # recon attacks per device in attacks.csv, 31 in total
SETTINGS = {"corner": (4000, 50), "null": (2000, 50), "margin": (2000, 50), "effect": (1000, 50),
            "seeds": (400, 20)}     # (datasets, datasets per checkpoint), fixed before the run
INTERVALS = 200                     # corner datasets with bootstrap intervals
CENTRE = {"null": 0.0, "margin": MARGIN, "effect": np.log(1.5)}
SHAPES = ("matched", "unmatched", "n1_4", "n5_13", "one_device", "rho1", "three_rho", "grid10", "continuous")
CEILINGS = ("ceiling_exact", "ceiling_low", "ceiling_low_by_floor")
REQUIRED = SHAPES + ("censored_k_only", "censored_39_only", "censored_both") + CEILINGS

HOLM, UNTESTED, SHORT, ONE_DEVICE = "holm_p1", "untested_blank_or_1", "interval_below_5", "one_device_interval"
UNEXPLAINED = "unexplained"
CLASSES = {
    HOLM: ('A9 section 7, "Testability", gives no rule for the p that enters Holm.',
           "One version enters the real p and the other enters p = 1. The authors decide this together."),
    UNTESTED: ('A9 section 7: "with fewer it is reported descriptively (median, IQR, n) with no test."',
               "A leaves the Holm value blank and B writes 1."),
    SHORT: ('A9 section 8(f): "The Hodges-Lehmann estimate with its device-cluster bootstrap CI, for every test."',
            "With n below 5, B gives an interval and A does not. A's interval function gives the values of B."),
    ONE_DEVICE: ("A9 section 7 asks for a 90% device-cluster bootstrap interval. It does not settle one device.",
                 "A gives a zero-width interval and B a blank. The authors decide this together."),
}
# Columns that only one side of a pair can have. B has no worst case and no device row. A_before gives no attainable p
# for a rerun. The short_ci columns hold the interval that A's function gives below 5 pairs.
ONE_SIDED = {"n_devices", "n_admitted", "n_low_ceiling", "n_not_confirmed", "devices", "attacks", "tested_diff",
             "tested_equiv", "p_diff_worst", "p_equiv_worst", "p_diff_worst_holm", "p_equiv_worst_holm", "p_device",
             "p_device_holm", "min_p_device", "short_ci_low", "short_ci_high"} | {
    f"rr_{arm}_{c}" for arm in ("num", "den") for c in
    ("min_p_diff", "min_p_equiv", "testable_diff", "testable_equiv", "reject_diff", "reject_equiv", "hl_rho", "claim")}
# columns of the 30 cells that no pair compares
NOT_COMPARED = {"A_after": ["min_p_device"], "B": ["method", "n_unmatched"]}
A_NAMES = {"n": "n", "zeros": "n_zero", "ties": "n_tied", "share_rho_1": "share_rho1",
           "n_censored_both": "n_both_censored", "n_censored_num_only": "n_cens_k_only",
           "n_censored_den_only": "n_cens_39_only", "ratio_q25": "q25_rho", "ratio_median": "median_rho",
           "ratio_q75": "q75_rho", "hl_ratio": "hl_rho", "hl_ci_low": "ci_low", "hl_ci_high": "ci_high",
           "n_devices": "n_devices", "n_admitted": "n_admitted", "n_low_ceiling": "n_low_ceiling",
           "n_not_confirmed": "n_not_confirmed", "devices": "devices", "attacks": "attacks",
           "tested_diff": "tested_diff", "tested_tost": "tested_equiv", "testable_diff": "testable_diff",
           "testable_tost": "testable_equiv"}
B_NAMES = ["n", "n_zero", "n_tied", "share_rho1", "n_zero_equiv", "n_tied_equiv", "n_both_censored", "n_cens_k_only",
           "n_cens_39_only", "q25_rho", "median_rho", "q75_rho", "hl_rho", "ci_low", "ci_high", "p_diff", "p_equiv",
           "min_p_diff", "min_p_equiv", "testable_diff", "testable_equiv", "p_diff_holm", "p_equiv_holm",
           "reject_diff", "reject_equiv", "claim"]
RERUNS = {"without_k_only": "rr_num", "without_39_only": "rr_den"}


# --- the versions ------------------------------------------------------------------------------

@lru_cache(maxsize=4096)
def _wilcoxon(series: bytes, **kwargs):
    return wilcoxon(np.frombuffer(series), **kwargs)


def load(sha, path, name) -> types.ModuleType:
    """The committed bytes of one module, run in a new module object. Nothing is written into src.

    Every version calls the same scipy function. An input with the same bytes goes to scipy once."""
    source = K._head(sha, path)
    if source is None:
        raise SystemExit(f"{path} is not at {sha}")
    module = types.ModuleType(name)
    exec(compile(source, f"{sha[:7]}:{path}", "exec"), module.__dict__)
    module.wilcoxon = lambda d, **kwargs: _wilcoxon(np.asarray(d, float).tobytes(), **kwargs)
    return module


@cache
def versions() -> dict:
    out = {"A_before": load(A_BEFORE, A_PATH, "a_before")}
    if A_AFTER:
        out["A_after"] = load(A_AFTER, A_PATH, "a_after")
    return out | {"B": load(B_SHA, B_PATH, "b_primary")}


def check_sources() -> None:
    """Both A versions import protocol and run_length_k from this tree, so only stats.py may differ."""
    for sha in filter(None, (A_BEFORE, A_AFTER)):
        other = set(K._git("diff", "--name-only", sha, "HEAD", "--", "src", "protocol/protocol.yaml").split())
        if other - {A_PATH}:
            raise SystemExit(f"HEAD and {sha[:7]} differ outside stats.py: {sorted(other - {A_PATH})}")


# --- one table per version, with common column names --------------------------------------------

def a_claim(row) -> str:
    """The claim table of A10 from the decisions of one cell. A writes no claim; the words are those of B."""
    if not (row.testable_diff or row.testable_equiv):
        return "descriptive only: not testable at this n"
    if not row.reject_diff:
        return "inside the margin" if row.reject_equiv else "not shown"
    side = np.round(np.log(row.hl_rho), 12)
    if abs(side) > np.round(MARGIN, 12):
        return "later" if side > 0 else "earlier"
    return "small difference, not attributed to the features" + ("; inside the margin" if row.reject_equiv else "")


def a_name(column: str) -> str:
    for arm in ("num", "den"):
        tag = f"_no_{arm}_censored"
        if tag in column:
            column = f"rr_{arm}_" + column.replace(tag, "")
    return column.replace("tost", "equiv")


def a_table(S, rho, cfg, n_boot=0) -> pd.DataFrame:
    t = S.primary(rho, cfg, n_boot).set_index(["selector", "k"])
    out = t[list(A_NAMES)].rename(columns=A_NAMES)
    out["n_zero_equiv"] = t.tost_zeros_low + t.tost_zeros_high
    out["n_tied_equiv"] = t[["tost_ties_low", "tost_ties_high"]].max(axis=1)
    for column in t.columns:
        if column.startswith(("p_", "min_p_")):
            out[a_name(column)] = t[column]
    out["reject_diff"] = t.diff_result == "H0 rejected"
    out["reject_equiv"] = t.tost_result == "equivalent"
    out["claim"] = [a_claim(row) for row in out.itertuples()]

    # what A does not write itself, from A's own functions on the same pairs
    used = rho[(rho.detector == S.PRIMARY_DETECTOR) & (rho.family == S.PRIMARY_FAMILY) & rho.matched
               & ~(rho.censored_k & rho.censored_39)]
    reruns = "rr_num_min_p_diff" in out         # A_before gives no attainable p for a rerun
    intervals, estimates = {}, {"num": {}, "den": {}}
    for key, c in used.groupby(["selector", "k"]):
        d = S._r(np.log(c.rho.to_numpy(float)))
        if n_boot and len(d) < S.MIN_N:
            intervals[key] = np.exp(S.hl_interval(d, c.device_id, n_boot))
        if reruns:
            for arm, one, other in (("num", c.censored_k, c.censored_39), ("den", c.censored_39, c.censored_k)):
                kept = d[~(one & ~other).to_numpy(bool)]
                if len(kept):
                    estimates[arm][key] = float(np.exp(S.hodges_lehmann(kept)))
    if n_boot:
        out[["short_ci_low", "short_ci_high"]] = [intervals.get(key, (math.nan, math.nan)) for key in out.index]
    for arm in estimates if reruns else ():
        rerun = pd.DataFrame({"hl_rho": [estimates[arm].get(key, math.nan) for key in out.index]}, index=out.index)
        for test in ("diff", "equiv"):
            rerun[f"testable_{test}"] = out[f"rr_{arm}_min_p_{test}"] <= THRESHOLD
            rerun[f"reject_{test}"] = rerun[f"testable_{test}"] & (out[f"rr_{arm}_p_{test}_holm"] <= 0.05)
        rerun["claim"] = [a_claim(row) for row in rerun.itertuples()]
        out = out.join(rerun.add_prefix(f"rr_{arm}_"))
    return out


def b_pairs(rho) -> pd.DataFrame:
    out = rho.rename(columns={"device_id": "device", "censored_k": "cens_k", "censored_39": "cens_39"})
    return out.assign(both_censored=out.cens_k & out.cens_39)


def b_runs(delays, pairs, attacks) -> pd.DataFrame:
    """The delay rows under B's column names, with the matched flag of A9 section 5."""
    key = ["device_id", "detector", "selector", "held_out_family", "k"]
    t = (delays.merge(pairs[key + ["status"]], on=key, how="left")
         .merge(attacks[["attack_id", "capture_id"]], on="attack_id", how="left"))
    return t.assign(matched=t.status == "matched").rename(
        columns={"device_id": "device", "capture_id": "capture", "censoring_value_s": "censoring_s"})


def b_table(B, rho, cfg) -> pd.DataFrame:
    pairs = b_pairs(rho)
    out = B.primary(pairs, cfg).set_index(["selector", "k"])[B_NAMES]
    B.BOOTSTRAPS = 1            # no interval of a rerun is compared
    for name, t in B.censoring_reruns(pairs, cfg).items():
        t = t.set_index(["selector", "k"])
        for column in ("hl_rho", "claim", *(c.format(test) for test in ("diff", "equiv") for c in (
                "p_{}", "p_{}_holm", "min_p_{}", "testable_{}", "reject_{}"))):
            out[f"{RERUNS[name]}_{column}"] = t[column]
    return out


def tables(vers, rhos, cfg, n_boot) -> dict:
    """version -> its 30 cells. rhos: one rho table, or one per version. n_boot 0: intervals are not compared."""
    out = {}
    for name, V in vers.items():
        rho = rhos[name] if isinstance(rhos, dict) else rhos
        if name == "B":
            V.BOOTSTRAPS = n_boot or 1
            t = b_table(V, rho, cfg)
        else:
            t = a_table(V, rho, cfg, n_boot)
        out[name] = t if n_boot else t.drop(columns=["ci_low", "ci_high"])
    return out


# --- the comparison ----------------------------------------------------------------------------

def same(a, b) -> bool:
    """Floats to a relative TOL; counts, flags, decisions and words exactly (TOL cannot merge two small integers)."""
    if isinstance(a, str) or isinstance(b, str):
        return a == b
    return math.isclose(a, b, rel_tol=TOL) or (math.isnan(a) and math.isnan(b))


def holm_ref(p) -> list:
    """Holm over 30, written here, so a wrong Holm step of a version does not pass as a class. NaN stays NaN."""
    out, top = [math.nan] * len(p), 0.0
    for rank, (value, i) in enumerate(sorted((v, i) for i, v in enumerate(p) if not math.isnan(v))):
        top = max(top, (30 - rank) * value)
        out[i] = min(1.0, top)
    return out


def _tags(raw: str) -> tuple[str, str]:
    """The columns with the attainable p and the testability of a raw p column."""
    head, test = raw.removesuffix("_worst").split("p_", 1)
    return f"{head}min_p_{test}", f"{head}testable_{test}"


def _plain(value):
    return value.item() if hasattr(value, "item") else value


def compare(x: pd.DataFrame, y: pd.DataFrame, pair) -> list[dict]:
    """Each differing value of two tables, with its class or "unexplained". pair: the two version names."""
    other = x.index.symmetric_difference(y.index)
    if len(other):
        return [{"cell": key, "quantity": "rows", "class": UNEXPLAINED, "x": key in x.index, "y": key in y.index}
                for key in other]
    y = y.loc[x.index]
    alone = set(x.columns) ^ set(y.columns)
    if alone - ONE_SIDED:
        raise ValueError(f"columns on one side only: {sorted(alone - ONE_SIDED)}")
    shared = [c for c in x.columns if c in y.columns]
    found = {c: [i for i, (a, b) in enumerate(zip(x[c], y[c])) if not same(a, b)] for c in shared}
    real_p, against_b = pair[0] == "A_before", pair[1] == "B"
    cls = {}

    for column in (c for c in shared if c.endswith("_holm") and found[c]):
        raw = column.removesuffix("_holm")
        min_col, flag = _tags(raw)
        p = y[raw].to_numpy(float)
        testable = (y[flag] if flag in y else y[min_col] <= THRESHOLD).to_numpy(bool)
        mixed = bool((~np.isnan(p) & ~testable).any())      # the family has a tested cell that is not testable
        want_x = holm_ref(x[raw].tolist())
        want_y = holm_ref(np.where(testable | np.isnan(p), p, 1.0).tolist())
        for i in found[column]:
            a, b = x[column].iloc[i], y[column].iloc[i]
            if against_b and math.isnan(x[raw].iloc[i]) and math.isnan(p[i]):
                if math.isnan(a) and b == 1:
                    cls[column, i] = UNTESTED
            elif (real_p and mixed and all(same(x[c].iloc[i], y[c].iloc[i]) for c in (raw, min_col, flag)
                                           if c in x and c in y)
                  and same(a, want_x[i]) and same(b, want_y[i])):
                cls[column, i] = HOLM

    for test in ("diff", "equiv"):
        column, holm = f"reject_{test}", f"p_{test}_holm"
        for i in found.get(column, []):
            if cls.get((holm, i)) == HOLM and all(
                    t[column].iloc[i] == (t[f"testable_{test}"].iloc[i] and t[holm].iloc[i] <= 0.05) for t in (x, y)):
                cls[column, i] = HOLM

    for i in found.get("claim", []):
        steady = all(same(x[c].iloc[i], y[c].iloc[i]) for c in ("hl_rho", "testable_diff", "testable_equiv"))
        if (steady and any(cls.get((f"reject_{t}", i)) == HOLM for t in ("diff", "equiv"))
                and all(t.claim.iloc[i] == a_claim(t.iloc[i]) for t in (x, y))):
            cls["claim", i] = HOLM

    if against_b:
        for column in (c for c in ("ci_low", "ci_high") if c in shared):
            for i in found[column]:
                a, b = x.iloc[i], y.iloc[i]
                if a.n != b.n:
                    continue
                if a.n < 5 and math.isnan(a[column]) and same(a.get(f"short_{column}", math.nan), b[column]):
                    cls[column, i] = SHORT
                elif (a.n >= 5 and a.n_devices == 1 and math.isnan(b[column])
                      and same(a.ci_low, a.hl_rho) and same(a.ci_high, a.hl_rho)):
                    cls[column, i] = ONE_DEVICE

    return [{"cell": x.index[i], "quantity": c, "class": cls.get((c, i), UNEXPLAINED), "x": _plain(x[c].iloc[i]),
             "y": _plain(y[c].iloc[i])} for c in shared for i in found[c]]


# --- hand-worked cases: every expected value comes from arithmetic ------------------------------

def hand_cases() -> list:
    """(name, cells in grid order, n_boot, expected). A cell: ratios, and positions num, den, unmatched.

    expected: group -> {cell: {quantity: value}}. Groups: "all"; "old" (A_before) and "new" (A_after, B) for the two
    Holm rules; "A" (both A versions) and "B"."""
    nan, erfc = math.nan, math.erfc
    one = lambda ratios, **kw: [dict(ratios=list(ratios), **kw)]
    cases = [
        ("1 five positive pairs", one(1.1 + 0.1 * np.arange(5)), 0,
         {"all": {0: dict(n=5, p_diff=2 / 32, testable_diff=False, reject_diff=False)}}),
        ("2 twelve positive pairs", one(1.5 + 0.1 * np.arange(12)), 0,
         {"all": {0: dict(p_diff=2 / 2 ** 12, testable_diff=True, p_diff_holm=30 * 2 / 2 ** 12, reject_diff=True)}}),
        ("3 one zero pair", one(np.exp(np.arange(5.0))), 0,
         {"all": {0: dict(n_zero=1, p_diff=erfc(7 / math.sqrt(13.5) / math.sqrt(2)), testable_diff=False)}}),
        ("4 two tied pairs", one([1.5, 1 / 1.5, 2.0]), 0,
         {"all": {0: dict(n=3, n_zero=0, n_tied=2, p_diff=nan, p_equiv=nan)}}),
        ("5 eleven pairs with rho = 1", one([1.0] * 11), 0,
         {"all": {0: dict(n_zero=11, p_diff=1.0, min_p_diff=1.0, testable_diff=False, min_p_equiv=1 / 2 ** 11,
                          p_equiv=erfc(math.sqrt(11 / 2)) / 2, testable_equiv=True, reject_equiv=True,
                          claim="inside the margin")}}),
        ("6 thirteen pairs at 1.25", one([1.25] * 13), 0,
         {"all": {0: dict(n_zero_equiv=13, p_equiv=1.0, testable_equiv=False, reject_equiv=False)}}),
        ("6 thirteen pairs at 0.8", one([0.8] * 13), 0,
         {"all": {0: dict(n_zero_equiv=13, p_equiv=1.0, testable_equiv=False, reject_equiv=False)}}),
        ("7 logs ln2 x (1, 2, 4)", one([2.0, 4.0, 16.0]), 0,
         {"all": {0: dict(hl_rho=2 ** 2.25, p_diff=nan, p_equiv=nan)}}),
        ("8 censoring", one(2.0 + 0.1 * np.arange(14), num=(0, 1, 2), den=(0, 3)), 0,
         {"all": {0: dict(n=13, n_both_censored=1, n_cens_k_only=2, n_cens_39_only=1, p_diff=2 / 2 ** 13,
                          rr_num_p_diff=2 / 2 ** 11, rr_den_p_diff=2 / 2 ** 12,
                          rr_num_p_diff_holm=30 * 2 / 2 ** 11, rr_den_p_diff_holm=30 * 2 / 2 ** 12)}}),
        ("9 four attacks", one([2.0, 3.0, 4.0, 5.0]), 0,
         {"all": {0: dict(n=4, p_diff=nan, p_equiv=nan, testable_diff=False, testable_equiv=False,
                          claim="descriptive only: not testable at this n")}}),
        ("10 one device", one(np.exp(0.1 * np.arange(1, 13)), one_device=True), 200,
         {"all": {0: dict(hl_rho=math.exp(0.65))},
          "A": {0: dict(ci_low=math.exp(0.65), ci_high=math.exp(0.65))},
          "B": {0: dict(ci_low=nan, ci_high=nan)}}),
        ("12 unmatched pairs", one(1.5 + 0.1 * np.arange(14), unmatched=(0, 1, 2)), 0,
         {"all": {0: dict(n=11, p_diff=2 / 2 ** 11)}}),
    ]
    # 11: 19 strong cells, one weak (not testable), one at the edge, nine with four attacks (C3)
    strong = dict(ratios=list(np.exp(0.001 * np.arange(1, 32))))
    four = dict(ratios=[2.0, 3.0, 4.0, 5.0])
    for test, weak_n, weak, edge, strong_p, weak_p, edge_p in (
            ("diff", 10, np.exp(0.01 * np.arange(1, 11)),
             np.exp(0.01 * np.arange(1, 13) * np.where(np.arange(1, 13) == 5, -1, 1)),
             2 / 2 ** 31, 2 / 2 ** 10, 20 / 4096),
            ("equiv", 9, np.exp(0.01 * np.arange(1, 10)),
             1.25 * np.exp(-0.01 * np.arange(1, 12) * np.where(np.arange(1, 12) == 5, -1, 1)),
             1 / 2 ** 31, 1 / 2 ** 9, 10 / 2048)):
        p, holm, reject = f"p_{test}", f"p_{test}_holm", f"reject_{test}"
        cells = [strong] * 19 + [dict(ratios=list(weak)), dict(ratios=list(edge))] + [four] * 9
        cases.append((f"11 Holm, {test}, weak cell of {weak_n}", cells, 0, {
            "all": {0: {holm: 30 * strong_p, reject: True},
                    19: {p: weak_p, f"testable_{test}": False, reject: False},
                    20: {p: edge_p, f"testable_{test}": True}},
            "old": {19: {holm: 11 * weak_p}, 20: {holm: 10 * edge_p, reject: True}},
            "new": {19: {holm: 1.0}, 20: {holm: 11 * edge_p, reject: False}},
            "A": {21: {holm: nan}}, "B": {21: {holm: 1.0}}}))
    return cases


def cells_to_rho(cells, cfg) -> pd.DataFrame:
    _, selectors, ks = _grid(cfg)
    rows = [{"selector": s, "k": k, "attack_id": f"a{i:02d}", "device_id": "d0" if c.get("one_device") else f"d{i % 8}",
             "rho": ratio, "matched": i not in c.get("unmatched", ()), "censored_k": i in c.get("num", ()),
             "censored_39": i in c.get("den", ())}
            for (s, k), c in zip(product(selectors, ks), cells) for i, ratio in enumerate(c["ratios"])]
    return _rho_columns(pd.DataFrame(rows))


GROUPS = {"A_before": ("all", "old", "A"), "A_after": ("all", "new", "A"), "B": ("all", "new", "B")}


def run_hand(vers, cfg, part) -> list[dict]:
    """Check each version against the known answers, and compare the versions on the same cases."""
    rows = []

    def check(case, version, cell, quantity, expected, got):
        rows.append({"case": case, "version": version, "cell": cell, "quantity": quantity, "expected": expected,
                     "got": _plain(got), "ok": bool(same(expected, got))})

    for name, cells, n_boot, expected in hand_cases():
        out = tables(vers, cells_to_rho(cells, cfg), cfg, n_boot)
        for version, t in out.items():
            for group in GROUPS[version]:
                for cell, values in expected.get(group, {}).items():
                    for quantity, value in values.items():
                        check(name, version, cell, quantity, value, t[quantity].iloc[cell])
        for x, y in PAIRS:
            if x in out and y in out:
                tally(part, "hand", name, (x, y), out[x], out[y])
    return rows + ceiling_case(vers, cfg)


def ceiling_case(vers, cfg) -> list[dict]:
    """Case 13: the recon attacks of attacks.csv, every delay 10 s. 8(g) flags a ceiling below 1.25."""
    case = "13 ceiling"
    detectors, selectors, ks = _grid(cfg)
    a = pd.read_csv(STAGE1 / "attacks.csv")
    a = a[(a.family == "recon") & a["counts"]]
    first = a.first_attacker_packet_after_capture_start_s
    observable, activity = a.capture_seconds - first, a.attacker_active_s + 10
    low = lambda limit: int((10 * np.floor(limit / 10) / 10 < 1.25).sum())
    rows = [{"case": case, "version": "arithmetic", "cell": 0, "quantity": quantity, "expected": want, "got": got,
             "ok": want == got} for quantity, want, got in
            (("primary", 1, low(observable)), ("activity limit alone", 4, low(activity)),
             ("activity and capture limit", 5, low(np.minimum(observable, activity))))]

    arms = pd.DataFrame([("none", 39)] + list(product(selectors, ks)), columns=["selector", "k"])
    delays = (a.merge(pd.DataFrame({"detector": detectors}), how="cross").merge(arms, how="cross")
              .merge(pd.DataFrame({"seed": P.require(cfg, "selection.seeds")}), how="cross"))
    start = delays.first_attacker_packet_after_capture_start_s
    delays = delays.assign(held_out_family=np.where(delays.k < 39, delays.family, "none"), delay_s=10.0,
                           detected_within_horizon=True, censoring_value_s=1800.0, delay_origin_t=np.floor(start),
                           observable_s=delays.capture_seconds - start)
    delays = delays[["attack_id", "family", "device_id", "detector", "selector", "held_out_family", "k", "seed",
                     "delay_s", "detected_within_horizon", "censoring_value_s", "delay_origin_t",
                     "attacker_active_s", "observable_s"]]
    pairs = pd.DataFrame(list(product(sorted(set(a.device_id)), detectors, selectors, ["recon"], ks)),
                         columns=["device_id", "detector", "selector", "held_out_family", "k"])
    pairs = pairs.assign(alarms=100, alarms_39=100, ratio=1.0, ratio_39=1.0, false_alarms_per_hour=2.0,
                         false_alarms_per_hour_39=2.0, not_confirmed=False, status="matched")

    count = lambda t: int(t[(t.detector == "conformal_e") & (t.selector == "mi") & (t.k == 6)].low_ceiling.sum())
    for version, V in vers.items():
        if version == "B":          # B has no activity limit
            got = {"primary": (1, count(V.prepare(b_runs(delays, pairs, a))))}
        else:
            got = {"primary": (1, count(V.attack_rho(delays, pairs, a, cfg))),
                   "activity censoring": (5, count(V.attack_rho(delays, pairs, a, cfg, activity=True)))}
        # known: A_before has no activity limit in the ceiling. Any other wrong count fails the run.
        rows += [{"case": case, "version": version, "cell": 0, "quantity": q, "expected": want, "got": n,
                  "ok": want == n, "known": (version, q, n) == ("A_before", "activity censoring", 1)}
                 for q, (want, n) in got.items()]
    return rows


# --- random settings ---------------------------------------------------------------------------

def _grid(cfg):
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL]
    return P.require(cfg, "detectors.names"), P.require(cfg, "selection.selectors"), ks


def _rho_columns(t):
    return t.assign(detector="conformal_e", family="recon", not_confirmed=False, low_ceiling=False)


def random_rho(rng, setting, cfg) -> pd.DataFrame:
    """One dataset of 30 cells. corner: each cell draws a shape and a censoring type; else log rho is symmetric."""
    _, selectors, ks = _grid(cfg)
    code = np.repeat(np.arange(len(SIZES)), SIZES)
    n = len(code)
    frames = []
    for selector, k in product(selectors, ks):
        matched = np.ones(n, bool)
        num = den = np.zeros(n, bool)
        shape = "matched"
        if setting in CENTRE:
            rho = np.exp(CENTRE[setting] + rng.normal(0, 0.3, n))
        else:
            shape = str(rng.choice(SHAPES))
            rho = np.exp(rng.choice([0, 0.05, -0.1, 0.22, -0.22, 0.4, -0.5, 1.0])
                         + rng.normal(0, rng.choice([0.02, 0.1, 0.3, 1.0]), n))
            if shape == "rho1":
                rho = np.ones(n)
            elif shape == "three_rho":
                rho = rng.choice([0.8, 1.0, 1.25], n, p=rng.dirichlet((1, 1, 1)))
            elif shape == "grid10":                     # delays of 10 to 50 s: ties and zeros
                rho = 10 * rng.integers(1, 6, n) / (10 * rng.integers(1, 6, n))
            elif shape == "unmatched":
                matched = ~np.isin(code, rng.choice(len(SIZES), rng.integers(1, 5), replace=False))
            elif shape in ("n1_4", "n5_13"):
                low, high = (1, 5) if shape == "n1_4" else (5, 14)
                matched = np.isin(np.arange(n), rng.choice(n, rng.integers(low, high), replace=False))
            elif shape == "one_device":
                matched = code == rng.integers(2)       # the two devices with 5 attacks
            kind = rng.choice(["none", "k", "39", "both", "mixed"])
            share = rng.choice([0.1, 0.3, 0.7])
            hit = rng.random(n) < share
            if kind == "k":
                num = hit
            elif kind == "39":
                den = hit
            elif kind == "both":
                num = den = hit
            elif kind == "mixed":
                num, den = hit, rng.random(n) < share
        frames.append(pd.DataFrame({"shape": shape, "selector": selector, "k": k,
                                    "attack_id": [f"a{i:02d}" for i in range(n)], "device_id": [f"d{c}" for c in code],
                                    "rho": rho, "matched": matched, "censored_k": num, "censored_39": den}))
    return _rho_columns(pd.concat(frames, ignore_index=True))


def seen_in(rho) -> dict:
    """Cells per shape and matched pairs per censoring type; only what occurs."""
    out = rho.drop_duplicates(["selector", "k"])["shape"].value_counts().to_dict()
    for name, hit in (("censored_k_only", rho.censored_k & ~rho.censored_39),
                      ("censored_39_only", rho.censored_39 & ~rho.censored_k),
                      ("censored_both", rho.censored_k & rho.censored_39)):
        out[name] = int((hit & rho.matched).sum())
    return {name: int(n) for name, n in out.items() if n}


@cache
def _base():
    from test_stats import world

    return world(P.load())


PAIR_NAMES = {"delay_k_s": "d_k", "delay_39_s": "d_39", "n_seeds_missed_k": "n_missed_k",
              "n_seeds_missed_39": "n_missed_39", "censored_k": "cens_k", "censored_39": "cens_39"}
PAIR_COLUMNS = ["d_k", "d_39", "n_missed_k", "n_missed_39", "cens_k", "cens_39", "rho", "matched", "ceiling",
                "low_ceiling"]


def vary_observable(delays, rng) -> pd.DataFrame:
    """One observable_s per attack, at or near 1.25 x the k = 39 delay of one detector. random_world has only 2000."""
    full = delays[delays.k == K.K_FULL]
    d_39 = full.delay_s.fillna(full.censoring_value_s).groupby([full.attack_id, full.detector]).mean().unstack()
    near = 1.25 * d_39.to_numpy()[np.arange(len(d_39)), rng.integers(d_39.shape[1], size=len(d_39))]
    values = np.maximum(near + rng.choice([-10.0, 0.0, 3.7, 10.0], len(d_39)), 1.0)
    return delays.assign(observable_s=delays.attack_id.map(dict(zip(d_39.index, values))))


def ceilings_in(rows) -> dict:
    """Pairs of attack and arm at the limit 1.25, below it, and below it only because of the floor to 10 s."""
    low = rows.ceiling < 1.25
    out = dict(zip(CEILINGS, (rows.ceiling == 1.25, low, low & (rows.observable_s / rows.d_39 >= 1.25))))
    return {name: int(hit.sum()) for name, hit in out.items() if hit.any()}


def pair_rows(rhos) -> dict:
    """version -> its pair rows under common names, indexed for the comparison."""
    key = ["detector", "selector", "family", "k", "attack_id"]
    return {name: (t if name == "B" else t.rename(columns=PAIR_NAMES)).set_index(key)[PAIR_COLUMNS].sort_index()
            for name, t in rhos.items()}


def seeds_dataset(vers, cfg, i) -> tuple[dict, dict]:
    """random_world through attack_rho and prepare: (rho per version, its rows indexed for the comparison)."""
    from test_statistics_reference import random_world

    delays, pairs, attacks = random_world(cfg, _base(), i)
    delays = vary_observable(delays, np.random.default_rng(
        np.random.SeedSequence([SEED, list(SETTINGS).index("seeds"), i])))
    rhos = {name: V.prepare(b_runs(delays, pairs, attacks)) if name == "B"
            else V.attack_rho(delays, pairs, attacks, cfg) for name, V in vers.items()}
    return rhos, pair_rows(rhos)


# --- the run -----------------------------------------------------------------------------------

def empty() -> dict:
    return {"compared": {}, "counts": {}, "decisions": [], "seen": {}, "shares": {}}


def merge(total, part) -> None:
    for key, n in part["compared"].items():
        total["compared"][key] = total["compared"].get(key, 0) + n
    for key, (n, largest, first) in part["counts"].items():
        have = total["counts"].get(key)
        if have:
            both = [v for v in (have[1], largest) if v is not None]
            n, largest, first = have[0] + n, max(both, default=None), have[2]
        total["counts"][key] = [n, largest, first]
    total["decisions"] += part["decisions"]
    for name, n in part["seen"].items():
        total["seen"][name] = total["seen"].get(name, 0) + n
    for key, values in part["shares"].items():
        total["shares"][key] = [a + b for a, b in zip(total["shares"].get(key, [0] * len(values)), values)]


def tally(total, setting, dataset, pair, x, y) -> None:
    name = "/".join(pair)
    part = empty()
    same_rows = not len(x.index.symmetric_difference(y.index))      # else compare() stops at the rows
    part["compared"] = {f"{name}|{setting}|rows": len(x.index.union(y.index))} | {
        f"{name}|{setting}|{c}": len(x) for c in x.columns if c in y.columns and same_rows}
    for d in compare(x, y, pair):
        cell, a, b = [_plain(v) for v in d["cell"]], d["x"], d["y"]
        gap = None
        if not isinstance(a, str) and math.isfinite(a) and math.isfinite(b):
            gap = float(abs(a - b))
        where = "case" if setting == "hand" else "dataset"
        example = f"{setting} {where} {dataset}, cell {'/'.join(map(str, cell))}: {a!r} against {b!r}"
        merge(part, empty() | {"counts": {f"{name}|{setting}|{d['quantity']}|{d['class']}": [1, gap, example]}})
        if d["quantity"].endswith(("reject_diff", "reject_equiv", "claim")):
            part["decisions"].append([name, setting, dataset, *cell, d["quantity"], a, b, d["class"]])
    merge(total, part)


def compute(setting, start, stop) -> dict:
    cfg, vers, total = P.load(), versions(), empty()
    for i in range(start, stop):
        rows = None
        if setting == "seeds":
            rhos, rows = seeds_dataset(vers, cfg, i)
            merge(total, empty() | {"seen": ceilings_in(rhos["B"])})
            out = tables(vers, rhos, cfg, 0)
        else:
            rng = np.random.default_rng(np.random.SeedSequence([SEED, list(SETTINGS).index(setting), i]))
            rho = random_rho(rng, setting, cfg)
            out = tables(vers, rho, cfg, 2000 if setting == "corner" and i < INTERVALS else 0)
            if setting == "corner":
                merge(total, empty() | {"seen": seen_in(rho)})
        for x, y in PAIRS:
            if x in out and y in out:
                if rows:
                    tally(total, setting, i, (x, y), rows[x], rows[y])
                tally(total, setting, i, (x, y), out[x], out[y])
        merge(total, empty() | {"shares": {
            f"{setting}|{name}": [1, int(t.reject_diff.any()), int(t.reject_equiv.any()), float(t.reject_diff.mean())]
            for name, t in out.items()}})
    return total


def saved(path: Path, tag: str, compute) -> dict:
    """The stored result of one unit, or compute() stored with a temporary file and a replace."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if data.get("tag") != tag:
        data = {"tag": tag, "out": compute()}
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, path)
    return data["out"]


def chunk(task) -> dict:
    setting, start, stop, tag = task
    return saved(RAW / f"{setting}_{start}.json", tag, lambda: compute(setting, start, stop))


def bad_inputs(vers, cfg) -> list[tuple]:
    """(input, {version: "refused" or "accepted"}, {pair: result}) for eight faults and the input without a fault.

    The result of two versions that accept an input is the first difference of each quantity. On the grid that is not
    30 cells it has no class, because the class conditions need 30."""
    from test_stats import world

    delays, pairs, attacks = world(cfg)
    a = attacks.attack_id.iloc[0]
    one = delays.index[(delays.attack_id == a) & (delays.k == 6)][0]
    whole = (delays.attack_id == a) & (delays.selector == "mi") & (delays.k == 6)
    faults = {
        "no fault": delays,
        "missing seed": delays.drop(index=one),
        "duplicate row": pd.concat([delays, delays.loc[[one]]]),
        "no k = 39 arm": delays[~((delays.attack_id == a) & (delays.k == 39))],
        "one arm missing at one k": delays[~whole],
        "two censoring values": delays.assign(
            censoring_value_s=delays.censoring_value_s.mask(delays.index == one, 900.0)),
        "delay later than the censoring value": delays.assign(delay_s=delays.delay_s.mask(delays.index == one, 2000.0)),
    }
    fewer = copy.deepcopy(cfg)
    fewer["selection"]["k_grid"] = [39, 30, 24]

    def outcome(fault, make, c=cfg, with_rows=False):
        rhos = {}
        for name, V in vers.items():
            try:
                rho = make(name, V)
                V.primary(b_pairs(rho), c) if name == "B" else V.primary(rho, c, n_boot=0)
            except Exception:   # any stop of the version counts as a refusal; "no fault" shows the call works
                continue
            rhos[name] = rho
        both = [tables({name: vers[name] for name in rhos}, rhos, c, 0)] + ([pair_rows(rhos)] if with_rows else [])
        results = {}
        for x, y in PAIRS:
            if x in rhos and y in rhos:
                first = {}
                for d in (d for t in both for d in compare(t[x], t[y], (x, y))):
                    first.setdefault(d["quantity"], d if c is cfg else d | {"class": ""})
                results[f"{x}/{y}"] = list(first.values())
        return fault, {name: "accepted" if name in rhos else "refused" for name in vers}, results

    vers["B"].BOOTSTRAPS = 1
    out = [outcome(fault, lambda name, V: V.prepare(b_runs(d, pairs, attacks)) if name == "B"
                   else V.attack_rho(d, pairs, attacks, cfg), with_rows=True) for fault, d in faults.items()]
    rho = vers["A_before"].attack_rho(delays, pairs, attacks, cfg)
    twice = pd.concat([rho, rho[(rho.detector == "conformal_e") & (rho.family == "recon")].iloc[[0]]])
    out.append(outcome("duplicate attack in a cell", lambda *_: twice))
    out.append(outcome("grid that is not 30 cells", lambda *_: rho, fewer))
    return out


def result_words(found) -> str:
    """The differences of one pair on one bad input. A difference without a class word has no class."""
    return ", ".join(d["quantity"] + (f", {d['class']}" if d["class"] in CLASSES else "")
                     + f" ({d['x']} against {d['y']})" for d in found) or "equal"


def failures(total, hand, repeat_ok, bad) -> list[str]:
    out = []
    n = sum(v[0] for key, v in total["counts"].items() if key.endswith(f"|{UNEXPLAINED}"))
    if n:
        out.append(f"{n:,} {UNEXPLAINED} differences")
    wrong = sum(not r["ok"] and not r.get("known") for r in hand)
    if wrong:
        out.append(f"{wrong} hand case values are wrong")
    missing = [c for c in REQUIRED if not total["seen"].get(c)]
    if missing:
        out.append(f"required cases that never occurred: {', '.join(missing)}")
    if any("refused" in words.values() or any(d["class"] == UNEXPLAINED for found in results.values() for d in found)
           for fault, words, results in bad if fault == "no fault"):
        out.append("the versions do not agree on the input without a fault")
    if not repeat_ok:
        out.append("the same chunk computed twice gives another output")
    return out


def _table(head: list, rows: list) -> str:
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
                     + ["| " + " | ".join(str(v).replace("|", "/") for v in row) + " |" for row in rows])


def summed(total) -> dict:
    """(version pair, quantity, class) -> [values that differ, first example], over all settings."""
    out = {}
    for key, (n, _, first) in total["counts"].items():
        name, _, quantity, cls = key.split("|")
        have = out.setdefault((name, quantity, cls), [0, first])
        have[0] += n
    return out


def csv_bytes(total) -> tuple[bytes, bytes]:
    rows = []
    for key, n in total["compared"].items():
        found = [(k.rsplit("|", 1)[1], v) for k, v in total["counts"].items() if k.rsplit("|", 1)[0] == key]
        for cls, (different, largest, first) in found or [("", (0, None, ""))]:
            rows.append([*key.split("|"), cls, n, different, largest, first])
    counts = pd.DataFrame(rows, columns=["version_pair", "setting", "quantity", "class", "n_compared", "n_different",
                                         "largest_difference", "first_example"])
    decisions = pd.DataFrame(total["decisions"], columns=["version_pair", "setting", "dataset", "selector", "k",
                                                          "quantity", "first", "second", "class"])
    return tuple(t.to_csv(index=False, lineterminator="\n").encode() for t in (counts, decisions))


def report(total, hand, bad, failed, counts_csv, decisions_csv) -> str:
    refs = (("A_before", A_BEFORE, A_PATH), ("A_after", A_AFTER, A_PATH), ("B", B_SHA, B_PATH))
    commits = [(v, sha, path, K._git("rev-parse", f"{sha}:{path}")) for v, sha, path in refs]
    diffs = summed(total)
    hands = {}
    for r in hand:
        key = (r["case"], r["version"])
        word = "yes" if r["ok"] else "NO, known defect" if r.get("known") else "NO"
        hands[key] = max(hands.get(key, "yes"), word, key=("yes", "NO, known defect", "NO").index)
    shares = []
    for setting, label, i in (("null", "datasets with a difference in any cell (a false one)", 1),
                              ("margin", "datasets with an equivalence in any cell (a false one)", 2),
                              ("effect", "cells with a confirmed difference", 3)):
        for key, values in total["shares"].items():
            if key.startswith(setting + "|"):
                p = values[i] / values[0]
                error = "-" if setting == "effect" else f"{math.sqrt(p * (1 - p) / values[0]):.4f}"
                shares.append((setting, key.split("|")[1], label, f"{p:.4f}", error))
    alike = {setting: len({row[3] for row in shares if row[0] == setting}) == 1 for setting in CENTRE}
    names = list(bad[0][1])
    bad_rows = [(fault, *(words[n] for n in names),
                 "; ".join(f"{pair}: {result_words(found)}" for pair, found in results.items()) or "-")
                for fault, words, results in bad]
    known = {r["version"]: r["got"] for r in hand if (r["case"], r["quantity"]) == ("13 ceiling", "activity censoring")}
    differences = [(*key, f"{n:,}", first) for key, (n, first) in sorted(diffs.items())]
    if any(r.get("known") for r in hand):
        differences.append(("A_before/A_after", "attacks with a low ceiling, 8(g)", "known defect of A_before", 1,
                            f"hand case 13 ceiling: {known['A_before']} against {known.get('A_after', 5)}"))
    notes = f"""
The values of null and margin are estimates from {SETTINGS["null"][0]:,} datasets each.
"""
    there = {(key.split("|")[2], key.split("|")[3]) for key in total["counts"] if key.split("|")[1] in CENTRE}
    if (alike["null"] and alike["margin"]
            and not {q for q, _ in there} & {"p_diff_holm", "p_equiv_holm", "reject_diff", "reject_equiv", "claim"}):
        notes += """
In null, margin and effect, each cell has 31 pairs without censoring, zeros or ties. So each cell is testable in both
tests, and the two Holm rules give the same adjusted values. The equal error rates hold by construction.
They are no evidence for a choice between the versions.
"""
    if any(cls == HOLM for _, cls in there):
        notes += f"""
The Holm rules differ there only in these quantities: {", ".join(sorted(q for q, cls in there if cls == HOLM))}.
"""
    if alike["effect"]:
        notes += """
Each version confirms the same share of cells in effect. This setting does not separate the versions.
"""
    text = f"""# Primary test: comparison of the versions on synthetic data

Synthetic data only. `scripts/primary_test_comparison.py` writes this file; do not edit it.

Result: {"; ".join(failed) if failed else "every difference in the hand cases and random settings has a class. "
         "Every hand case holds, except the ceiling count of A_before under activity censoring"}.

## Versions

{_table(["Version", "Commit", "File", "Blob"], commits)}

Python {platform.python_version()}, numpy {np.__version__}, scipy {scipy.__version__}, pandas {pd.__version__}.
protocol.yaml SHA-256 `{P.sha256()}`.

Command: `python scripts/primary_test_comparison.py`. Seed: `SeedSequence([{SEED}, setting, dataset])`, indexes from 0.
The setting "seeds" uses `random_world` with the seeds 0 to {SETTINGS["seeds"][0] - 1}. The script draws one observable
time per attack, at or near 1.25 times a delay at k = 39. So the ceiling falls on, above and below the limit 1.25.
The script copies `matched` from the input to B. The equality of `matched` says nothing about B.

## Data

{_table(["Setting", "Datasets"], [(s, f"{n:,}") for s, (n, _) in SETTINGS.items()])}

The first {INTERVALS} corner datasets and hand case 10 have bootstrap intervals. Elsewhere the script compares no
interval: A uses `n_boot=0` and B uses one draw. Floats agree to a relative {TOL}. Counts, flags, decisions and words
agree exactly. The versions call the same scipy function, and the script sends equal series to it once.

A writes no claim. The script derives it from the decisions of A with the claim table of A10.

A gives no estimate and no decision for a rerun. For A_after, the script derives them from the attainable p, the Holm
value and A's own estimate function. A_before gives no attainable p for a rerun. So the script compares the testability,
decisions and claims of the reruns only between A_after and B.

A pair compares only the columns that both sides have. B does not have these columns, so only the pair
A_before/A_after compares them: {", ".join(sorted(c for c in ONE_SIDED if not c.startswith(("rr_", "short_"))
                                                  and c not in NOT_COMPARED["A_after"]))}.
Only the pair A_after/B compares these columns: {", ".join(sorted(c for c in ONE_SIDED if c.startswith("rr_")))}.
The class {SHORT} needs the interval that A's own function gives for the same pairs.
In the tables of 30 cells, no pair compares these columns:
`{"`, `".join(NOT_COMPARED["A_after"])}` of A_after, `{"` and `".join(NOT_COMPARED["B"])}` of B.
B's reruns also give counts, zeros, ties, quartiles and an interval. No pair compares these rerun columns.

## Differences

{_table(["Versions", "Quantity", "Class", "Values", "First example"], differences) if differences else "None."}

## Classes

{_table(["Class", "Plan text", "What differs"], [(c, *text) for c, text in CLASSES.items()])}

The script accepts the class {HOLM} only with these conditions. The pair has A_before. Raw p, attainable p and flags
agree. The family has a tested cell that is not testable. Both adjusted values equal the Holm values that the script
computes itself. A_before has no attainable p for the reruns, so the rerun flags come from the other version.

## Hand-worked cases

The script takes each expected value from arithmetic.

{_table(["Case", "Version", "Holds"], [(*key, word) for key, word in hands.items()])}
"""
    ceiling = [(r["version"], r["quantity"], r["expected"], r["got"]) for r in hand if r["case"].startswith("13 ")]
    text += f"""
Case 13 counts the recon attacks with a ceiling below 1.25. It reads the attack times of `results/stage1/attacks.csv`.

{_table(["Version", "Count", "Expected", "Got"], ceiling)}

A9 section 8(g) also limits the ceiling with the end of the attacker activity. A_before does not apply this limit.
This is a known defect of A_before. B has no activity censoring.
"""
    wrong = [r for r in hand if not r["ok"] and not r.get("known")]
    if wrong:
        text += "\n" + _table(["Case", "Version", "Cell", "Quantity", "Expected", "Got"],
                              [(r["case"], r["version"], r["cell"], r["quantity"], r["expected"], r["got"])
                               for r in wrong]) + "\n"
    text += f"""
## Random settings

{_table(["Setting", "Version", "Share of", "Value", "Standard error"], shares)}
{notes}
Corner datasets reach these cases (cells per shape, matched pairs per censoring type):
{", ".join(f"{c} {total['seen'].get(c, 0):,}" for c in REQUIRED if c not in CEILINGS)}.

The setting "seeds" reaches these ceilings (pairs of attack and arm, over all detectors):
{", ".join(f"{c} {total['seen'].get(c, 0):,}" for c in CEILINGS)}. They are at 1.25, below 1.25, and below 1.25 only
because of the floor to 10 s.

## Bad input (no verdict)

Two versions can accept the same input and give different results. The last column shows the first values that differ.
A class name follows a quantity if the difference has a class.

{_table(["Input", *names, "Results of the versions that accept it"], bad_rows)}

For a delay later than the censoring value, A uses the censoring value and B keeps the delay. This input does not occur
in real tables. The delay code writes such a delay as blank (`src/iomt/experiments/delay.py`, lines 115 to 117).

## Files

- `{COUNTS.name}` SHA-256 `{hashlib.sha256(counts_csv).hexdigest()}`
- `{DECISIONS.name}` SHA-256 `{hashlib.sha256(decisions_csv).hexdigest()}`
"""
    return text


def peak_mb() -> float:
    """Peak working set of this process. shortcut: Windows only, as is the run machine."""
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in (
            "peak", "set", "peak_paged", "paged", "peak_nonpaged", "nonpaged", "pagefile", "peak_pagefile")]

    kernel = ctypes.WinDLL("kernel32")
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    c = Counters(cb=ctypes.sizeof(Counters))
    if not kernel.K32GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(c), c.cb):
        return math.nan
    return c.peak / 2 ** 20


def timed(task) -> tuple:
    versions()                  # the load is not part of the time per dataset
    t = time.perf_counter()
    part = compute(*task[1:])
    return task, part, (time.perf_counter() - t) / (task[3] - task[2]), peak_mb()


# (label, setting, first dataset, datasets per chunk, chunks, datasets of this label in the full run)
PILOT = (("corner with intervals", "corner", 0, 4, 10, INTERVALS),
         ("corner", "corner", INTERVALS, 20, 10, SETTINGS["corner"][0] - INTERVALS),
         ("null", "null", 0, 4, 10, SETTINGS["null"][0]), ("margin", "margin", 0, 4, 10, SETTINGS["margin"][0]),
         ("effect", "effect", 0, 4, 10, SETTINGS["effect"][0]), ("seeds", "seeds", 0, 4, 10, SETTINGS["seeds"][0]))


def pilot(jobs, hand, total, bad) -> list[str]:
    """A small slice of every setting, with time and memory. It writes no file."""
    tasks = [(label, setting, first + c * size, first + (c + 1) * size)
             for label, setting, first, size, chunks, _ in PILOT for c in range(chunks)]
    start = time.perf_counter()
    with ProcessPoolExecutor(jobs) as pool:
        results = list(pool.map(timed, tasks))
    wall = time.perf_counter() - start
    for task, part, _, _ in results:
        merge(total, part)
    again = compute(*tasks[0][1:])
    failed = failures(total, hand, json.dumps(again) == json.dumps(results[0][1]), bad)

    print("\nDifferences (versions, quantity, class: values; first example)")
    for (name, quantity, cls), (n, first) in sorted(summed(total).items()):
        print(f"  {name} {quantity} {cls}: {n:,}; {first}")
    print("\nHand cases")
    for r in hand:
        if not r["ok"]:
            word = "KNOWN DEFECT" if r.get("known") else "WRONG"
            print(f"  {word} {r['case']} {r['version']} cell {r['cell']} {r['quantity']}: "
                  f"{r['expected']} != {r['got']}")
    print(f"  {sum(r['ok'] for r in hand)} of {len(hand)} values hold")
    for r in hand:
        if r["case"].startswith("13 "):
            print(f"  13 ceiling, {r['version']}, {r['quantity']}: {r['got']}")
    print("\nBad input")
    for fault, words, pair_results in bad:
        print(f"  {fault}: " + ", ".join(f"{n} {w}" for n, w in words.items()))
        for pair, found in pair_results.items():
            print(f"    {pair}: {result_words(found)}")
    cells = {(d[0], d[1], d[2], d[3], d[4]) for d in total["decisions"]}
    print(f"\n{len(total['decisions']):,} rows with another decision or claim, {len(cells):,} cells over all pairs")
    for cell in sorted(cells):
        print("  " + " ".join(map(str, cell)))
    cpu = 0.0
    print(f"\nTime, {jobs} processes, pilot wall time {wall:.0f} s")
    for label, _, _, _, _, full in PILOT:
        per = float(np.mean([s for task, _, s, _ in results if task[0] == label]))
        cpu += per * full
        print(f"  {label}: {per:.2f} s per dataset, {full:,} in the full run")
    print(f"  full run at 14 processes: at least {cpu / 14 / 60:.0f} min ({cpu / 3600:.1f} process-hours)")
    print(f"  peak memory per process: {max(m for *_, m in results):.0f} MB")
    return failed


def run_tag() -> str:
    """The hash of everything that decides a stored chunk. main() stops on uncommitted code."""
    inputs = [Path(__file__), *(ROOT / "tests" / "unit" / f"{n}.py" for n in
                                ("test_stats", "test_statistics_reference", "statistics_reference")),
              STAGE1 / "attacks.csv"]
    return hashlib.sha256(b"".join(p.read_bytes() for p in inputs) + " ".join(
        [A_BEFORE, A_AFTER, B_SHA, P.sha256(), platform.python_version(), np.__version__, scipy.__version__,
         pd.__version__]).encode()).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--jobs", type=int, default=20)
    ap.add_argument("--pilot", action="store_true", help="a small slice with time and memory; writes no file")
    args = ap.parse_args(argv)
    if not (A_AFTER or args.pilot):
        raise SystemExit("A_AFTER is not set. Set it to the full SHA of the Holm commit on a/statistics.")
    print(sys.executable)
    check_sources()
    folders = ("src", "scripts", "protocol", "tests")
    if not args.pilot and K._git("status", "--porcelain", "--untracked-files=all", "--", *folders):
        raise SystemExit(f"commit {', '.join(folders)} first: the report names the commits")
    cfg, vers = P.load(), versions()
    print(f"versions: {', '.join(vers)}" + ("" if A_AFTER else " (A_AFTER is not set)"))
    total = empty()
    hand, bad = run_hand(vers, cfg, total), bad_inputs(vers, cfg)

    if args.pilot:
        failed = pilot(args.jobs, hand, total, bad)
    else:
        tag = run_tag()
        RAW.mkdir(parents=True, exist_ok=True)
        tasks = [(s, i, min(i + size, n), tag) for s, (n, size) in SETTINGS.items() for i in range(0, n, size)]
        with ProcessPoolExecutor(args.jobs) as pool:
            again = pool.submit(compute, *tasks[0][:3])        # the same chunk a second time, not stored
            parts = []
            for task, part in zip(tasks, pool.map(chunk, tasks)):
                parts.append(part)
                print(f"{task[0]} {task[2]:,}", flush=True)
            repeat_ok = json.dumps(again.result()) == json.dumps(parts[0])
        for part in parts:
            merge(total, part)
        failed = failures(total, hand, repeat_ok, bad)
        counts_csv, decisions_csv = csv_bytes(total)
        md = report(total, hand, bad, failed, counts_csv, decisions_csv).encode()
        OUT.parent.mkdir(parents=True, exist_ok=True)
        for path, data in ((COUNTS, counts_csv), (DECISIONS, decisions_csv), (OUT, md)):
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, path)
            print(f"{hashlib.sha256(data).hexdigest()}  {path.relative_to(REPO_ROOT).as_posix()}")
    if failed:
        raise SystemExit("; ".join(failed))


if __name__ == "__main__":
    main()
