"""Power of the 30 primary tests (A9 section 7) on synthetic delays with a known true inflation. No delay, no score.

    python scripts/primary_power_check.py [--pilot]      # -> results/synthetic/primary_power_check.md

Real structure only: the counted recon attacks, their devices and capture files, and the censoring value and block
offset of each (A10 part M3a). Tests, testability and Holm are those of iomt.analysis.stats. One checkpoint per setting
and chunk under results/raw/primary_power_check, so a stopped run resumes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from itertools import combinations, product
from pathlib import Path

os.environ.update(dict.fromkeys(("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"), "1"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import numpy as np
import pandas as pd
import scipy

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.paths import HANDOFF, REPO_ROOT, RESULTS, STAGE1
from iomt.validity import run_length_k as K

OUT = RESULTS / "synthetic" / "primary_power_check.md"
RAW = RESULTS / "raw" / "primary_power_check"
INFLATION = (1.0, 1.1, 1.25, 1.5, 2.0, 3.0)
MATCHED = (31, 23, 16, 11)
BASE_MEDIAN_S = (300, 60, 1800)     # median true detection delay at k = 39; the first is the main table
ARL_S = 1800                        # chance alarms: exponential, mean ARL_S at k = 39 and ARL_S * ratio at k
BASE_SD_DEVICE, BASE_SD_ATTACK = 0.5, 0.7       # log base delay
EFFECT_SD_DEVICE, EFFECT_SD_CELL = 0.1, 0.1     # log inflation: shared by a device, and per attack and cell
SEED_SD = 0.3                       # log detection time, per seed and arm
SEEDS, BLOCK_S = 5, 10
CHUNK, MAX_REPS, SE_TARGET, JOBS = 100, 625, 0.02, 4    # 625 replicates give SE <= 0.02 for any share
SEED = 20260101
SHARES = ["diff", "eq", "eq_cell", "both", "both_cell", "none", "none_cell", "untestable", "untestable_cell",
          "any_diff", "any_eq", "any_eq_cell"]


def structure() -> pd.DataFrame:
    """The counted recon attacks: device, capture, censoring value min(1800, n - o) and block offset o mod 10."""
    attacks = pd.read_csv(STAGE1 / "attacks.csv")
    index = pd.read_csv(HANDOFF / "feature_tables_index.csv")
    a = attacks[(attacks.family == "recon") & attacks["counts"]].merge(
        index[index.kind == "attack"][["attack_id", "delay_origin_t"]], on="attack_id", validate="one_to_one")
    n_windows = np.floor(a.capture_seconds).astype(int) + 1     # 1 s windows from the start of the capture
    a["censor_s"] = np.minimum(1800, n_windows - a.delay_origin_t)
    a["offset_s"] = a.delay_origin_t % BLOCK_S
    a = a.sort_values("attack_id").reset_index(drop=True)
    assert len(a) == 31 and (a.censor_s <= 150).sum() == 12     # the two counts A10 parts n and l give
    return a


def observed(t, offset, censor):
    """Detection times (s from the start of the origin window) as seed-averaged A9 delays, and the censoring flag."""
    delay = BLOCK_S * np.floor((offset + t) / BLOCK_S) + BLOCK_S - offset
    missed = delay > censor
    return np.where(missed, censor, delay).mean(-1), missed.any(-1)


def replicate(a, frame, subsets, median, theta, rng, cfg) -> dict:
    """One synthetic experiment: 30 cells that share the k = 39 arm, then the primary analysis on the matched set."""
    devices, device = np.unique(a.device_id, return_inverse=True)
    cells, n = len(frame) // len(a), len(a)
    offset, censor = a.offset_s.to_numpy(float)[:, None], a.censor_s.to_numpy(float)[:, None]
    base = median * np.exp(rng.normal(0, BASE_SD_DEVICE, len(devices))[device] + rng.normal(0, BASE_SD_ATTACK, n))
    effect = np.log(theta) + rng.normal(0, EFFECT_SD_DEVICE, len(devices))[device]

    signal39 = base[:, None] * np.exp(rng.normal(0, SEED_SD, (n, SEEDS)))
    chance39 = rng.exponential(ARL_S, (n, SEEDS))
    ratio = np.exp(rng.uniform(np.log(0.8), np.log(1.25), (cells, len(devices))))[:, device]     # ARL_k / ARL_39
    signal = (base * np.exp(effect + rng.normal(0, EFFECT_SD_CELL, (cells, n))))[:, :, None] \
        * np.exp(rng.normal(0, SEED_SD, (cells, n, SEEDS)))
    chance = rng.exponential(ARL_S, (cells, n, SEEDS)) * ratio[:, :, None]
    d39, c39 = observed(np.minimum(signal39, chance39), offset, censor)
    dk, ck = observed(np.minimum(signal, chance), offset, censor)

    chosen = subsets[rng.integers(len(subsets))]
    rho = frame.assign(rho=(dk / d39).ravel(), censored_k=ck.ravel(), censored_39=np.tile(c39, cells),
                       matched=np.tile(np.isin(device, chosen), cells))
    out = S.primary(rho, cfg, n_boot=0)
    diff = (out.diff_result == "H0 rejected").to_numpy()
    eq = (out.tost_result == "equivalent").to_numpy()
    testable_diff, testable_tost = out.testable_diff.to_numpy(bool), out.testable_tost.to_numpy(bool)
    row = {"diff": diff.mean(), "any_diff": diff.any(), "chance": np.mean(chance < signal),
           "hl": np.nanmedian(out.hl_ratio) if out.hl_ratio.notna().any() else np.nan}
    # "" each test testable on its own (A10 section h); "_cell": nothing is decided unless the difference test is testable
    for suffix, e, untestable in (("", eq, ~testable_diff & ~testable_tost),
                                  ("_cell", eq & testable_diff, ~testable_diff)):
        row |= {f"eq{suffix}": e.mean(), f"any_eq{suffix}": e.any(), f"both{suffix}": (diff & e).mean(),
                f"untestable{suffix}": untestable.mean(), f"none{suffix}": (~diff & ~e & ~untestable).mean()}
    return row


def frame_of(a, cfg) -> pd.DataFrame:
    """The fixed columns of a rho table: every primary cell times every attack."""
    _, selectors, ks = S._grid(cfg)
    cells = pd.DataFrame([(s, k) for s, k in product(selectors, ks)], columns=["selector", "k"])
    out = cells.merge(a[["attack_id", "device_id"]], how="cross")
    return out.assign(detector=S.PRIMARY_DETECTOR, family=S.PRIMARY_FAMILY, not_confirmed=False, low_ceiling=False)


def setting(task) -> pd.DataFrame:
    """Replicates of one setting, chunk by chunk, until every share has SE <= SE_TARGET."""
    (i, median), (j, theta), (m, n), tag = task
    cfg, a = P.load(), structure()
    frame = frame_of(a, cfg)
    counts = a.device_id.value_counts().sort_index()
    # whole devices drop out of a matched set, as in A9 section 5
    subsets = [c for r in range(1, len(counts) + 1) for c in combinations(range(len(counts)), r)
               if counts.iloc[list(c)].sum() == n]
    rows = []
    for chunk in range((MAX_REPS + CHUNK - 1) // CHUNK):
        path = RAW / f"base{median}_theta{theta}_n{n}_{chunk}.json"
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            saved = {}
        if saved.get("tag") != tag:
            start = chunk * CHUNK
            saved = {"tag": tag, "rows": [
                replicate(a, frame, subsets, median, theta,
                          np.random.default_rng(np.random.SeedSequence([SEED, i, j, m, r])), cfg)
                for r in range(start, min(start + CHUNK, MAX_REPS))]}
            saved["rows"] = [{k: float(v) for k, v in row.items()} for row in saved["rows"]]
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(saved), encoding="utf-8")
            os.replace(tmp, path)
        rows += saved["rows"]
        t = pd.DataFrame(rows)
        if (t[SHARES].std() / np.sqrt(len(t))).max() <= SE_TARGET:
            break
    out = {"base": median, "theta": theta, "n": n, "reps": len(t), "se": (t[SHARES].std() / np.sqrt(len(t))).max(),
           "hl": t.hl.median(), "chance": t.chance.mean()}
    print(f"base {median} inflation {theta} n {n}: {len(t)} replicates", flush=True)
    return pd.DataFrame([out | t[SHARES].mean().to_dict()])


def markdown(t: pd.DataFrame, columns: dict) -> str:
    lines = ["| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
    for r in t.itertuples():
        cells = [getattr(r, c) for c in columns.values()]
        lines.append("| " + " | ".join(f"{v:.2f}" if isinstance(v, float) else str(v) for v in cells) + " |")
    return "\n".join(lines)


def report(res: pd.DataFrame, minutes: float, rev: str) -> str:
    power = {"True inflation": "theta", "n": "n", "Median estimate": "hl", "Difference": "diff", "Equivalence": "eq",
             "Both": "both", "Neither": "none", "Not testable": "untestable", "Equivalence (cell)": "eq_cell",
             "Both (cell)": "both_cell", "Neither (cell)": "none_cell", "Not testable (cell)": "untestable_cell",
             "Replicates": "reps"}
    false_diff = res[res.theta == 1.0]
    false_eq = res[res.theta >= 1.25]
    share = res.groupby("base", sort=False).chance.mean()
    text = f"""# Power of the primary tests: synthetic check

Synthetic data only. Written by `scripts/primary_power_check.py`; do not edit.

- Commit: `{rev}`
- protocol.yaml SHA-256: `{P.sha256()}`
- numpy {np.__version__}, scipy {scipy.__version__}, pandas {pd.__version__}; {JOBS} processes, {minutes:.0f} min.
- Seeds: `SeedSequence([{SEED}, base, inflation, n, replicate])`, indexes from 0.
- Largest standard error of any share, from the spread between replicates: {res.se.max():.3f}.

## Real structure

The 31 counted recon attacks, their 8 devices and their capture files. For each attack: the censoring value
min(1,800, n - o) s and the block offset o mod 10, where o is the delay origin window and n = floor(capture seconds) + 1
windows (from results/stage1/attacks.csv; the index holds no window count). 12 of the 31 censoring values are 150 s or
less. No delay and no score is read.

## Assumptions (none of these values comes from data)

- True detection time at k = 39: median base delay times exp(device effect, SD {BASE_SD_DEVICE}) times
  exp(attack effect, SD {BASE_SD_ATTACK}). Base medians: {", ".join(f"{b} s" for b in BASE_MEDIAN_S)}.
- At k < 39 it is multiplied by the true inflation times exp(device effect, SD {EFFECT_SD_DEVICE}, shared by the
  attacks and cells of a device) times exp(attack-and-cell effect, SD {EFFECT_SD_CELL}).
- Seed and arm noise: exp(normal, SD {SEED_SD}).
- Chance alarm: exponential from the start of the origin window, mean {ARL_S} s at k = 39 and {ARL_S} s times the matched
  ratio at k. The ratio is log-uniform on [0.8, 1.25], one per device and cell. The detector state of part M3a is not
  simulated beyond this.
- The observed time is the earlier of the two. Delay: end of its 10 s block, from the start of the origin window.
  An arm is censored if any of 5 seeds is later than the censoring value.
- One k = 39 arm per attack, shared by all 30 cells. The cells are otherwise independent, so real cells, whose
  detectors share benign data, can depend on each other more.
- A matched set of n attacks is a random set of whole devices with n attacks in total; one set for all 30 cells.
- Holm over 30. One family (conformal_e, recon). The bootstrap interval is not run.

## How to read

"Difference", "Equivalence": share of the 30 cells with that result confirmed, mean over replicates; "Both" is part of
each. Without "(cell)": each test is testable on its own (A10 section h). With "(cell)": nothing is decided in a cell
unless the difference test is testable. The difference column is the same in both. "Median estimate": the median
Hodges-Lehmann inflation. Chance alarms came first in this share of runs at k < 39: {", ".join(f"{b} s base: {v:.2f}" for b, v in share.items())}.
"""
    for base in BASE_MEDIAN_S:
        text += f"\n## Base delay median {base} s\n\n" + markdown(res[res.base == base], power) + "\n"
    text += ("\n## False decisions\n\n\"Any\": share of replicates with at least one such cell of the 30.\n\n"
             "### True inflation 1.0: a confirmed difference is false\n\n"
             + markdown(false_diff, {"Base s": "base", "n": "n", "Cells": "diff", "Any": "any_diff"})
             + "\n\n### True inflation 1.25 and above: a confirmed equivalence is false\n\n"
             + markdown(false_eq, {"Base s": "base", "True inflation": "theta", "n": "n", "Cells": "eq", "Any": "any_eq",
                                   "Cells (cell)": "eq_cell", "Any (cell)": "any_eq_cell"}) + "\n")
    return text


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pilot", action="store_true", help="time a few replicates and write nothing")
    args = ap.parse_args(argv)
    assert observed(np.array([[0.0, 12.0]]), 3.0, 15.0)[0][0] == (7 + 15) / 2      # 7 s, and 17 s censored at 15
    if args.pilot:
        cfg, a = P.load(), structure()
        t = time.time()
        rows = [replicate(a, frame_of(a, cfg), [tuple(range(8))], 300, 2.0, np.random.default_rng(r), cfg)
                for r in range(10)]
        print(pd.DataFrame(rows).mean().round(2).to_string(), f"\n{(time.time() - t) / 10:.2f} s per replicate")
        return
    rev = K._git("rev-parse", "HEAD")
    if K._git("status", "--porcelain", "--untracked-files=all", "--", "src", "scripts"):
        raise SystemExit("commit src and scripts first: the report names the commit")
    inputs = [Path(__file__), Path(S.__file__), STAGE1 / "attacks.csv", HANDOFF / "feature_tables_index.csv"]
    tag = hashlib.sha256(b"".join(p.read_bytes() for p in inputs)).hexdigest()
    RAW.mkdir(parents=True, exist_ok=True)
    tasks = [(b, t, n, tag) for b, t, n in product(enumerate(BASE_MEDIAN_S), enumerate(INFLATION), enumerate(MATCHED))]
    start = time.time()
    with ProcessPoolExecutor(JOBS) as pool:
        res = pd.concat(pool.map(setting, tasks), ignore_index=True)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(report(res, (time.time() - start) / 60, rev), encoding="utf-8", newline="\n")
    print(f"-> {OUT.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
