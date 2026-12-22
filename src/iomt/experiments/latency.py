"""CPU latency per block and the delay / latency / false-alarm Pareto front (amendment A10 section f).

Timing uses synthetic windows only. Run it for the record on the A10 machine, on
mains power, with other programs closed: python -m iomt.experiments.latency

Output: results/aggregated/latency.csv
"""
from __future__ import annotations

import argparse
import platform
import sys
import time
from datetime import date

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from iomt import protocol as P
from iomt.detectors import make
from iomt.detectors.score import BenignScore
from iomt.paths import AGG, ensure

BLOCK_WINDOWS = 10
# The detector copies its reference bag on every call, so the bag size is part of the latency.
REF_BLOCKS = 5000     # about one device's benign reference part
WARMUP = 5            # untimed calls before the timed ones
COLUMNS = ["delay_s", "latency_ms", "false_alarms_per_hour"]


def time_block(k: int, reps: int, seed: int = 0) -> dict:
    """Median and quartiles (ms) to score one block of windows and take one conformal e-detector step."""
    cfg = P.load()
    rng = np.random.default_rng(seed)
    X = rng.lognormal(size=(REF_BLOCKS * BLOCK_WINDOWS, k))
    score = BenignScore(seed=seed).fit(X)
    det = make("conformal_e", cfg).fit_reference(score.block_scores(X, BLOCK_WINDOWS))
    h = det.theory_threshold(float(P.require(cfg, "detectors.nominal_arl_windows")) / BLOCK_WINDOWS)
    score.clf.n_jobs = 1
    blocks = rng.lognormal(size=(WARMUP + reps, BLOCK_WINDOWS, k))
    ms = []
    with threadpool_limits(limits=1):
        for x in blocks:
            t0 = time.perf_counter_ns()
            det.alarms(det.prepare(score.block_scores(x, BLOCK_WINDOWS), rng), h)
            ms.append((time.perf_counter_ns() - t0) / 1e6)
    q25, median, q75 = np.percentile(ms[WARMUP:], [25, 50, 75])
    return {"k": k, "reps": reps, "latency_ms": float(median), "q25_ms": float(q25), "q75_ms": float(q75)}


def pareto(df: pd.DataFrame) -> pd.DataFrame:
    """Rows that no other row matches or beats on all COLUMNS and beats on one (lower is better)."""
    v = df[COLUMNS].to_numpy(float)
    if np.isnan(v).any():
        raise ValueError(f"NaN in {COLUMNS}")
    front = [not ((v <= row).all(axis=1) & (v < row).any(axis=1)).any() for row in v]
    return df[np.array(front, dtype=bool)]


def cpu_name() -> str:
    if sys.platform != "win32":
        return platform.processor()
    import winreg  # platform.processor() gives only family and model numbers on Windows
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()


def main(argv=None):
    ap = argparse.ArgumentParser(description="CPU latency per block and k (amendment A10 section f)")
    ap.add_argument("--reps", type=int, default=200)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args(argv)
    cpu, today = cpu_name(), date.today().isoformat()
    df = pd.DataFrame([{**time_block(k, a.reps, a.seed), "cpu": cpu, "run_date": today}
                       for k in P.require(P.load(), "selection.k_grid")])
    ensure(AGG)
    df.to_csv(AGG / "latency.csv", index=False)
    print(df.to_string(index=False))


if __name__ == "__main__":
    main()
