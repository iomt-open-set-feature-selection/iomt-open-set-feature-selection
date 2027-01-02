"""CPU latency per block and the delay / latency / false-alarm Pareto front (amendment A10 section f).

Timing uses synthetic windows only. The timed region starts from a ready window feature matrix: feature extraction
is not in it. Run it for the record on the A10 machine, on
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
from iomt.validity import run_length_k as K

BLOCK_WINDOWS = 10
# The detector copies its reference bag on every call, so the bag size is part of the latency.
REF_BLOCKS = 5749     # median over devices of the benign reference part, in blocks (A10_benign_windows_index.csv)
WARMUP = 5            # rounds left out of the sample before the timed ones
REPS = 200            # timed rounds of a run for the record
COLUMNS = ["delay_s", "latency_ms", "false_alarms_per_hour"]


def time_blocks(ks, reps: int, seed: int = 0) -> list[dict]:
    """Per k, median and quartiles (ms) to score one block of windows and take one conformal e-detector step.

    Each repetition times every k once, in a fresh seeded random order, so the order of k cannot create a trend."""
    cfg = P.load()
    rng = np.random.default_rng(seed)
    gamma = float(P.require(cfg, "detectors.nominal_arl_windows")) / BLOCK_WINDOWS
    models = {}
    for k in ks:
        X = rng.lognormal(size=(REF_BLOCKS * BLOCK_WINDOWS, k))
        score = BenignScore(seed=seed).fit(X)
        det = make("conformal_e", cfg).fit_reference(score.block_scores(X, BLOCK_WINDOWS))
        score.clf.n_jobs = 1
        models[k] = score, det, det.theory_threshold(gamma)
    ms = {k: [] for k in ks}
    with threadpool_limits(limits=1):
        for _ in range(WARMUP + reps):
            for k in rng.permutation(ks).tolist():
                score, det, h = models[k]
                x = rng.lognormal(size=(BLOCK_WINDOWS, k))
                t0 = time.perf_counter_ns()
                det.alarms(det.prepare(score.block_scores(x, BLOCK_WINDOWS), rng), h)
                ms[k].append((time.perf_counter_ns() - t0) / 1e6)
    rows = []
    for k in ks:
        q25, median, q75 = np.percentile(ms[k][WARMUP:], [25, 50, 75])
        rows.append({"k": k, "reps": reps, "latency_ms": float(median), "q25_ms": float(q25), "q75_ms": float(q75)})
    return rows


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
    ap.add_argument("--reps", type=int, default=REPS)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args(argv)
    cpu, today = cpu_name(), date.today().isoformat()
    head = K._git("rev-parse", "HEAD")
    K.check_ready(head)        # git_sha must name the code that the timing runs
    tags = {"git_sha": head, "protocol_sha256": P.sha256()}
    rows = time_blocks(P.require(P.load(), "selection.k_grid"), a.reps, a.seed)
    df = pd.DataFrame([{**row, "cpu": cpu, "run_date": today, **tags} for row in rows])
    ensure(AGG)
    df.to_csv(AGG / "latency.csv", index=False)
    print(df.to_string(index=False))


if __name__ == "__main__":
    main()
