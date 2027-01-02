"""The deployment Pareto table of amendment A10 section f: delay, CPU latency and false alarms for each selector and k.

    python -m iomt.experiments.deployment_pareto run    # -> results/aggregated/deployment_pareto.csv

The table has conformal_e with recon held out. The delay is the median over the matched attacks, from stats_rho.csv.
The false alarm rate is from run_length_k.csv, on the devices of these attacks. The latency is from latency.csv.
on_front compares the k values of one selector. A k without a matched attack has blank cells and is not compared.
The table is descriptive: there is no test and no figure.

median_at_least and median_39_at_least come from stats_inputs.medians. True means that the true median can be higher.
Then the paper writes "at least" before that median.
on_front uses the median as it is. With a True flag, the true delay can be longer, and the front can change.

The match of attacks is for each k (A10), so the k values of one selector can have different attacks.
Thus a k on the front is not always faster on the attacks that two k values share.

Before it writes, the command makes these checks. The guard of stats_inputs passes, with a signed
"Deployment Pareto code," row. latency.csv is committed and has one row for each k. It has one CPU, which is the CPU
of A10, the current protocol hash and one git_sha from the history of HEAD. Each latency is a positive number from
200 rounds. latency.py, the detectors and load.py did not change since that commit.
If one check fails, the command stops.
"""
from __future__ import annotations

import argparse
import io

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import delay as D
from iomt.experiments import latency
from iomt.experiments import stats_inputs as SI
from iomt.validity import run_length_k as K

MODULE = "src/iomt/experiments/deployment_pareto.py"
LATENCY = "src/iomt/experiments/latency.py"
TIMED = (LATENCY, "src/iomt/detectors", "src/iomt/streams/load.py")      # must not change after the timing
MACHINE = "i7-14650HX"      # A10 section f
LATENCY_CSV = "results/aggregated/latency.csv"
OUT = "results/aggregated/deployment_pareto.csv"


def latency_table(tags: dict, cfg) -> pd.DataFrame:
    """latency.csv as committed; stop unless it is one full run of the present latency.py."""
    rev = tags["git_sha"]
    K.require_committed(rev, K.REPO_ROOT / LATENCY_CSV)
    table = D.committed_csv(rev, LATENCY_CSV)
    if sorted(table.k) != sorted(P.require(cfg, "selection.k_grid")):
        raise SystemExit(f"{LATENCY_CSV}: not exactly one row for each k")
    # nunique leaves out a blank
    if table.cpu.isna().any() or table.cpu.nunique() != 1:
        raise SystemExit(f"{LATENCY_CSV}: not exactly one CPU")
    if MACHINE not in table.cpu.iloc[0]:
        raise SystemExit(f"{LATENCY_CSV}: not the machine of A10 ({MACHINE})")
    if not (np.isfinite(table.latency_ms) & (table.latency_ms > 0)).all():
        raise SystemExit(f"{LATENCY_CSV}: latency_ms must be a positive number")
    if set(table.reps) != {latency.REPS}:
        raise SystemExit(f"{LATENCY_CSV}: reps is not {latency.REPS}")
    if "protocol_sha256" not in table or set(table.protocol_sha256) != {tags["protocol_sha256"]}:
        raise SystemExit(f"{LATENCY_CSV}: protocol_sha256 is not the current one")
    if "git_sha" not in table or table.git_sha.isna().any() or table.git_sha.nunique() != 1:
        raise SystemExit(f"{LATENCY_CSV}: not exactly one git_sha")
    made = table.git_sha.iloc[0]
    if made not in K._git("rev-list", rev).split():
        raise SystemExit(f"{LATENCY_CSV}: git_sha {made} is not a commit in the history of HEAD")
    for path in TIMED:
        if K._git("rev-parse", f"{made}:{path}") != K._git("rev-parse", f"{rev}:{path}"):
            raise SystemExit(f"{path} changed since the commit of latency.csv: time it again")
    return table


def false_alarm_rate(pooled: pd.DataFrame, devices: list) -> float:
    """Alarms for each device-hour: the sum of alarms / the sum of audit hours of these devices.

    pooled: the K.pool_seeds rows of one selector and k, so the sums also go over the seeds."""
    t = pooled.set_index("device_id").loc[devices]
    return t.alarms.sum() / (t.audit_blocks.sum() * S.BLOCK_S / 3600)


def front(rows: pd.DataFrame) -> pd.Series:
    """True for a k on the Pareto front of its selector, blank for a k with a blank measure.

    It uses the median as it is. With a True median_at_least, the true delay can be longer, and the front can change."""
    on = pd.Series(pd.NA, index=rows.index, dtype="boolean")
    measured = rows.rename(columns={"median_delay_s": "delay_s"}).dropna(subset=latency.COLUMNS)
    for _, t in measured.groupby("selector"):
        on[t.index] = t.index.isin(latency.pareto(t).index)
    return on


def points(cfg, rho: pd.DataFrame, audit: pd.DataFrame, timing: pd.DataFrame) -> pd.DataFrame:
    """One row for each selector and k: conformal_e, recon held out."""
    rows = SI.medians(rho, cfg)
    rows = rows[rows.family == S.PRIMARY_FAMILY].reset_index(drop=True)
    pooled = K.pool_seeds(audit[audit.detector == S.PRIMARY_DETECTOR], P.require(cfg, "selection.seeds"),
                          int(P.require(cfg, "validity.min_alarms_for_audit")))
    cells = dict(tuple(pooled.groupby(["selector", "held_out_family", "k"])))
    rates = []
    for r in rows.itertuples():
        arm = ("none", "none") if r.k == K.K_FULL else (r.selector, r.family)   # one k = 39 arm for all selectors
        rates.append(false_alarm_rate(cells[(*arm, r.k)], r.devices.split(";")) if r.devices else np.nan)
    rows = rows.assign(false_alarms_per_hour=rates).merge(timing[["k", "latency_ms", "cpu", "run_date"]], on="k",
                                                          how="left")
    return rows.assign(on_front=front(rows))


def run(cfg) -> None:
    tags = SI.guard(MODULE, "Deployment Pareto code", (OUT,))
    timing = latency_table(tags, cfg)
    # not D.committed_csv: it makes calibration_reached text, and pool_seeds reads it as a flag
    rho, audit = (pd.read_csv(io.BytesIO(K._head(tags["git_sha"], path)), dtype=dict.fromkeys(K.TEXT_TAGS, str))
                  for path in (SI.RHO_CSV, D.AUDIT_CSV))
    D.write_tables({K.REPO_ROOT / OUT: points(cfg, rho, audit, timing).assign(**tags)})


def main(argv=None):
    ap = argparse.ArgumentParser(description="The deployment Pareto table (A10 section f)")
    ap.add_argument("cmd", choices=["run"])
    ap.parse_args(argv)
    run(P.load())


if __name__ == "__main__":
    main()
