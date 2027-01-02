"""The contiguous check of A9 section 8 (e): the primary tests with the contiguous calibration.

Each threshold comes from the tuning blocks in their real order, without a bootstrap. The passes, the delays and the
30 tests of the primary are computed again, for conformal_e and the held-out family recon. Each test row also holds the
result of the primary from the committed stats_rq1.csv.

    python -m iomt.experiments.contiguous_check run [--jobs N]    # -> contiguous_check.csv, contiguous_check_rho.csv

The command checks these points before it reads a stream. The guard of stats_inputs passes: the delay command can run.
The "Contiguous check code," row of this file, the "Statistics code," row and the "Primary test code," row have both
signatures. delay.csv, stats_rho.csv and stats_rq1.csv are committed and current. The two tables of this command do
not exist. The installed versions are those of requirements.txt. stats_rq1.csv and stats_rho.csv come from one commit.
stats_rq1.csv has one primary row for each selector and k, with all PRIMARY_COLUMNS. If one point fails, the command
stops.

Passes and delay checkpoints go to results/raw/contiguous_check, so a stopped run resumes at the same commit. The
files have the names of the primary files. The folder and the tag calibration_method keep the two sets apart.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from itertools import product
from pathlib import Path

import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.detectors.calibrate import candidate_label
from iomt.experiments import delay as D
from iomt.experiments import iat_check as I
from iomt.experiments import stats_inputs as SI
from iomt.paths import RESULTS
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

METHOD = "contiguous"
ROW = "Contiguous check code"
MODULE = "src/iomt/experiments/contiguous_check.py"
RQ1_CSV = "results/aggregated/stats_rq1.csv"
RHO_OUT = "results/aggregated/contiguous_check_rho.csv"
OUT = "results/aggregated/contiguous_check.csv"
RAW = RESULTS / "raw" / "contiguous_check"      # passes (.npz, .csv) and delay checkpoints (.json)
PRIMARY_COLUMNS = ("n_admitted", "n", "n_devices", "devices", "ratio_median", "hl_ratio", "hl_ci_low", "hl_ci_high",
                   "p_diff_holm", "p_tost_holm", "diff_result", "tost_result")
AUDIT_SPLIT = "not blind (seen 11 Nov, protocol f5db6416, commit 8e0df96)"


def calibration(cfg) -> dict:
    """The one calibration candidate of the protocol with METHOD."""
    found = [c for c in P.require(cfg, "detectors.calibration.candidates") if c["method"] == METHOD]
    if len(found) != 1:
        raise SystemExit(f"protocol: not exactly one {METHOD} calibration candidate")
    return found[0]


def expected(cfg) -> dict:
    """(selector, held_out_family, k, seed) -> feature list: the primary family and the k = 39 arm."""
    return {key: feats for key, feats in D.expected_passes(cfg).items() if key[1] in ("none", S.PRIMARY_FAMILY)}


def passes(cfg, tags: dict, calib: dict, expected: dict, jobs: int) -> list[pd.DataFrame]:
    """One audit pass for each key of expected, saved under RAW; a saved pass with these tags is not computed again."""
    ctx = {"cfg": cfg, "segments": load.benign_segments(), "calib": calib, "b": RL.block_size(),
           "roles": K.device_roles(), "tags": tags | {"calibration_method": METHOD}, "folder": RAW}
    todo = [(key[0], key[1], expected[key], key[3]) for key in sorted(expected)]
    frames = [K._one_pass(ctx, job)[0] for job in todo] if jobs == 1 else K._pool_passes(ctx, todo, jobs)
    label = candidate_label(calib)
    for key, rows in zip(sorted(expected), frames):
        if (rows.calibration[rows.threshold_mode == "calibrated"] != label).any():
            raise SystemExit(f"{K._stem(*key)}: the pass has another calibration than {label}: "
                             "delete its files in results/raw/contiguous_check")
    return frames


def result(cfg, delays: pd.DataFrame, pairs: pd.DataFrame, attacks: pd.DataFrame,
           rq1: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(one rho row for each attack, selector and k; the 30 tests, each with its primary result)."""
    small = copy.deepcopy(cfg)          # attack_rho takes only the full grid of its cfg
    small["detectors"]["names"] = [S.PRIMARY_DETECTOR]
    small["attack_set"]["non_flood"] = [f for f in small["attack_set"]["non_flood"] if f["id"] == S.PRIMARY_FAMILY]
    rho = S.attack_rho(delays, pairs, attacks, small)
    table = S.primary(rho, small).assign(analysis="contiguous_calibration", calibration=METHOD,
                                         audit_split=AUDIT_SPLIT)
    primary = rq1[rq1.analysis == "primary"].set_index(["selector", "k"])
    primary = primary.loc[list(zip(table.selector, table.k)), list(PRIMARY_COLUMNS)]
    for column in PRIMARY_COLUMNS:
        table[f"primary_{column}"] = primary[column].to_numpy()
    return rho, table


def run(cfg, jobs: int = 4) -> None:
    tags = SI.guard(MODULE, ROW, (RHO_OUT, OUT), (RQ1_CSV,))
    rev = tags["git_sha"]
    S.require_versions((K._head(rev, "requirements.txt") or b"").decode("utf-8-sig"))     # the command runs tests
    rq1, rho_old = (D.committed_csv(rev, path) for path in (RQ1_CSV, SI.RHO_CSV))
    if rq1.git_sha.iloc[0] != rho_old.git_sha.iloc[0]:
        raise SystemExit(f"{RQ1_CSV} and {SI.RHO_CSV} are not from one commit: do not repeat a run, see RUNBOOK.md")
    primary = rq1[rq1.analysis == "primary"]
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL]
    cells = product(P.require(cfg, "selection.selectors"), ks)
    if sorted(zip(primary.selector, primary.k)) != sorted(cells) or not set(PRIMARY_COLUMNS) <= set(primary):
        raise SystemExit(f"{RQ1_CSV}: not exactly one primary row for each selector and k")
    calib, wanted, seeds = calibration(cfg), expected(cfg), P.require(cfg, "selection.seeds")

    attack_rows, benign_rows = D.stream_index(rev)
    devices_of = {f: set() for f in K.families(cfg)}
    for row in attack_rows.itertuples():
        devices_of[row.family].add(row.device_id)
    attacks, devices = D.check_streams(cfg, rev, attack_rows, benign_rows)

    frames = passes(cfg, tags, calib, wanted, jobs)
    npz = D.check_passes(cfg, rev, RAW, wanted, devices_of, tags, True)
    mine = [a for a in attacks if a["family"] == S.PRIMARY_FAMILY]
    used = {d: devices[d] for d in sorted({a["device_id"] for a in mine})}
    counted_ids = [a["attack_id"] for a in attacks]        # all families: the random draws use the index in this list
    specs = []
    for key in sorted(wanted):
        inputs = json.dumps([npz[key], None, mine, used], sort_keys=True).encode()
        specs.append({"key": key, "cfg": cfg, "folder": RAW, "npz_sha256": npz[key], "attacks": mine, "devices": used,
                      "counted_ids": counted_ids, "selector_index": None,      # the draws of the primary
                      "tags": tags | {"calibration_method": METHOD, "inputs": hashlib.sha256(inputs).hexdigest()},
                      "checkpoint": str(RAW / f"{K._stem(*key)}.json")})
    D._compute([s for s in specs if D.read_checkpoint(Path(s["checkpoint"]), s["tags"]) is None], jobs)

    pooled = K.pool_seeds(pd.concat(frames, ignore_index=True), seeds,
                          int(P.require(cfg, "validity.min_alarms_for_audit")))
    pairs = K.pairs(pooled, K.band_from(cfg))              # A9 section 5
    rho, table = result(cfg, I.delay_rows(specs, attacks), pairs, D.committed_csv(rev, D.ATTACKS_CSV), rq1)
    # OUT is last, so a failed write can resume
    D.write_tables({K.REPO_ROOT / RHO_OUT: rho.assign(**tags), K.REPO_ROOT / OUT: table.assign(**tags)})


def main(argv=None):
    ap = argparse.ArgumentParser(description="The contiguous check (A9 section 8 (e))")
    ap.add_argument("cmd", choices=["run"])
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args(argv)
    run(P.load(), a.jobs)


if __name__ == "__main__":
    main()
