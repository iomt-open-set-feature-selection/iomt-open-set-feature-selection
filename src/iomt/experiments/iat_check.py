"""The IAT check of A10 part o: the lgbm_importance set at k = 6, held-out family recon, without IAT.

The next feature of the ranking takes the place of IAT. The k = 39 arm comes from the committed tables. The primary
cell comes from the committed stats_rq1.csv. The check is descriptive: there is no test.

    python -m iomt.experiments.iat_check run [--jobs N]    # -> results/aggregated/iat_check.csv, iat_check_rho.csv

The command checks these points before it reads a stream. The delay command can run. These three rows have both
signatures: "IAT check code," for this file, "Statistics code," for stats.py and "Primary test code," for
primary_test.py. delay.csv and stats_rq1.csv are committed and current. delay.csv was made from the per-k tables at
HEAD. stats_rq1.csv was made from the inputs, stats.py and primary_test.py at HEAD. iat_check.csv does not exist, and
iat_check_rho.csv is not committed.
If one point fails, the command stops.

Passes and delay checkpoints go to results/raw/iat_check, so a stopped run resumes at the same commit.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
from pathlib import Path

import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.paths import RESULTS
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

SOURCE, DROPPED, FAMILY, K_CELL = "lgbm_importance", "IAT", "recon", 6
SELECTOR, SELECTOR_INDEX = "lgbm_importance_without_iat", 26     # A10 part o
DETECTOR = "conformal_e"
MODULE = "src/iomt/experiments/iat_check.py"
STATS = "src/iomt/analysis/stats.py"
PRIMARY = "src/iomt/analysis/primary_test.py"
DELAY_CSV = "results/aggregated/delay.csv"
RHO_OUT = "results/aggregated/iat_check_rho.csv"
OUT = "results/aggregated/iat_check.csv"
RQ1_CSV = "results/aggregated/stats_rq1.csv"
RAW = RESULTS / "raw" / "iat_check"     # passes (.npz, .csv) and delay checkpoints (.json)
CELL_COLUMNS = ("n_admitted", "n_censored_both", "n_censored_num_only", "n_censored_den_only", "n", "ratio_median",
                "hl_ratio", "n_devices", "devices")


def _ranking(cfg) -> list[str]:
    return next(r["ranking"] for r in K.load_rankings(cfg)
                if (r["selector"], r["held_out_family"]) == (SOURCE, FAMILY))


def features(cfg) -> list[str]:
    """The top 6 of the ranking without DROPPED, in protocol order."""
    ranking = _ranking(cfg)
    if DROPPED not in ranking[:K_CELL]:
        raise SystemExit(f"{DROPPED} is not in the top {K_CELL} of {SOURCE}, held-out {FAMILY}")
    # subset needs all 39 features, so DROPPED moves to the end
    return K.subset([f for f in ranking if f != DROPPED] + [DROPPED], K_CELL, cfg)


def _primary_row(rq1: pd.DataFrame) -> pd.Series:
    old = rq1[(rq1.analysis == "primary") & (rq1.detector == DETECTOR) & (rq1.selector == SOURCE)
              & (rq1.family == FAMILY) & (rq1.k == K_CELL)]
    if len(old) != 1:
        raise SystemExit(f"{RQ1_CSV}: not exactly one primary row for {SOURCE}, {FAMILY}, k = {K_CELL}")
    return old.iloc[0]


def guard() -> dict:
    """Stop unless a real run is allowed; return the tags of this run."""
    tags = D.guard()
    rev = tags["git_sha"]
    for path, name in ((MODULE, "IAT check code"), (STATS, "Statistics code"), (PRIMARY, "Primary test code")):
        code = K._head(rev, path)
        if code is None:
            raise SystemExit(f"{path} is not committed at HEAD")
        K._signed_sha(rev, code, name)
    for path in (DELAY_CSV, RQ1_CSV):
        K.require_committed(rev, K.REPO_ROOT / path)
    audit, delays, rq1 = (D.committed_csv(rev, path) for path in (D.AUDIT_CSV, DELAY_CSV, RQ1_CSV))
    for path, table in ((D.AUDIT_CSV, audit[audit.k == K.K_FULL]), (DELAY_CSV, delays), (RQ1_CSV, rq1)):
        for column in ("protocol_sha256", "plan_sha256", "a10_sha256"):
            if column not in table or set(table[column]) != {tags[column]}:
                raise SystemExit(f"{path}: {column} is not the current one")
        # nunique leaves out a blank
        if "git_sha" not in table or table.git_sha.isna().any() or table.git_sha.nunique() != 1:
            raise SystemExit(f"{path}: not exactly one git_sha")
    S.check_delays(rev, delays.git_sha.iloc[0])
    made = rq1.git_sha.iloc[0]
    if made not in K._git("rev-list", rev).split():
        raise SystemExit(f"{RQ1_CSV}: git_sha {made} is not a commit in the history of HEAD")
    other = [path.split("/")[-1] for path in (*S.INPUTS, STATS, PRIMARY) if K._head(made, path) != K._head(rev, path)]
    if other:
        raise SystemExit(f"{RQ1_CSV} was not made from {' and '.join(other)} at HEAD: do not repeat a run, see RUNBOOK.md")
    _primary_row(rq1)
    # the rho table on disk alone is a run that stopped between its two tables: it may resume
    if (K.REPO_ROOT / OUT).exists() or any(K._head(rev, path) is not None for path in (OUT, RHO_OUT)):
        raise SystemExit("iat_check.csv exists or iat_check_rho.csv is committed: a repeat needs a new dated amendment")
    return tags


def result(cfg, delays: pd.DataFrame, pairs: pd.DataFrame, attacks: pd.DataFrame,
           rq1: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(one rho row for each recon attack, two summary rows: the primary cell and the cell without DROPPED)."""
    small = copy.deepcopy(cfg)          # attack_rho takes only the full grid of its cfg
    small["selection"] |= {"selectors": [SELECTOR], "k_grid": [K.K_FULL, K_CELL]}
    small["detectors"]["names"] = [DETECTOR]
    small["attack_set"]["non_flood"] = [f for f in small["attack_set"]["non_flood"] if f["id"] == FAMILY]
    rho = S.attack_rho(delays, pairs, attacks, small)
    new = S.cell(S.rq1_cell(rho, DETECTOR, SELECTOR, FAMILY, K_CELL), 0.0, test=False)
    rows = [{"selector": selector, "k": K_CELL} | {c: source[c] for c in CELL_COLUMNS}
            for selector, source in ((SOURCE, _primary_row(rq1)), (SELECTOR, new))]
    return rho, pd.DataFrame(rows)


def passes(cfg, tags: dict, feats: list, seeds) -> list[pd.DataFrame]:
    """One audit pass for each seed, saved under RAW; a saved pass with these tags is not computed again."""
    ctx = {"cfg": cfg, "segments": load.benign_segments(), "calib": RL.chosen_calibration(cfg), "b": RL.block_size(),
           "roles": K.device_roles(), "tags": tags, "folder": RAW}
    return [K._one_pass(ctx, (SELECTOR, FAMILY, feats, s))[0] for s in seeds]


def delay_rows(specs: list, attacks: list) -> pd.DataFrame:
    """The DETECTOR rows of the checkpoints, with the columns that attack_rho reads."""
    by_id = {a["attack_id"]: a for a in attacks}
    rows = []
    for spec in specs:
        selector, family, k, seed = spec["key"]
        saved = D.read_checkpoint(Path(spec["checkpoint"]), spec["tags"])
        if saved is None:
            raise SystemExit(f"{spec['checkpoint']}: missing or damaged after the run")
        for r in saved:
            if r["detector"] != DETECTOR:
                continue
            a = by_id[r["attack_id"]]
            rows.append({"attack_id": a["attack_id"], "device_id": a["device_id"], "family": a["family"],
                         "held_out_family": family, "detector": DETECTOR, "selector": selector, "k": k, "seed": seed,
                         "delay_s": r["delay_s"], "detected_within_horizon": not r["censored"],
                         "censoring_value_s": r["censoring_value_s"], "delay_origin_t": float(a["origin"]),
                         "attacker_active_s": a["attacker_active_s"], "observable_s": a["observable_s"]})
    return pd.DataFrame(rows)


def run(cfg, jobs: int = 4) -> None:
    tags = guard()
    rev = tags["git_sha"]
    feats, seeds = features(cfg), P.require(cfg, "selection.seeds")

    attack_rows, benign_rows = D.stream_index(rev)
    devices_of = {f: set() for f in K.families(cfg)}
    for row in attack_rows.itertuples():
        devices_of[row.family].add(row.device_id)
    full = {("none", "none", K.K_FULL, s): features_for(cfg) for s in seeds}
    D.check_passes(cfg, rev, K.RAW, full, devices_of, tags, False)     # the k = 39 passes are checked, not made
    attacks, devices = D.check_streams(cfg, rev, attack_rows, benign_rows)

    frames = passes(cfg, tags, feats, seeds)
    expected = {(SELECTOR, FAMILY, K_CELL, s): feats for s in seeds}
    npz = D.check_passes(cfg, rev, RAW, expected, devices_of, tags, True)
    mine = [a for a in attacks if a["family"] == FAMILY]
    used = {d: devices[d] for d in sorted({a["device_id"] for a in mine})}
    counted_ids = [a["attack_id"] for a in attacks]        # all families: the random draws use the index in this list
    specs = []
    for key in sorted(expected):
        inputs = json.dumps([npz[key], SELECTOR_INDEX, mine, used], sort_keys=True).encode()
        specs.append({"key": key, "cfg": cfg, "folder": RAW, "npz_sha256": npz[key], "attacks": mine, "devices": used,
                      "counted_ids": counted_ids, "selector_index": SELECTOR_INDEX,
                      "tags": tags | {"inputs": hashlib.sha256(inputs).hexdigest()},
                      "checkpoint": str(RAW / f"{K._stem(*key)}.json")})
    D._compute([s for s in specs if D.read_checkpoint(Path(s["checkpoint"]), s["tags"]) is None], jobs)

    # not D.committed_csv: it makes calibration_reached text, and the text "False" counts as true in pool_seeds
    audit = pd.read_csv(io.BytesIO(K._head(rev, D.AUDIT_CSV)), dtype=dict.fromkeys(K.TEXT_TAGS, str))
    audit = audit[audit.k == K.K_FULL]
    pooled = K.pool_seeds(pd.concat([audit, *frames], ignore_index=True), seeds,
                          int(P.require(cfg, "validity.min_alarms_for_audit")))
    pairs = K.pairs(pooled, K.band_from(cfg))              # A9 section 5

    # the pinned pandas reads a float back exactly, so a fixed column has the same value in both arms
    old, rq1 = (pd.read_csv(io.BytesIO(K._head(rev, path))) for path in (DELAY_CSV, RQ1_CSV))
    old = old[(old.k == K.K_FULL) & (old.family == FAMILY) & (old.detector == DETECTOR)]
    new = delay_rows(specs, attacks)
    rho, table = result(cfg, pd.concat([old[new.columns], new], ignore_index=True), pairs,
                        D.committed_csv(rev, D.ATTACKS_CSV), rq1)
    sets = {SOURCE: K.subset(_ranking(cfg), K_CELL, cfg), SELECTOR: feats}
    table.insert(2, "features", [";".join(sets[s]) for s in table.selector])
    table = table.assign(**tags, passes_39_git_sha=audit.git_sha.iloc[0], delay_git_sha=old.git_sha.iloc[0])
    # OUT is last, so a failed write can resume
    D.write_tables({K.REPO_ROOT / RHO_OUT: rho.assign(**tags), K.REPO_ROOT / OUT: table})


def main(argv=None):
    ap = argparse.ArgumentParser(description="The IAT check (A10 part o)")
    ap.add_argument("cmd", choices=["run"])
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args(argv)
    run(P.load(), a.jobs)


if __name__ == "__main__":
    main()
