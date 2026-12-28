"""The IAT check of A10 part o: the lgbm_importance set at k = 6, held-out family recon, without IAT.

The next feature of the ranking takes the place of IAT. The k = 39 arm comes from the committed tables. The primary
cell comes from the committed stats_rq1.csv. The check is descriptive: there is no test.

The command stops before it reads a stream unless the delay command could run, the "IAT check code," row is signed for
this file, delay.csv and stats_rq1.csv are committed and current, and iat_check.csv does not exist.
"""
from __future__ import annotations

import copy

import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import delay as D
from iomt.paths import RESULTS
from iomt.validity import run_length_k as K

SOURCE, DROPPED, FAMILY, K_CELL = "lgbm_importance", "IAT", "recon", 6
SELECTOR, SELECTOR_INDEX = "lgbm_importance_without_iat", 26     # A10 part o
DETECTOR = "conformal_e"
MODULE = "src/iomt/experiments/iat_check.py"
DELAY_CSV = "results/aggregated/delay.csv"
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


def guard() -> dict:
    """Stop unless a real run is allowed; return the tags of this run."""
    tags = D.guard()
    rev = tags["git_sha"]
    code = K._head(rev, MODULE)
    if code is None:
        raise SystemExit(f"{MODULE} is not committed at HEAD")
    K._signed_sha(rev, code, "IAT check code")
    for path in (DELAY_CSV, RQ1_CSV):
        K.require_committed(rev, K.REPO_ROOT / path)
    audit = D.committed_csv(rev, D.AUDIT_CSV)
    for path, table in ((D.AUDIT_CSV, audit[audit.k == K.K_FULL]), (DELAY_CSV, D.committed_csv(rev, DELAY_CSV)),
                        (RQ1_CSV, D.committed_csv(rev, RQ1_CSV))):
        for column in ("protocol_sha256", "plan_sha256", "a10_sha256"):
            if column not in table or set(table[column]) != {tags[column]}:
                raise SystemExit(f"{path}: {column} is not the current one")
        if "git_sha" not in table or table.git_sha.nunique() != 1:
            raise SystemExit(f"{path}: not exactly one git_sha")
    if (K.REPO_ROOT / OUT).exists() or K._head(rev, OUT) is not None:
        raise SystemExit("iat_check.csv exists: a repeat needs a new dated amendment")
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
    old = rq1[(rq1.analysis == "primary") & (rq1.detector == DETECTOR) & (rq1.selector == SOURCE)
              & (rq1.family == FAMILY) & (rq1.k == K_CELL)]
    if len(old) != 1:
        raise SystemExit(f"{RQ1_CSV}: not exactly one primary row for {SOURCE}, {FAMILY}, k = {K_CELL}")
    rows = [{"selector": selector, "k": K_CELL} | {c: source[c] for c in CELL_COLUMNS}
            for selector, source in ((SOURCE, old.iloc[0]), (SELECTOR, new))]
    return rho, pd.DataFrame(rows)


def run(cfg, jobs: int = 4) -> None:
    tags = guard()
