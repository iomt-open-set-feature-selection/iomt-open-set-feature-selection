"""The contiguous check of A9 section 8 (e): the primary tests with the contiguous calibration.

Each threshold comes from the tuning blocks in their real order, without a bootstrap.
"""
from __future__ import annotations

import copy

import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import delay as D

METHOD = "contiguous"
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
