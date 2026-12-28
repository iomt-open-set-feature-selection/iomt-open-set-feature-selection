"""The IAT check of A10 part o: the lgbm_importance set at k = 6, held-out family recon, without IAT.

The next feature of the ranking takes the place of IAT. The k = 39 arm comes from the committed tables. The primary
cell comes from the committed stats_rq1.csv. The check is descriptive: there is no test.
"""
from __future__ import annotations

import copy

import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.validity import run_length_k as K

SOURCE, DROPPED, FAMILY, K_CELL = "lgbm_importance", "IAT", "recon", 6
SELECTOR, SELECTOR_INDEX = "lgbm_importance_without_iat", 26     # A10 part o
DETECTOR = "conformal_e"
RQ1_CSV = "results/aggregated/stats_rq1.csv"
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
