"""The table of the reference subsets (RQ3, A10 part m): median rho of the selectors, the 20 draws and "Number".

    python -m iomt.experiments.reference_table run        # -> results/aggregated/reference_subsets.csv

Held-out family recon, seed 0, conformal_e, recon attacks. A pair is matched if it passes A9 section 5 on the seed 0
values. n_draws_smaller counts the draws with a median rho strictly smaller than that of the selector, after rounding to
12 decimals. n_draws_equal counts the draws with a median equal to that of the selector, after the same rounding.
Neither count includes a draw without a pair. The table is descriptive: there is no test.

The command stops unless these points hold:
- stats_inputs.guard passes, with delay_reference.csv as an input;
- the per-k tables and attacks.csv at the git_sha of delay_reference.csv equal those at HEAD;
- its k = 39 delays of seed 0 equal those of delay.csv;
- all 121 reference passes are on disk, unchanged, and of a commit in the history of that git_sha.
"""
from __future__ import annotations

import argparse
import copy
import io
from itertools import product

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import delay as D
from iomt.experiments import stats_inputs as SI
from iomt.validity import run_length_k as K

FAMILY, SEED, DETECTOR = "recon", 0, "conformal_e"
ONE = "number_only"                 # the one-feature detector, k = 1
MODULE = "src/iomt/experiments/reference_table.py"
ROW = "Reference table code"
REFERENCE_CSV = "results/aggregated/delay_reference.csv"
OUT = "results/aggregated/reference_subsets.csv"
CELL_COLUMNS = ("n_admitted", "n_censored_both", "n", "ratio_median")
ARM_COLUMNS = ["delay_s", "detected_within_horizon", "censoring_value_s", "delay_origin_t", "attacker_active_s",
               "observable_s"]     # the values that attack_rho reads of a delay row


def guard() -> dict:
    """Stop unless a real run is allowed; return the tags of this run."""
    tags = SI.guard(MODULE, ROW, (OUT,), inputs=(REFERENCE_CSV,))
    rev = tags["git_sha"]
    # the shared guard checks the tags of an input, not the tables under it
    made = D.committed_csv(rev, REFERENCE_CSV).git_sha.iloc[0]
    other = [path.split("/")[-1] for path in (*S.PER_K, D.ATTACKS_CSV) if K._head(made, path) != K._head(rev, path)]
    if other:
        raise SystemExit(f"delay_reference.csv was not made from {' and '.join(other)} at HEAD: "
                         "do not repeat a run, see RUNBOOK.md")
    return tags


def check_k39(delays: pd.DataFrame, reference: pd.DataFrame) -> None:
    """Stop unless the k = 39 delays of seed 0 are the same in both delay tables."""
    a, b = (t[(t.k == K.K_FULL) & (t.seed == SEED)].set_index(["attack_id", "detector"])[ARM_COLUMNS].sort_index()
            for t in (delays, reference))
    if not a.equals(b):         # equals takes two censored delays (NaN) as equal
        raise SystemExit("the k = 39 delays of delay_reference.csv differ from those of delay.csv")


def audit_rows(cfg, rev: str, attacks: pd.DataFrame, tags: dict) -> list[pd.DataFrame]:
    """The saved rows of the 121 reference passes; stop unless each pass is there and unchanged."""
    folder = K.REPO_ROOT / D.REFERENCE_RAW
    expected = D.expected_passes(cfg, D.REFERENCE_INDEX)
    devices = set(attacks[attacks["counts"] & (attacks.family == FAMILY)].device_id)
    D.check_passes(cfg, rev, folder, expected, {FAMILY: devices}, tags, True)
    # a pass of a later commit than the delays can be a new one, and then its delays are of the old one
    history = K._git("rev-list", D.committed_csv(rev, REFERENCE_CSV).git_sha.iloc[0]).split()
    frames = []
    for key in sorted(expected):
        saved = K.read_pass(*key, folder=folder)["tags"]
        if saved["git_sha"] not in history:
            raise SystemExit(f"{K._stem(*key)}: the pass is not in the history of delay_reference.csv")
        rows = K.resume_pass(saved, folder)     # it compares all tags, and the passes have their own git_sha
        if rows is None:
            raise SystemExit(f"{K._stem(*key)}: the saved pass is not usable")
        frames.append(rows)
    return frames


def seed_0_pairs(audit: pd.DataFrame, reference: list, cfg) -> pd.DataFrame:
    """The A9 section 5 pairs on the seed 0 values, for the five selectors and the reference subsets."""
    rows = pd.concat([audit, *reference], ignore_index=True)
    pooled = K.pool_seeds(rows[rows.seed == SEED], [SEED], int(P.require(cfg, "validity.min_alarms_for_audit")))
    return K.pairs(pooled, K.band_from(cfg))


def _rho(cfg, delays, pairs, attacks, names: list, ks: list) -> pd.DataFrame:
    """attack_rho of these selectors. It takes only the full grid of its cfg, so this cuts both to the same units."""
    small = copy.deepcopy(cfg)
    small["selection"] |= {"seeds": [SEED], "selectors": names, "k_grid": [K.K_FULL, *ks]}
    small["detectors"]["names"] = [DETECTOR]
    small["attack_set"]["non_flood"] = [f for f in small["attack_set"]["non_flood"] if f["id"] == FAMILY]
    t = delays[(delays.family == FAMILY) & (delays.detector == DETECTOR) & (delays.seed == SEED)
               & (delays.selector.isin(names) | (delays.k == K.K_FULL))]
    return S.attack_rho(t, pairs, attacks, small)


def count_draws(table: pd.DataFrame, selectors: list, draws: list) -> pd.DataFrame:
    """Add n_draws_smaller, n_draws_equal and n_draws_with_value to the selector rows. All stay blank on other rows."""
    values = table.ratio_median.round(12)          # equal medians tie
    drawn = table.selector.isin(draws)
    smaller, equal, with_value = [], [], []
    for row, value in zip(table.itertuples(), values):
        of_k = values[drawn & (table.k == row.k)].dropna()
        mine = row.selector in selectors
        smaller.append(int((of_k < value).sum()) if mine and not np.isnan(value) else None)
        equal.append(int((of_k == value).sum()) if mine and not np.isnan(value) else None)
        with_value.append(len(of_k) if mine else None)
    return table.assign(n_draws_smaller=pd.array(smaller, dtype="Int64"),
                        n_draws_equal=pd.array(equal, dtype="Int64"),
                        n_draws_with_value=pd.array(with_value, dtype="Int64"))


def result(cfg, delays: pd.DataFrame, reference: pd.DataFrame, pairs: pd.DataFrame,
           attacks: pd.DataFrame) -> pd.DataFrame:
    """One row for each selector and k, each draw and k, and number_only. k = 39 comes from delays."""
    selectors = P.require(cfg, "selection.selectors")
    draws = [s for s in D.REFERENCE_INDEX if s != ONE]
    grid = [k for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL]
    full = delays[delays.k == K.K_FULL]
    rows = []
    for source, names, ks in ((delays, selectors, grid), (reference, draws, grid), (reference, [ONE], [1])):
        rho = _rho(cfg, pd.concat([full, source[source.k < K.K_FULL]]), pairs, attacks, names, ks)
        for name, k in product(names, ks):
            cell = S.cell(S.rq1_cell(rho, DETECTOR, name, FAMILY, k), 0.0, test=False)
            rows.append({"selector": name, "k": k} | {c: cell[c] for c in CELL_COLUMNS})
    return count_draws(pd.DataFrame(rows), selectors, draws)


def run(cfg) -> None:
    tags = guard()
    rev = tags["git_sha"]
    delays, reference, attacks = (D.committed_csv(rev, path) for path in (SI.DELAY_CSV, REFERENCE_CSV, D.ATTACKS_CSV))
    check_k39(delays, reference)
    frames = audit_rows(cfg, rev, attacks, tags)
    # not D.committed_csv: it makes calibration_reached text, and the text "False" counts as true in pool_seeds
    audit = pd.read_csv(io.BytesIO(K._head(rev, D.AUDIT_CSV)), dtype=dict.fromkeys(K.TEXT_TAGS, str))
    table = result(cfg, delays, reference, seed_0_pairs(audit, frames, cfg), attacks)
    D.write_tables({K.REPO_ROOT / OUT: table.assign(**tags)})


def main(argv=None):
    ap = argparse.ArgumentParser(description="The table of the reference subsets (A10 part m)")
    ap.add_argument("cmd", choices=["run"])
    ap.parse_args(argv)
    run(P.load())


if __name__ == "__main__":
    main()
