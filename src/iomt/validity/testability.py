"""Which of the 30 primary cells can reach the Holm threshold, before any delay (A9 section 7, "Testability").

    python -m iomt.validity.testability [--drop-capture CAPTURE_ID ...]

n counts the counted recon attacks whose device is matched in results/aggregated/run_length_k_pairs.csv (conformal_e).
It is an upper bound: zeros, ties and pairs censored in both arms need the delays.

Each test is counted on its own (A10 section h, open with the co-author): the difference test can reach 2/2^n, and the
equivalence test (columns *_eq) can reach 1/2^n.

The command stops unless the A9 plan and A10 are signed, the tree is ready with the pinned rankings, the RQ6 output and
the pairs table are committed and unchanged, both were made under the signed A10, and the output comes from the passes
of the table.
"""
from __future__ import annotations

import argparse

import pandas as pd

from iomt import protocol as P
from iomt.paths import AGG, STAGE1
from iomt.validity import run_length_k as K

DETECTOR, FAMILY = "conformal_e", "recon"
RQ6 = "results/aggregated/rq6_self_audit.csv"


def min_p(n, tails=2) -> float:
    """Smallest p of the exact signed-rank test on n pairs (no zeros or ties): tails=2 difference, 1 equivalence."""
    return min(1.0, tails / 2 ** n)


def count_cells(pairs, attacks, drop_captures=()) -> pd.DataFrame:
    """One row per (selector, k): n attacks, attainable minimum p and whether it reaches alpha / number of cells.
    With drop_captures, the same again without them in the *_without columns."""
    cfg = P.load()
    used = attacks[(attacks.family == FAMILY) & attacks["counts"]]
    unused = set(drop_captures) - set(used.capture_id)
    if unused:                                          # a typo or another family would drop nothing, silently
        raise SystemExit(f"no counted {FAMILY} attack in: {sorted(unused)}")
    sets = {"": used}
    if drop_captures:
        sets["_without"] = used[~used.capture_id.isin(drop_captures)]
    selectors = P.require(cfg, "selection.selectors")
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL]
    threshold = float(P.require(cfg, "statistics.alpha")) / (len(selectors) * len(ks))
    m = pairs[(pairs.detector == DETECTOR) & (pairs.held_out_family == FAMILY) & (pairs.status == "matched")]
    rows = []
    for s in selectors:
        for k in ks:
            devices = m.device_id[(m.selector == s) & (m.k == k)]
            row = {"selector": s, "k": k}
            for suffix, a in sets.items():
                n = int(a.device_id.isin(devices).sum())
                row |= {f"n{suffix}": n, f"min_p{suffix}": min_p(n), f"testable{suffix}": min_p(n) <= threshold,
                        f"min_p_eq{suffix}": min_p(n, 1), f"testable_eq{suffix}": min_p(n, 1) <= threshold}
            rows.append(row)
    return pd.DataFrame(rows)


def guard() -> str:
    """Stop unless a real run is allowed, at one resolved HEAD; return the A9 plan hash."""
    rev = K._git("rev-parse", "HEAD")
    plan = K.plan_sha(rev)
    K.check_ready(rev, True)                            # the pairs come from the rankings
    a10 = K.require_signed(rev)
    K.check_rq6(rev, a10, K.REPO_ROOT / RQ6, AGG / "run_length_k_pairs.csv")
    return plan


def main(argv=None):
    ap = argparse.ArgumentParser(description="Testability of the primary cells (A9 section 7)")
    ap.add_argument("--drop-capture", action="append", default=[], help="capture_id to leave out; repeatable")
    a = ap.parse_args(argv)
    plan = guard()
    pairs = pd.read_csv(AGG / "run_length_k_pairs.csv", dtype=dict.fromkeys(K.TEXT_TAGS, str))
    if set(pairs.protocol_sha256) != {P.sha256()} or set(pairs.plan_sha256) != {plan} or pairs.git_sha.nunique() != 1:
        raise SystemExit("run_length_k_pairs.csv is from another protocol or plan, or mixes commits")
    attacks = pd.read_csv(STAGE1 / "attacks.csv")
    out = count_cells(pairs, attacks, a.drop_capture)
    if a.drop_capture:
        print("_without columns leave out:", ", ".join(a.drop_capture))
    print(out.to_string(index=False, float_format="{:.3g}".format))
    print("These are upper bounds (before delays): zeros, ties and pairs censored in both arms need the delays, so a "
          "cell marked testable here may still not be.")
    print("testable = False is for the exact test; with ties or zeros the approximate test can differ.")
    print("testable is the difference test and needs 11 non-zero pairs; testable_eq is the equivalence test and needs 10 "
          "(A10 section h, open with the co-author).")


if __name__ == "__main__":
    main()
