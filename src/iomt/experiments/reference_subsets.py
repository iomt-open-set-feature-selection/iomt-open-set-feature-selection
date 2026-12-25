"""Reference subsets (RQ3, A10 part m): 20 more random rankings and the one-feature detector "Number".

    python -m iomt.experiments.reference_subsets run

121 audit passes (held-out family recon, seed 0, all detectors and devices), saved under results/raw/reference_subsets
as run_length_k saves its passes; read one with run_length_k.read_pass(..., folder=RAW). A saved pass with the current
tags is skipped, so do not commit while it runs. Stops unless the A9 plan and A10 are signed, the tree is ready, the RQ6
output and run_length_k_pairs.csv are committed and unchanged, both were made under the signed A10, and the output comes
from the passes of the table.
"""
from __future__ import annotations

import argparse

import numpy as np

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.paths import RESULTS
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

RAW = RESULTS / "raw" / "reference_subsets"
RQ6 = "results/aggregated/rq6_self_audit.csv"
PAIRS = "results/aggregated/run_length_k_pairs.csv"
FAMILY, SEED = "recon", 0   # proposed for A10
DRAW_KEY = (20260101, 2)      # proposed for A10; SeedSequence([*DRAW_KEY, draw]), 2 = index of recon in A9
DRAWS = range(1, 21)          # proposed for A10; draw 0 would give the A9 random ranking again
ONE_FEATURE = "Number"        # proposed for A10


def draw_ranking(cfg, draw) -> list[str]:
    """The ranking of one reference draw."""
    rng = np.random.default_rng(np.random.SeedSequence([*DRAW_KEY, draw]))
    return rng.permutation(features_for(cfg)).tolist()


def passes(cfg) -> list[tuple[str, list[str]]]:
    """(selector name, features) of every pass, in run order."""
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL]
    out = [(f"draw_{d:02d}", K.subset(draw_ranking(cfg, d), k, cfg)) for d in DRAWS for k in ks]
    return out + [("number_only", [ONE_FEATURE])]


def guard() -> tuple[str, str, str]:
    """Stop unless a real run is allowed, at one resolved HEAD; return that commit and the A9 plan and A10 hashes."""
    rev = K._git("rev-parse", "HEAD")
    plan = K.plan_sha(rev)
    K.check_ready(rev)
    a10 = K.require_signed(rev)
    K.check_rq6(rev, a10, K.REPO_ROOT / RQ6, K.REPO_ROOT / PAIRS)
    return rev, plan, a10


def run():
    rev, plan, a10 = guard()                                    # before any data is read
    cfg = P.load()
    segments = load.benign_segments()
    b, calib, roles = RL.block_size(), RL.chosen_calibration(cfg), K.device_roles()
    hashes = {"protocol_sha256": P.sha256(), "plan_sha256": plan, "a10_sha256": a10, "git_sha": rev}
    for selector, features in passes(cfg):
        unit = {"selector": selector, "held_out_family": FAMILY, "k": len(features), "seed": SEED}
        tags = {**hashes, **unit}
        if K.resume_pass(tags, RAW) is not None:
            print(f"{selector} k={len(features)} already saved", flush=True)
            continue
        kept = {}
        df = K.audit_pass(cfg, segments, features, SEED, calib, b, roles, keep=kept).assign(**unit, **hashes)
        K.write_pass(df[df.threshold_mode != "theory"], kept, tags, features, RAW)     # theory rows: k = 39 only
        print(f"{selector} k={len(features)} done", flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Reference subsets (A10 part m)")
    ap.add_argument("cmd", choices=["run"])
    ap.parse_args(argv)
    run()


if __name__ == "__main__":
    main()
