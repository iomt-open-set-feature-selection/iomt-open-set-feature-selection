"""Per-k calibration and audit for amendment A9 (spec: analysis_plan_A9.md sections 3 to 6, 11).

Reuses the gate 5 functions in run_length.py unchanged. One pass = one (selector, held-out family, k, seed):
a fresh default_rng(seed) and every device in sorted order, exactly as run_length.run() does, so the
(k = 39, seed 0) pass is gate 5's run and a pass does not depend on the order of the passes.

    python -m iomt.validity.run_length_k reproduce   # stop rule only: recompute k = 39, seed 0 and compare
    python -m iomt.validity.run_length_k run         # reproduce, then every other pass, then the tables

Both commands stop at plan_sha() unless protocol/analysis_plan_A9.md is hashed in the A9 changelog row.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
from fractions import Fraction

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.paths import AGG, REPO_ROOT, RESULTS, ensure
from iomt.streams import load
from iomt.validity import run_length as RL

PROTOCOL_SHA = "cbaf65851cc9350a717a0796b483c3c415807558841fb92dfcca93eb60f27fe9"
GATE5_COMMIT = "ac635462fee8f712628a9d19abfbbe6411e65172"
PLAN = REPO_ROOT / "protocol" / "analysis_plan_A9.md"
CHANGELOG = REPO_ROOT / "protocol" / "CHANGELOG.md"
RANKINGS = RESULTS / "rankings"
RAW = RESULTS / "raw" / "run_length_k"
UNIT = ["device_id", "detector", "selector", "held_out_family", "k"]
K_FULL = 39


def plan_sha() -> str:
    """SHA-256 of the A9 analysis plan; stop unless it is complete, hashed in exactly one A9 changelog row and approved there."""
    if not PLAN.exists():
        raise SystemExit("protocol/analysis_plan_A9.md missing: the A9 analysis plan is not hashed yet")
    if "[OPEN-B]" in PLAN.read_text(encoding="utf-8-sig"):
        raise SystemExit("analysis_plan_A9.md still has an [OPEN-B] item (section 11)")
    sha = P.sha256(PLAN)
    lines = [r.lstrip() for r in CHANGELOG.read_text(encoding="utf-8-sig").splitlines()]
    rows = [r for r in lines if r.startswith("|") and _cell(r, 2).startswith("A9,")]
    if len(rows) != 1:
        raise SystemExit("CHANGELOG needs exactly one A9 row")
    if len(rows[0].strip().strip("|").split("|")) != 6:
        raise SystemExit("the A9 row must have exactly 6 cells (an escaped | shifts the columns)")
    if re.findall(r"\b[0-9a-f]{64}\b", _cell(rows[0], 2).lower()) != [sha]:
        raise SystemExit(f"the Change cell of the A9 row must hold exactly one hash, the plan hash {sha}")
    who = _cell(rows[0], 4)
    if not re.match(r"A, B\b", who) or re.search(r"pending|wait", who, re.I):
        raise SystemExit(f"the A9 row is not approved by A and B: {who!r}")
    return sha


def _cell(row: str, i: int) -> str:
    """Cell i of a changelog row: 0 Date, 1 Version, 2 Change, 3 Why, 4 Approved by, 5 Invalidates."""
    cells = [c.strip() for c in row.strip().strip("|").split("|")]
    return cells[i] if len(cells) > i else ""


def check_ready() -> str:
    """Stop unless the protocol hash is the frozen one, the gate 5 commit exists and the code, protocol and results
    that feed the audit are committed (untracked files included). Returns HEAD."""
    if P.sha256() != PROTOCOL_SHA:
        raise SystemExit("protocol.yaml is not the frozen protocol (cbaf6585)")
    git = lambda *a: subprocess.run(["git", *a], cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.strip()
    try:
        git("cat-file", "-e", f"{GATE5_COMMIT}^{{commit}}")
    except subprocess.CalledProcessError:
        raise SystemExit(f"gate 5 commit {GATE5_COMMIT} is not in this repository")
    if git("status", "--porcelain", "--untracked-files=all", "--", "src", "protocol", "results/rankings",
           "results/audit", "results/stage1"):
        raise SystemExit("src, protocol or results/{rankings,audit,stage1} has uncommitted or untracked files; commit before running")
    return git("rev-parse", "HEAD")


def subset(ranking, k, cfg) -> list[str]:
    """The ranking's top-k feature set, in features_for(cfg) order (IsolationForest depends on column order)."""
    feats = features_for(cfg)
    if len(ranking) != len(feats) or set(ranking) != set(feats):
        raise ValueError(f"ranking is not a permutation of the {len(feats)} protocol features")
    top = set(ranking[:k])
    return [f for f in feats if f in top]


def load_rankings(cfg) -> list[dict]:
    files = sorted(RANKINGS.glob("*.json"))
    if not files:
        raise SystemExit(f"no rankings in {RANKINGS}")
    out = []
    for f in files:
        r = json.loads(f.read_text(encoding="utf-8"))
        if r["protocol_sha256"] != PROTOCOL_SHA:
            raise SystemExit(f"{f.name}: wrong protocol_sha256")
        if r["selector"] not in P.require(cfg, "selection.selectors"):
            raise SystemExit(f"{f.name}: unknown selector {r['selector']!r}")
        fam = r["held_out_family"]
        if not isinstance(fam, str) or not re.fullmatch(r"[A-Za-z0-9_]+", fam):
            raise SystemExit(f"{f.name}: bad held_out_family {fam!r}")
        if f.name != f"{r['selector']}__holdout-{fam}.json":
            raise SystemExit(f"{f.name}: filename is not selector__holdout-family.json")
        if not isinstance(r["ranking"], list) or not isinstance(r["trained_on_families"], list):
            raise SystemExit(f"{f.name}: ranking and trained_on_families must be lists")
        if fam in r["trained_on_families"]:
            raise SystemExit(f"{f.name}: held-out family is in trained_on_families")
        try:
            subset(r["ranking"], K_FULL, cfg)
        except ValueError as e:
            raise SystemExit(f"{f.name}: {e}")
        out.append(r)
    return out


def audit_pass(cfg, segments, features, seed, calib=None) -> pd.DataFrame:
    """One pass: a line-for-line copy of run_length.run()'s device loop, without the verdicts."""
    b = RL.block_size()
    if calib is None:
        calib = RL.chosen_calibration(cfg)
    excluded_roles = set(P.require(cfg, "validity.audit_excluded_roles"))
    roles = {h["device_id"]: h["role"] for h in RL.load_inventory()["hosts"] if "device_id" in h}
    rng = np.random.default_rng(seed)
    rows = []
    for dev, segs in sorted(segments.items()):
        excl = roles.get(dev) in excluded_roles
        bs = RL.device_block_scores(dev, segs, features, b, cfg, seed)
        if bs is None:
            rows.append({"device_id": dev, "status": "too little benign data", "expected_alarms": 0.0,
                         "audit_excluded": excl})
            continue
        r = RL.device_audit(dev, bs, features, b, cfg, rng, calib, seed)
        rows.extend(r)
        for x in r:
            x["audit_excluded"] = excl
            if x["threshold_mode"] == "calibrated":
                x["expected_alarms"] = x["audit_blocks"] / x["nominal_arl_blocks"]
    return pd.DataFrame(rows)


def reproduction_diffs(new: pd.DataFrame, old: pd.DataFrame) -> list[str]:
    """Differences between a recomputed gate 5 table and the frozen one (empty list = reproduced).

    Compares every column both frames have, after a CSV round trip: floats with rtol 1e-9, the rest exactly."""
    def prep(df):
        d = pd.read_csv(io.StringIO(df.to_csv(index=False)))
        d[["detector", "threshold_mode"]] = d[["detector", "threshold_mode"]].fillna("")
        return d.set_index(["device_id", "detector", "threshold_mode"])
    a, b = prep(new), prep(old)
    out = [f"{i}: only in new" for i in sorted(set(a.index) - set(b.index))]
    out += [f"{i}: only in old" for i in sorted(set(b.index) - set(a.index))]
    keys = [i for i in b.index if i in a.index]
    for c in [c for c in b.columns if c in a.columns]:
        x, y = a.loc[keys, c], b.loc[keys, c]
        if pd.api.types.is_float_dtype(x) and pd.api.types.is_float_dtype(y):
            same = np.isclose(x.to_numpy(), y.to_numpy(), rtol=1e-9, atol=0, equal_nan=True)
        else:
            same = ((x == y) | (x.isna() & y.isna())).to_numpy()
        out += [f"{i} {c}: new {u} old {v}" for i, u, v, ok in zip(keys, x, y, same) if not ok]
    return out


def pool_seeds(df: pd.DataFrame, seeds, min_alarms) -> pd.DataFrame:
    """Section 4: pool the seeds of each unit. E is taken per seed, never summed."""
    d = df[(df.threshold_mode == "calibrated") & (df.status == "ok")]
    rows = []
    for key, g in d.groupby(UNIT, sort=True):
        if sorted(g.seed) != sorted(seeds):
            raise ValueError(f"{key}: seeds {sorted(g.seed)} are not {sorted(seeds)}")
        if g.expected_alarms.nunique() != 1:
            raise ValueError(f"{key}: E differs across seeds")
        blocks, alarms, e = int(g.audit_blocks.sum()), int(g.alarms.sum()), float(g.expected_alarms.iloc[0])
        excl = bool(g.audit_excluded.iloc[0])
        rows.append({**dict(zip(UNIT, key)), "audit_blocks": blocks, "alarms": alarms, "E": e,
                     "ratio": blocks / alarms / float(g.nominal_arl_blocks.iloc[0]) if alarms else float("inf"),
                     "false_alarms_per_hour": float(g.false_alarms_per_hour.mean()),
                     "calibration_reached": bool(g.calibration_reached.all()), "not_confirmed": excl or e < min_alarms})
    return pd.DataFrame(rows)


def band_from(cfg) -> tuple[Fraction, Fraction]:
    lo, hi = P.require(cfg, "statistics.equivalence_margin")
    return Fraction(str(lo)), Fraction(str(hi))


def in_band(a, b, band) -> bool:
    """lo <= a / b <= hi, exact, endpoints included. Pass Fractions (or ints) to stay exact."""
    return band[0] <= Fraction(a) / Fraction(b) <= band[1]


def pair_status(pk, p39, band) -> str:
    """Section 5, checked in this order. The nominal ARL is common, so ARL_k / ARL_39 = r_k / r_39."""
    if not (pk["calibration_reached"] and p39["calibration_reached"]):
        return "unmatched_calibration"
    if pk["alarms"] == 0 or p39["alarms"] == 0:
        return "unmatched_zero_alarms"
    arl = lambda p: Fraction(int(p["audit_blocks"]), int(p["alarms"]))
    return "matched" if in_band(arl(pk), arl(p39), band) else "unmatched_band"


def pairs(pooled: pd.DataFrame, band) -> pd.DataFrame:
    """Pair every k < 39 unit with k = 39 of the same (device, detector)."""
    base = pooled[pooled.k == K_FULL].set_index(["device_id", "detector"])
    rows = []
    for _, pk in pooled[pooled.k < K_FULL].iterrows():
        if (pk.device_id, pk.detector) not in base.index:
            raise ValueError(f"no k = {K_FULL} row for {pk.device_id}, {pk.detector}")
        p39 = base.loc[(pk.device_id, pk.detector)]
        rows.append({**pk[UNIT + ["alarms", "ratio", "E", "false_alarms_per_hour", "not_confirmed"]],
                     "alarms_39": p39.alarms, "ratio_39": p39.ratio,
                     "false_alarms_per_hour_39": p39.false_alarms_per_hour, "status": pair_status(pk, p39, band)})
    return pd.DataFrame(rows)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Per-k run-length audit (amendment A9)")
    ap.add_argument("cmd", choices=["reproduce", "run"])
    a = ap.parse_args(argv)
    plan = plan_sha()
    git = check_ready()
    cfg = P.load()
    rankings = load_rankings(cfg) if a.cmd == "run" else []
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": plan, "git_sha": git}
    feats = features_for(cfg)
    segments = load.benign_segments()
    seeds = P.require(cfg, "selection.seeds")

    def save(df):
        r = df.iloc[0]
        ensure(RAW)
        df.to_csv(RAW / f"{r.selector}__{r.held_out_family}__k{r.k}__s{r.seed}.csv", index=False)

    def one_pass(selector, family, features, seed, to_disk=True):
        df = audit_pass(cfg, segments, features, seed)
        df = df.assign(selector=selector, held_out_family=family, k=len(features), seed=seed, **tags)
        if len(features) < K_FULL:
            df = df[df.threshold_mode != "theory"]      # theory rows are reported at k = 39 only
        if to_disk:
            save(df)
        print(f"{selector} {family} k={len(features)} seed={seed} done", flush=True)
        return df

    base = one_pass("none", "none", feats, 0, to_disk=False)   # written only once it reproduces gate 5
    old = subprocess.run(["git", "show", f"{GATE5_COMMIT}:results/aggregated/run_length.csv"], cwd=REPO_ROOT,
                         capture_output=True, text=True, encoding="utf-8", check=True).stdout
    # selector, k and seed are assigned from the call arguments, not computed; the synthetic gate 5 frame leaves them NaN on its too-little-data row
    diffs = reproduction_diffs(base.drop(columns=["selector", "k", "seed"]), pd.read_csv(io.StringIO(old)))
    if diffs:
        print("\n".join(diffs))
        raise SystemExit(1)
    print("reproduction check passed: k = 39, seed 0 equals gate 5")
    if a.cmd == "reproduce":
        return
    save(base)
    frames = [base] + [one_pass("none", "none", feats, s) for s in seeds if s != 0]
    for r in rankings:
        for k in P.require(cfg, "selection.k_grid"):
            if k < K_FULL:
                frames += [one_pass(r["selector"], r["held_out_family"], subset(r["ranking"], k, cfg), s) for s in seeds]
    allrows = pd.concat(frames, ignore_index=True)
    pooled = pool_seeds(allrows, seeds, int(P.require(cfg, "validity.min_alarms_for_audit")))
    ensure(AGG)
    allrows.to_csv(AGG / "run_length_k.csv", index=False)
    pairs(pooled, band_from(cfg)).assign(**tags).to_csv(AGG / "run_length_k_pairs.csv", index=False)


if __name__ == "__main__":
    main()
