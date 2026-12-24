"""Evidence analysis (secondary): own evidence against same-time controls, without a threshold h.

    python -m iomt.analysis.evidence [--jobs N]    # results/raw/run_length_k -> results/aggregated/evidence_*.csv

The rules are protocol/evidence_rules.md. It stops unless the guard of delay.run passes and the rules file is hashed
and approved in the CHANGELOG row "A10 evidence rules,". One checkpoint per pass under results/raw/evidence, so a
stopped run resumes; do not commit while it runs. The p-values are those of the delay run.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.special import logsumexp, ndtri

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.detectors import make
from iomt.experiments import delay as D
from iomt.streams import load
from iomt.validity import run_length_k as K
from iomt.validity.run_length_k import K_FULL

RULES = "protocol/evidence_rules.md"
ROW = "A10 evidence rules"
FAMILY, DETECTOR = "recon", "conformal_e"
ALPHA = 0.05
FLIP_LEVEL = 1 / 32 + 1e-9      # both flips of the own contrast
KEEP_SHARE = 0.8                # loss above 20%, retained above 80%
MIN_GROUPS = 6                  # fewer devices or captures: estimates only (rules, special cases)


def evidence(p, thetas=(0.15, 0.30, 0.50, 0.75, 1.0)) -> dict:
    """X, Z and W of the p-values of the active blocks."""
    p, thetas = np.asarray(p, float), np.asarray(thetas, float)
    n, s = len(p), -np.log(p).sum()
    return {"X": float(s - n), "Z": float(-ndtri(np.clip(p, 1e-9, 1 - 1e-7)).sum()),
            "W": float(logsumexp(n * np.log(thetas) + (1 - thetas) * s) - np.log(len(thetas)))}


def controls(attacks: pd.DataFrame) -> list[list[int]]:
    """Row positions of the controls of each attack: same capture, another device, and either over one free block or more
    before its active blocks first..last, or after them."""
    rows = list(attacks[["capture_id", "device_id", "first", "last"]].itertuples(index=False))
    return [[j for j, b in enumerate(rows) if b.capture_id == a.capture_id and b.device_id != a.device_id
             and (b.last + 1 < a.first or b.first > a.last)] for a in rows]


def flip_max_t(values, groups, one_sided: bool = False) -> np.ndarray:
    """Step-down max-T p of every column of values (attacks x columns). Whole groups flip sign in all columns
    together, over all patterns. one_sided: the alternative is a mean below 0."""
    names, code = np.unique(np.asarray(groups), return_inverse=True)
    G = np.eye(len(names))[code].T @ np.asarray(values, float)             # groups x columns
    # half of the patterns; the other half has the negated sums. Row 0 flips nothing.
    F = 1.0 - 2 * ((np.arange(1 << max(len(names) - 1, 0))[:, None] >> np.arange(len(names))) & 1)
    u = F @ G / np.sqrt((G ** 2).sum(0) + 1e-300)
    obs = u[0]
    u, obs = (np.r_[-u, u], -obs) if one_sided else (np.abs(u), np.abs(obs))
    order = np.argsort(-obs)
    largest = np.maximum.accumulate(u[:, order[::-1]], axis=1)[:, ::-1]    # over the columns not yet stepped past
    p = np.empty(len(order))
    p[order] = np.maximum.accumulate((largest >= obs[order] - 1e-10).mean(0))
    return p


def claims(own: pd.DataFrame, control: pd.DataFrame, keep) -> dict:
    """The claims and the test table. own and control: X and CX (attacks x arms), index levels device_id and
    capture_id, columns (selector, k) with ("none", 39) for the full arm; control is NaN without a control.
    keep: the attacks that enter."""
    keep = np.asarray(keep, bool)
    cells = own.columns[own.columns.get_level_values("k") != K_FULL]
    sel = cells.get_level_values("selector").to_numpy()
    k = cells.get_level_values("k").to_numpy(int)
    selectors, ks = list(dict.fromkeys(sel)), sorted(set(k), reverse=True)
    E39, Q39 = own["none", K_FULL].to_numpy(float), control["none", K_FULL].to_numpy(float)
    E, Q = own[cells].to_numpy(float), control[cells].to_numpy(float)
    dev = own.index.get_level_values("device_id").to_numpy()
    cap = own.index.get_level_values("capture_id").to_numpy()
    kc = keep & ~np.isnan(Q39)                                  # kept attacks with a control
    enough = min(len(set(dev[keep])), len(set(cap[keep]))) >= MIN_GROUPS

    diff, diff_control = E - E39[:, None], Q - Q39[:, None]
    adjusted = diff - diff_control
    x = np.log(K_FULL / k)
    all_slope = (x / (x ** 2).sum())[:, None]
    sel_slope = np.stack([np.where(sel == s, x, 0) / (x[sel == s] ** 2).sum() for s in selectors], 1)
    loss_weight = (x / x.sum())[:, None]
    k_mean = np.stack([(k == q) / (k == q).sum() for q in ks], 1)
    margin = E - KEEP_SHARE * E39[:, None]                      # above 0: more than 80% kept
    margin_adjusted = (E - Q) - KEEP_SHARE * (E39 - Q39)[:, None]

    dc_trend = diff_control @ all_slope
    p_control = flip_max_t(dc_trend[kc], dev[kc])[0]
    silent = bool(p_control > ALPHA)

    def tests(d, r, one=False):
        return (flip_max_t(d[keep], dev[keep], one), flip_max_t(d[keep], cap[keep], one),
                flip_max_t(r[kc], dev[kc], one))

    def passed(p_dev, p_cap, p_adj):
        return (np.maximum(p_dev, p_cap) <= FLIP_LEVEL) & (p_adj <= ALPHA)

    measurable = max(flip_max_t(-E39[keep, None], g[keep], True)[0] for g in (dev, cap)) <= ALPHA
    table = []

    def report(level, names, levels_k, d, r, p, claimed, mask=keep):
        for i, (name, q) in enumerate(zip(names, levels_k)):
            mean = d[mask, i].mean()
            table.append({
                "level": level, "selector": name, "k": q, "n_attacks": int(mask.sum()),
                "n_devices": len(set(dev[mask])), "n_captures": len(set(cap[mask])), "mean_nats": mean,
                "percent_x39": 100 * mean / E39[keep].mean() if measurable else "no measurable evidence at 39 features",
                "p_device": p[0][i], "p_capture": p[1][i], "p_adjusted": p[2][i], "p_control_trend": p_control,
                "signs_agree": bool(np.sign(mean) == np.sign(r[kc, i].mean())), "claimed": bool(claimed[i])})

    def family(level, names, levels_k, d, r, opened):
        """Two-sided family; -1, 0 or 1 per column. opened: the columns that the step before allows."""
        p = tests(d, r)
        sign = np.sign(d[keep].mean(0))
        hit = (passed(*p) & (np.sign(r[kc].mean(0)) == sign) & silent & enough & opened) * sign
        report(level, names, levels_k, d, r, p, hit != 0)
        return hit

    one = ["all"]
    trend = family("trend", one, [None], diff @ all_slope, adjusted @ all_slope, True)[0]
    sel_hit = family("selector", selectors, [None] * len(selectors), diff @ sel_slope, adjusted @ sel_slope, trend != 0)
    cell_hit = family("cell", sel, k, diff, adjusted, np.array([sel_hit[selectors.index(s)] != 0 for s in sel]))

    loss, loss_adjusted = margin @ loss_weight, margin_adjusted @ loss_weight
    p = tests(loss, loss_adjusted, one=True)
    lost20 = bool(trend < 0 and passed(*p)[0])
    report("loss", one, [None], loss, loss_adjusted, p, [lost20])

    kept = []
    for i, q in enumerate(ks):                                  # each k on its own; stop at the first that fails
        d, r = margin @ k_mean[:, [i]], margin_adjusted @ k_mean[:, [i]]
        p = tests(-d, -r, one=True)
        kept.append(bool(silent and enough and passed(*p)[0] and (not kept or kept[-1])))
        report("retained", one, [q], d, r, p, [kept[-1]])

    p = (flip_max_t(dc_trend[kc], dev[kc]), flip_max_t(dc_trend[kc], cap[kc]), [np.nan])
    report("control", one, [None], dc_trend, dc_trend, p, [False], mask=kc)

    table = pd.DataFrame(table)
    table["k"] = table["k"].astype("Int64")
    return {"trend": trend, "sel": sel_hit, "cell": cell_hit, "silent": silent, "lost20": lost20,
            "kept80": np.array(kept), "table": table}


# --- the run ----------------------------------------------------------------------------------

def guard() -> dict:
    """The guard of delay.run, then the signed evidence rules; returns that run's tags."""
    tags = D.guard()
    rules = K._head(tags["git_sha"], RULES)
    if rules is None:
        raise SystemExit(f"{RULES} missing at HEAD: the evidence rules are not committed and hashed yet")
    return tags | {"evidence_sha256": K._signed_sha(tags["git_sha"], rules, ROW)}


def attack_blocks(rev: str, attacks: list) -> list[dict]:
    """The recon attacks of check_streams with their rng index, capture, active blocks and controls."""
    ids = sorted(a["attack_id"] for a in attacks)               # every counted attack: the index of delay's rng keys
    capture_of = D.committed_csv(rev, D.ATTACKS_CSV).set_index("attack_id").capture_id
    out = []
    for a in (a for a in attacks if a["family"] == FAMILY):
        t_abs = D.read_stream(a["file"], a["sha256"], ["t_abs"]).t_abs
        first = a["origin"] // D.BLOCK
        last = min(int(a["last_attacker_t"]) // D.BLOCK, len(t_abs) // D.BLOCK - 1)
        if last < first:
            raise SystemExit(f"{a['attack_id']}: no full block from the origin to the last attacker packet")
        out.append(a | {"index": ids.index(a["attack_id"]), "capture_id": capture_of[a["attack_id"]],
                        "start": float(t_abs.iloc[0]), "windows": len(t_abs), "first": first, "last": last})
    table = pd.DataFrame(out)
    differ = table.groupby("capture_id")[["start", "windows"]].nunique().gt(1).any(axis=1)
    if differ.any():
        raise SystemExit(f"streams of one capture differ in start or number of windows: {list(differ[differ].index)}")
    for a, found in zip(out, controls(table), strict=True):
        a["controls"] = [out[j]["attack_id"] for j in found]
    return out


def run_unit(spec: dict) -> None:
    """One pass: the p-values of every recon attack, own and control evidence, one checkpoint."""
    cfg = spec["cfg"]
    feats = features_for(cfg)
    path = spec["folder"] / f"{K._stem(*spec['key'])}.npz"
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != spec["npz_sha256"]:
        raise SystemExit(f"{path}: SHA-256 differs from the one checked at the start")
    run_pass = K._load_npz(io.BytesIO(data))[0]
    tags = run_pass["tags"]
    pvalues, reached, det = {}, {}, None
    for dev, files in spec["devices"].items():
        segments = [D._cached(path, sha, [*feats, "device_id", "source_capture"]).iloc[:n]
                    for path, sha, n in files["segments"]]
        train = D._cached(*files["lead"], [*feats, "device_id", "source_capture"])
        if not ((train["device_id"] == dev) & (train["source_capture"] == load.RAMP_BASE_CAPTURE)).all():
            raise SystemExit(f"{dev}: the lead-in must be the Benign_train stream of this device")
        fitted = D.fit_score(segments, run_pass, dev, cfg)
        saved = run_pass["devices"][dev]
        det = make(DETECTOR, cfg).fit_reference(np.concatenate(saved["ref"]))
        for a in (a for a in spec["attacks"] if a["device_id"] == dev):
            capture = D.read_stream(a["file"], a["sha256"], feats)
            rng = D.delay_rng(tags["seed"], a["index"], *D.pass_indexes(tags, cfg), tags["k"])
            p = det.pvalues(D.join_blocks(fitted, train, capture, cfg), rng)
            pvalues[a["attack_id"]] = p[D.LEAD_IN_BLOCKS:]          # by block number of the capture
            reached[a["attack_id"]] = saved["detectors"][DETECTOR]["reached"]
    rows = []
    for a in spec["attacks"]:
        active = slice(a["first"], a["last"] + 1)
        cx = [evidence(pvalues[j][active], det.thetas)["X"] for j in a["controls"]]
        rows.append({"attack_id": a["attack_id"], **evidence(pvalues[a["attack_id"]][active], det.thetas),
                     "n_controls": len(cx), "CX": float(np.mean(cx)) if cx else np.nan,
                     "reached": reached[a["attack_id"]]})
    D.write_checkpoint(Path(spec["checkpoint"]), spec["tags"], rows)


def _compute(specs: list, jobs: int) -> None:
    if jobs == 1:
        for spec in specs:
            run_unit(spec)
        D._CACHE.clear()
        return
    # the spawned workers inherit these before they import numpy
    os.environ.update(dict.fromkeys(("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"), "1"))
    os.environ["LOKY_MAX_CPU_COUNT"] = os.environ.get("LOKY_MAX_CPU_COUNT") or str(max(1, os.cpu_count() // jobs))
    with ProcessPoolExecutor(jobs) as pool:
        try:
            for done in as_completed([pool.submit(run_unit, spec) for spec in specs]):
                done.result()
        except BaseException:                       # a refusal in a worker: drop the queued passes
            pool.shutdown(cancel_futures=True)
            raise


def aggregate(specs: list, attacks: list, tags: dict, cfg) -> None:
    """The two tables, from the checkpoint files only."""
    by_id = {a["attack_id"]: a for a in attacks}
    rows, missed = [], 0
    for spec in specs:
        selector, _, k, seed = spec["key"]
        saved = D.read_checkpoint(Path(spec["checkpoint"]), spec["tags"])
        if saved is None:
            raise SystemExit(f"{spec['checkpoint']}: missing or damaged after the run")
        for r in saved:
            a = by_id[r["attack_id"]]
            missed += not r["reached"]
            rows.append({
                "attack_id": a["attack_id"], "device_id": a["device_id"], "capture_id": a["capture_id"],
                "selector": selector, "k": k, "seed": seed, "first": a["first"], "last": a["last"],
                "n_blocks": a["last"] - a["first"] + 1, **{c: r[c] for c in ("X", "Z", "W", "n_controls", "CX")},
                "pass_sha256": spec["npz_sha256"], "stream_sha256": a["sha256"],
                **{c: tags[c] for c in ("a10_sha256", "evidence_sha256", "git_sha")}})
    long = pd.DataFrame(rows)
    mean = long.groupby(["attack_id", "device_id", "capture_id", "selector", "k"])[["X", "CX"]].mean()   # over seeds
    arms = [("none", K_FULL)] + [(s, k) for s in P.require(cfg, "selection.selectors")
                                 for k in sorted(P.require(cfg, "selection.k_grid"), reverse=True) if k < K_FULL]
    arms = pd.MultiIndex.from_tuples(arms, names=["selector", "k"])
    own, control = (mean[c].unstack(["selector", "k"])[arms] for c in ("X", "CX"))
    tests = claims(own, control, np.ones(len(own), bool))["table"].assign(analysis="all")
    print(f"{DETECTOR} did not reach calibration in {missed} of {len(long)} rows (h is not used)", flush=True)
    D.write_tables({K.AGG / "evidence_attacks.csv": long, K.AGG / "evidence_tests.csv": tests})


def run(cfg, jobs: int = 4) -> None:
    tags = guard()
    rev = tags["git_sha"]
    attack_rows, benign_rows = D.stream_index(rev)
    expected = {key: f for key, f in D.expected_passes(cfg).items() if key[1] in ("none", FAMILY)}
    devices_of = {FAMILY: set(attack_rows[attack_rows.family == FAMILY].device_id)}
    npz = D.check_passes(cfg, rev, K.RAW, expected, devices_of, tags, False)
    counted, devices = D.check_streams(cfg, rev, attack_rows, benign_rows)
    attacks = attack_blocks(rev, counted)
    used = {d: devices[d] for d in sorted(devices_of[FAMILY])}
    out = K.REPO_ROOT / "results" / "raw" / "evidence"
    specs = []
    for key in sorted(expected):
        inputs = json.dumps([npz[key], attacks, used], sort_keys=True).encode()
        specs.append({"key": key, "cfg": cfg, "folder": K.RAW, "npz_sha256": npz[key], "attacks": attacks,
                      "devices": used, "tags": tags | {"inputs": hashlib.sha256(inputs).hexdigest()},
                      "checkpoint": str(out / f"{K._stem(*key)}.json")})
    todo = [s for s in specs if D.read_checkpoint(Path(s["checkpoint"]), s["tags"]) is None]
    print(f"{len(specs)} passes, {len(specs) - len(todo)} already saved", flush=True)
    try:
        _compute(todo, jobs)
    except SystemExit as stop:
        raise SystemExit(f"{stop}\nstopped while computing evidence: no output table was written") from None
    aggregate(specs, attacks, tags, cfg)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evidence analysis (secondary)")
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args(argv)
    if a.jobs < 1:
        ap.error("--jobs must be 1 or more")
    run(P.load(), a.jobs)


if __name__ == "__main__":
    main()
