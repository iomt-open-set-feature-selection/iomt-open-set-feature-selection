"""RQ6 self-audit (amendment A10 section d), on the block scores saved by run_length_k.

Section d is open with the co-author: Q4 (the saved block scores) and Q5 (the second-half count, `compare`).

    python -m iomt.validity.self_audit blind     # reject or not, per pass and device; then a person commits the file
    python -m iomt.validity.self_audit compare   # second-half alarms; refuses until that file is committed

A histogram betting martingale runs on the first half of the audit p-values. Its reject level is the 95th percentile of
the maximum wealth over circular moving-block-bootstrap resamples of the tuning p-values (both ported from
scripts/rq6_synthetic_check.py, b320b2d). `blind` reads the pass npz files only and never touches the saved detector
thresholds: it computes no alarm count and no audit ratio. Both commands stop at the A9 and A10 guard, and unless every
pass was made under the signed A10 and audits the 4 cameras and 6 controls. `blind` stops once the second-half file or a compare checkpoint exists,
and until both tables of run_length_k run are there (it does not read them);
`compare` stops unless the committed blind output is the one for the current passes.
"""
from __future__ import annotations

import argparse
import io
import json
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.detectors import make
from iomt.paths import AGG, RESULTS, ensure
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

OUT, SECOND = "rq6_self_audit.csv", "rq6_second_half.csv"
CKPT = RESULTS / "raw" / "rq6_self_audit"
TABLES = ("run_length_k.csv", "run_length_k_pairs.csv")     # run_length_k run writes the pairs last
COLUMNS = ["device_id", "selector", "held_out_family", "k", "seed", "block_length", "reject", "seconds_to_reject",
           "assessable", "a10_sha256", "passes_git_sha"]
BINS = 10
LAMBDAS = (0.25, 0.5, 0.75, 1.0)
RESAMPLES, QUANTILE = 200, 95
BLOCK_LENGTHS = (30, 90)                    # primary, sensitivity; their rng parts are 2 and 3 (tune 0, audit 1)
RNG_KEY = (20260101, 5)
# A10 section d (open): a device is assessable if this share of its audit part holds min_alarms_for_audit expected alarms
ASSESSABLE_SHARE = 1.0
CAMERAS = ("Blink_Camera", "Ecobee_Camera", "M1T_Camera", "Owltron_Camera")    # the other audited devices are controls
N_CONTROLS = 6
MIN_CAMERAS, MAX_CONTROLS = 3, 1            # "separates": rejects on at least 3 cameras and at most 1 control


def to_bins(p) -> np.ndarray:
    return np.minimum((np.asarray(p) * BINS).astype(int), BINS - 1)


def log_wealth(bins: np.ndarray) -> np.ndarray:
    """Log mixture wealth after each step, for every row of bins (R, n). In logs, so long streams cannot overflow."""
    before = np.zeros_like(bins)                        # earlier p-values of the row in the same bin
    for b in range(BINS):
        hit = bins == b
        before += hit * (np.cumsum(hit, axis=1) - 1)
    f = BINS * (before + 1) / (np.arange(bins.shape[1]) + BINS)             # density from earlier p-values, +1 per bin
    total = np.logaddexp.reduce([np.cumsum(np.log(1 - lam + lam * f), axis=1) for lam in LAMBDAS], axis=0)
    return total - np.log(len(LAMBDAS))


def bootstrap_level(p_tune, n: int, block: int, rng) -> float:
    """Log of the 95th percentile of the maximum wealth over circular moving-block resamples of length n."""
    bins = to_bins(p_tune)
    n_blocks = -(-n // block)
    starts = rng.integers(0, len(bins), (RESAMPLES, n_blocks))
    idx = ((starts[:, :, None] + np.arange(block)) % len(bins)).reshape(RESAMPLES, n_blocks * block)[:, :n]
    top = log_wealth(bins[idx]).max(axis=1, initial=0.0)                    # wealth starts at 1
    a = np.sort(top)[int((RESAMPLES - 1) * QUANTILE / 100)]
    # np.percentile of the wealth itself, scaled by exp(a) so that it cannot overflow
    return float(a + np.log(np.percentile(np.exp(np.minimum(top - a, 700.0)), QUANTILE)))


def seconds_to_reject(p, level: float, block_seconds: float):
    """block_seconds * (index of the first block with wealth at or above the level + 1), or None."""
    hit = np.flatnonzero(log_wealth(to_bins(p)[None])[0] >= level)
    return float(block_seconds * (hit[0] + 1)) if len(hit) else None


def pvalue_parts(saved: dict, key: list[int], cfg) -> tuple[np.ndarray, np.ndarray]:
    """Conformal p-values of the tune and audit parts, each in one call in real order, reference = the ref part."""
    det = make("conformal_e", cfg).fit_reference(np.concatenate(saved["ref"]))
    return tuple(det.pvalues(np.concatenate(saved[part]), np.random.default_rng([*key, i]))
                 for i, part in enumerate(("tune", "audit")))


def _blind_rows(data: dict, job: tuple, ctx: dict) -> list[dict]:
    selector, family, k, seed, selector_index, family_index = job
    rows = []
    for dev, saved in data["devices"].items():
        key = [*RNG_KEY, seed, ctx["devices"].index(dev), selector_index, family_index, k]
        p_tune, p_audit = pvalue_parts(saved, key, ctx["cfg"])
        half = len(p_audit) // 2
        assessable = bool(len(p_audit) * ASSESSABLE_SHARE >= ctx["min_blocks"])
        for part, block in enumerate(BLOCK_LENGTHS, start=2):
            level = bootstrap_level(p_tune, half, block, np.random.default_rng([*key, part]))
            seconds = seconds_to_reject(p_audit[:half], level, ctx["block_seconds"])
            rows.append(dict(zip(COLUMNS, (dev, selector, family, k, seed, block, seconds is not None, seconds,
                                           assessable, data["tags"]["a10_sha256"], data["tags"]["git_sha"]))))
    return rows


def _replay_rows(data: dict, job: tuple, ctx: dict) -> list[dict]:
    """Audit every device again in the call order of run_length.device_audit; count the second half's alarms."""
    selector, family, k, seed = job[:4]
    table = pd.read_csv(ctx["folder"] / f"{K._stem(selector, family, k, seed)}.csv")
    totals = table[table.threshold_mode == "calibrated"].set_index(["device_id", "detector"]).alarms
    cfg, gamma, rows = ctx["cfg"], ctx["gamma"], []
    for dev, saved in data["devices"].items():
        rng = np.random.default_rng()
        rng.bit_generator.state = saved["rng_state"]
        ref = np.concatenate(saved["ref"])
        audit_seq, starts = RL.concat(saved["audit"])
        half = len(audit_seq) // 2
        for name in saved["detectors"]:
            det = make(name, cfg).fit_reference(ref)
            cal = RL.calibrate_with(det, saved["tune"], gamma, rng, **ctx["calib"])
            if cal["h"] != saved["detectors"][name]["h"]:
                raise SystemExit(f"replay of {selector} {family} k={k} seed={seed} {dev} {name} does not give the "
                                 "saved threshold")
            alarms = det.alarms(det.prepare(audit_seq, rng), cal["h"], starts)
            if len(alarms) != totals.loc[(dev, name)]:
                raise SystemExit(f"replay of {selector} {family} k={k} seed={seed} {dev} {name} does not give the "
                                 "alarm total of the pass CSV")
            rows.append({"device_id": dev, "detector": name, "selector": selector, "held_out_family": family, "k": k,
                         "seed": seed, "second_half_alarms": int((alarms >= half).sum()),
                         "expected_alarms": (len(audit_seq) - half) / gamma, "a10_sha256": data["tags"]["a10_sha256"]})
    return rows


def _one_pass(task: tuple) -> list[dict]:
    """The rows of one pass, from its checkpoint if that carries the pass tags and this commit. Top level for spawn."""
    command, job, ctx = task
    data = K.read_pass(*job[:4], folder=ctx["folder"])
    tags = data["tags"] | {"code_sha": ctx["rev"]}
    path = ctx["ckpt"] / f"{K._stem(*job[:4])}.{command}.json"
    try:
        done = json.loads(path.read_text(encoding="utf-8"))
        if done["tags"] == tags:
            return done["rows"]
    except (OSError, ValueError, KeyError, TypeError):      # missing or damaged: recomputing is always safe
        pass
    rows = (_blind_rows if command == "blind" else _replay_rows)(data, job, ctx)
    K._replace(path, lambda tmp: tmp.write_text(json.dumps({"tags": tags, "rows": rows}), encoding="utf-8"))
    return rows


def jobs(cfg) -> list[tuple]:
    """(selector, family, k, seed, selector_index, family_index) of every pass of run_length_k run."""
    seeds = P.require(cfg, "selection.seeds")
    return [("none", "none", K.K_FULL, s, 0, 0) for s in seeds] + [
        (selector, family, k, s, i, j)
        for i, selector in enumerate(P.require(cfg, "selection.selectors"))
        for j, family in enumerate(K.families(cfg))
        for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL for s in seeds]


def guard() -> tuple[str, str, str]:
    """HEAD and the A9 plan and A10 hashes; stop unless both are signed and the tree is clean."""
    rev = K._git("rev-parse", "HEAD")
    plan = K.plan_sha(rev)
    K.check_ready(rev)
    a10 = K.require_signed(rev)
    return rev, plan, a10


def check_passes(todo, folder, plan: str, a10: str, cfg, suffixes=("npz",)) -> tuple[str, list[list[str]]]:
    """Stop unless every pass is there, is what its name says, has these protocol, plan and A10 hashes and audits the
    cameras and controls, and all passes come from one commit. Returns that commit and the devices of each pass."""
    roles, excluded = K.device_roles(), set(P.require(cfg, "validity.audit_excluded_roles"))
    commits, devices = set(), []
    for job in todo:
        stem = K._stem(*job[:4])
        for suffix in suffixes:
            if not (folder / f"{stem}.{suffix}").exists():
                raise SystemExit(f"pass {stem} is missing: no {stem}.{suffix} in {folder}")
        data = K.read_pass(*job[:4], folder=folder)
        tags = data["tags"]
        want = dict(zip(("selector", "held_out_family", "k", "seed"), job[:4]),
                    protocol_sha256=P.sha256(), plan_sha256=plan, a10_sha256=a10)
        if any(tags.get(c) != v for c, v in want.items()):
            raise SystemExit(f"pass {stem} has other tags than expected")
        audited = {d for d in data["devices"] if roles.get(d) not in excluded}
        if not set(CAMERAS) <= audited or len(audited - set(CAMERAS)) != N_CONTROLS:
            raise SystemExit(f"pass {stem} does not audit exactly the {len(CAMERAS)} cameras and {N_CONTROLS} controls")
        commits.add(tags["git_sha"])
        devices.append(list(data["devices"]))
    if len(commits) != 1:
        raise SystemExit(f"the passes come from {len(commits)} commits; they need one single git_sha")
    return commits.pop(), devices


def check_output(rev: str, passes_sha: str, a10: str, todo, devices) -> None:
    """Stop unless the blind output in commit rev is the one for these passes: exactly COLUMNS, one row per pass, device
    and block length, the git_sha of the passes and the signed A10."""
    rel = (AGG / OUT).relative_to(K.REPO_ROOT).as_posix()
    try:
        table = pd.read_csv(io.BytesIO(K._head(rev, rel)), dtype={"passes_git_sha": str, "a10_sha256": str})
    except pd.errors.EmptyDataError:
        table = pd.DataFrame()                              # no columns: refused below
    keys = ["device_id", "selector", "held_out_family", "k", "seed", "block_length"]
    want = sorted((dev, *job[:4], block) for job, devs in zip(todo, devices) for dev in devs for block in BLOCK_LENGTHS)
    if (list(table.columns) != COLUMNS or sorted(table[keys].itertuples(index=False, name=None)) != want
            or set(table.passes_git_sha) != {passes_sha} or set(table.a10_sha256) != {a10}):
        raise SystemExit(f"the committed {rel} is not the blind output of these passes: run blind again and commit it")


def _collect(command: str, todo, ctx: dict, processes: int) -> list[dict]:
    ensure(ctx["ckpt"])
    tasks = [(command, job, ctx) for job in todo]
    pool = ProcessPoolExecutor(processes) if processes > 1 else None
    rows = []
    try:
        for i, (job, got) in enumerate(zip(todo, (pool.map if pool else map)(_one_pass, tasks)), 1):
            rows += got
            print(f"{i}/{len(todo)} {K._stem(*job[:4])}", flush=True)
    finally:
        if pool:
            pool.shutdown(cancel_futures=True)
    return rows


def _write(rows: list[dict], name: str) -> None:
    ensure(AGG)
    K._replace(AGG / name, lambda tmp: pd.DataFrame(rows).to_csv(tmp, index=False))


def reading(rows: list[dict], audited: set[str]) -> dict:
    """The A10 section d rule (open) on the k = 39, seed 0 rows.

    Returns {block length: (camera rejects, control rejects, separates)}."""
    out = {}
    for block in BLOCK_LENGTHS:
        hit = {r["device_id"] for r in rows if r["reject"] and r["block_length"] == block
               and (r["selector"], r["k"], r["seed"]) == ("none", K.K_FULL, 0)} & audited
        cameras, controls = len(hit & set(CAMERAS)), len(hit - set(CAMERAS))
        out[block] = (cameras, controls, cameras >= MIN_CAMERAS and controls <= MAX_CONTROLS)
    return out


def blind(processes: int = 4) -> None:
    rev, plan, a10 = guard()
    second = (AGG / SECOND).relative_to(K.REPO_ROOT).as_posix()
    if (AGG / SECOND).exists() or K._git("ls-tree", "--name-only", rev, "--", second):       # a name, not the content
        raise SystemExit(f"{second} exists: the second-half alarms are out, so blind cannot run")
    if any(CKPT.glob("*.compare.json*")):                       # a stopped compare left alarms there (.tmp included)
        raise SystemExit(f"{CKPT} holds compare checkpoints: second-half alarms are out, so blind cannot run")
    for name in TABLES:                                         # existence only: run has finished
        if not (K.AGG / name).exists():
            raise SystemExit(f"{name} is missing: run python -m iomt.validity.run_length_k run to the end first")
    cfg = P.load()
    todo = jobs(cfg)
    check_passes(todo, K.RAW, plan, a10, cfg)
    b = RL.block_size()
    seconds_per_block = b * float(P.require(cfg, "streams.window_seconds"))
    min_alarms = int(P.require(cfg, "validity.min_alarms_for_audit"))
    min_blocks = min_alarms * float(P.require(cfg, "detectors.nominal_arl_windows")) / b
    ctx = {"cfg": cfg, "folder": K.RAW, "ckpt": CKPT, "rev": rev, "devices": sorted(load.benign_segments()),
           "block_seconds": seconds_per_block, "min_blocks": min_blocks}
    rows = _collect("blind", todo, ctx, processes)
    _write(rows, OUT)

    roles, excluded = K.device_roles(), set(P.require(cfg, "validity.audit_excluded_roles"))
    base = [r for r in rows if (r["selector"], r["k"], r["seed"]) == ("none", K.K_FULL, 0)]
    audited = {r["device_id"] for r in base if roles.get(r["device_id"]) not in excluded}
    print(f"\nk = {K.K_FULL}, seed 0. Benign seconds needed for {min_alarms} expected alarms: "
          f"{min_blocks * seconds_per_block:.0f}")
    for r in base:
        kind = "excluded" if r["device_id"] not in audited else "camera" if r["device_id"] in CAMERAS else "control"
        print(f"{r['device_id']:28s} {kind:8s} L={r['block_length']:3d} reject={r['reject']!s:5s} "
              f"seconds={r['seconds_to_reject']} assessable={r['assessable']}")
    for block, (cameras, controls, separates) in reading(rows, audited).items():
        print(f"L={block}: rejects on {cameras} of {len(CAMERAS)} cameras and {controls} of {N_CONTROLS} controls: "
              f"{'separates' if separates else 'does not separate'}")


def compare(processes: int = 4) -> None:
    rev, plan, a10 = guard()
    K.require_committed(rev, AGG / OUT)
    cfg = P.load()
    todo = jobs(cfg)
    passes_sha, devices = check_passes(todo, K.RAW, plan, a10, cfg, ("npz", "csv"))
    check_output(rev, passes_sha, a10, todo, devices)
    ctx = {"cfg": cfg, "folder": K.RAW, "ckpt": CKPT, "rev": rev, "calib": RL.chosen_calibration(cfg),
           "gamma": float(P.require(cfg, "detectors.nominal_arl_windows")) / RL.block_size()}
    _write(_collect("compare", todo, ctx, processes), SECOND)


def main(argv=None):
    ap = argparse.ArgumentParser(description="RQ6 self-audit (amendment A10 section d, open)")
    ap.add_argument("cmd", choices=["blind", "compare"])
    ap.add_argument("--processes", type=int, default=4)
    a = ap.parse_args(argv)
    (blind if a.cmd == "blind" else compare)(a.processes)


if __name__ == "__main__":
    main()
