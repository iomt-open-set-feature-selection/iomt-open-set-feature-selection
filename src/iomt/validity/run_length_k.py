"""Per-k calibration and audit for amendment A9 (spec: analysis_plan_A9.md sections 3 to 6, 11).

Reuses the gate 5 functions in run_length.py unchanged. One pass = one (selector, held-out family, k, seed):
a fresh default_rng(seed) and every device in sorted order, exactly as run_length.run() does, so the
(k = 39, seed 0) pass is gate 5's run and a pass does not depend on the order of the passes.

    python -m iomt.validity.run_length_k reproduce   # stop rule only: recompute k = 39, seed 0 and compare
    python -m iomt.validity.run_length_k run         # reproduce, then every other pass, then the tables
    python -m iomt.validity.run_length_k run --jobs N    # the passes after the first one in N processes

Both commands stop at plan_sha() unless protocol/analysis_plan_A9.md is hashed in the A9 changelog row.
`run` also stops at require_signed() unless A10 is hashed and signed, and once results/aggregated/rq6_self_audit.csv
exists (on disk or at HEAD): the saved passes are its input. `reproduce` needs no A10.

Each pass is saved under results/raw/run_length_k as <stem>.npz (block scores, rng state, calibrated thresholds; read it
with read_pass) and <stem>.csv (audit rows). `run` skips a saved pass whose two files carry the current tags and whose
CSV has the SHA-256 stored in the npz, so do not commit while it runs.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import multiprocessing
import os
import pickle
import re
import subprocess
import tempfile
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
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
PLAN_A10 = REPO_ROOT / "protocol" / "analysis_plan_amendment_a10.md"
CHANGELOG = REPO_ROOT / "protocol" / "CHANGELOG.md"
RANKINGS = RESULTS / "rankings"
RAW = RESULTS / "raw" / "run_length_k"
UNIT = ["device_id", "detector", "selector", "held_out_family", "k"]
K_FULL = 39
PARTS = ("ref", "tune", "audit")                          # the block scores a saved pass holds
TEXT_TAGS = ("selector", "held_out_family", "protocol_sha256", "plan_sha256", "a10_sha256", "git_sha")
RQ6 = "results/aggregated/rq6_self_audit.csv"
# Tree hash of results/rankings in the commit that carries B's rankings; set it in a follow-up commit once they merge.
RANKINGS_TREE = None
RANDOM_SEED = 20260101       # random selector: SeedSequence([RANDOM_SEED, index of the family in sorted non_flood])
_M = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
_D = rf"(?:[1-9]|[12]\d|3[01]) {_M}"
# an allowlist: a dated item, optionally prefixed by who and a known label, or a PR number; any other word is refused
_ITEM = rf"(?:[AB]: )?(?:(?:rule |row text |the {_D} sentences )?{_D}|PR #\d+)"
APPROVED = re.compile(rf"A, B(?: \((?:{_ITEM})(?:[;,] (?:{_ITEM}))*\))?", re.ASCII)


def _git_env() -> dict:
    """The environment for git: no GIT_* variable (GIT_DIR, GIT_INDEX_FILE ...) can redirect it, and no replace refs."""
    return {**{k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}, "GIT_NO_REPLACE_OBJECTS": "1"}


def _git(*a) -> str:
    return subprocess.run(["git", *a], cwd=REPO_ROOT, capture_output=True, text=True, check=True,
                          env=_git_env()).stdout.strip()


def _head(rev: str, path: str) -> bytes | None:
    """The bytes of path at commit rev, or None if it is not there (no check=True: a missing file is a refusal, not a crash)."""
    p = subprocess.run(["git", "show", f"{rev}:{path}"], cwd=REPO_ROOT, capture_output=True, env=_git_env())
    return p.stdout if p.returncode == 0 else None


def plan_sha(rev: str) -> str:
    """SHA-256 of the A9 analysis plan; stop unless it is complete, hashed in exactly one A9 changelog row and approved there.

    Plan and CHANGELOG are read from the commit rev (HEAD, resolved once in main), not the working tree, so an uncommitted
    edit cannot pass the guard."""
    plan = _head(rev, PLAN.relative_to(REPO_ROOT).as_posix())
    if plan is None:
        raise SystemExit("protocol/analysis_plan_A9.md missing at HEAD: the A9 analysis plan is not committed and hashed yet")
    if "[OPEN-B]" in plan.decode("utf-8-sig"):
        raise SystemExit("analysis_plan_A9.md still has an [OPEN-B] item (section 11)")
    return _signed_sha(rev, plan, "A9")


def require_signed(rev: str) -> str:
    """SHA-256 of the A10 amendment; stop unless it has no open marker, is hashed in exactly one A10 changelog row and
    approved there (same rules as plan_sha, read from commit rev)."""
    plan = _head(rev, PLAN_A10.relative_to(REPO_ROOT).as_posix())
    if plan is None:
        raise SystemExit(f"protocol/{PLAN_A10.name} missing at HEAD: A10 is not committed and hashed yet")
    text = plan.decode("utf-8-sig")
    if "[B" in text or "[A:" in text:
        raise SystemExit(f"{PLAN_A10.name} still has a [B or [A: marker")
    return _signed_sha(rev, plan, "A10")


def _signed_sha(rev: str, plan: bytes, amendment: str) -> str:
    """The hash of plan; stop unless the one changelog row of this amendment holds it and is approved by A and B."""
    sha = hashlib.sha256(plan.removeprefix(b"\xef\xbb\xbf").replace(b"\r\n", b"\n")).hexdigest()
    log = _head(rev, CHANGELOG.relative_to(REPO_ROOT).as_posix())
    if log is None:
        raise SystemExit("protocol/CHANGELOG.md missing at HEAD")
    lines = [r.lstrip() for r in log.decode("utf-8-sig").split("\n")]      # not splitlines: it also cuts on \x0b, \x1c, \x85 ...
    rows = [r for r in lines if r.startswith("|") and _cell(r, 2).startswith(f"{amendment},")]
    if len(rows) != 1:
        raise SystemExit(f"CHANGELOG needs exactly one {amendment} row")
    if len(rows[0].strip().strip("|").split("|")) != 6:
        raise SystemExit(f"the {amendment} row must have exactly 6 cells (an escaped | shifts the columns)")
    if re.findall(r"\b[0-9a-f]{64}\b", _cell(rows[0], 2).lower()) != [sha]:
        raise SystemExit(f"the Change cell of the {amendment} row must hold exactly one hash, the plan hash {sha}")
    who = _cell(rows[0], 4)
    # a bracket must hold a "B: " item (B's own date or PR); the denylist catches free text that withdraws the approval
    if (not APPROVED.fullmatch(who) or ("(" in who and not re.search(r"[(;,] ?B: ", who))
            or re.search(r"pending|wait|withdr|revok|reject|\bnot\b", who, re.I)):
        raise SystemExit(f"the {amendment} row is not approved by A and B: {who!r}")
    return sha


def _cell(row: str, i: int) -> str:
    """Cell i of a changelog row: 0 Date, 1 Version, 2 Change, 3 Why, 4 Approved by, 5 Invalidates."""
    cells = [c.strip() for c in row.strip().strip("|").split("|")]
    return cells[i] if len(cells) > i else ""


def require_committed(rev: str, path) -> None:
    """Stop unless path is in commit rev and the file in the tree has the same content (as git would store it)."""
    rel = path.relative_to(REPO_ROOT).as_posix()
    if (_head(rev, rel) is None or not path.exists()
            or _git("hash-object", rel) != _git("rev-parse", f"{rev}:{rel}")):
        raise SystemExit(f"{rel} is not committed at HEAD and unchanged: commit it first")


def check_rq6(rev: str, a10: str, rq6, pairs) -> None:
    """Stop unless the RQ6 output and the pairs table are committed and unchanged, were both made under this A10, and
    the output comes from the passes of the table."""
    for path in (rq6, pairs):
        require_committed(rev, path)
    tables = []
    for path in (rq6, pairs):
        try:
            table = pd.read_csv(io.BytesIO(_head(rev, path.relative_to(REPO_ROOT).as_posix())), dtype=str)
        except pd.errors.EmptyDataError:
            table = pd.DataFrame()                          # no columns: refused below
        if "a10_sha256" not in table or set(table.a10_sha256) != {a10}:
            raise SystemExit(f"{path.name} was not made under the signed A10 at HEAD")
        tables.append(table)
    out, table = tables
    if "git_sha" not in table or table.git_sha.nunique() != 1:
        raise SystemExit(f"{pairs.name} mixes commits")
    if "passes_git_sha" not in out or set(out.passes_git_sha) != set(table.git_sha):
        raise SystemExit(f"{rq6.name}: passes_git_sha is not the git_sha of {pairs.name}")


def check_ready(rev: str, need_rankings=False) -> None:
    """Stop unless the protocol hash is the frozen one, the gate 5 commit exists and the code, protocol and results
    that feed the audit are committed (untracked files included, and not hidden by assume-unchanged or skip-worktree).
    With need_rankings, results/rankings at commit rev must also be the pinned tree."""
    if P.sha256() != PROTOCOL_SHA:
        raise SystemExit("protocol.yaml is not the frozen protocol (cbaf6585)")
    try:
        _git("cat-file", "-e", f"{GATE5_COMMIT}^{{commit}}")
    except subprocess.CalledProcessError:
        raise SystemExit(f"gate 5 commit {GATE5_COMMIT} is not in this repository")
    paths = ["src", "protocol", "results/rankings", "results/audit", "results/stage1"]
    for p in paths:                 # git status and ls-files print nothing for a path that is not there, so a rename would pass
        try:
            _git("cat-file", "-e", f"{rev}:{p}")
        except subprocess.CalledProcessError:
            raise SystemExit(f"{p} does not exist at {rev}: the readiness check would pass on an empty path")
    if _git("status", "--porcelain", "--untracked-files=all", "--", *paths):
        raise SystemExit("src, protocol or results/{rankings,audit,stage1} has uncommitted or untracked files; commit before running")
    if [l for l in _git("ls-files", "-v", "--", *paths).splitlines() if not l.startswith("H")]:
        raise SystemExit("a file under src, protocol or results/{rankings,audit,stage1} is assume-unchanged or skip-worktree")
    if need_rankings and (RANKINGS_TREE is None or _git("rev-parse", f"{rev}:results/rankings") != RANKINGS_TREE):
        raise SystemExit("results/rankings is not the pinned tree (RANKINGS_TREE is None or differs from HEAD)")


def subset(ranking, k, cfg) -> list[str]:
    """The ranking's top-k feature set, in features_for(cfg) order (IsolationForest depends on column order)."""
    feats = features_for(cfg)
    if len(ranking) != len(feats) or set(ranking) != set(feats):
        raise ValueError(f"ranking is not a permutation of the {len(feats)} protocol features")
    top = set(ranking[:k])
    return [f for f in feats if f in top]


def families(cfg) -> list[str]:
    return sorted(f["id"] for f in P.require(cfg, "attack_set.non_flood"))


def random_ranking(cfg, fam) -> list[str]:
    """The random selector's ranking for a held-out family, so it can be recomputed and checked."""
    rng = np.random.default_rng(np.random.SeedSequence([RANDOM_SEED, families(cfg).index(fam)]))
    return rng.permutation(features_for(cfg)).tolist()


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
        if r["selector"] == "random" and fam in families(cfg) and r["ranking"] != random_ranking(cfg, fam):
            raise SystemExit(f"{f.name}: the random ranking is not the one recomputed from its seed")
        out.append(r)
    have = {(r["selector"], r["held_out_family"]) for r in out}
    want = {(s, f) for s in P.require(cfg, "selection.selectors") for f in families(cfg)}
    if have != want:
        raise SystemExit(f"rankings are not exactly selectors x families: missing {sorted(want - have)}, extra {sorted(have - want)}")
    return out


def device_roles() -> dict:
    return {h["device_id"]: h["role"] for h in RL.load_inventory()["hosts"] if "device_id" in h}


def audit_pass(cfg, segments, features, seed, calib=None, b=None, roles=None, keep=None) -> pd.DataFrame:
    """One pass: a line-for-line copy of run_length.run()'s device loop, without the verdicts.

    main reads block size, calibration and roles once and passes them in; None reads them here. A dict passed as keep
    is filled per audited device with what write_pass saves; the rows are the same with or without it."""
    b = RL.block_size() if b is None else b
    if calib is None:
        calib = RL.chosen_calibration(cfg)
    excluded_roles = set(P.require(cfg, "validity.audit_excluded_roles"))
    roles = device_roles() if roles is None else roles
    rng = np.random.default_rng(seed)
    rows = []
    for dev, segs in sorted(segments.items()):
        excl = roles.get(dev) in excluded_roles
        bs = RL.device_block_scores(dev, segs, features, b, cfg, seed)
        if bs is None:
            rows.append({"device_id": dev, "status": "too little benign data", "expected_alarms": 0.0,
                         "audit_excluded": excl})
            continue
        state = None if keep is None else json.dumps(rng.bit_generator.state)   # before device_audit draws from it
        r = RL.device_audit(dev, bs, features, b, cfg, rng, calib, seed)
        rows.extend(r)
        if keep is not None:
            keep[dev] = {**{p: bs[p] for p in PARTS}, "features": list(features), "rng_state": state,
                         "detectors": {x["detector"]: {"h": float(x["threshold"]), "reached": bool(x["calibration_reached"])}
                                       for x in r if x["threshold_mode"] == "calibrated"}}
        for x in r:
            x["audit_excluded"] = excl
            if x["threshold_mode"] == "calibrated":
                x["expected_alarms"] = x["audit_blocks"] / x["nominal_arl_blocks"]
    return pd.DataFrame(rows)


def _stem(selector, family, k, seed) -> str:
    return f"{selector}__{family}__k{k}__s{seed}"


def _replace(path, write) -> None:
    """write(tmp), then move tmp over path, so path is never half written."""
    tmp = path.with_name(path.name + ".tmp")
    write(tmp)
    os.replace(tmp, path)


def write_pass(df, kept, tags, features, folder) -> None:
    """Save one pass for read_pass: <stem>.npz (with the CSV's SHA-256) first, then <stem>.csv. kept is audit_pass's keep dict."""
    arrays, devices = {}, {}
    for i, (dev, d) in enumerate(kept.items()):
        for p in PARTS:
            arrays |= {f"d{i}_{p}_{j}": np.asarray(x, np.float64) for j, x in enumerate(d[p])}
        devices[dev] = {"key": f"d{i}", "n": {p: len(d[p]) for p in PARTS}, "rng_state": json.loads(d["rng_state"]),
                        "detectors": d["detectors"]}
    data = df.to_csv(index=False).encode("utf-8")
    arrays["meta"] = np.array(json.dumps({"features": features, "tags": tags, "devices": devices,
                                          "csv_sha256": hashlib.sha256(data).hexdigest()}))
    path = folder / _stem(tags["selector"], tags["held_out_family"], tags["k"], tags["seed"])
    ensure(folder)

    def npz(tmp):
        with open(tmp, "wb") as f:                  # a path would get .npz appended by np.savez
            np.savez(f, **arrays)
    _replace(path.with_name(path.name + ".npz"), npz)
    _replace(path.with_name(path.name + ".csv"), lambda tmp: tmp.write_bytes(data))


def read_pass(selector, family, k, seed, folder=RAW) -> dict:
    """One saved pass, from its npz only (never the CSV; k = 39 is selector and family 'none').

    Score lists follow benign_segments() order, without parts under one block; devices with too little data are absent.
    h is the calibrated threshold."""
    return _load_npz(folder / f"{_stem(selector, family, k, seed)}.npz")[0]


def _load_npz(path) -> tuple[dict, dict]:
    """read_pass's dict and the meta of one npz; every array is read, so zip's CRC check covers the whole file."""
    with np.load(path, allow_pickle=False) as z:
        meta = json.loads(z["meta"].item())
        devices = {dev: {**{p: [z[f"{d['key']}_{p}_{j}"] for j in range(d["n"][p])] for p in PARTS},
                         "rng_state": d["rng_state"], "detectors": d["detectors"]}
                   for dev, d in meta["devices"].items()}
    return {"features": meta["features"], "tags": meta["tags"], "devices": devices}, meta


def resume_pass(tags, folder) -> pd.DataFrame | None:
    """The saved rows of the pass with these tags, or None (recompute) unless both files are readable, carry them and
    the CSV matches the hash in the npz. A file that exists but cannot be used is named in one printed line."""
    key = (tags["selector"], tags["held_out_family"], tags["k"], tags["seed"])
    npz, csv = (folder / f"{_stem(*key)}.{ext}" for ext in ("npz", "csv"))
    try:
        saved, meta = _load_npz(npz)
        data = csv.read_bytes()
        if saved["tags"] != tags:
            raise ValueError("the npz has other tags")
        if hashlib.sha256(data).hexdigest() != meta["csv_sha256"]:
            raise ValueError("the CSV does not match the hash in the npz")
        df = pd.read_csv(io.BytesIO(data), dtype=dict.fromkeys(TEXT_TAGS, str))
        if any(set(df[c]) != {v} for c, v in tags.items()):
            raise ValueError("the CSV has other tags")
    except Exception as e:                          # missing or damaged in any way: recomputing is always safe
        if npz.exists() or csv.exists():            # nothing saved yet is normal and silent
            print(f"{_stem(*key)}: saved pass not used, {type(e).__name__}: {' '.join(str(e).split())}", flush=True)
        return None
    return df


def _one_pass(ctx: dict, job: tuple, base=False):
    """Rows, tags and kept arrays of one pass; job = (selector, family, features, seed). base is always recomputed and
    left for the caller to save."""
    selector, family, features, seed = job
    tag = {**ctx["tags"], "selector": selector, "held_out_family": family, "k": len(features), "seed": seed}
    df, kept = None if base else resume_pass(tag, ctx["folder"]), {}
    if df is not None:
        print(f"{selector} {family} k={len(features)} seed={seed} already saved", flush=True)
        return df, tag, kept
    df = audit_pass(ctx["cfg"], ctx["segments"], features, seed, ctx["calib"], ctx["b"], ctx["roles"], keep=kept)
    df = df.assign(selector=selector, held_out_family=family, k=len(features), seed=seed, **ctx["tags"])
    if len(features) < K_FULL:
        df = df[df.threshold_mode != "theory"]      # theory rows are reported at k = 39 only
    if not base:
        write_pass(df, kept, tag, features, ctx["folder"])
    print(f"{selector} {family} k={len(features)} seed={seed} done", flush=True)
    return df, tag, kept


_WORKER: dict = {}      # the ctx of one pool process, read from a file once


def _init_worker(path: str) -> None:
    with open(path, "rb") as f:
        _WORKER.update(pickle.load(f))


def _worker_pass(job) -> pd.DataFrame:
    return _one_pass(_WORKER, job)[0]


def _pool_passes(ctx: dict, todo: list, jobs: int) -> list[pd.DataFrame]:
    """The rows of the passes in todo, in its order, from jobs processes.

    A failed pass stops the run with its name; the running passes finish and keep their files. A dead worker or Ctrl+C
    ends every worker at once."""
    # the spawned workers inherit these before they import numpy; the forest's n_jobs=-1 then sees one worker's share
    os.environ.update(dict.fromkeys(("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"), "1"))
    os.environ["LOKY_MAX_CPU_COUNT"] = os.environ.get("LOKY_MAX_CPU_COUNT") or str(max(1, os.cpu_count() // jobs))
    feats = features_for(ctx["cfg"])                # a pass reads only these columns, and each process holds a copy
    ctx = ctx | {"segments": {d: [f[feats] for f in segs] for d, segs in ctx["segments"].items()}}
    frames = [None] * len(todo)
    before = set(multiprocessing.active_children())
    # the ctx goes by file: through the spawn pipe, the parent blocks for ever if a starting worker dies before reading it
    handle, path = tempfile.mkstemp(prefix="per_k_ctx_", suffix=".pkl")
    try:
        with os.fdopen(handle, "wb") as f:
            pickle.dump(ctx, f, protocol=pickle.HIGHEST_PROTOCOL)
        with ProcessPoolExecutor(jobs, initializer=_init_worker, initargs=(path,)) as pool:
            futures = {}
            try:
                for i, job in enumerate(todo):
                    futures[pool.submit(_worker_pass, job)] = i
                for done in as_completed(futures):
                    frames[futures[done]] = done.result()
            except BaseException as error:          # drop the queued passes
                # submit also raises OSError when a worker died before its data was sent (Access is denied)
                died = isinstance(error, BrokenProcessPool) or (
                    len(futures) < len(todo) and isinstance(error, OSError))
                workers = set()
                if died or pool._broken or isinstance(error, KeyboardInterrupt):
                    # also a worker that was starting and is not in the pool's list; shutdown would wait for it
                    workers = set(multiprocessing.active_children()) - before
                for p in workers:
                    p.terminate()
                pool.shutdown(cancel_futures=True)
                for p in workers:
                    p.join()
                if isinstance(error, KeyboardInterrupt):
                    raise
                for future, i in futures.items():   # a failed pass keeps its name, also when a worker died too
                    own = future.exception() if future.done() and not future.cancelled() else None
                    if own is not None and not isinstance(own, BrokenProcessPool):
                        selector, family, features, seed = todo[i]
                        raise SystemExit(f"pass {_stem(selector, family, len(features), seed)} failed: "
                                         f"{type(own).__name__}: {own}") from own
                if died:                                    # no pass can be named
                    raise SystemExit("a worker process stopped (out of memory?): use a smaller --jobs") from error
                raise
    finally:
        with contextlib.suppress(OSError):          # a program that holds the file must not cost the finished run
            os.remove(path)
    return frames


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
    ap.add_argument("--jobs", type=int, default=1)
    a = ap.parse_args(argv)
    if a.jobs < 1:
        ap.error("--jobs must be 1 or more")
    rev = _git("rev-parse", "HEAD")                 # one commit for the guard, the readiness check and git_sha
    plan = plan_sha(rev)
    check_ready(rev, a.cmd == "run")
    a10 = None                                      # reproduce saves nothing and needs no A10
    if a.cmd == "run":
        a10 = require_signed(rev)
        if (AGG / "rq6_self_audit.csv").exists() or _head(rev, RQ6) is not None:
            raise SystemExit(f"{RQ6} exists: it was made from the saved passes, so run must not write them again")
    cfg = P.load()
    rankings = load_rankings(cfg) if a.cmd == "run" else []
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": plan, "a10_sha256": a10, "git_sha": rev}
    feats = features_for(cfg)
    segments = load.benign_segments()
    seeds = P.require(cfg, "selection.seeds")
    b, calib, roles = RL.block_size(), RL.chosen_calibration(cfg), device_roles()   # read once, not once per pass

    ctx = {"cfg": cfg, "segments": segments, "calib": calib, "b": b, "roles": roles, "tags": tags, "folder": RAW}

    base, base_tag, base_kept = _one_pass(ctx, ("none", "none", feats, 0), base=True)    # written once it reproduces gate 5
    old = subprocess.run(["git", "show", f"{GATE5_COMMIT}:results/aggregated/run_length.csv"], cwd=REPO_ROOT,
                         capture_output=True, text=True, encoding="utf-8", check=True, env=_git_env()).stdout
    old = pd.read_csv(io.StringIO(old))
    print("baseline columns not compared (not in the new table):", ", ".join(c for c in old.columns if c not in base.columns) or "none")
    diffs = reproduction_diffs(base, old)
    if diffs:
        print("\n".join(diffs))
        raise SystemExit(1)
    print("reproduction check passed: k = 39, seed 0 equals gate 5")
    if a.cmd == "reproduce":
        return
    write_pass(base, base_kept, base_tag, feats, RAW)
    todo = [("none", "none", feats, s) for s in seeds if s != 0]
    for r in rankings:
        for k in P.require(cfg, "selection.k_grid"):
            if k < K_FULL:
                todo += [(r["selector"], r["held_out_family"], subset(r["ranking"], k, cfg), s) for s in seeds]
    frames = [base] + ([_one_pass(ctx, job)[0] for job in todo] if a.jobs == 1 else _pool_passes(ctx, todo, a.jobs))
    allrows = pd.concat(frames, ignore_index=True)
    pooled = pool_seeds(allrows, seeds, int(P.require(cfg, "validity.min_alarms_for_audit")))
    ensure(AGG)
    _replace(AGG / "run_length_k.csv", lambda tmp: allrows.to_csv(tmp, index=False))
    matched = pairs(pooled, band_from(cfg)).assign(**tags)
    _replace(AGG / "run_length_k_pairs.csv", lambda tmp: matched.to_csv(tmp, index=False))     # last: run has finished


if __name__ == "__main__":
    main()
