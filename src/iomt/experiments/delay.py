"""Detection delay from the delay origin (changelog A8, A9), for every attack under every saved per-k pass.

    python -m iomt.experiments.delay run          # results/raw/run_length_k -> results/aggregated/delay*.csv
    python -m iomt.experiments.delay reference    # results/raw/reference_subsets -> delay*_reference.csv

Both stop unless A9 and A10 are signed, the tree is ready, the RQ6 output, run_length_k*.csv and results/handoff are
committed, the passes, those tables and the RQ6 output were made under the signed A10, the RQ6 output is the one of the
run_length_k passes, and every stream and saved pass checks out; all of that
is checked before the first delay. The refit check is not: it runs in the worker (the refitted score must give the saved
block scores), so it can stop a run after other passes have their checkpoints. No output table is written after such a
stop, nor after any other stop inside a worker.

One checkpoint per pass under results/raw/delay (delay_reference), so a stopped run resumes; do not commit while it
runs. Each command writes its tables together, after everything is computed, with protocol_sha256, plan_sha256,
a10_sha256 and git_sha columns. A table of the other command with another protocol, plan or A10 hash stops the run:
move it away first. Its git_sha may differ, because the main tables are committed before the reference run.
The delay tables have no censored column: detected_within_horizon is its inverse.

The detector reads one sequence per attack: the lead-in block scores, then the capture's block scores.
Block numbers called origin_block and alarm_block count the capture's blocks, from its window 0.
A10 parts M3a, l and m give the rules of the lead-in, the censoring value, the draws, the placebos and the reference
subsets. In part M3a, the lead-in windows (Q1), the censoring value (Q2) and the draws (Q3) are open with the co-author.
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

from iomt import protocol as P
from iomt.contracts import DelayRecord, features_for
from iomt.detectors import make
from iomt.detectors.score import BenignScore
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K
from iomt.validity.run_length_k import K_FULL, families

BLOCK = 10              # windows per block (A2); windows are 1 s, so a block is also 10 s
LEAD_IN_BLOCKS = 359    # A10 part M3a, Q1 open
PLACEBO_STEP = 10       # A10 part l: blocks between two placebo onsets
RNG_SEED = 20260101     # A10 parts M3a (Q3 open) and l
DRAW_KEY = (20260101, 2)    # A10 part m: SeedSequence([*DRAW_KEY, draw]) ranks the features of a reference draw

# relative to the repository root
RQ6 = "results/aggregated/rq6_self_audit.csv"
AUDIT_CSV = "results/aggregated/run_length_k.csv"
PAIRS_CSV = "results/aggregated/run_length_k_pairs.csv"
FEATURE_INDEX = "results/handoff/feature_tables_index.csv"
BENIGN_INDEX = "results/handoff/A10_benign_windows_index.csv"
ATTACKS_CSV = "results/stage1/attacks.csv"
REFERENCE_RAW = "results/raw/reference_subsets"
# reference subsets (A10 part m): selector name -> selector_index of the rng keys
REFERENCE_INDEX = {f"draw_{d:02d}": 4 + d for d in range(1, 21)} | {"number_only": 25}
_CACHE: dict = {}       # per process: verified stream frames, keyed by (path, sha256)


def censor_seconds(n_windows: int, origin: int, cfg) -> int:
    """Censoring value c: the horizon, or the windows left in the capture from the origin window (A10 part M3a, Q2 open)."""
    return min(int(P.require(cfg, "detectors.detection_horizon_seconds")), n_windows - origin)


def lead_in_rows(n_windows: int, cfg) -> slice:
    """Rows of a full Benign_train stream that lead into the capture: blocks of the ramp reserve on the split_blocks
    grid (A10 part M3a, Q1 open). n_windows is the length before benign_segments cuts the reserve."""
    reserve = load.reserved_windows(cfg)
    if n_windows < reserve:
        raise SystemExit(f"Benign_train has {n_windows} windows: shorter than the reserve, so its tail is audit data")
    start = -(-(n_windows - reserve) // BLOCK) * BLOCK
    stop = start + LEAD_IN_BLOCKS * BLOCK
    assert stop <= n_windows - 1
    return slice(start, stop)


def _rng(use, seed, attack_index, selector_index, family_index, k, *place) -> np.random.Generator:
    """Independent draws for every attack and pass (A10 parts M3a, Q3 open, and l)."""
    return np.random.default_rng(np.random.SeedSequence(
        [RNG_SEED, use, seed, attack_index, selector_index, family_index, k, *place]))


def delay_rng(seed, attack_index, selector_index, family_index, k):
    return _rng(3, seed, attack_index, selector_index, family_index, k)


def placebo_rng(seed, attack_index, selector_index, family_index, k, segment, t):
    return _rng(4, seed, attack_index, selector_index, family_index, k, segment, t)


def pass_indexes(tags: dict, cfg, selector_index: int | None = None) -> tuple[int, int]:
    """(selector_index, family_index) of a pass for the rng keys; k = 39 has no ranking and uses (0, 0).
    selector_index is given for the reference subsets, which are not protocol selectors."""
    if tags["k"] == K_FULL:
        return 0, 0
    if selector_index is None:
        selector_index = P.require(cfg, "selection.selectors").index(tags["selector"])
    return selector_index, families(cfg).index(tags["held_out_family"])


def first_delay(det, h, blocks, origin_block: int, offset: int, censor_s, rng) -> dict:
    """Delay to the first alarm at or after the origin block; later than censor_s is a miss.

    blocks holds the LEAD_IN_BLOCKS lead-in scores, then the capture's. One prepare call and no segment start:
    the statistic restarts only after an alarm (A8)."""
    alarms = det.alarms(det.prepare(blocks, rng), h)
    first = LEAD_IN_BLOCKS + origin_block
    pre = int(((alarms >= LEAD_IN_BLOCKS) & (alarms < first)).sum())
    hits = alarms[alarms >= first]
    delay = float(BLOCK * (hits[0] - first) + BLOCK - offset) if len(hits) else np.nan
    censored = not delay <= censor_s
    return {"delay_s": np.nan if censored else delay, "censored": censored, "censoring_value_s": float(censor_s),
            "alarm_block": np.nan if censored else int(hits[0]) - LEAD_IN_BLOCKS, "pre_origin_alarms": pre}


def fit_score(segments, run_pass: dict, device_id: str, cfg) -> tuple[BenignScore, list[str]]:
    """Refit the audited score and return it with its feature list; stop unless its ref, tune and audit block scores
    equal the saved ones exactly. Split and fit are those of run_length.device_block_scores, which drops the score."""
    features, saved = run_pass["features"], run_pass["devices"][device_id]
    fr = P.require(cfg, "validity.benign_split")
    X = [df[features].to_numpy(float) for df in segments]
    cuts = [RL.split_blocks(len(x), BLOCK, fr) for x in X]
    fit, *rest = [[x[c[i]] for x, c in zip(X, cuts) if c[i].stop - c[i].start >= BLOCK] for i in range(4)]
    score = BenignScore(P.get(cfg, "score.model", "isolation_forest"),
                        seed=run_pass["tags"]["seed"]).fit(np.vstack(fit))
    for name, windows in zip(("ref", "tune", "audit"), rest):
        got = [score.block_scores(x, BLOCK) for x in windows]
        if len(got) != len(saved[name]) or not all(map(np.array_equal, got, saved[name])):
            raise SystemExit(f"{device_id}: refitted {name} block scores differ from the saved ones")
    return score, features


def join_blocks(fitted, benign_train: pd.DataFrame, capture: pd.DataFrame, cfg) -> np.ndarray:
    """Lead-in block scores, then capture block scores (a partial last block is dropped).

    fitted is fit_score's (score, features); benign_train is the full stream file, not a benign_segments() frame."""
    score, features = fitted
    lead = benign_train.iloc[lead_in_rows(len(benign_train), cfg)]
    return np.concatenate([score.block_scores(df[features].to_numpy(float), BLOCK) for df in (lead, capture)])


def placebo_delays(det, h, audit, origin_block: int, offset: int, censor_s, real_delay_s, draw) -> dict:
    """Placebos (A10 part l): the real delay rule on the saved audit block scores of the same device and pass.

    Onsets t = L, L + PLACEBO_STEP, ... inside one segment, L = lead-in + origin block, with every eligible block
    present. draw = (seed, attack_index, selector_index, family_index, k). A miss counts as censor_s in both delays."""
    L = LEAD_IN_BLOCKS + origin_block
    after = int((offset + censor_s) // BLOCK)
    onsets = [{"segment": s, "t": t} | first_delay(det, h, seg[t - L:t + after], origin_block, offset, censor_s,
                                                   placebo_rng(*draw, s, t))
              for s, seg in enumerate(audit) for t in range(L, len(seg) - after + 1, PLACEBO_STEP)]
    real = censor_s if np.isnan(real_delay_s) else real_delay_s
    delays = np.array([censor_s if o["censored"] else o["delay_s"] for o in onsets])
    return {"alarm_share": float(np.mean([not o["censored"] for o in onsets])) if onsets else np.nan,
            "share_le_real": float(np.mean(delays <= real)) if onsets else np.nan,
            "onsets": onsets}


def attack_delays(run_pass: dict, fitted, benign_train: pd.DataFrame, capture: pd.DataFrame, origin: int,
                  counted_ids, cfg, selector_index: int | None = None) -> dict[str, dict]:
    """Every saved detector on one attack under one pass; conformal_e also gets its placebos.

    run_pass is read_pass()'s dict, origin the delay-origin window of the capture, counted_ids all counted attacks."""
    tags = run_pass["tags"]
    device, family, attack = (capture[c].iloc[0] for c in ("device_id", "family", "attack_id"))
    if tags["held_out_family"] != ("none" if tags["k"] == K_FULL else family):
        raise SystemExit(f"{attack}: a {family} attack cannot be scored with the ranking that holds out "
                         f"{tags['held_out_family']!r}")
    if not ((benign_train["device_id"] == device) & (benign_train["source_capture"] == load.RAMP_BASE_CAPTURE)).all():
        raise SystemExit(f"{attack}: the lead-in must be the Benign_train stream of {device}")
    saved = run_pass["devices"][device]
    blocks = join_blocks(fitted, benign_train, capture, cfg)
    censor_s = censor_seconds(len(capture), origin, cfg)
    origin_block, offset = divmod(origin, BLOCK)
    draw = (tags["seed"], sorted(counted_ids).index(attack), *pass_indexes(tags, cfg, selector_index), tags["k"])
    ref = np.concatenate(saved["ref"])
    out = {}
    for name, cal in saved["detectors"].items():
        det = make(name, cfg).fit_reference(ref)
        row = first_delay(det, cal["h"], blocks, origin_block, offset, censor_s, delay_rng(*draw))
        row["calibration_reached"] = cal["reached"]
        if name == "conformal_e":
            row["placebo"] = placebo_delays(det, cal["h"], saved["audit"], origin_block, offset, censor_s,
                                            row["delay_s"], draw)
        out[name] = row
    return out


# --- the run ----------------------------------------------------------------------------------

def guard() -> dict:
    """Stop unless a real run is allowed, at one resolved HEAD; return that run's tags."""
    rev = K._git("rev-parse", "HEAD")
    plan = K.plan_sha(rev)
    K.check_ready(rev, True)
    a10 = K.require_signed(rev)
    for path in (RQ6, AUDIT_CSV, PAIRS_CSV, FEATURE_INDEX, BENIGN_INDEX):     # check_ready covers none of these
        K.require_committed(rev, K.REPO_ROOT / path)
    if K._git("status", "--porcelain", "--untracked-files=all", "--", "results/handoff"):
        raise SystemExit("uncommitted or untracked changes under results/handoff")
    paths = [RQ6, AUDIT_CSV, PAIRS_CSV, "results/handoff"]
    if [line for line in K._git("ls-files", "-v", "--", *paths).splitlines() if not line.startswith("H")]:
        raise SystemExit(f"a file under {', '.join(paths)} is assume-unchanged or skip-worktree")
    return {"protocol_sha256": P.sha256(), "plan_sha256": plan, "a10_sha256": a10, "git_sha": rev}


def committed_csv(rev: str, path: str) -> pd.DataFrame:
    """The CSV as committed at rev, not as checked out."""
    data = K._head(rev, path)
    if data is None:
        raise SystemExit(f"{path} is not committed at HEAD")
    text = (*K.TEXT_TAGS, "calibration_reached", "passes_git_sha")
    return pd.read_csv(io.BytesIO(data), dtype=dict.fromkeys(text, str))


def _file_sha(path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_stream(path, sha: str, columns) -> pd.DataFrame:
    """One stream parquet, parsed from the very bytes whose SHA-256 is the indexed one."""
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha:
        raise SystemExit(f"{path}: SHA-256 differs from the index")
    return pd.read_parquet(io.BytesIO(data), columns=list(columns))


def stream_index(rev: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(attack rows, benign rows) of the committed indexes, after the SHA-256 of every stream file is checked."""
    index, benign = committed_csv(rev, FEATURE_INDEX), committed_csv(rev, BENIGN_INDEX)
    attacks = index[index.kind == "attack"]
    listed = index[index.kind == "benign"].set_index("stream_id").sha256
    if not listed.equals(benign.set_index("stream_id").sha256.reindex(listed.index)):
        raise SystemExit("the two handoff indexes disagree on the benign streams")
    for row in pd.concat([attacks, benign])[["file", "sha256"]].itertuples():
        path = load.PROCESSED / row.file
        if not path.is_file() or _file_sha(path) != row.sha256:
            raise SystemExit(f"{row.file}: missing, or its SHA-256 differs from the index")
    return attacks, benign


def draw_features(cfg, selector: str, k: int) -> list[str]:
    """The features of a reference pass, from its seed: top k of the draw, in protocol order."""
    draw = int(selector.removeprefix("draw_"))
    ranking = np.random.default_rng(np.random.SeedSequence([*DRAW_KEY, draw])).permutation(features_for(cfg))
    return K.subset(ranking.tolist(), k, cfg)


def expected_passes(cfg, selector_index: dict | None = None) -> dict[tuple, list[str]]:
    """(selector, held_out_family, k, seed) -> feature list of every pass the run needs.

    With selector_index, the reference subsets of A10 part m (recon, seed 0); a draw has no committed ranking."""
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < K_FULL]
    if selector_index is not None:
        return {(name, "recon", k, 0): ["Number"] if name == "number_only" else draw_features(cfg, name, k)
                for name in selector_index for k in ([1] if name == "number_only" else ks)}
    seeds = P.require(cfg, "selection.seeds")
    out = {("none", "none", K_FULL, s): features_for(cfg) for s in seeds}
    for r in K.load_rankings(cfg):
        out |= {(r["selector"], r["held_out_family"], k, s): K.subset(r["ranking"], k, cfg) for k in ks for s in seeds}
    return out


def _calibrated(rows: pd.DataFrame) -> dict:
    """(device, detector) -> (h, reached) of the calibrated rows of one pass table."""
    rows = rows[(rows.threshold_mode == "calibrated") & (rows.status == "ok")]
    out = {(r.device_id, r.detector): (float(r.threshold), r.calibration_reached == "True") for r in rows.itertuples()}
    if len(out) != len(rows):
        raise SystemExit("two calibrated rows for one device and detector")
    return out


def check_passes(cfg, rev: str, folder: Path, expected: dict, devices_of: dict, tags: dict, reference: bool) -> dict:
    """SHA-256 of every pass npz; stop unless each pass is present, carries the current tags and one single git_sha,
    has the expected features, and holds the h and reached of the calibrated rows.

    Main passes are compared with the committed run_length_k.csv. Reference passes are in no committed table, so they
    are compared with the CSV written beside each npz. devices_of: held-out family -> devices with such attacks."""
    want_tags = {c: tags[c] for c in ("protocol_sha256", "plan_sha256", "a10_sha256")}
    git_shas, out = set(), {}
    if not reference:
        audit = committed_csv(rev, AUDIT_CSV)
        by_pass = {key: g for key, g in audit.groupby(["selector", "held_out_family", "k", "seed"])}
        pairs = committed_csv(rev, PAIRS_CSV)
        for name, table in ((AUDIT_CSV, audit), (PAIRS_CSV, pairs)):
            for column, value in want_tags.items():
                if column not in table or set(table[column]) != {value}:
                    raise SystemExit(f"{name}: {column} is not the current one")
            git_shas |= set(table.git_sha)
        cells = pairs[pairs.detector == "conformal_e"].groupby(["device_id", "selector", "held_out_family", "k"]).size()
    for key in sorted(expected):
        selector, family, k, seed = key
        stem = K._stem(*key)
        for suffix in (".npz", ".csv") if reference else (".npz",):
            if not (folder / f"{stem}{suffix}").is_file():
                raise SystemExit(f"{stem}{suffix} is missing")
        data = (folder / f"{stem}.npz").read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        saved = K._load_npz(io.BytesIO(data))[0]
        got = saved["tags"]
        if (got["selector"], got["held_out_family"], got["k"], got["seed"]) != key:
            raise SystemExit(f"{stem}: the tags name another pass")
        if {c: got.get(c) for c in want_tags} != want_tags:
            raise SystemExit(f"{stem}: made under another protocol or plan, or another A10")
        git_shas.add(got["git_sha"])
        if saved["features"] != expected[key]:
            raise SystemExit(f"{stem}: the features are not the expected subset")
        if reference:
            table = pd.read_csv(folder / f"{stem}.csv", dtype=dict.fromkeys((*K.TEXT_TAGS, "calibration_reached"), str))
        else:
            table = by_pass.get(key, audit.iloc[:0])
        have = {(dev, det): (c["h"], c["reached"]) for dev, d in saved["devices"].items()
                for det, c in d["detectors"].items()}
        if have != _calibrated(table):
            raise SystemExit(f"{stem}: h or reached differ from the calibrated rows")
        needed = set().union(*devices_of.values()) if k == K_FULL else devices_of[family]
        if needed - set(saved["devices"]):
            raise SystemExit(f"{stem}: no saved scores for {sorted(needed - set(saved['devices']))}")
        if not reference and k < K_FULL and any(cells.get((d, selector, family, k)) != 1 for d in needed):
            raise SystemExit(f"{PAIRS_CSV}: not one conformal_e row per device for {stem}")
        out[key] = sha
    if len(git_shas) != 1:
        raise SystemExit(f"the passes and tables come from more than one commit: {sorted(git_shas)}")
    if not reference:
        rq6 = committed_csv(rev, RQ6)
        if "passes_git_sha" not in rq6 or set(rq6.passes_git_sha) != git_shas:
            raise SystemExit(f"{RQ6}: passes_git_sha is not the git_sha of the run_length_k passes")
        if "a10_sha256" not in rq6 or set(rq6.a10_sha256) != {tags["a10_sha256"]}:
            raise SystemExit(f"{RQ6}: not made under the signed A10 at HEAD")
    return out


def check_streams(cfg, rev: str, attacks: pd.DataFrame, benign: pd.DataFrame) -> tuple[list, dict]:
    """(attacks, devices) as the workers need them; stop unless every grid, origin and lead-in stream is right."""
    W = float(P.require(cfg, "streams.window_seconds"))
    if W != 1.0 or RL.block_size() != BLOCK:
        raise SystemExit(f"the delay code needs 1 s windows and {BLOCK} windows per block")
    table = committed_csv(rev, ATTACKS_CSV)
    counted = table[table.counts].set_index("attack_id")
    if sorted(attacks.attack_id) != sorted(counted.index):
        raise SystemExit("the attack streams of the index are not the counted attacks of attacks.csv")

    def on_grid(path, sha, columns):
        df = read_stream(path, sha, ["t_start", *columns])
        if not np.array_equal(df.t_start.to_numpy(), np.arange(len(df)) * W):
            raise SystemExit(f"{path}: t_start is not the window grid")
        return df

    out = []
    for row in attacks.sort_values("attack_id").itertuples():
        a = counted.loc[row.attack_id]
        path = str(load.PROCESSED / row.file)
        df = on_grid(path, row.sha256, ["device_id", "family", "attack_id", "onset_t"])
        for column, value in (("device_id", a.device_id), ("family", a.family), ("attack_id", row.attack_id)):
            if set(df[column]) != {value}:
                raise SystemExit(f"{row.attack_id}: the stream's {column} is not the one in attacks.csv")
        o = row.delay_origin_t / W
        if not (o == int(o) and 0 <= o < len(df)):
            raise SystemExit(f"{row.attack_id}: delay_origin_t {row.delay_origin_t} is not a window of the capture")
        if o != np.floor(a.first_attacker_packet_after_capture_start_s / W):
            raise SystemExit(f"{row.attack_id}: the origin is not the window of the first attacker packet")
        out.append({"attack_id": row.attack_id, "stream_id": row.stream_id, "device_id": a.device_id,
                    "family": a.family, "file": path, "sha256": row.sha256, "origin": int(o),
                    "onset_t": float(df.onset_t.iloc[0]), "last_attacker_t": float(row.last_attacker_t),
                    "attacker_active_s": float(a.attacker_active_s),
                    "observable_s": float(a.capture_seconds - a.first_attacker_packet_after_capture_start_s)})

    devices = {}
    for dev in sorted({a["device_id"] for a in out}):
        rows = benign[benign.device_id == dev].sort_values("t_abs_start", kind="stable")    # as benign_segments orders
        train = rows[rows.source_capture == load.RAMP_BASE_CAPTURE]
        if len(train) != 1:
            raise SystemExit(f"{dev}: not exactly one Benign_train stream in the index")
        lead = train.iloc[0]
        path = str(load.PROCESSED / lead.file)
        if len(on_grid(path, lead.sha256, [])) != lead.n_windows:
            raise SystemExit(f"{dev}: Benign_train does not have the {lead.n_windows} windows of the index")
        devices[dev] = {"lead": (path, lead.sha256),
                        "segments": [(str(load.PROCESSED / r.file), r.sha256, int(r.usable_windows))
                                     for r in rows.itertuples() if r.usable_windows > 0]}
    return out, devices


def write_checkpoint(path: Path, tags: dict, rows: list) -> None:
    body = json.dumps({"tags": tags, "rows": rows}).encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    K._replace(path, lambda tmp: tmp.write_bytes(hashlib.sha256(body).hexdigest().encode() + b"\n" + body))


def read_checkpoint(path: Path, tags: dict) -> list | None:
    """The rows of a checkpoint with these tags, or None (recompute) if it is missing, damaged or stale."""
    try:
        sha, body = path.read_bytes().split(b"\n", 1)
        saved = json.loads(body)
        ok = sha.decode() == hashlib.sha256(body).hexdigest() and saved["tags"] == tags
        return saved["rows"] if ok else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _cached(path: str, sha: str, columns) -> pd.DataFrame:
    if (path, sha) not in _CACHE:
        _CACHE[path, sha] = read_stream(path, sha, columns)
    return _CACHE[path, sha]


def run_unit(spec: dict) -> None:
    """One pass: fit once per device, every attack of the unit, one checkpoint. Everything it needs is in spec."""
    cfg, key = spec["cfg"], spec["key"]
    feats = features_for(cfg)
    path = spec["folder"] / f"{K._stem(*key)}.npz"
    data = path.read_bytes()                        # parsed from the very bytes check_passes verified
    if hashlib.sha256(data).hexdigest() != spec["npz_sha256"]:
        raise SystemExit(f"{path}: SHA-256 differs from the one checked at the start")
    run_pass = K._load_npz(io.BytesIO(data))[0]
    rows = []
    for dev, files in spec["devices"].items():
        segments = [_cached(path, sha, [*feats, "device_id", "source_capture"]).iloc[:n]
                    for path, sha, n in files["segments"]]
        benign_train = _cached(*files["lead"], [*feats, "device_id", "source_capture"])
        fitted = fit_score(segments, run_pass, dev, cfg)
        for a in (a for a in spec["attacks"] if a["device_id"] == dev):
            capture = read_stream(a["file"], a["sha256"], [*feats, "device_id", "family", "attack_id"])
            out = attack_delays(run_pass, fitted, benign_train, capture, a["origin"], spec["counted_ids"], cfg,
                                spec["selector_index"])
            for detector, row in out.items():
                if "placebo" in row:
                    onsets = row["placebo"].pop("onsets")
                    row["placebo"] |= {"segment": [o["segment"] for o in onsets], "t": [o["t"] for o in onsets],
                                       "delay_s": [o["delay_s"] for o in onsets]}
                rows.append({"attack_id": a["attack_id"], "detector": detector} | row)
    write_checkpoint(Path(spec["checkpoint"]), spec["tags"], rows)


def _compute(specs: list, jobs: int) -> None:
    if jobs == 1:
        for spec in specs:
            run_unit(spec)
        _CACHE.clear()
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


def placebo_rho(onsets: pd.DataFrame, pairs: pd.DataFrame, attacks: list, cells, seeds) -> tuple:
    """A10 part l. onsets: one row per attack, selector, family, k, seed and onset (delay_s NaN on a miss).

    Per onset and arm the placebo delay is averaged over the seeds; an arm is censored at an onset if any seed missed
    (the A9 section 7 rule, A10 part l), and onsets censored at both k and 39 are dropped. placebo_rho is the
    median ratio over the kept onsets of one attack; the median over attacks belongs to the statistics side. Returns
    (seed means per onset, one row per attack and cell, for the matched attacks of the cell)."""
    unit = ["attack_id", "selector", "held_out_family", "k"]
    d = onsets.assign(miss=onsets.delay_s.isna(), value=onsets.delay_s.fillna(onsets.censoring_value_s))
    mean = (d.groupby([*unit, "segment", "t"], sort=True)
            .agg(delay_mean_s=("value", "mean"), censored=("miss", "any"), rows=("seed", "size"), n=("seed", "nunique"))
            .reset_index())
    if ((mean.rows != len(seeds)) | (mean.n != len(seeds))).any():
        raise SystemExit("placebo onsets differ between seeds")
    mean = mean.drop(columns=["rows", "n"])
    full = dict(tuple(mean[mean.k == K_FULL].groupby("attack_id")))
    ratio = {}
    for key, arm in mean[mean.k < K_FULL].groupby(unit):
        both = arm.merge(full.get(key[0], mean.iloc[:0])[["segment", "t", "delay_mean_s", "censored"]],
                         on=["segment", "t"], how="outer", suffixes=("", "_39"), indicator=True)
        if (both["_merge"] != "both").any():
            raise SystemExit(f"{key}: placebo onsets differ between k and {K_FULL}")
        kept = both[~(both.censored.astype(bool) & both.censored_39.astype(bool))]
        ratio[key] = ((kept.delay_mean_s / kept.delay_mean_s_39).median(), len(kept), len(both))
    pairs = pairs[(pairs.detector == "conformal_e") & (pairs.status == "matched")]
    rows = []
    for selector, family, k in sorted(cells):
        cell = (pairs.selector == selector) & (pairs.held_out_family == family) & (pairs.k == k)
        devices = set(pairs[cell].device_id)
        for a in attacks:
            if a["family"] == family and a["device_id"] in devices:
                rho, kept, n = ratio.get((a["attack_id"], selector, family, k), (np.nan, 0, 0))
                rows.append((a["attack_id"], a["device_id"], selector, family, k, rho, kept, n))
    columns = ["attack_id", "device_id", "selector", "held_out_family", "k", "placebo_rho", "n_onsets_kept", "n_onsets"]
    return mean, pd.DataFrame(rows, columns=columns)


def table_paths(reference: bool) -> list[Path]:
    """The output tables of one command, in the order aggregate builds them."""
    if reference:           # no pairs file covers the reference passes, so no placebo rho
        return [K.AGG / "delay_reference.csv", K.AGG / "delay_placebo_reference.csv"]
    return [K.AGG / "delay.csv", K.AGG / "delay_placebo.csv", K.AGG / "delay_placebo_rho.csv",
            K.REPO_ROOT / "results" / "raw" / "delay" / "placebo_onsets_seed_mean.csv"]


def check_other_tables(tags: dict, reference: bool) -> None:
    """Stop if a table that this command does not rewrite carries another protocol, plan or A10 hash than this run.

    Not git_sha: the main tables are committed before the reference run, so HEAD has moved."""
    for path in table_paths(not reference):
        if path.exists():
            table = pd.read_csv(path, dtype=str)
            if any(c not in table or (table[c] != tags[c]).any() for c in ("protocol_sha256", "plan_sha256", "a10_sha256")):
                raise SystemExit(f"{path}: made with other tags, and this command does not rewrite it: move it away")


def write_tables(tables: dict) -> None:
    """Every table of a set, each written aside first, then moved into place one by one.

    A failed write leaves the old set. A failed move (a table open in Excel) leaves a mixed set: a joint move cannot be
    atomic, so the run stops and says so."""
    aside = {path: path.with_name(path.name + ".tmp") for path in tables}
    replaced = []
    try:
        for path, df in tables.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            df.to_csv(aside[path], index=False, lineterminator="\n")
        for path, tmp in aside.items():
            os.replace(tmp, path)
            replaced.append(path.name)
    except OSError as error:
        for tmp in aside.values():
            tmp.unlink(missing_ok=True)
        state = f"replaced: {', '.join(replaced)}; the set is mixed" if replaced else "no table was replaced"
        raise SystemExit(f"{error}\nwriting the tables failed, {state}. Rerun the same command to repair it "
                         "(the saved checkpoints make that fast)") from None


def aggregate(specs: list, attacks: list, tags: dict, cfg, reference: bool) -> None:
    """The output tables, from the checkpoint files only, in the order of specs; tags are the guard's."""
    by_id = {a["attack_id"]: a for a in attacks}
    detectors = list(P.require(cfg, "detectors.names"))
    records, placebo, onsets = [], [], []
    for spec in specs:
        selector, family, k, seed = spec["key"]
        saved = read_checkpoint(Path(spec["checkpoint"]), spec["tags"])
        if saved is None:
            raise SystemExit(f"{spec['checkpoint']}: missing or damaged after the run")
        for r in sorted(saved, key=lambda r: (r["attack_id"], detectors.index(r["detector"]))):
            a = by_id[r["attack_id"]]
            records.append(DelayRecord(
                stream_id=a["stream_id"], attack_id=a["attack_id"], family=a["family"], selector=selector, k=k,
                detector=r["detector"], seed=seed, onset_t=a["onset_t"],
                alarm_t=(r["alarm_block"] + 1.0) * BLOCK,       # end of the alarming block, capture seconds
                delay_s=r["delay_s"], detected_within_horizon=not r["censored"],
                pre_onset_false_alarms=r["pre_origin_alarms"],
                benign_hours=a["origin"] // BLOCK * BLOCK / 3600.0,     # where those alarms were counted
                device_id=a["device_id"], held_out_family=family, delay_origin_t=float(a["origin"]),
                censoring_value_s=r["censoring_value_s"], attacker_active_s=a["attacker_active_s"],
                observable_s=a["observable_s"], last_attacker_t=a["last_attacker_t"],
                calibration_reached=r["calibration_reached"]).to_dict())
            if "placebo" in r:
                p = r["placebo"]
                unit = {"attack_id": a["attack_id"], "device_id": a["device_id"], "family": a["family"],
                        "detector": r["detector"], "selector": selector, "held_out_family": family, "k": k,
                        "seed": seed}
                placebo.append(unit | {"n_onsets": len(p["t"]), "alarm_share": p["alarm_share"],
                                       "share_le_real": p["share_le_real"]})
                if not reference and p["t"]:
                    onsets.append(pd.DataFrame({c: p[c] for c in ("segment", "t", "delay_s")}).assign(
                        attack_id=a["attack_id"], selector=selector, held_out_family=family, k=k, seed=seed,
                        censoring_value_s=r["censoring_value_s"]))
    tables = [pd.DataFrame(records), pd.DataFrame(placebo)]
    if not reference:
        columns = ["segment", "t", "delay_s", "attack_id", "selector", "held_out_family", "k", "seed",
                   "censoring_value_s"]
        table = pd.concat(onsets, ignore_index=True) if onsets else pd.DataFrame(columns=columns)
        cells = {key[:3] for key in (s["key"] for s in specs) if key[2] < K_FULL}
        mean, rho = placebo_rho(table, committed_csv(tags["git_sha"], PAIRS_CSV), attacks, cells,
                                P.require(cfg, "selection.seeds"))
        tables += [rho, mean]
    write_tables({path: t.assign(**tags) for path, t in zip(table_paths(reference), tables, strict=True)})


def run(cfg, jobs: int = 4, folder=None, selector_index: dict | None = None) -> None:
    """Delays of every attack under every saved pass. With folder, that folder's reference subsets
    (selector name -> selector_index, default REFERENCE_INDEX) and their k = 39 arm, the seed 0 pass of
    run_length_k, into the *_reference outputs."""
    reference = folder is not None
    if reference:
        selector_index = REFERENCE_INDEX if selector_index is None else selector_index
    elif selector_index is not None:
        raise SystemExit("selector_index belongs to a reference-subset folder")
    tags = guard()
    if reference and not any(Path(folder).glob("*.npz")):
        raise SystemExit(f"no reference pass in {folder}: make them first with iomt.experiments.reference_subsets "
                         "(reference_subsets.py, RUNBOOK step 9)")
    check_other_tables(tags, reference)
    rev = tags["git_sha"]
    attack_rows, benign_rows = stream_index(rev)                # hashes only: no parquet is parsed yet
    expected = expected_passes(cfg, selector_index)
    devices_of = {f: set() for f in families(cfg)}
    for row in attack_rows.itertuples():
        devices_of[row.family].add(row.device_id)
    base = ("none", "none", K_FULL, 0)
    if reference:       # one git_sha per folder: the reference passes are made later than those of run_length_k
        npz = check_passes(cfg, rev, Path(folder), expected, devices_of, tags, True)
        arm = {base: features_for(cfg)}
        npz |= check_passes(cfg, rev, K.RAW, arm, devices_of, tags, False)
        expected |= arm
    else:
        npz = check_passes(cfg, rev, K.RAW, expected, devices_of, tags, False)
    attacks, devices = check_streams(cfg, rev, attack_rows, benign_rows)        # refit and re-hash run in the workers
    counted_ids = [a["attack_id"] for a in attacks]

    out = K.REPO_ROOT / "results" / "raw" / ("delay_reference" if reference else "delay")
    specs = []
    for key in sorted(expected):
        mine = [a for a in attacks if key[2] == K_FULL or a["family"] == key[1]]
        used = {d: devices[d] for d in sorted({a["device_id"] for a in mine})}
        index = selector_index[key[0]] if reference and key != base else None
        inputs = json.dumps([npz[key], index, mine, used], sort_keys=True).encode()
        source = Path(folder) if reference and key != base else K.RAW
        specs.append({"key": key, "cfg": cfg, "folder": source, "npz_sha256": npz[key], "attacks": mine,
                      "devices": used, "counted_ids": counted_ids, "selector_index": index,
                      "tags": tags | {"inputs": hashlib.sha256(inputs).hexdigest()},
                      "checkpoint": str(out / f"{K._stem(*key)}.json")})
    todo = [s for s in specs if read_checkpoint(Path(s["checkpoint"]), s["tags"]) is None]
    print(f"{len(specs)} passes, {len(specs) - len(todo)} already saved", flush=True)
    try:
        _compute(todo, jobs)
    except SystemExit as stop:
        raise SystemExit(f"{stop}\nstopped while computing delays: no output table was written") from None
    aggregate(specs, attacks, tags, cfg, reference)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Detection delay from the delay origin (Stage 2, module 2)")
    ap.add_argument("cmd", choices=["run", "reference"])
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args(argv)
    run(P.load(), a.jobs, folder=K.REPO_ROOT / REFERENCE_RAW if a.cmd == "reference" else None)


if __name__ == "__main__":
    main()
