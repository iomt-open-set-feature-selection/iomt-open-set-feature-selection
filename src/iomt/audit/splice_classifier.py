"""M9 splice check (A10 section e): can a classifier tell the end of Benign_train from the start of an attack capture, before the
first attacker packet reaches the device?

A group is one attack capture file. A unit is the mean of unit_windows windows (signed log1p). The real split of a stream is the
last side_windows windows of Benign_train before its final window, against the attack stream before delay_origin_t. Placebo j
cuts both sides from Benign_train itself, before its last reserved_windows: segment j against segment j + n_placebos, so the two
sides are far apart in time, as at a real splice. Every side is scored out of sample on contiguous, purged folds; T is the mean
AUC over the streams of a group, and p is its one-sided rank among the placebo values of the same statistic. Logistic regression
decides. The gate 6 forest is reported; its rejection alone only stops a group from being called at chance.

Session reference (descriptive; proposed, not signed yet): the same statistic with the attack side taken from the start of each
listed benign session of session_capture, on the same device and with the unit count of the real split. It shows what a normal
change of session gives. Logistic regression only; it has no p-value and never enters the test, the power or the status.

A run needs the signed rule protocol/splice_classifier_rule.yaml at HEAD (see signed_rule) and a clean tree:

    python -m iomt.audit.splice_classifier --data <data/processed>
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import os
import re
import subprocess
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
import yaml
from scipy.stats import rankdata
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.paths import AUDIT, HANDOFF, PROCESSED, REPO_ROOT, RESULTS, ensure
from iomt.streams import load
from iomt.validity.run_length_k import APPROVED, PROTOCOL_SHA, _cell, _git, _head

GATE6 = REPO_ROOT / "protocol" / "gate6.yaml"
INDEX = HANDOFF / "feature_tables_index.csv"
RAW = RESULTS / "raw" / "splice"
OUT = AUDIT / "splice_classifier.json"
RULE_PATH = "protocol/splice_classifier_rule.yaml"     # fixed; read from HEAD, never from the working tree
LOG_PATH = "protocol/CHANGELOG.md"
CLEAN = ("src", "protocol", "results/handoff")          # must be committed: code, rule and the input tables
TEST = "far_placebo_lr_one_sided"
RULE_KEYS = ("test", "groups", "n_placebos", "unit_windows", "side_windows", "min_units", "reserved_windows",
             "session_capture", "sessions")
BENIGN_CAPTURE = "attacks/train/Benign_train"
FOLDS = 5        # contiguous folds per class
EPS = 1e-9
SID = re.compile(r"^[A-Za-z0-9_.~-]+$")


def rows(df, features, origin_t=None):
    """(windows, features) in stream order. With origin_t, only the windows that start before it (the attack side)."""
    F = df[list(features)].to_numpy(float)
    if origin_t is not None:
        F = F[df["t_start"].to_numpy(float) < origin_t - EPS]
    if not np.isfinite(F).all():
        raise ValueError("features have a non-finite value")
    return F


def n_units(attack, rule):
    """Units per attack side; a placebo uses the same number."""
    return min(len(attack), rule["side_windows"]) // rule["unit_windows"]


def split(benign, attack, rule, j=None):
    """(X, y) of one split of one stream; y = 0 benign side, 1 attack side. j None: the real splice. j in 0..n_placebos-1: placebo j.
    benign is the whole Benign_train stream; attack holds the windows before the delay origin (see rows)."""
    side, k, w = rule["side_windows"], rule["n_placebos"], rule["unit_windows"]
    n = n_units(attack, rule)
    if j is None:
        end = len(benign) - 1                                    # the final window of Benign_train is the splice seam
        if end < side:
            raise ValueError(f"benign stream has {len(benign)} windows, fewer than side_windows + 1")
        b, a = benign[end - side:end], attack
    else:
        seg = side + 1                                           # one window between segments
        if 2 * k * seg > len(benign) - rule["reserved_windows"]:
            raise ValueError(f"{2 * k} segments of {seg} windows do not fit before the last {rule['reserved_windows']} of {len(benign)}")
        b, a = benign[j * seg:j * seg + side], benign[(j + k) * seg:(j + k) * seg + side]
    b, a = (load.block_means(load.transform(x), w) for x in (b, a[:n * w]))
    return np.concatenate([b, a]), np.r_[np.zeros(len(b), int), np.ones(len(a), int)]


def _gap(X, y):
    """Units to purge around a test fold: until the mean feature lag-1 autocorrelation r decays to 0.1 (r^gap = 0.1), at most one fold."""
    r = []
    for k in (0, 1):
        x = X[y == k] - X[y == k].mean(axis=0)
        d = (x * x).sum(axis=0)
        r.append(np.where(d > 0, (x[1:] * x[:-1]).sum(axis=0) / np.where(d > 0, d, 1), 0.0).mean())
    r = min(max(float(np.mean(r)), 0.0), 0.95)
    return min(math.ceil(math.log(0.1) / math.log(r)) if r > 0 else 0, int(np.bincount(y).min()) // FOLDS)


def _gate6():
    return yaml.safe_load(GATE6.read_text(encoding="utf-8"))["gate6"]["classifier"]


def oos_scores(X, y, clf="lr", *, forest=None, gap=None):
    """Out-of-sample attack score per unit. Folds are contiguous in time within each class; no shuffling. clf "lr": standardised L2
    logistic regression; "rf": the gate 6 forest (forest = its settings, gate6.yaml by default)."""
    parts = [np.array_split(np.flatnonzero(y == k), FOLDS) for k in (0, 1)]
    gap = _gap(X, y) if gap is None else gap
    if clf == "rf":
        c = forest or _gate6()
    s = np.empty(len(y))
    for f in range(FOLDS):
        te = np.concatenate([parts[0][f], parts[1][f]])
        near = np.zeros(len(y), bool)
        near[te] = True
        tr = np.flatnonzero(~(np.convolve(near, np.ones(2 * gap + 1), "same") > 0))   # purge: no training unit within gap of a test unit
        if clf == "lr":
            m = make_pipeline(StandardScaler(), LogisticRegression(C=0.1, class_weight="balanced", max_iter=500))
            s[te] = m.fit(X[tr], y[tr]).decision_function(X[te])
        else:
            m = RandomForestClassifier(n_estimators=c["n_estimators"], class_weight=c["class_weight"],
                                       random_state=c["random_state"], n_jobs=1)
            s[te] = m.fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
    return s


def _auc(s, y):
    """AUC of scores s for labels y; ties count half."""
    n1 = int(y.sum())
    return float((rankdata(s)[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * (len(y) - n1)))


def split_auc(X, y, clf="lr", forest=None):
    return _auc(oos_scores(X, y, clf, forest=forest), y)


def group_test(T, placebos, alpha):
    """One-sided rank of T among the placebo values: p = (1 + #{placebo >= T}) / (n + 1)."""
    if not np.isfinite([T, *placebos]).all():                       # NaN >= T is False, so it would count as below T
        raise ValueError("T or a placebo AUC is not finite")
    p = (1 + sum(q >= T - EPS for q in placebos)) / (len(placebos) + 1)
    return {"p": float(p), "reject": bool(p <= alpha), "excess": float(T - np.mean(placebos))}


def shift_power(placebos, effect):
    """Share of placebos j with placebos[j] + effect above all the others; 0 where the placebo mean + effect exceeds AUC 1."""
    q = list(placebos)
    if np.mean(q) + effect > 1:
        return 0.0
    return float(np.mean([v + effect > max(q[:j] + q[j + 1:]) + EPS for j, v in enumerate(q)]))


def decide(reject, rf_reject, power, rule):
    if reject:
        return "not_at_chance"
    return "at_chance" if not rf_reject and power >= rule["min_power"] else "not_assessable"


def signed_rule():
    """(rule bytes, their SHA-256, HEAD). Stops unless the protocol is the frozen one, CLEAN is committed and the rule at HEAD is
    approved: exactly one CHANGELOG row has a Change cell that starts "A10 splice rule," and holds its hash and no other,
    approved by A and B as run_length_k.plan_sha requires."""
    if P.sha256() != PROTOCOL_SHA:
        raise SystemExit("protocol.yaml is not the frozen protocol (cbaf6585)")
    rev = _git("rev-parse", "HEAD")
    for p in CLEAN:                 # git status and ls-files print nothing for a path that is not there, so a rename would pass
        try:
            _git("cat-file", "-e", f"{rev}:{p}")
        except subprocess.CalledProcessError:
            raise SystemExit(f"{p} does not exist at {rev}")
    if _git("status", "--porcelain", "--untracked-files=all", "--", *CLEAN):
        raise SystemExit(f"uncommitted or untracked files under {', '.join(CLEAN)}; commit before running")
    if [l for l in _git("ls-files", "-v", "--", *CLEAN).splitlines() if not l.startswith("H")]:
        raise SystemExit(f"a file under {', '.join(CLEAN)} is assume-unchanged or skip-worktree")
    rule, log = _head(rev, RULE_PATH), _head(rev, LOG_PATH)
    if rule is None or log is None:
        raise SystemExit(f"{RULE_PATH} or {LOG_PATH} is missing at HEAD: the splice rule is not signed")
    sha = hashlib.sha256(rule.removeprefix(b"\xef\xbb\xbf").replace(b"\r\n", b"\n")).hexdigest()     # as P.sha256 does
    lines = [r.lstrip() for r in log.decode("utf-8-sig").split("\n")]
    found = [r for r in lines if r.startswith("|") and _cell(r, 2).startswith("A10 splice rule,")]
    if (len(found) != 1 or len(found[0].strip().strip("|").split("|")) != 6
            or re.findall(r"\b[0-9a-f]{64}\b", _cell(found[0], 2).lower()) != [sha]):
        raise SystemExit(f"{LOG_PATH} needs exactly one 6-cell 'A10 splice rule,' row whose only hash is the rule hash {sha}")
    who = _cell(found[0], 4)
    if (not APPROVED.fullmatch(who) or ("(" in who and not re.search(r"[(;,] ?B: ", who))
            or re.search(r"pending|wait|withdr|revok|reject|\bnot\b", who, re.I)):
        raise SystemExit(f"the CHANGELOG row of the splice rule is not approved by A and B: {who!r}")
    return rule, sha, rev


def load_rule(src, cfg):
    """A rule (a path, or the file's bytes) plus the protocol values the decision uses. A null, missing or invalid key raises.
    This only parses; a real run takes its rule from signed_rule."""
    r = yaml.safe_load((src if isinstance(src, bytes) else Path(src).read_bytes()).decode("utf-8-sig"))
    for k in RULE_KEYS:
        if not isinstance(r, dict) or r.get(k) is None:
            raise ValueError(f"splice rule '{k}' is null or missing: B sets it before the run")
    if r["test"] != TEST:
        raise ValueError(f"splice rule test must be '{TEST}', got {r['test']!r}")
    alpha = P.require(cfg, "statistics.alpha")

    def at_least(k, lo):
        if isinstance(r[k], bool) or not isinstance(r[k], int) or r[k] < lo:
            raise ValueError(f"splice rule {k} must be an integer >= {lo}, got {r[k]!r}")

    at_least("n_placebos", math.ceil(1 / alpha - EPS) - 1)       # fewer placebos can never reject
    at_least("unit_windows", 1)
    at_least("side_windows", r["unit_windows"])
    at_least("min_units", FOLDS)
    at_least("reserved_windows", r["side_windows"] + 1)          # the real benign side stays clear of the placebos
    if r["side_windows"] % r["unit_windows"]:
        raise ValueError("splice rule side_windows must be a multiple of unit_windows")
    g = r["groups"]
    if not (isinstance(g, dict) and g and all(isinstance(k, str) and SID.fullmatch(k.replace("/", "~")) and isinstance(v, list)
                                             and v and len(set(v)) == len(v) for k, v in g.items())):
        raise ValueError("splice rule groups must map capture_id to a list of distinct device ids")
    s = r["sessions"]
    if not (isinstance(s, list) and s and all(type(v) is int and v >= 0 for v in s) and len(set(s)) == len(s)):
        raise ValueError("splice rule sessions must be a list of distinct session numbers >= 0")
    if not isinstance(r["session_capture"], str) or r["session_capture"] in ("", BENIGN_CAPTURE):
        raise ValueError(f"splice rule session_capture must be a capture_id other than {BENIGN_CAPTURE}")
    sc = "streams.splice_classifier."
    return {k: r[k] for k in RULE_KEYS} | {"alpha": alpha, "min_power": P.require(cfg, sc + "min_power"),
                                          "effect": P.require(cfg, sc + "effect")}


def inputs_from_index(data_root=PROCESSED, index=INDEX):
    """One input per attack stream of the feature-table index, paired with the device's Benign_train session 0. Each input also
    lists the device's benign session files (capture_id -> session number -> file), of which run reads the ones the rule names."""
    with open(index, encoding="utf-8", newline="") as f:
        table = list(csv.DictReader(f))
    root = Path(data_root)
    benign = {r["device_id"]: r for r in table
              if r["kind"] == "benign" and r["capture_id"] == BENIGN_CAPTURE and r["stream_id"].endswith("__s0")}
    sessions = {}
    for r in table:
        number = re.search(r"__s(\d+)$", r["stream_id"])
        if r["kind"] == "benign" and number:
            sessions.setdefault(r["device_id"], {}).setdefault(r["capture_id"], {})[int(number[1])] = {
                "path": str(root / r["file"]), "sha256": r["sha256"]}
    return [{"stream_id": a["stream_id"], "capture_id": a["capture_id"], "device_id": a["device_id"],
             "benign_path": str(root / benign[a["device_id"]]["file"]), "benign_sha256": benign[a["device_id"]]["sha256"],
             "attack_path": str(root / a["file"]), "attack_sha256": a["sha256"], "origin_t": float(a["delay_origin_t"]),
             "sessions": sessions.get(a["device_id"], {})}
            for a in table if a["kind"] == "attack"]


def _limit_threads():
    """One BLAS/OpenMP thread per process; set in the parent before the pool is made, so spawned workers inherit it."""
    for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[v] = "1"


def _write(path, obj):
    path = Path(path)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, suffix=".tmp", delete=False, encoding="utf-8") as f:
        f.write(json.dumps(obj, indent=2, sort_keys=True) + "\n")
    os.replace(f.name, path)


def _worker(a):
    """One checkpoint: the AUC of every stream of one group for one split and classifier."""
    path, tags, clf, forest, pairs = a
    aucs = [split_auc(X, y, clf, forest) for X, y in pairs]
    _write(path, {"tags": tags, "aucs": aucs})
    return aucs


def _local(path, who):
    p = str(path)
    if "://" in p or p.startswith(("\\\\", "//")) or not Path(p).is_file():
        raise ValueError(f"path for {who} must be an existing local file, got {p!r}")
    return p


def _check_inputs(inputs):
    seen = set()
    for i in inputs:
        sid = i["stream_id"]
        if not isinstance(sid, str) or not SID.fullmatch(sid):
            raise ValueError(f"stream_id {sid!r} must match {SID.pattern}")
        if sid.lower() in seen:
            raise ValueError(f"stream_id {sid!r} is not unique (case-insensitive)")
        seen.add(sid.lower())
        for p in (i["benign_path"], i["attack_path"]):
            _local(p, sid)


def _verified(blobs, path, sha, what):
    """The bytes of path, read once and checked against its SHA-256; the same bytes are tagged and parsed."""
    p = str(path)
    if p not in blobs:
        blobs[p] = Path(p).read_bytes()
    if hashlib.sha256(blobs[p]).hexdigest() != sha:
        raise ValueError(f"SHA-256 of {what} does not match the index: {p}")
    return blobs[p]


def _read(inputs):
    """path -> bytes of every benign and attack file."""
    blobs = {}
    for i in inputs:
        for side in ("benign", "attack"):
            _verified(blobs, i[side + "_path"], i[side + "_sha256"], f"the {side} file of {i['stream_id']}")
    return blobs


def _session_rows(members, rule, features, blobs):
    """((stream_id, session) -> all windows of that session file, hash of the set) for the group devices and listed sessions."""
    capture, side = rule["session_capture"], rule["side_windows"]
    parsed, out, used = {}, {}, set()
    for i in (i for items in members.values() for i in items):
        for s in rule["sessions"]:
            what = f"session {s} of {capture} on {i['device_id']}"
            f = i.get("sessions", {}).get(capture, {}).get(s)
            if f is None:
                raise ValueError(f"no file for {what}")
            p = _local(f["path"], what)
            data = _verified(blobs, p, f["sha256"], what)
            if p not in parsed:
                parsed[p] = rows(pd.read_parquet(io.BytesIO(data)), features)
            if len(parsed[p]) < side:
                raise ValueError(f"{what} has {len(parsed[p])} windows, fewer than side_windows {side}")
            out[i["stream_id"], s] = parsed[p]
            used.add((i["device_id"], s, f["sha256"]))
    sha = hashlib.sha256(json.dumps([capture, sorted(used)], separators=(",", ":")).encode("utf-8")).hexdigest()
    return out, sha


def _input_set_sha(inputs):
    keys = ("stream_id", "capture_id", "device_id", "benign_sha256", "attack_sha256", "origin_t")   # hashes checked by _read
    parts = [[i[k] for k in keys] for i in inputs]
    return hashlib.sha256(json.dumps(sorted(parts), separators=(",", ":")).encode("utf-8")).hexdigest()


def _tags(rule_sha, rev, inputs):
    return {"protocol_sha256": P.sha256(), "rule_sha256": rule_sha, "gate6_sha256": P.sha256(GATE6),
            "input_set_sha256": _input_set_sha(inputs), "git_sha": rev, "sklearn": sklearn.__version__, "numpy": np.__version__}


def _cached(f, tags, n):
    """The n AUCs of a checkpoint with these tags, else None: a missing, stale or corrupt file is recomputed."""
    try:
        ck = json.loads(f.read_text(encoding="utf-8"))
        aucs = ck["aucs"]
        if ck["tags"] == tags and len(aucs) == n and all(isinstance(v, float) and 0 <= v <= 1 for v in aucs):
            return aucs
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def run(cfg, inputs, jobs=None, force=False):
    """inputs: as inputs_from_index returns them. Checkpoints (one per group, split and classifier) are reused only when every
    tag matches. Stops unless signed_rule passes, so every artefact names a commit and an approved rule."""
    data, rule_sha, rev = signed_rule()
    rule = load_rule(data, cfg)
    _check_inputs(inputs)
    blobs = _read(inputs)
    tags = _tags(rule_sha, rev, inputs)

    feats = features_for(cfg)

    def frame(p):
        return pd.read_parquet(io.BytesIO(blobs[str(p)]))

    attack = {i["stream_id"]: rows(frame(i["attack_path"]), feats, i["origin_t"]) for i in inputs}
    members, benign = {}, {}
    for g, devices in rule["groups"].items():
        found = [[i for i in inputs if i["capture_id"] == g and i["device_id"] == d] for d in devices]
        if any(len(v) != 1 for v in found):
            raise ValueError(f"group {g}: every listed device needs exactly one stream in the inputs")
        members[g] = sorted((v[0] for v in found), key=lambda i: i["stream_id"])
        left_out = [i["stream_id"] for i in inputs if i["capture_id"] == g and i["device_id"] not in devices
                    and n_units(attack[i["stream_id"]], rule) >= rule["min_units"]]
        if left_out:
            raise ValueError(f"group {g}: {left_out} have min_units but their devices are not listed")
        for i in members[g]:
            sid = i["stream_id"]
            if n_units(attack[sid], rule) < rule["min_units"]:
                raise ValueError(f"{sid} has {n_units(attack[sid], rule)} units, fewer than min_units {rule['min_units']}")
            benign[sid] = rows(frame(i["benign_path"]), feats)
        if len({len(benign[i["stream_id"]]) for i in members[g]}) != 1:
            raise ValueError(f"group {g}: benign streams differ in length, so one cut time cannot serve all devices")

    sessions, tags["session_set_sha256"] = _session_rows(members, rule, feats, blobs)

    ensure(RAW, OUT.parent)
    _limit_threads()
    forest, done, todo = _gate6(), {}, {}
    for g, items in members.items():
        ids = [i["stream_id"] for i in items]
        work = [(t, ("lr", "rf"), [split(benign[x], attack[x], rule, j) for x in ids])        # t = 0 is the real split
                for t, j in enumerate([None, *range(rule["n_placebos"])])]
        work += [(f"s{s}", ("lr",), [split(benign[x], sessions[x, s][:n_units(attack[x], rule) * rule["unit_windows"]], rule)
                                     for x in ids]) for s in rule["sessions"]]
        for t, clfs, pairs in work:
            for clf in clfs:
                f = RAW / f"{g.replace('/', '~')}_{t}_{clf}.json"
                aucs = None if force else _cached(f, tags, len(items))
                if aucs:
                    done[g, t, clf] = aucs
                else:
                    todo[g, t, clf] = (str(f), tags, clf, forest, pairs)
    n = min(jobs or os.cpu_count(), len(todo))
    if n > 1:
        with ProcessPoolExecutor(max_workers=n) as ex:
            done |= dict(zip(todo, ex.map(_worker, todo.values())))
    else:
        done |= {key: _worker(a) for key, a in todo.items()}

    groups = {}
    for g, items in members.items():
        res, table = {}, {}
        for clf in ("lr", "rf"):
            table[clf] = np.array([done[g, t, clf] for t in range(rule["n_placebos"] + 1)])   # splits x streams
            T, *placebos = table[clf].mean(axis=1).tolist()
            res[clf] = {"T": T, "placebos": placebos} | group_test(T, placebos, rule["alpha"])
        power = shift_power(res["lr"]["placebos"], rule["effect"])
        streams = [{"stream_id": i["stream_id"], "n_units": n_units(attack[i["stream_id"]], rule)}
                   | {clf: {"auc": float(table[clf][0, s]), "placebos": table[clf][1:, s].tolist()} for clf in ("lr", "rf")}
                   for s, i in enumerate(items)]
        groups[g] = res["lr"] | {"power": power, "status": decide(res["lr"]["reject"], res["rf"]["reject"], power, rule),
                                 "rf": res["rf"], "streams": streams}
        # session reference: added after the verdict, which it never enters
        ref = [{"session": s, "T": float(np.mean(done[g, f"s{s}", "lr"])),
                "aucs": {i["stream_id"]: v for i, v in zip(items, done[g, f"s{s}", "lr"])}} for s in rule["sessions"]]
        groups[g] |= {"sessions": ref, "n_sessions_at_or_above_T": sum(r["T"] >= res["lr"]["T"] - EPS for r in ref)}
    used = {i["stream_id"] for items in members.values() for i in items}
    left = []
    for i in sorted(inputs, key=lambda i: i["stream_id"]):
        if i["stream_id"] not in used:
            n = n_units(attack[i["stream_id"]], rule)
            left.append({"stream_id": i["stream_id"], "capture_id": i["capture_id"], "device_id": i["device_id"], "n_units": n,
                         "reason": "fewer than min units" if n < rule["min_units"] else "capture not in a group"})
    out = {"tags": tags, "rule": rule, "groups": groups, "not_assessable": left}
    _write(OUT, out)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default=PROCESSED, help="data/processed folder that holds the stream parquets")
    ap.add_argument("--jobs", type=int, default=None)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    out = run(P.load(), inputs_from_index(a.data), a.jobs, a.force)
    print(", ".join(f"{g}: {v['status']}" for g, v in out["groups"].items()), f"-> {OUT}")


if __name__ == "__main__":
    main()
