"""M9 splice check (A10 section e): can a classifier tell the benign side of a splice from the attack side before the attack starts?

Per spliced stream: units are blocks of unit_windows windows. Benign side = full blocks ending at onset_t, side_seconds back.
Attack side = full blocks in [onset_t, min(origin_t, onset_t + side_seconds)); nothing at or after origin_t enters.
A random forest (gate6.yaml settings) scores every unit out of sample on contiguous folds. One one-sided block-bootstrap test asks
whether AUC is above chance. A stream is dropped if the test rejects chance and AUC >= rule auc_bound.

    python -m iomt.audit.splice_classifier --rule protocol/splice_classifier_rule.yaml --inputs inputs.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
import yaml
from scipy.stats import norm, rankdata
from sklearn.ensemble import RandomForestClassifier

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.paths import AUDIT, REPO_ROOT, RESULTS, ensure
from iomt.streams import load
from iomt.validity.run_length_k import _git

GATE6 = REPO_ROOT / "protocol" / "gate6.yaml"
RAW = RESULTS / "raw" / "splice"
OUT = AUDIT / "splice_classifier.json"
TEST = "block_bootstrap_one_sided"
RULE_KEYS = ("test", "auc_bound", "underpowered", "seed", "n_resamples", "unit_windows", "side_seconds")
FOLDS = 5            # contiguous folds per class; a class with fewer units is too_few_units
POWER_SIMS = 500
NEAR_EMPTY = 0.1     # the last benign window is near-empty below this share of the benign side's median packet count
EPS = 1e-6


def splice_units(df, onset_t, origin_t, features, side_s, unit_w, W):
    """(X, y): block means of signed-log1p features; y = 0 benign, 1 attack; units in time order within each class."""
    L = unit_w * W
    t, n = df["t_start"].to_numpy(float), df["n_pkts"].to_numpy()
    ok = n > 0                                                   # a window with no frames never enters
    side = (t >= onset_t - side_s - EPS) & (t < onset_t - EPS)
    if side.any():
        last = np.flatnonzero(side)[np.argmax(t[side])]
        if n[last] < NEAR_EMPTY * np.median(n[side]):            # splice artefact: the window holding only the last benign frame
            ok[last] = False
    nb = math.floor(side_s / L + EPS)
    na = max(0, math.floor((min(origin_t, onset_t + side_s) - onset_t) / L + EPS))
    starts = [(onset_t - L * j, 0) for j in range(nb, 0, -1)] + [(onset_t + L * j, 1) for j in range(na)]
    rows, y = [], []
    for s, lab in starts:
        r = np.flatnonzero((t >= s - EPS) & (t < s + L - EPS))
        if len(r) == unit_w and (lab == 1 or ok[r].all()):       # full blocks only
            rows.append(r)
            y.append(lab)
    if not rows:
        return np.zeros((0, len(features))), np.zeros(0, int)
    F = load.transform(df[list(features)].to_numpy(float)[np.concatenate(rows)])
    return load.block_means(F, unit_w), np.array(y, int)


def _gap(X, y):
    """Units to purge around a test fold: until the mean feature lag-1 autocorrelation r decays to 0.1 (r^gap = 0.1), at most one fold."""
    r = []
    for k in (0, 1):
        x = X[y == k] - X[y == k].mean(axis=0)
        d = (x * x).sum(axis=0)
        r.append(np.where(d > 0, (x[1:] * x[:-1]).sum(axis=0) / np.where(d > 0, d, 1), 0.0).mean())
    r = min(max(float(np.mean(r)), 0.0), 0.95)
    return min(math.ceil(math.log(0.1) / math.log(r)) if r > 0 else 0, int(np.bincount(y).min()) // FOLDS)


def oos_scores(X, y, seed):
    """Out-of-sample P(attack) per unit. Folds are contiguous in time within each class; no shuffling."""
    c = yaml.safe_load(GATE6.read_text(encoding="utf-8"))["gate6"]["classifier"]
    parts = [np.array_split(np.flatnonzero(y == k), FOLDS) for k in (0, 1)]
    gap = _gap(X, y)
    s = np.empty(len(y))
    for f in range(FOLDS):
        te = np.concatenate([parts[0][f], parts[1][f]])
        near = np.zeros(len(y), bool)
        near[te] = True
        tr = np.flatnonzero(~(np.convolve(near, np.ones(2 * gap + 1), "same") > 0))   # purge: no training unit within gap of a test unit
        clf = RandomForestClassifier(n_estimators=c["n_estimators"], class_weight=c["class_weight"],
                                     random_state=seed, n_jobs=1).fit(X[tr], y[tr])
        s[te] = clf.predict_proba(X[te])[:, 1]
    return s


def _boot(x, R, rng, rho=0.0):
    """R moving-block-bootstrap resamples of one series; detectors.calibrate's algorithm, vectorised for one segment.
    Block length n^(1/3), longer by (2 rho / (1 - rho^2))^(2/3) when rho is high (the AR(1) rule of Buhlmann and Kunsch)."""
    n = len(x)
    L = min(n // 2, max(1, round(n ** (1 / 3) * max(1.0, (2 * rho / (1 - rho ** 2)) ** (2 / 3)))))
    starts = rng.integers(0, n - L + 1, size=(R, -(-n // L)))
    return x[(starts[:, :, None] + np.arange(L)).reshape(R, -1)[:, :n]]


def _auc(both, n_pos):
    """AUC per row of both (positives first); ties count half."""
    r = rankdata(both, axis=1)[:, :n_pos].sum(axis=1)
    return (r - n_pos * (n_pos + 1) / 2) / (n_pos * (both.shape[1] - n_pos))


def block_test(pos, neg, alpha, chance, R, rng, rho=0.0):
    """One-sided: reject chance if the alpha quantile of the block-bootstrap AUC is above chance."""
    boot = _auc(np.concatenate([_boot(pos, R, rng, rho), _boot(neg, R, rng, rho)], axis=1), len(pos))
    lo = float(np.quantile(boot, alpha))
    return {"auc": float(_auc(np.concatenate([pos, neg])[None], len(pos))[0]), "ci_lo": lo, "reject": bool(lo > chance)}


def _ar1(rng, sims, n, rho):
    e = rng.standard_normal((sims, n))
    x = e.copy()
    for i in range(1, n):
        x[:, i] = rho * x[:, i - 1] + math.sqrt(1 - rho ** 2) * e[:, i]
    return x


def power(n_pos, n_neg, rule, chance, effect, sims, seed, rho=0.0):
    """Share of simulated binormal streams (true AUC = chance + effect, AR(1) scores) where block_test rejects chance."""
    rng = np.random.default_rng(seed)
    pos = _ar1(rng, sims, n_pos, rho) + math.sqrt(2) * norm.ppf(chance + effect)
    neg = _ar1(rng, sims, n_neg, rho)
    hits = [block_test(pos[i], neg[i], rule["alpha"], chance, rule["n_resamples"], rng, rho)["reject"] for i in range(sims)]
    return float(np.mean(hits))


def decide(auc, result, power, rule):
    if result is None:
        return "too_few_units"
    if result["reject"] and auc >= rule["auc_bound"]:
        return "dropped_not_at_chance"
    return "underpowered" if power < rule["min_power"] else "kept"


def load_rule(path, cfg):
    """The rule file plus the protocol values the decision uses. A null or missing key raises."""
    r = yaml.safe_load(Path(path).read_text(encoding="utf-8-sig"))
    for k in RULE_KEYS:
        if not isinstance(r, dict) or r.get(k) is None:
            raise ValueError(f"splice rule '{k}' is null or missing: B sets it before the run")
    if r["test"] != TEST:
        raise ValueError(f"splice rule test must be '{TEST}', got {r['test']!r}")
    if r["underpowered"] not in ("keep", "drop"):
        raise ValueError("splice rule underpowered must be 'keep' or 'drop'")
    sc = "streams.splice_classifier."
    return {k: r[k] for k in RULE_KEYS} | {"alpha": P.require(cfg, "statistics.alpha"), "chance": P.require(cfg, sc + "chance"),
                                          "min_power": P.require(cfg, sc + "min_power"), "effect": P.require(cfg, sc + "effect")}


def _rho(s, y):
    """Mean within-class lag-1 autocorrelation of the scores, clipped to [0, 0.95]."""
    r = []
    for k in (0, 1):
        x = s[y == k] - s[y == k].mean()
        d = float((x * x).sum())
        r.append(float((x[1:] * x[:-1]).sum()) / d if d > 0 else 0.0)
    return min(max(float(np.mean(r)), 0.0), 0.95)


def _stream_row(item, cfg, rule):
    sid = item["stream_id"]
    ss = np.random.SeedSequence([rule["seed"], zlib.crc32(sid.encode("utf-8"))])
    s_fit, s_test, s_pow = (int(c.generate_state(1)[0]) for c in ss.spawn(3))
    X, y = splice_units(pd.read_parquet(item["path"]), item["onset_t"], item["origin_t"], features_for(cfg),
                        rule["side_seconds"], rule["unit_windows"], float(P.require(cfg, "streams.window_seconds")))
    n_neg, n_pos = int((y == 0).sum()), int((y == 1).sum())
    row = {"stream_id": sid, "n_benign_units": n_neg, "n_attack_units": n_pos,
           "auc": None, "ci_lo": None, "reject": None, "rho": None, "power": None}
    if min(n_neg, n_pos) < FOLDS:
        return row | {"status": decide(None, None, None, rule)}
    s = oos_scores(X, y, s_fit)
    rho = _rho(s, y)
    res = block_test(s[y == 1], s[y == 0], rule["alpha"], rule["chance"], rule["n_resamples"], np.random.default_rng(s_test), rho)
    pw = power(n_pos, n_neg, rule, rule["chance"], rule["effect"], POWER_SIMS, s_pow, rho)
    return row | {"auc": res["auc"], "ci_lo": res["ci_lo"], "reject": res["reject"], "rho": rho, "power": pw,
                  "status": decide(res["auc"], res, pw, rule)}


def _write(path, obj):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _init():
    for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ[v] = "1"


def _worker(a):
    item, cfg, rule, tags, raw = a
    row = _stream_row(item, cfg, rule)
    _write(Path(raw) / f"{item['stream_id']}.json", {"tags": tags, "row": row})
    return row


def _input_set_sha(inputs):
    parts = [[i["stream_id"], hashlib.sha256(Path(i["path"]).read_bytes()).hexdigest(), i["onset_t"], i["origin_t"]] for i in inputs]
    return hashlib.sha256(json.dumps(sorted(parts), separators=(",", ":")).encode("utf-8")).hexdigest()


def run(cfg, rule_path, inputs, jobs=None, force=False, tags=None):
    """inputs: [{stream_id, path (parquet of the spliced stream), onset_t, origin_t}]. tags are injectable for tests."""
    rule = load_rule(rule_path, cfg)
    if tags is None:
        tags = {"protocol_sha256": P.sha256(), "rule_sha256": P.sha256(rule_path),
                "input_set_sha256": _input_set_sha(inputs), "git_sha": _git("rev-parse", "HEAD")}
    raw = RAW
    ensure(raw, OUT.parent)
    done, todo = {}, []
    for it in inputs:
        f = raw / f"{it['stream_id']}.json"
        ck = json.loads(f.read_text(encoding="utf-8")) if f.exists() and not force else None
        if ck and ck["tags"] == tags:
            done[it["stream_id"]] = ck["row"]
        else:
            todo.append((it, cfg, rule, tags, str(raw)))
    jobs = min(jobs or os.cpu_count(), len(todo))
    if jobs > 1:
        with ProcessPoolExecutor(max_workers=jobs, initializer=_init) as ex:
            new = list(ex.map(_worker, todo))
    else:
        new = [_worker(a) for a in todo]
    rows = sorted(list(done.values()) + new, key=lambda r: r["stream_id"])
    drops = [{"stream_id": r["stream_id"], "status": r["status"]} for r in rows
             if r["status"] == "dropped_not_at_chance" or (r["status"] in ("underpowered", "too_few_units") and rule["underpowered"] == "drop")]
    out = {"tags": tags, "rule": rule, "rows": rows, "drops": drops}
    _write(OUT, out)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rule", required=True, help="rule YAML (B signs it)")
    ap.add_argument("--inputs", required=True, help="JSON list of {stream_id, path, onset_t, origin_t}")
    ap.add_argument("--jobs", type=int, default=None)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    out = run(P.load(), a.rule, json.loads(Path(a.inputs).read_text(encoding="utf-8")), a.jobs, a.force)
    print(f"{len(out['rows'])} streams, {len(out['drops'])} dropped -> {OUT}")


if __name__ == "__main__":
    main()
