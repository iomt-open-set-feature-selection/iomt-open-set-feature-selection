"""audit/splice_classifier (M9): cuts, p, power, status, AUC, input safety, checkpoints. Synthetic data only.

run() tests use a 10-tree forest and short sides; the cut tests use the real window counts."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import yaml
from scipy.signal import lfilter

from iomt.audit import splice_classifier as S
from iomt.contracts import features_for

FULL = {"test": "far_placebo_lr_one_sided", "groups": {"cap/A": ["d0", "d1"]}, "n_placebos": 19, "unit_windows": 10,
        "side_windows": 1990, "min_units": 10, "reserved_windows": 3600}
RULE = FULL | {"unit_windows": 2, "side_windows": 40, "min_units": 5, "reserved_windows": 100}
N_BENIGN = 38 * 41 + 100                                     # the smallest benign stream the small rule accepts
N_REAL = 79395                                               # windows of a Benign_train stream


def _ar(rng, n, p, rho):
    e = rng.standard_normal((n, p))
    e[1:] *= np.sqrt(1 - rho ** 2)
    return lfilter([1], [1, -rho], e, axis=0)


@pytest.fixture
def paths(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "RAW", tmp_path / "raw")
    monkeypatch.setattr(S, "OUT", tmp_path / "out.json")
    return tmp_path


@pytest.fixture
def fast_forest(monkeypatch):
    real = S._gate6()
    monkeypatch.setattr(S, "_gate6", lambda: {**real, "n_estimators": 10})


@pytest.fixture
def rule_file(tmp_path):
    def make(**over):
        p = tmp_path / "rule.yaml"
        p.write_text(yaml.safe_dump(RULE | over), encoding="utf-8")
        return p
    return make


@pytest.fixture
def make_item(cfg, tmp_path):
    feats = features_for(cfg)

    def file(name, X):
        p = tmp_path / f"{name}.parquet"
        pd.DataFrame({"t_start": np.arange(len(X), dtype=float), **{c: X[:, k] for k, c in enumerate(feats)}}).to_parquet(p)
        return str(p), hashlib.sha256(p.read_bytes()).hexdigest()

    def make(sid, device, capture="cap/A", shift=0.0, seed=0, n_benign=N_BENIGN, n_attack=60, origin=40.0):
        rng = np.random.default_rng(seed)
        b, bs = file(sid + "_b", _ar(rng, n_benign, len(feats), 0.3))
        a, as_ = file(sid + "_a", _ar(rng, n_attack, len(feats), 0.3) + shift)
        return {"stream_id": sid, "capture_id": capture, "device_id": device, "benign_path": b, "benign_sha256": bs,
                "attack_path": a, "attack_sha256": as_, "origin_t": origin}
    return make


def _units_of(X):
    """Window numbers back from one-window units of a stream whose value is its own window number."""
    return np.rint(np.expm1(X[:, 0])).astype(int)


def test_cuts_are_disjoint_far_paired_and_before_the_reserve():
    rule = FULL | {"unit_windows": 1}
    stream = np.arange(N_REAL, dtype=float)[:, None]
    attack = -np.ones((2530, 1))
    used = []
    for j in range(19):
        X, y = S.split(stream, attack, rule, j)
        b, a = _units_of(X[y == 0]), _units_of(X[y == 1])
        assert b[0] == j * 1991 and a[0] == (j + 19) * 1991 and len(b) == len(a) == 1990   # segment j against segment j + 19
        assert np.array_equal(b, np.arange(b[0], b[0] + 1990)) and np.array_equal(a, np.arange(a[0], a[0] + 1990))
        used += [*b, *a]
    assert len(set(used)) == len(used) and max(used) < N_REAL - 3600
    X, y = S.split(stream, stream[:2530], rule)                                           # the real split
    assert np.array_equal(_units_of(X[y == 0]), np.arange(N_REAL - 1991, N_REAL - 1))    # the final window is left out
    assert np.array_equal(_units_of(X[y == 1]), np.arange(1990))
    X, y = S.split(stream, attack[:495], FULL, 0)
    assert (y == 0).sum() == 199 and (y == 1).sum() == 49                                 # the placebo takes the real unit count


def test_group_test_known_answers():
    q = [0.5] * 19
    r = S.group_test(0.7, q, 0.05)
    assert r["p"] == 0.05 and r["reject"] and r["excess"] == pytest.approx(0.2)
    r = S.group_test(0.7, q[:-1] + [0.7], 0.05)
    assert r["p"] == 0.10 and not r["reject"]


def test_shift_power_known_answers():
    assert S.shift_power([0.6] * 19, 0.1) == 1.0
    assert S.shift_power([0.5] * 18 + [1.0], 0.1) == pytest.approx(1 / 19)
    assert S.shift_power([0.95] * 19, 0.1) == 0.0                                          # AUC cannot exceed 1


@pytest.mark.parametrize("reject,rf_reject,power,status", [
    (True, False, 0.0, "not_at_chance"), (True, True, 1.0, "not_at_chance"), (False, False, 0.8, "at_chance"),
    (False, False, 0.79, "not_assessable"), (False, True, 1.0, "not_assessable")])
def test_decide(reject, rf_reject, power, status):
    assert S.decide(reject, rf_reject, power, {"min_power": 0.8}) == status


@pytest.mark.parametrize("clf", ["lr", "rf"])
def test_auc_known_answers(clf):
    forest = {**S._gate6(), "n_estimators": 10}
    y = np.r_[np.zeros(60, int), np.ones(60, int)]
    X = _ar(np.random.default_rng(0), 120, 3, 0.0)
    X[60:] += 4.0
    assert S.split_auc(X, y, clf, forest) > 0.95
    assert S.split_auc(np.ones((120, 3)), y, clf, forest) == 0.5


def test_folds_are_contiguous_and_purged(monkeypatch):
    seen = []

    class Rec:
        def fit(self, X, y):
            seen.append({"tr": X[:, 0].astype(int)})
            return self

        def decision_function(self, X):
            seen[-1]["te"] = X[:, 0].astype(int)
            return np.zeros(len(X))

    monkeypatch.setattr(S, "make_pipeline", lambda *a: Rec())
    X = _ar(np.random.default_rng(0), 100, 3, 0.9)
    X[:, 0] = np.arange(100)                                                               # column 0 carries the unit number
    y = np.r_[np.zeros(50, int), np.ones(50, int)]
    gap = S._gap(X, y)
    assert gap > 0
    S.oos_scores(X, y)
    assert len(seen) == S.FOLDS
    for f, r in enumerate(seen):
        for lo in (0, 50):
            te = r["te"][(r["te"] >= lo) & (r["te"] < lo + 50)]
            assert np.array_equal(te, np.arange(lo + 10 * f, lo + 10 * f + 10))            # one run per class, going forward in time
        assert np.abs(r["tr"][:, None] - r["te"][None, :]).min() > gap                     # no training unit within gap of a test unit
    assert sorted(np.concatenate([r["te"] for r in seen])) == list(range(100))


def test_unused_values_change_nothing(cfg):
    """At or after the delay origin, the seam window, and every benign window that no side uses."""
    feats = ["a", "b"]
    rng = np.random.default_rng(0)
    seg, n_att = 41, 27                                                                    # 13 units of 2 windows
    benign = pd.DataFrame(rng.random((N_BENIGN + 50, 2)), columns=feats)
    attack = pd.DataFrame(rng.random((60, 2)), columns=feats).assign(t_start=np.arange(60.0))

    def splits(b, a):
        B, A = S.rows(b, feats), S.rows(a, feats, n_att)
        return [S.split(B, A, RULE, j)[0] for j in (None, *range(19))]

    before = splits(benign, attack)
    used = np.zeros(len(benign), bool)
    used[len(benign) - 41:len(benign) - 1] = True                                          # real benign side
    for j in range(19):
        used[j * seg:j * seg + 40] = True
        used[(j + 19) * seg:(j + 19) * seg + 26] = True                                    # 13 units on the attack side
    b2, a2 = benign.copy(), attack.copy()
    assert not used[len(benign) - 1] and not used[seg - 1] and not used[38 * seg:len(benign) - 41].any()
    b2.loc[~used, feats] = 1e9
    a2.loc[a2["t_start"] >= n_att, feats] = np.nan
    for x, z in zip(before, splits(b2, a2)):
        assert np.array_equal(x, z)


def test_non_finite_feature_raises():
    df = pd.DataFrame({"a": [1.0, np.inf], "t_start": [0.0, 1.0]})
    with pytest.raises(ValueError, match="non-finite"):
        S.rows(df, ["a"])
    with pytest.raises(ValueError, match="non-finite"):
        S.rows(df, ["a"], 2.0)


def test_layout_that_does_not_fit_raises():
    X, a = np.zeros((N_REAL, 1)), np.zeros((100, 1))
    S.split(X[:38 * 1991 + 3600], a, FULL, 18)
    with pytest.raises(ValueError, match="do not fit"):
        S.split(X[:38 * 1991 + 3599], a, FULL, 0)
    with pytest.raises(ValueError, match="do not fit"):
        S.split(X, a, FULL | {"n_placebos": 20}, 0)
    with pytest.raises(ValueError, match="fewer than"):
        S.split(X[:1990], a, FULL)


def _load(cfg, tmp_path, rule):
    p = tmp_path / "r.yaml"
    p.write_text(yaml.safe_dump(rule), encoding="utf-8")
    return S.load_rule(p, cfg)


@pytest.mark.parametrize("key", S.RULE_KEYS)
def test_null_or_missing_rule_key_raises(cfg, tmp_path, key):
    for rule in (FULL | {key: None}, {k: v for k, v in FULL.items() if k != key}):
        with pytest.raises(ValueError, match=key):
            _load(cfg, tmp_path, rule)


@pytest.mark.parametrize("over,match", [
    ({"test": "label_rotation"}, "far_placebo"), ({"n_placebos": 18}, "n_placebos"), ({"n_placebos": 19.0}, "n_placebos"),
    ({"unit_windows": 0}, "unit_windows"), ({"side_windows": 1995}, "multiple"), ({"min_units": 4}, "min_units"),
    ({"reserved_windows": 1990}, "reserved_windows"), ({"groups": {}}, "groups"), ({"groups": {"cap/A": "d0"}}, "groups"),
    ({"groups": {"cap/A": ["d0", "d0"]}}, "groups"), ({"groups": {"c a": ["d0"]}}, "groups")])
def test_invalid_rule_raises(cfg, tmp_path, over, match):
    with pytest.raises(ValueError, match=match):
        _load(cfg, tmp_path, FULL | over)


def test_rule_carries_the_protocol_values(cfg, tmp_path):
    r = _load(cfg, tmp_path, FULL)
    assert (r["alpha"], r["effect"], r["min_power"]) == (0.05, 0.1, 0.8)


def _check_module():
    p = Path(__file__).resolve().parents[1] / "checks" / "test_splice_chance.py"
    spec = importlib.util.spec_from_file_location("splice_check", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_run_known_answer_and_jobs_1_and_4_byte_identical(cfg, paths, rule_file, make_item, fast_forest, monkeypatch):
    inputs = [make_item("a0", "d0", shift=4.0, seed=0), make_item("a1", "d1", shift=4.0, seed=1),
              make_item("x9", "d9", capture="cap/B", seed=2, origin=7.0)]
    blobs = []
    for jobs in (1, 4):
        monkeypatch.setattr(S, "RAW", paths / f"raw{jobs}")
        S.run(cfg, rule_file(), inputs, jobs=jobs, tags={"t": 1})
        blobs.append(S.OUT.read_bytes())
    assert blobs[0] == blobs[1]
    art = json.loads(blobs[0])
    g = art["groups"]["cap/A"]
    assert g["T"] > 0.95 and g["p"] == 0.05 and g["status"] == "not_at_chance" and len(g["placebos"]) == 19
    assert g["rf"]["p"] == 0.05 and [s["stream_id"] for s in g["streams"]] == ["a0", "a1"]
    assert art["not_assessable"] == [{"stream_id": "x9", "capture_id": "cap/B", "device_id": "d9", "n_units": 3}]
    _check_module().check(art)


def test_run_raises(cfg, paths, rule_file, make_item):
    a0 = make_item("a0", "d0")
    for other, match in ((make_item("a1", "d1", origin=8.0), "fewer than min_units"),
                         (make_item("a2", "d1", n_benign=N_BENIGN + 1), "differ in length"),
                         (make_item("a3", "d7"), "exactly one stream")):
        with pytest.raises(ValueError, match=match):
            S.run(cfg, rule_file(), [a0, other], jobs=1, tags={"t": 1})


@pytest.mark.parametrize("key", ["benign_sha256", "attack_sha256"])
def test_sha_mismatch_raises(cfg, paths, rule_file, make_item, key):
    with pytest.raises(ValueError, match="SHA-256"):
        S.run(cfg, rule_file(), [make_item("a0", "d0") | {key: "0" * 64}], jobs=1, tags={"t": 1})


@pytest.mark.parametrize("sid", ["", "a b", "a/b", "..\\x", "a:b", "é", "a\n", "s;x"])
def test_bad_stream_id_raises(cfg, paths, rule_file, make_item, sid):
    with pytest.raises(ValueError, match="stream_id"):
        S.run(cfg, rule_file(), [make_item("a0", "d0") | {"stream_id": sid}], jobs=1, tags={"t": 1})


def test_duplicate_stream_id_ignoring_case_raises(cfg, paths, rule_file, make_item):
    a = make_item("abc", "d0")
    with pytest.raises(ValueError, match="unique"):
        S.run(cfg, rule_file(), [a, a | {"stream_id": "ABC"}], jobs=1, tags={"t": 1})


@pytest.mark.parametrize("key", ["benign_path", "attack_path"])
@pytest.mark.parametrize("path", ["http://x/y.parquet", "file:///c/y.parquet", "\\\\server\\share\\y.parquet",
                                  "//server/share/y.parquet", "no_such_file.parquet", "."])
def test_non_local_or_missing_path_raises(cfg, paths, rule_file, make_item, key, path):
    with pytest.raises(ValueError, match="path"):
        S.run(cfg, rule_file(), [make_item("a0", "d0") | {key: path}], jobs=1, tags={"t": 1})


def test_checkpoints_are_reused_only_on_matching_tags_and_a_clean_tree(cfg, paths, rule_file, make_item, fast_forest, monkeypatch):
    calls, status = [], {"v": ""}
    monkeypatch.setattr(S, "split_auc", lambda *a: calls.append(1) or 0.5)
    monkeypatch.setattr(S, "_git", lambda *a: status["v"] if a[0] == "status" else "abc123")
    inputs = [make_item("a0", "d0"), make_item("a1", "d1")]
    every = 20 * 2 * 2                                                                     # splits x classifiers x streams

    def run(**kw):
        calls.clear()
        out = S.run(cfg, rule_file(), inputs, jobs=1, **kw)
        return len(calls), out["tags"]

    n, tags = run()
    assert n == every and tags["git_sha"] == "abc123" and tags["gate6_sha256"] == S.P.sha256(S.GATE6)
    assert {"sklearn", "numpy", "input_set_sha256", "rule_sha256", "protocol_sha256"} <= set(tags)
    assert run()[0] == 0                                                                   # clean tree, same tags
    assert run(force=True)[0] == every
    assert run(tags={"v": 2})[0] == every
    inputs[0] = make_item("a0", "d0", seed=5)                                              # changed input bytes
    n, tags2 = run()
    assert n == every and tags2["input_set_sha256"] != tags["input_set_sha256"]
    status["v"] = " M src/iomt/x.py"
    run()
    n, tags3 = run()
    assert tags3["git_sha"] is None and n == every                                         # dirty: never reused
    assert not list(paths.rglob("*.tmp"))


def test_threads_are_limited_in_the_parent(cfg, paths, rule_file, make_item, monkeypatch):
    for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
        monkeypatch.setenv(v, "8")
    monkeypatch.setattr(S, "split_auc", lambda *a: 0.5)
    S.run(cfg, rule_file(), [make_item("a0", "d0"), make_item("a1", "d1")], jobs=1, tags={"t": 1})
    assert [os.environ[v] for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")] == ["1", "1", "1"]


def test_inputs_from_index(tmp_path):
    cols = "stream_id,kind,device_id,capture_id,file,sha256,delay_origin_t\n"
    (tmp_path / "i.csv").write_text(cols + "benign__d__attacks~train~Benign_train__s0,benign,d,attacks/train/Benign_train,b.parquet,bb,\n"
                                    "benign__d__other__s0,benign,d,other,o.parquet,oo,\n"
                                    "attack__x,attack,d,attacks/train/X,a.parquet,aa,499.0\n", encoding="utf-8")
    (item,) = S.inputs_from_index(tmp_path, tmp_path / "i.csv")
    assert item == {"stream_id": "attack__x", "capture_id": "attacks/train/X", "device_id": "d",
                    "benign_path": str(tmp_path / "b.parquet"), "benign_sha256": "bb",
                    "attack_path": str(tmp_path / "a.parquet"), "attack_sha256": "aa", "origin_t": 499.0}


def test_slow_drift_makes_adjacent_placebo_halves_too_easy():
    """Why the placebo halves are far apart. Under slow drift two neighbouring stretches look alike and two distant ones do not.
    A real splice joins distant times, so adjacent placebos set the bar too low and healthy data is rejected."""
    rule = FULL | {"unit_windows": 1, "side_windows": 199, "reserved_windows": 360}
    rng = np.random.default_rng(0)
    n = 38 * 200 + 360
    x = np.sqrt(0.5) * _ar(rng, n, 10, 0.98) + np.sqrt(0.5) * _ar(rng, n, 10, 0.3)
    far = [S.split_auc(*S.split(x, x[:199], rule, j)) for j in range(19)]
    # adjacent: segment 2j against segment 2j + 1, through the real split of the stream cut just after segment 2j
    near = [S.split_auc(*S.split(x[:2 * j * 200 + 200], x[(2 * j + 1) * 200:(2 * j + 1) * 200 + 199], rule)) for j in range(19)]
    assert np.mean(far) - np.mean(near) > 0.03
