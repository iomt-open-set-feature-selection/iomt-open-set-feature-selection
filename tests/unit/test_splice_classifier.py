"""audit/splice_classifier (M9): cuts, p, power, status, AUC, input safety, checkpoints. Synthetic data only.

run() tests use a 10-tree forest and short sides; the cut tests use the real window counts."""
import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import yaml
from scipy.signal import lfilter
from sklearn.linear_model import LogisticRegression

from iomt.audit import splice_classifier as S
from iomt.contracts import features_for
from iomt.validity import run_length_k as K

FULL = {"test": "far_placebo_lr_one_sided", "groups": {"cap/A": ["d0", "d1"]}, "n_placebos": 19, "unit_windows": 10,
        "side_windows": 1990, "min_units": 10, "reserved_windows": 3600, "session_capture": "cap/S", "sessions": [1, 2]}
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
def signed(monkeypatch):
    """run() sees RULE as the approved rule at commit abc123; test_guard_* check signed_rule itself."""
    data = yaml.safe_dump(RULE).encode()
    monkeypatch.setattr(S, "signed_rule", lambda: (data, hashlib.sha256(data).hexdigest(), "abc123"))
    return data


@pytest.fixture
def make_item(cfg, tmp_path):
    feats = features_for(cfg)

    def file(name, X):
        p = tmp_path / f"{name}.parquet"
        pd.DataFrame({"t_start": np.arange(len(X), dtype=float), **{c: X[:, k] for k, c in enumerate(feats)}}).to_parquet(p)
        return str(p), hashlib.sha256(p.read_bytes()).hexdigest()

    def make(sid, device, capture="cap/A", shift=0.0, seed=0, n_benign=N_BENIGN, n_attack=60, origin=40.0, session_shift=0.0,
             n_session=50):
        rng = np.random.default_rng(seed)
        b, bs = file(sid + "_b", _ar(rng, n_benign, len(feats), 0.3))
        a, as_ = file(sid + "_a", _ar(rng, n_attack, len(feats), 0.3) + shift)
        sessions = {}
        for s in RULE["sessions"]:
            p, h = file(f"{sid}_s{s}", _ar(np.random.default_rng([seed, s]), n_session, len(feats), 0.3) + session_shift)
            sessions[s] = {"path": p, "sha256": h}
        return {"stream_id": sid, "capture_id": capture, "device_id": device, "benign_path": b, "benign_sha256": bs,
                "attack_path": a, "attack_sha256": as_, "origin_t": origin, "sessions": {"cap/S": sessions}}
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
    ({"groups": {"cap/A": ["d0", "d0"]}}, "groups"), ({"groups": {"c a": ["d0"]}}, "groups"),
    ({"sessions": []}, "sessions"), ({"sessions": 1}, "sessions"), ({"sessions": [1, 1]}, "sessions"),
    ({"sessions": [-1]}, "sessions"), ({"sessions": [1.0]}, "sessions"), ({"sessions": [True]}, "sessions"),
    ({"sessions": [[1]]}, "sessions"), ({"session_capture": ""}, "session_capture"), ({"session_capture": 3}, "session_capture"),
    ({"session_capture": "attacks/train/Benign_train"}, "session_capture")])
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


def test_run_known_answer_and_jobs_1_and_4_byte_identical(cfg, paths, signed, make_item, fast_forest, monkeypatch):
    inputs = [make_item("a0", "d0", shift=4.0, seed=0), make_item("a1", "d1", shift=4.0, seed=1),
              make_item("x9", "d9", capture="cap/B", seed=2, origin=7.0),
              make_item("y9", "d8", capture="cap/B", seed=3, origin=40.0)]
    blobs = []
    for jobs in (1, 4):
        monkeypatch.setattr(S, "RAW", paths / f"raw{jobs}")
        S.run(cfg, inputs, jobs=jobs)
        blobs.append(S.OUT.read_bytes())
    assert blobs[0] == blobs[1]
    art = json.loads(blobs[0])
    g = art["groups"]["cap/A"]
    assert g["T"] > 0.95 and g["p"] == 0.05 and g["status"] == "not_at_chance" and len(g["placebos"]) == 19
    assert g["rf"]["p"] == 0.05 and [s["stream_id"] for s in g["streams"]] == ["a0", "a1"]
    assert art["not_assessable"] == [
        {"stream_id": "x9", "capture_id": "cap/B", "device_id": "d9", "n_units": 3, "reason": "fewer than min units"},
        {"stream_id": "y9", "capture_id": "cap/B", "device_id": "d8", "n_units": 20, "reason": "capture not in a group"}]
    assert art["tags"]["git_sha"] == "abc123" and art["tags"]["rule_sha256"] == hashlib.sha256(signed).hexdigest()
    check = _check_module()
    check.check(art)
    (paths / "signed.yaml").write_bytes(signed)
    check.check_tags(art, paths / "signed.yaml")
    for bad, rule_file in (({**art, "tags": art["tags"] | {"git_sha": None}}, paths / "signed.yaml"),
                           ({**art, "tags": art["tags"] | {"rule_sha256": "0" * 64}}, paths / "signed.yaml"),
                           (art, paths / "no_rule.yaml")):
        with pytest.raises(AssertionError):
            check.check_tags(bad, rule_file)


def _script_fits(monkeypatch, value=lambda t, clf: 0.5):
    """Replace the fits (jobs=1): record the units of every split and return value(split, clf) for each stream. Split "0" is the
    real one, "1".."19" are placebos, "s1".. are sessions."""
    seen = {}

    def worker(a):
        path, tags, clf, forest, pairs = a
        t = Path(path).stem.split("_")[-2]
        seen[t, clf] = pairs
        return [value(t, clf)] * len(pairs)
    monkeypatch.setattr(S, "_worker", worker)
    return seen


@pytest.mark.parametrize("lr_rejects,rf_rejects,status", [(False, True, "not_assessable"), (True, False, "not_at_chance"),
                                                          (False, False, "at_chance")])
def test_lr_decides_and_power_comes_from_lr(cfg, paths, signed, make_item, monkeypatch, lr_rejects, rf_rejects, status):
    def value(t, clf):
        if t == "0":
            return 0.9 if {"lr": lr_rejects, "rf": rf_rejects}[clf] else 0.4
        return 0.8 if clf == "rf" and t == "1" else 0.5       # equal lr placebos: power 1; one high rf placebo: power 1/19
    _script_fits(monkeypatch, value)
    g = S.run(cfg, [make_item("a0", "d0"), make_item("a1", "d1")], jobs=1)["groups"]["cap/A"]
    assert (g["reject"], g["rf"]["reject"], g["power"], g["status"]) == (lr_rejects, rf_rejects, 1.0, status)


def test_run_raises(cfg, paths, signed, make_item):
    a0, a1 = make_item("a0", "d0"), make_item("a1", "d1")
    for inputs, match in (([a0, make_item("s1", "d1", origin=8.0)], "fewer than min_units"),
                          ([a0, make_item("s2", "d1", n_benign=N_BENIGN + 1)], "differ in length"),
                          ([a0, make_item("s3", "d7")], "exactly one stream"),
                          ([a0, a1, make_item("s4", "d7")], "not listed")):
        with pytest.raises(ValueError, match=match):
            S.run(cfg, inputs, jobs=1)


def test_sessions_use_the_real_benign_side_and_the_real_unit_count(cfg, paths, signed, make_item, monkeypatch):
    inputs = [make_item("a0", "d0"), make_item("a1", "d1", origin=25.0)]                   # 20 and 12 units of 2 windows
    seen = _script_fits(monkeypatch)
    S.run(cfg, inputs, jobs=1)
    for s in RULE["sessions"]:
        for i, (X, y), (X0, y0), n in zip(inputs, seen[f"s{s}", "lr"], seen["0", "lr"], (20, 12)):
            assert (y == 1).sum() == (y0 == 1).sum() == n
            assert np.array_equal(X[y == 0], X0[y0 == 0])
            F = pd.read_parquet(i["sessions"]["cap/S"][s]["path"])[features_for(cfg)].to_numpy()[:2 * n]      # the first windows
            assert X[y == 1] == pytest.approx((np.sign(F) * np.log1p(np.abs(F))).reshape(n, 2, -1).mean(axis=1))
    assert {clf for t, clf in seen if t.startswith("s")} == {"lr"}


def test_session_values_never_reach_the_verdict(cfg, paths, signed, make_item, monkeypatch):
    inputs = [make_item("a0", "d0"), make_item("a1", "d1")]
    for session_value, count in ((1.0, 2), (0.9, 2), (0.0, 0)):                            # above, tied with and below T = 0.9
        _script_fits(monkeypatch, lambda t, clf: session_value if t.startswith("s") else 0.9 if t == "0" else 0.5)
        g = S.run(cfg, inputs, jobs=1, force=True)["groups"]["cap/A"]
        assert (g["p"], g["power"], g["status"]) == (0.05, 1.0, "not_at_chance")
        assert g["n_sessions_at_or_above_T"] == count and [r["session"] for r in g["sessions"]] == [1, 2]
        assert g["sessions"][0]["aucs"] == {"a0": session_value, "a1": session_value}
    # a group that does not reject: here a session value that reached decide() would change at_chance
    for session_value, count in ((1.0, 2), (0.4, 2), (0.0, 0)):
        _script_fits(monkeypatch, lambda t, clf: session_value if t.startswith("s") else 0.4 if t == "0" else 0.5)
        g = S.run(cfg, inputs, jobs=1, force=True)["groups"]["cap/A"]
        assert (g["p"], g["power"], g["status"]) == (1.0, 1.0, "at_chance")
        assert g["n_sessions_at_or_above_T"] == count


def test_session_files_change_only_the_session_block(cfg, paths, signed, make_item, fast_forest):
    out = []
    for session_shift in (0.0, 4.0):
        inputs = [make_item("a0", "d0", session_shift=session_shift), make_item("a1", "d1", session_shift=session_shift),
                  make_item("x9", "d9", capture="cap/B", origin=7.0, session_shift=session_shift)]
        out.append(S.run(cfg, inputs, jobs=1))
    a, b = out
    block = ("sessions", "n_sessions_at_or_above_T")
    assert {k: v for k, v in a["groups"]["cap/A"].items() if k not in block} == \
           {k: v for k, v in b["groups"]["cap/A"].items() if k not in block}
    assert all(r["T"] > 0.95 for r in b["groups"]["cap/A"]["sessions"])
    assert a["groups"]["cap/A"]["sessions"] != b["groups"]["cap/A"]["sessions"]
    assert a["tags"]["input_set_sha256"] == b["tags"]["input_set_sha256"]
    assert a["tags"]["session_set_sha256"] != b["tags"]["session_set_sha256"]
    assert a["not_assessable"] == b["not_assessable"] and [r["stream_id"] for r in b["not_assessable"]] == ["x9"]
    check = _check_module()
    check.check(b)
    b["groups"]["cap/A"]["n_sessions_at_or_above_T"] += 1
    with pytest.raises(AssertionError):
        check.check(b)


def test_missing_or_short_session_raises(cfg, paths, signed, make_item):
    a0 = make_item("a0", "d0")
    gone = make_item("s1", "d1")
    del gone["sessions"]["cap/S"][2]
    none = {k: v for k, v in make_item("s2", "d1").items() if k != "sessions"}
    moved = make_item("s3", "d1")
    moved["sessions"]["cap/S"][1]["path"] = "no_such_file.parquet"
    for other, match in ((gone, "no file for session 2"), (none, "no file for session 1"), (moved, "path for session 1"),
                         (make_item("s4", "d1", n_session=39), "fewer than side_windows")):
        with pytest.raises(ValueError, match=match):
            S.run(cfg, [a0, other], jobs=1)
    assert not S.OUT.exists()


def test_edited_session_file_raises_on_its_hash(cfg, paths, signed, make_item):
    inputs = [make_item("a0", "d0"), make_item("a1", "d1")]
    f = Path(inputs[1]["sessions"]["cap/S"][2]["path"])
    f.write_bytes(f.read_bytes() + b"x")
    with pytest.raises(ValueError, match="SHA-256 of session 2"):
        S.run(cfg, inputs, jobs=1)


@pytest.mark.parametrize("key", ["benign_sha256", "attack_sha256"])
def test_sha_mismatch_raises(cfg, paths, signed, make_item, key):
    with pytest.raises(ValueError, match="SHA-256"):
        S.run(cfg, [make_item("a0", "d0") | {key: "0" * 64}], jobs=1)


@pytest.mark.parametrize("sid", ["", "a b", "a/b", "..\\x", "a:b", "é", "a\n", "s;x"])
def test_bad_stream_id_raises(cfg, paths, signed, make_item, sid):
    with pytest.raises(ValueError, match="stream_id"):
        S.run(cfg, [make_item("a0", "d0") | {"stream_id": sid}], jobs=1)


def test_duplicate_stream_id_ignoring_case_raises(cfg, paths, signed, make_item):
    a = make_item("abc", "d0")
    with pytest.raises(ValueError, match="unique"):
        S.run(cfg, [a, a | {"stream_id": "ABC"}], jobs=1)


@pytest.mark.parametrize("key", ["benign_path", "attack_path"])
@pytest.mark.parametrize("path", ["http://x/y.parquet", "file:///c/y.parquet", "\\\\server\\share\\y.parquet",
                                  "//server/share/y.parquet", "no_such_file.parquet", "."])
def test_non_local_or_missing_path_raises(cfg, paths, signed, make_item, key, path):
    with pytest.raises(ValueError, match="path"):
        S.run(cfg, [make_item("a0", "d0") | {key: path}], jobs=1)


def test_checkpoints_are_reused_only_on_matching_tags(cfg, paths, signed, make_item, monkeypatch):
    calls = []
    monkeypatch.setattr(S, "split_auc", lambda *a: calls.append(1) or 0.5)
    inputs = [make_item("a0", "d0"), make_item("a1", "d1")]
    every = (20 * 2 + 2) * 2                                                               # (splits x classifiers + sessions) x streams

    def run(**kw):
        calls.clear()
        out = S.run(cfg, inputs, jobs=1, **kw)
        return len(calls), out["tags"]

    n, tags = run()
    assert n == every and tags["git_sha"] == "abc123" and tags["gate6_sha256"] == S.P.sha256(S.GATE6)
    assert {"sklearn", "numpy", "input_set_sha256", "rule_sha256", "protocol_sha256"} <= set(tags)
    assert run()[0] == 0                                                                   # same tags
    assert run(force=True)[0] == every
    ck = sorted((paths / "raw").glob("*.json"))[:5]
    whole = json.loads(ck[0].read_text(encoding="utf-8"))
    for f, text in zip(ck, ['{"tags": ', "[]", json.dumps({"tags": whole["tags"]}), json.dumps(whole | {"aucs": [0.5]}),
                            json.dumps(whole | {"aucs": [None, 0.5]})]):
        f.write_text(text, encoding="utf-8")
    assert run()[0] == 5 * 2                                                               # corrupt: recomputed, no crash
    inputs[0] = make_item("a0", "d0", seed=5)                                              # changed input bytes
    n, tags2 = run()
    assert n == every and tags2["input_set_sha256"] != tags["input_set_sha256"]
    assert not list(paths.rglob("*.tmp"))


@pytest.mark.parametrize("key", ["stream_id", "capture_id", "device_id", "benign_sha256", "attack_sha256", "origin_t"])
def test_input_tag_covers(make_item, key):
    a = make_item("a0", "d0")
    assert S._input_set_sha([a]) != S._input_set_sha([a | {key: "other"}])


@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_group_test_refuses_non_finite_values(bad):
    for T, q in ((bad, [0.5] * 19), (0.7, [0.5] * 18 + [bad])):
        with pytest.raises(ValueError, match="finite"):
            S.group_test(T, q, 0.05)


def test_unit_is_the_mean_of_the_logs_not_the_log_of_the_mean():
    rule = FULL | {"side_windows": 10}
    benign, attack = np.zeros((30, 1)), np.zeros((10, 1))
    benign[22] = attack[3] = 1000.0                                                        # a burst in one window of ten
    X, y = S.split(benign, attack, rule)
    assert y.tolist() == [0, 1] and X[:, 0] == pytest.approx([np.log1p(1000) / 10] * 2)    # 0.69; log of the mean is 4.62


def test_lr_is_standardised_balanced_and_c_0_1():
    """oos_scores against the same folds written out, on unscaled and unbalanced data."""
    rng = np.random.default_rng(0)
    y = np.r_[np.zeros(60, int), np.ones(20, int)]
    X = _ar(rng, 80, 3, 0.0) * [1.0, 30.0, 0.05] + [5.0, -40.0, 0.2]
    X[60:, 0] += 1.0
    folds = [np.concatenate(p) for p in zip(np.array_split(np.arange(60), 5), np.array_split(np.arange(60, 80), 5))]
    want = np.empty(80)
    for te in folds:
        tr = np.setdiff1d(np.arange(80), te)
        Z = (X - X[tr].mean(axis=0)) / X[tr].std(axis=0)
        m = LogisticRegression(C=0.1, class_weight="balanced", max_iter=500).fit(Z[tr], y[tr])
        want[te] = m.decision_function(Z[te])
    assert S.oos_scores(X, y, gap=0) == pytest.approx(want, abs=1e-6)


def test_threads_are_limited_in_the_parent(cfg, paths, signed, make_item, monkeypatch):
    for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
        monkeypatch.setenv(v, "8")
    monkeypatch.setattr(S, "split_auc", lambda *a: 0.5)
    S.run(cfg, [make_item("a0", "d0"), make_item("a1", "d1")], jobs=1)
    assert [os.environ[v] for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")] == ["1", "1", "1"]


def test_inputs_from_index(tmp_path):
    cols = "stream_id,kind,device_id,capture_id,file,sha256,delay_origin_t\n"
    (tmp_path / "i.csv").write_text(cols + "benign__d__attacks~train~Benign_train__s0,benign,d,attacks/train/Benign_train,b.parquet,bb,\n"
                                    "benign__d__other__s0,benign,d,other,o.parquet,oo,\n"
                                    "benign__d__profiling~Active~Active__s3,benign,d,profiling/Active/Active,s.parquet,ss,\n"
                                    "attack__x,attack,d,attacks/train/X,a.parquet,aa,499.0\n", encoding="utf-8")
    (item,) = S.inputs_from_index(tmp_path, tmp_path / "i.csv")
    assert item == {"stream_id": "attack__x", "capture_id": "attacks/train/X", "device_id": "d",
                    "benign_path": str(tmp_path / "b.parquet"), "benign_sha256": "bb",
                    "attack_path": str(tmp_path / "a.parquet"), "attack_sha256": "aa", "origin_t": 499.0,
                    "sessions": {c: {n: {"path": str(tmp_path / f), "sha256": h}} for c, n, f, h in
                                 (("attacks/train/Benign_train", 0, "b.parquet", "bb"), ("other", 0, "o.parquet", "oo"),
                                  ("profiling/Active/Active", 3, "s.parquet", "ss"))}}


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


# --- the signing guard, on a real throwaway repository ------------------------------------------

def _g(root, *a):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false", *a],
                   cwd=root, check=True, capture_output=True, env=K._git_env())


RULE_BYTES = yaml.safe_dump(RULE).encode()
RULE_SHA = hashlib.sha256(RULE_BYTES).hexdigest()


def _row(change=f"A10 splice rule, {RULE_SHA}", why="x", who="A, B"):
    return f"| 2026-12-27 | 3 | {change} | {why} | {who} | none |"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A clean repository with the rule committed and approved. write(path, bytes) and commit() change it."""
    root = tmp_path / "repo"
    for d in ("src", "protocol", "results/handoff"):
        (root / d).mkdir(parents=True)
        (root / d / "f.txt").write_bytes(b"x\n")

    class Repo:
        path = root

        def write(self, name, data):
            (root / name).write_bytes(data)

        def log(self, *rows):
            self.write(S.LOG_PATH, ("\n".join(["| Date | Version | Change | Why | Approved by | Invalidates |",
                                              "|---|---|---|---|---|---|", *rows]) + "\n").encode())

        def commit(self):
            _g(root, "add", "-A")
            _g(root, "commit", "-q", "--no-verify", "--allow-empty", "-m", "c")

    r = Repo()
    r.write(S.RULE_PATH, RULE_BYTES)
    r.log(_row())
    _g(root, "init", "-q")
    r.commit()
    monkeypatch.setattr(K, "REPO_ROOT", root)                                              # where _git and _head run
    return r


def test_guard_accepts_the_approved_rule(repo):
    data, sha, rev = S.signed_rule()
    assert data == RULE_BYTES and sha == RULE_SHA and len(rev) == 40
    repo.log(_row(who="A, B (B: 27 Dec)"))
    repo.commit()
    assert S.signed_rule()[1] == RULE_SHA


@pytest.mark.parametrize("folder", ["src", "protocol", "results/handoff"])
@pytest.mark.parametrize("name", ["f.txt", "new.txt"])
def test_guard_refuses_a_dirty_tree(repo, folder, name):
    repo.write(f"{folder}/{name}", b"changed\n")
    with pytest.raises(SystemExit, match="uncommitted"):
        S.signed_rule()


def test_guard_refuses_a_hidden_edit(repo):
    _g(repo.path, "update-index", "--assume-unchanged", "src/f.txt")
    repo.write("src/f.txt", b"changed\n")
    with pytest.raises(SystemExit, match="assume-unchanged"):
        S.signed_rule()


def test_guard_refuses_an_absent_or_uncommitted_rule(repo):
    (repo.path / S.RULE_PATH).unlink()
    repo.commit()
    with pytest.raises(SystemExit, match="missing"):
        S.signed_rule()
    repo.write(S.RULE_PATH, RULE_BYTES)                                                    # there, but not committed
    with pytest.raises(SystemExit, match="uncommitted"):
        S.signed_rule()


def test_guard_refuses_a_missing_folder(repo):
    (repo.path / "results/handoff/f.txt").unlink()
    repo.commit()
    with pytest.raises(SystemExit, match="does not exist"):
        S.signed_rule()


@pytest.mark.parametrize("rows,match", [
    ((), "exactly one"), ((_row(), _row()), "exactly one"), ((_row(change="A10 splice rule, " + "0" * 64),), "exactly one"),
    ((_row(change="A10 splice rule,", why=RULE_SHA),), "exactly one"), ((_row(why="x | y"),), "exactly one"),
    ((_row(change=f"A11, ramps; B has not agreed splice rule {RULE_SHA}"),), "exactly one"),
    ((_row(change=f"A10 splice rule, {RULE_SHA} replaces {'0' * 64}"),), "exactly one"),
    ((_row(who="A"),), "not approved"), ((_row(who="A (29 Nov); B pending"),), "not approved"),
    ((_row(who="A, B (B: Pending)"),), "not approved"), ((_row(who="A, B (A: 27 Dec)"),), "not approved")])
def test_guard_refuses_an_unapproved_rule(repo, rows, match):
    repo.log(*rows)
    repo.commit()
    with pytest.raises(SystemExit, match=match):
        S.signed_rule()


def test_refused_run_writes_nothing(cfg, paths, repo, make_item):
    repo.write("src/new.py", b"")
    with pytest.raises(SystemExit):
        S.run(cfg, [make_item("a0", "d0"), make_item("a1", "d1")], jobs=1)
    assert not S.OUT.exists() and not S.RAW.exists()
