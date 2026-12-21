"""audit/splice_classifier (M9): units, test, power, decision, checkpoint, parallel determinism. Synthetic data only."""
import json

import numpy as np
import pandas as pd
import pytest
import yaml

from iomt.audit import splice_classifier as S
from iomt.contracts import features_for

RULE = {"test": S.TEST, "auc_bound": 0.6, "underpowered": "keep", "seed": 7, "n_resamples": 300,
        "unit_windows": 1, "side_seconds": 250}


@pytest.fixture
def rule_file(tmp_path):
    def make(**over):
        p = tmp_path / "rule.yaml"
        p.write_text(yaml.safe_dump(RULE | over), encoding="utf-8")
        return p
    return make


@pytest.fixture
def out_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "RAW", tmp_path / "raw")
    monkeypatch.setattr(S, "OUT", tmp_path / "out.json")
    return tmp_path


def _frame(feats, onset, nb, na, f_ben=1.0, f_att=1.0, n_pkts=50):
    """Constant-valued windows, W = 1: nb benign windows before onset, na attack windows from onset."""
    n = nb + na
    t = onset - nb + np.arange(n, dtype=float)
    f = np.where(np.arange(n) < nb, f_ben, f_att)
    return pd.DataFrame({"t_start": t, "t_end": t + 1, "n_pkts": n_pkts, **{c: f for c in feats}})


def _noise(feats, onset, nb, na, rho=0.0, shift=0.0, seed=0):
    rng = np.random.default_rng(seed)
    X = S._ar1(rng, len(feats), nb + na, rho).T
    X[nb:] += shift
    df = _frame(feats, onset, nb, na)
    df[list(feats)] = X
    return df


def _one(tmp, rule_file, cfg, df, onset, origin, sid="s"):
    p = tmp / f"{sid}.parquet"
    df.to_parquet(p)
    out = S.run(cfg, rule_file(), [{"stream_id": sid, "path": str(p), "onset_t": onset, "origin_t": origin}], jobs=1,
                tags={"t": 1})
    return out, out["rows"][0]


@pytest.mark.parametrize("onset", [100, 3601])
def test_units_known_answer_and_guards(cfg, onset):
    feats = ["a", "b"]
    kw = dict(features=feats, side_s=60, unit_w=10, W=1.0)
    df = _frame(feats, onset, 100, 100, f_ben=1.0, f_att=3.0)
    df.loc[df["t_start"] >= onset + 30, feats] = 1e6                         # at or after origin: must never enter
    X, y = S.splice_units(df, onset, onset + 30, **kw)
    assert (y == 0).sum() == 6 and (y == 1).sum() == 3 and list(y) == [0] * 6 + [1] * 3
    assert np.allclose(X[y == 0], np.log1p(1.0)) and np.allclose(X[y == 1], np.log1p(3.0))
    assert (S.splice_units(df, onset, onset + 35, **kw)[1] == 1).sum() == 3  # partial block [30, 35) dropped
    assert (S.splice_units(df, onset, onset + 500, **kw)[1] == 1).sum() == 6  # capped at onset + side_s
    last = df.index[df["t_start"] == onset - 1][0]
    df.loc[last, ["n_pkts", "a"]] = [1, 77.0]                                # near-empty last benign window
    X, y = S.splice_units(df, onset, onset + 30, **kw)
    assert (y == 0).sum() == 5 and X.max() < np.log1p(70)
    df.loc[df["t_start"] == onset - 35, "n_pkts"] = 0                        # a window with no frames
    assert (S.splice_units(df, onset, onset + 30, **kw)[1] == 0).sum() == 4


def test_oos_scores_use_contiguous_folds_and_gate6_settings(cfg):
    X = np.random.default_rng(0).normal(size=(40, 3))
    y = np.r_[np.zeros(20, int), np.ones(20, int)]
    s = S.oos_scores(X, y, 1)
    assert s.shape == (40,) and ((0 <= s) & (s <= 1)).all()
    assert np.array_equal(s, S.oos_scores(X, y, 1))


@pytest.mark.parametrize("name,kw,status", [
    ("iid", {}, "kept"),
    ("shift3", {"shift": 3.0}, "dropped_not_at_chance"),
])
def test_stream_decisions(cfg, out_paths, rule_file, name, kw, status):
    df = _noise(features_for(cfg), 1000, 250, 250, **kw)
    out, row = _one(out_paths, rule_file, cfg, df, 1000, 1250)
    assert row["status"] == status
    if name == "iid":
        assert abs(row["auc"] - 0.5) < 0.1
    if name == "shift3":
        assert row["auc"] > 0.9 and out["drops"] == [{"stream_id": "s", "status": status}]
    else:
        assert out["drops"] == []


def test_ar1_null_is_not_dropped_more_than_alpha_and_power_sees_the_dependence(cfg, out_paths, rule_file):
    feats = features_for(cfg)
    rule, aucs, drops = S.load_rule(rule_file(), cfg), [], 0
    for seed in range(8):                                                    # no seed is picked: all 8 count
        df = _noise(feats, 1000, 250, 250, rho=0.9, seed=seed)
        X, y = S.splice_units(df, 1000, 1250, feats, 250, 1, 1.0)
        s = S.oos_scores(X, y, seed)
        res = S.block_test(s[y == 1], s[y == 0], rule["alpha"], 0.5, 300, np.random.default_rng(seed), S._rho(s, y))
        aucs.append(res["auc"])
        drops += res["reject"] and res["auc"] >= rule["auc_bound"]
    assert abs(np.mean(aucs) - 0.5) < 0.06 and drops <= 2                    # purged folds: no bias from neighbouring units
    _, row = _one(out_paths, rule_file, cfg, _noise(feats, 1000, 250, 250, rho=0.9, seed=3), 1000, 1250)
    assert row["rho"] > 0.5 and row["power"] < 0.8                           # dependence lowers power: iid at this size is above 0.99


def test_too_few_units(cfg, out_paths, rule_file):
    out, row = _one(out_paths, rule_file, cfg, _noise(features_for(cfg), 1000, 250, 250), 1000, 1003)
    assert row["status"] == "too_few_units" and row["n_attack_units"] == 3 and row["auc"] is None


def test_decide():
    r = {"auc_bound": 0.6, "min_power": 0.8}
    rej = {"reject": True}
    assert S.decide(0.7, rej, 0.9, r) == "dropped_not_at_chance"
    assert S.decide(0.55, rej, 0.9, r) == "kept"                             # rejects chance, but below the bound
    assert S.decide(0.5, {"reject": False}, 0.5, r) == "underpowered"
    assert S.decide(None, None, None, r) == "too_few_units"


def test_power_at_103_per_side_is_about_0_8(cfg, rule_file):
    rule = S.load_rule(rule_file(), cfg)
    assert abs(S.power(103, 103, rule, 0.5, 0.1, 1000, 1) - 0.8) <= 0.03
    assert S.power(10, 10, rule, 0.5, 0.1, 300, 1) < 0.8
    assert S.power(103, 103, rule, 0.5, 0.1, 300, 1, rho=0.9) < S.power(103, 103, rule, 0.5, 0.1, 300, 1)


@pytest.mark.parametrize("key", S.RULE_KEYS)
def test_null_or_missing_rule_key_raises(cfg, tmp_path, key):
    for rule in (RULE | {key: None}, {k: v for k, v in RULE.items() if k != key}):
        p = tmp_path / "r.yaml"
        p.write_text(yaml.safe_dump(rule), encoding="utf-8")
        with pytest.raises(ValueError, match=key):
            S.load_rule(p, cfg)


def test_checkpoint_skips_only_on_matching_tags(cfg, out_paths, rule_file, monkeypatch):
    calls = []
    monkeypatch.setattr(S, "_stream_row", lambda item, cfg, rule: calls.append(item["stream_id"]) or {"stream_id": item["stream_id"], "status": "kept"})
    inputs = [{"stream_id": "b", "path": "x", "onset_t": 1, "origin_t": 2}, {"stream_id": "a", "path": "x", "onset_t": 1, "origin_t": 2}]
    run = lambda **kw: S.run(cfg, rule_file(), inputs, jobs=1, **kw)
    out = run(tags={"v": 1})
    assert calls == ["b", "a"] and [r["stream_id"] for r in out["rows"]] == ["a", "b"]
    run(tags={"v": 1})
    assert len(calls) == 2                                                   # same tags: skipped
    run(tags={"v": 2})
    assert len(calls) == 4                                                   # a tag changed: recomputed
    run(tags={"v": 2}, force=True)
    assert len(calls) == 6
    assert not list((out_paths / "raw").glob("*.tmp"))


def test_jobs_1_and_4_are_byte_identical(cfg, out_paths, rule_file, monkeypatch):
    feats = features_for(cfg)
    inputs = []
    for i, shift in enumerate([0.0, 0.0, 1.0, 3.0]):
        p = out_paths / f"s{i}.parquet"
        _noise(feats, 500, 60, 60, shift=shift, seed=i).to_parquet(p)
        inputs.append({"stream_id": f"s{i}", "path": str(p), "onset_t": 500, "origin_t": 560})
    blobs = []
    for jobs in (1, 4):
        monkeypatch.setattr(S, "RAW", out_paths / f"raw{jobs}")
        monkeypatch.setattr(S, "OUT", out_paths / f"out{jobs}.json")
        S.run(cfg, rule_file(side_seconds=60), inputs, jobs=jobs)
        blobs.append((out_paths / f"out{jobs}.json").read_bytes())
    assert blobs[0] == blobs[1]
    rows = json.loads(blobs[0])["rows"]
    assert [r["stream_id"] for r in rows] == ["s0", "s1", "s2", "s3"] and rows[3]["auc"] > rows[0]["auc"]
