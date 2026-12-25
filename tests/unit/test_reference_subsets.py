"""Reference subsets on synthetic data only. Real streams are blocked by the autouse fixture."""
import hashlib

import numpy as np
import pandas as pd
import pytest

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.experiments import reference_subsets as S
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

REV = "r" * 40
PLAN = "p" * 64
A10 = "s" * 64
PASSES_REV = "g" * 40                       # the commit of the run_length_k passes
RQ6_TABLE = f"a10_sha256,passes_git_sha\n{A10},{PASSES_REV}\n"
PAIRS_TABLE = f"a10_sha256,git_sha\n{A10},{PASSES_REV}\n"


@pytest.fixture(autouse=True)
def no_real_streams(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("a test touched real data")
    for mod, name in ((load, "benign_segments"), (load, "manifest"), (RL, "benign_segments"), (pd, "read_parquet")):
        monkeypatch.setattr(mod, name, boom)


@pytest.fixture
def cfg():
    return P.load()


def test_draws(cfg):
    feats = features_for(cfg)
    assert S.draw_ranking(cfg, 0) == K.random_ranking(cfg, "recon")          # why the draws start at 1
    for d in (1, 20):                                                        # the A10 recipe
        assert S.draw_ranking(cfg, d) == np.random.default_rng(np.random.SeedSequence([20260101, 2, d])).permutation(feats).tolist()
    rankings = [S.draw_ranking(cfg, d) for d in range(21)]
    assert len({tuple(r) for r in rankings}) == 21 and all(sorted(r) == sorted(feats) for r in rankings)
    stand_in = {**cfg, "attack_set": {**cfg["attack_set"], "non_flood": [{"id": "recon"}]}}
    assert S.draw_ranking(stand_in, 1) == rankings[1]                        # the key is fixed, not from cfg


def test_passes(cfg):
    feats, got = features_for(cfg), S.passes(cfg)
    assert len(got) == 121 and got[-1] == ("number_only", ["Number"])
    assert [n for n, _ in got[:-1]] == [f"draw_{d:02d}" for d in range(1, 21) for _ in range(6)]
    for d in range(1, 21):
        sets = [f for _, f in got[(d - 1) * 6:d * 6]]
        assert [len(f) for f in sets] == [30, 24, 18, 12, 9, 6]
        assert all(set(small) < set(big) for big, small in zip(sets, sets[1:]))       # nested over k
        for f in sets:
            assert set(f) == set(S.draw_ranking(cfg, d)[:len(f)]) and f == [x for x in feats if x in set(f)]


def test_own_folder():
    assert S.RAW == K.RESULTS / "raw" / "reference_subsets" and S.RAW != K.RAW


def test_rq6_path():
    assert S.RQ6 == "results/aggregated/rq6_self_audit.csv"


def fake_git(monkeypatch, root, committed):
    """K's git, for a tree at root whose commit REV holds the files in committed (path -> bytes)."""
    sha = lambda data: hashlib.sha1(data).hexdigest()

    def git(*a):
        if a == ("rev-parse", "HEAD"):
            return REV
        if a[0] == "hash-object":
            return sha((root / a[1]).read_bytes())
        if a[0] == "rev-parse":
            return sha(committed[a[1].removeprefix(REV + ":")])
        return ""                                                            # cat-file, status, ls-files: clean
    monkeypatch.setattr(K, "REPO_ROOT", root)
    monkeypatch.setattr(K, "_git", git)
    monkeypatch.setattr(K, "_head", lambda rev, path: committed.get(path))


@pytest.fixture
def ready(monkeypatch, tmp_path):
    """Every guard passes, with no rankings pin; outputs and the A9 folders are in tmp_path."""
    (tmp_path / "results" / "aggregated").mkdir(parents=True)
    (tmp_path / S.RQ6).write_bytes(RQ6_TABLE.encode())
    (tmp_path / S.PAIRS).write_bytes(PAIRS_TABLE.encode())
    committed = {S.RQ6: RQ6_TABLE.encode(), S.PAIRS: PAIRS_TABLE.encode()}
    fake_git(monkeypatch, tmp_path, committed)
    monkeypatch.setattr(K, "plan_sha", lambda rev: PLAN)
    monkeypatch.setattr(K, "require_signed", lambda rev: "s" * 64)
    monkeypatch.setattr(K, "RANKINGS_TREE", None)                            # these passes read no ranking file
    monkeypatch.setattr(S, "RAW", tmp_path / "reference_subsets")
    monkeypatch.setattr(K, "RAW", tmp_path / "run_length_k")
    monkeypatch.setattr(K, "RANKINGS", tmp_path / "rankings")
    monkeypatch.setattr(K, "load_rankings", lambda cfg: pytest.fail("read results/rankings"))
    return tmp_path, committed


@pytest.fixture
def synth(monkeypatch, cfg):
    """Fake block size, calibration and inventory, synthetic segments, and three of the 121 passes."""
    inv = {"hosts": [{"device_id": "a", "role": "device"}, {"device_id": "broker", "role": "broker"}]}
    monkeypatch.setattr(RL, "load_inventory", lambda: inv)
    monkeypatch.setattr(RL, "block_size", lambda: 10)
    monkeypatch.setattr(RL, "chosen_calibration", lambda c: {"method": "mbb", "mbb_len_blocks": 10})
    feats = features_for(cfg)
    rng = np.random.default_rng(123)
    mk = lambda n: pd.DataFrame(rng.lognormal(size=(n, len(feats))), columns=feats)
    segs = {"broker": [mk(2000)], "a": [mk(1500), mk(1000)], "a_short": [mk(15)]}
    monkeypatch.setattr(load, "benign_segments", lambda: segs)
    all_passes = S.passes(cfg)
    three = [all_passes[3], all_passes[11], all_passes[-1]]
    monkeypatch.setattr(S, "passes", lambda c: three)
    calls, real = [], K.audit_pass
    monkeypatch.setattr(K, "audit_pass", lambda *a, **kw: calls.append(len(a[2])) or real(*a, **kw))
    return calls, three


def test_run_saves_each_pass_and_resumes(ready, synth):
    calls, three = synth
    S.main(["run"])
    assert calls == [12, 6, 1]
    stems = ["draw_01__recon__k12__s0", "draw_02__recon__k6__s0", "number_only__recon__k1__s0"]
    assert sorted(f.name for f in S.RAW.iterdir()) == [f"{s}.{e}" for s in stems for e in ("csv", "npz")]
    assert not K.RAW.exists() and not K.RANKINGS.exists()
    for selector, features in three:
        got = K.read_pass(selector, "recon", len(features), 0, folder=S.RAW)
        assert got["features"] == features and list(got["devices"]) == ["a", "broker"]
        assert got["tags"] == {"protocol_sha256": P.sha256(), "plan_sha256": PLAN, "a10_sha256": A10, "git_sha": REV,
                               "selector": selector,
                               "held_out_family": "recon", "k": len(features), "seed": 0}
        assert got["devices"]["a"]["rng_state"] == np.random.default_rng(0).bit_generator.state
        rows = pd.read_csv(S.RAW / f"{selector}__recon__k{len(features)}__s0.csv")
        # the column order run_length_k writes: the audit rows' own columns, then these
        assert list(rows.columns[-5:]) == ["held_out_family", "protocol_sha256", "plan_sha256", "a10_sha256", "git_sha"]
        assert set(rows.a10_sha256) == {A10}
        assert set(rows.threshold_mode.dropna()) == {"calibrated"} and set(rows.status) >= {"ok", "too little benign data"}
        assert set(rows.detector.dropna()) == {"conformal_e", "cusum", "threshold"}

    calls.clear()
    S.run()
    assert calls == []                                                       # everything saved
    (S.RAW / f"{stems[1]}.npz").write_bytes(b"junk")
    S.run()
    assert calls == [6]


@pytest.mark.parametrize("fails,msg", [
    ("plan_sha", "refused"), ("check_ready", "refused"), ("require_signed", "refused"),
    *((f"rq6 {how}", "rq6_self_audit.* is not committed") for how in ("uncommitted", "changed", "absent"))])
def test_every_guard_refuses_before_data_is_read(ready, monkeypatch, fails, msg):
    root, committed = ready

    def refuse(*a, **kw):
        raise SystemExit("refused")
    if fails == "rq6 uncommitted":
        committed.clear()
    elif fails == "rq6 changed":
        (root / S.RQ6).write_text("edited", encoding="utf-8")
    elif fails == "rq6 absent":
        (root / S.RQ6).unlink()
    else:
        monkeypatch.setattr(K, fails, refuse)
    read = lambda *a, **kw: pytest.fail("data was read")
    for mod, name in ((load, "benign_segments"), (RL, "load_inventory"), (RL, "block_size"), (K, "resume_pass")):
        monkeypatch.setattr(mod, name, read)
    with pytest.raises(SystemExit, match=msg):
        S.run()
    assert not S.RAW.exists()


@pytest.mark.parametrize("path,content,msg", [
    (S.RQ6, RQ6_TABLE.replace(A10, "t" * 64), "rq6_self_audit.csv was not made under the signed A10"),
    (S.RQ6, f"passes_git_sha\n{PASSES_REV}\n", "rq6_self_audit.csv was not made under the signed A10"),
    (S.RQ6, "", "rq6_self_audit.csv was not made under the signed A10"),
    (S.PAIRS, PAIRS_TABLE.replace(A10, "t" * 64), "run_length_k_pairs.csv was not made under the signed A10"),
    (S.PAIRS, PAIRS_TABLE + f"{A10},{'h' * 40}\n", "run_length_k_pairs.csv mixes commits"),
    (S.RQ6, RQ6_TABLE.replace(PASSES_REV, "h" * 40), "passes_git_sha is not the git_sha of run_length_k_pairs.csv"),
    (S.RQ6, RQ6_TABLE + f"{A10},{'h' * 40}\n", "passes_git_sha is not the git_sha"),
    (S.RQ6, f"a10_sha256\n{A10}\n", "passes_git_sha is not the git_sha")])
def test_guard_refuses_a_stale_rq6_output_or_table(ready, monkeypatch, path, content, msg):
    root, committed = ready
    (root / path).write_bytes(content.encode())
    committed[path] = content.encode()
    monkeypatch.setattr(load, "benign_segments", lambda: pytest.fail("data was read"))
    with pytest.raises(SystemExit, match=msg):
        S.run()
    assert not S.RAW.exists()


def test_guard_needs_the_pairs_table_committed(ready):
    root, committed = ready
    del committed[S.PAIRS]
    with pytest.raises(SystemExit, match="run_length_k_pairs.csv is not committed"):
        S.run()
    assert not S.RAW.exists()
