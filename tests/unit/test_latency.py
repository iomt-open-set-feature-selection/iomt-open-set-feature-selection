"""Latency timing and the Pareto front (no data needed, no test on absolute speed)."""
import subprocess
import types

import numpy as np
import pandas as pd
import pytest
from threadpoolctl import threadpool_info

import delay_world as W
from iomt import protocol as P
from iomt.detectors.conformal_e import ConformalE
from iomt.detectors.score import BenignScore
from iomt.experiments import latency
from iomt.paths import REPO_ROOT
from iomt.validity import run_length_k as K
from iomt.validity.run_length import split_blocks


def frame(*rows):
    return pd.DataFrame(rows, columns=latency.COLUMNS)


def test_pareto_drops_a_dominated_row():
    assert list(latency.pareto(frame((1, 1, 1), (2, 1, 1))).index) == [0]


def test_pareto_keeps_a_trade_off():
    assert list(latency.pareto(frame((1, 2, 1), (2, 1, 1))).index) == [0, 1]


def test_pareto_keeps_equal_rows():
    assert list(latency.pareto(frame((1, 1, 1), (1, 1, 1))).index) == [0, 1]


@pytest.mark.parametrize("i", range(len(latency.COLUMNS)))
def test_pareto_reads_every_column(i):
    better = [1, 1, 1]
    worse = [1, 1, 1]
    worse[i] = 2
    assert list(latency.pareto(frame(worse, better)).index) == [1]         # dominated through column i only
    other = [1, 1, 1]
    other[(i + 1) % 3] = 2
    assert list(latency.pareto(frame(worse, other)).index) == [0, 1]       # column i against the next: a trade-off


@pytest.mark.parametrize("column", latency.COLUMNS)
def test_pareto_refuses_nan(column):
    df = frame((1.0, 1.0, 1.0), (2.0, 2.0, 2.0))
    df.loc[1, column] = np.nan
    with pytest.raises(ValueError):
        latency.pareto(df)


def test_time_blocks_uses_k_features_and_one_thread(monkeypatch):
    calls = []
    real = BenignScore.block_scores

    def spy(self, X, block_windows):
        if len(X) == block_windows:  # the timed calls, not the reference fit
            calls.append((X.shape, self.clf.n_jobs, [p["num_threads"] for p in threadpool_info()]))
        return real(self, X, block_windows)

    monkeypatch.setattr(BenignScore, "block_scores", spy)
    outs = latency.time_blocks([7, 3], reps=3)
    assert [(o["k"], o["reps"]) for o in outs] == [(7, 3), (3, 3)]
    assert len(calls) == 2 * (latency.WARMUP + 3)
    assert sorted(shape for shape, _, _ in calls) == sorted([(10, 7), (10, 3)] * (latency.WARMUP + 3))
    for shape, n_jobs, threads in calls:
        assert n_jobs == 1
        assert threads and set(threads) == {1}
    for out in outs:
        for key in ("latency_ms", "q25_ms", "q75_ms"):
            assert np.isfinite(out[key]) and out[key] > 0
        assert out["q25_ms"] <= out["latency_ms"] <= out["q75_ms"]


def test_reference_bag_has_the_median_reference_size(monkeypatch, cfg):
    b, fractions = P.require(cfg, "validity.block_windows"), P.require(cfg, "validity.benign_split")
    idx = pd.read_csv(REPO_ROOT / "results" / "handoff" / "A10_benign_windows_index.csv")
    ref = [split_blocks(n, b, fractions)[1] for n in idx.usable_windows]         # [1] is the conformal reference part
    median = idx.assign(ref=[(s.stop - s.start) // b for s in ref]).groupby("device_id").ref.sum().median()
    assert median == 5749
    sizes, real = [], ConformalE.fit_reference
    monkeypatch.setattr(ConformalE, "fit_reference", lambda self, s: sizes.append(len(s)) or real(self, s))
    latency.time_blocks([3], reps=1)
    assert sizes == [median]


def test_fake_clock_times_score_and_detector_without_warm_up(monkeypatch, cfg):
    """The clock moves only in scoring, detector and data generation calls, so every reported time is known exactly."""
    ks, reps = [7, 3], 4
    now, seen = [0], {}
    monkeypatch.setattr(latency, "time", types.SimpleNamespace(perf_counter_ns=lambda: now[0]))
    monkeypatch.setattr(latency, "REF_BLOCKS", 100)
    score, prepare, alarms = BenignScore.block_scores, ConformalE.prepare, ConformalE.alarms

    def timed_score(self, X, block_windows):
        if len(X) == block_windows:
            k = X.shape[1]
            seen[k] = seen.get(k, 0) + 1
            n = seen[k] - 5                                                 # 5 warm-up rounds (<= 0), then 1 .. reps
            now[0] += 1_000_000_000 if n <= 0 else (100 * k + n) * 1_000_000   # ms: 100 k + n
        return score(self, X, block_windows)

    thresholds = []

    def timed(real, ms):
        def call(self, *a):
            now[0] += ms * 1_000_000
            if real is alarms:
                thresholds.append(a[1])
            return real(self, *a)
        return call

    class SlowData:
        """The generator of the synthetic blocks: making one must not be in the timed region."""
        def __init__(self, rng):
            self.rng = rng

        def lognormal(self, **kw):
            now[0] += 7_000_000_000
            return self.rng.lognormal(**kw)

        def __getattr__(self, name):
            return getattr(self.rng, name)

    default_rng = np.random.default_rng
    monkeypatch.setattr(np.random, "default_rng", lambda *a: SlowData(default_rng(*a)))

    monkeypatch.setattr(BenignScore, "block_scores", timed_score)
    monkeypatch.setattr(ConformalE, "prepare", timed(prepare, 20))
    monkeypatch.setattr(ConformalE, "alarms", timed(alarms, 3))
    for k, out in zip(ks, latency.time_blocks(ks, reps), strict=True):
        base = 100 * k + 23                                                 # scoring + prepare + alarms
        assert [out["q25_ms"], out["latency_ms"], out["q75_ms"]] == [base + 1.75, base + 2.5, base + 3.25]
    arl_blocks = P.require(cfg, "detectors.nominal_arl_windows") / P.require(cfg, "validity.block_windows")
    assert set(thresholds) == {arl_blocks} == {180}


def timed_calls(monkeypatch, ks, reps, seed):
    """The (k, block) of every timed call, in order, and the seeds the scores were built with."""
    calls, seeds, real = [], [], BenignScore.block_scores

    def spy(self, X, block_windows):
        if len(X) == block_windows:
            calls.append((X.shape[1], X.copy()))
            seeds.append(self.seed)
        return real(self, X, block_windows)

    with monkeypatch.context() as m:
        m.setattr(latency, "REF_BLOCKS", 100)
        m.setattr(BenignScore, "block_scores", spy)
        latency.time_blocks(ks, reps, seed)
    return [k for k, _ in calls], np.concatenate([x.ravel() for _, x in calls]), set(seeds)


def test_k_order_is_interleaved_random_and_set_by_the_seed(monkeypatch):
    ks, reps = [9, 6, 3], 4
    order, blocks, seeds = timed_calls(monkeypatch, ks, reps, 1)
    rounds = [tuple(order[i:i + 3]) for i in range(0, len(order), 3)]
    assert len(rounds) == latency.WARMUP + reps
    assert all(sorted(r) == sorted(ks) for r in rounds)                    # every k once per repetition
    assert len(set(rounds)) > 1                                            # and not in one fixed order
    again = timed_calls(monkeypatch, ks, reps, 1)
    assert again[0] == order and np.array_equal(again[1], blocks) and seeds == again[2] == {1}
    other = timed_calls(monkeypatch, ks, reps, 2)
    assert other[0] != order and not np.array_equal(other[1], blocks) and other[2] == {2}


def test_cli_writes_one_row_per_k(monkeypatch, tmp_path, cfg):
    monkeypatch.setattr(latency, "AGG", tmp_path)
    asked, checked = [], []
    monkeypatch.setattr(K, "check_ready", lambda rev: checked.append(rev))     # the tree of a test run can be dirty

    def fake(ks, reps, seed):
        asked.append((reps, seed))
        return [{"k": k, "latency_ms": 1.0} for k in ks]
    monkeypatch.setattr(latency, "time_blocks", fake)
    latency.main(["--reps", "3", "--seed", "7"])
    latency.main([])
    assert asked == [(3, 7), (200, 0)]
    df = pd.read_csv(tmp_path / "latency.csv")
    assert list(df.k) == cfg["selection"]["k_grid"]
    assert df.cpu.str.len().gt(0).all() and df.run_date.notna().all()
    # the tags that the deployment Pareto table checks
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=True)
    assert (df.git_sha == head.stdout.strip()).all() and checked == [head.stdout.strip()] * 2
    assert (df.protocol_sha256 == P.sha256()).all()


@pytest.mark.parametrize("path", ["src/new.py", "protocol/protocol.yaml"])
def test_cli_stops_before_the_timing_on_uncommitted_files(monkeypatch, tmp_path, path):
    def put(name, text):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)

    W.git(tmp_path, "init", "-q")
    W.git(tmp_path, "config", "core.autocrlf", "true")
    for name in ("src/a.py", "protocol/protocol.yaml", "results/rankings/a", "results/audit/a", "results/stage1/a"):
        put(name, "x\n")
    W.git(tmp_path, "add", "-A")
    W.git(tmp_path, "commit", "-q", "-m", "x")
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(K, "GATE5_COMMIT", W.git(tmp_path, "rev-parse", "HEAD"))
    put(path, "y\n")
    monkeypatch.setattr(latency, "AGG", tmp_path / "out")
    monkeypatch.setattr(latency, "time_blocks", lambda *a: pytest.fail("the timing started"))
    with pytest.raises(SystemExit, match="uncommitted or untracked"):
        latency.main([])
    assert not (tmp_path / "out").exists()
