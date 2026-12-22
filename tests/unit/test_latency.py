"""Latency timing and the Pareto front (no data needed, no test on absolute speed)."""
import numpy as np
import pandas as pd
import pytest
from threadpoolctl import threadpool_info

from iomt.detectors.score import BenignScore
from iomt.experiments import latency


def frame(*rows):
    return pd.DataFrame(rows, columns=latency.COLUMNS)


def test_pareto_drops_a_dominated_row():
    assert list(latency.pareto(frame((1, 1, 1), (2, 1, 1))).index) == [0]


def test_pareto_keeps_a_trade_off():
    assert list(latency.pareto(frame((1, 2, 1), (2, 1, 1))).index) == [0, 1]


def test_pareto_keeps_equal_rows():
    assert list(latency.pareto(frame((1, 1, 1), (1, 1, 1))).index) == [0, 1]


@pytest.mark.parametrize("column", latency.COLUMNS)
def test_pareto_refuses_nan(column):
    df = frame((1.0, 1.0, 1.0), (2.0, 2.0, 2.0))
    df.loc[1, column] = np.nan
    with pytest.raises(ValueError):
        latency.pareto(df)


def test_time_block_uses_k_features_and_one_thread(monkeypatch):
    calls = []
    real = BenignScore.block_scores

    def spy(self, X, block_windows):
        if len(X) == block_windows:  # the timed calls, not the reference fit
            calls.append((X.shape, self.clf.n_jobs, [p["num_threads"] for p in threadpool_info()]))
        return real(self, X, block_windows)

    monkeypatch.setattr(BenignScore, "block_scores", spy)
    out = latency.time_block(7, reps=3)
    assert len(calls) == latency.WARMUP + 3
    for shape, n_jobs, threads in calls:
        assert shape == (10, 7) and n_jobs == 1
        assert threads and set(threads) == {1}
    for key in ("latency_ms", "q25_ms", "q75_ms"):
        assert np.isfinite(out[key]) and out[key] > 0
    assert out["q25_ms"] <= out["latency_ms"] <= out["q75_ms"]


def test_cli_writes_one_row_per_k(monkeypatch, tmp_path, cfg):
    monkeypatch.setattr(latency, "AGG", tmp_path)
    monkeypatch.setattr(latency, "time_block", lambda k, reps, seed: {"k": k, "latency_ms": 1.0})
    latency.main([])
    df = pd.read_csv(tmp_path / "latency.csv")
    assert list(df.k) == cfg["selection"]["k_grid"]
    assert df.cpu.str.len().gt(0).all() and df.run_date.notna().all()
