"""The comparison of A12 section 7, on synthetic tables only."""
import hashlib

import numpy as np
import pandas as pd
import pytest
from scipy.stats import spearmanr

from iomt import protocol as P
from iomt.info import compare as C

SELECTORS = ["a", "b", "c", "d", "e"]
GRID = [(s, k) for s in SELECTORS for k in (30, 24, 18, 12, 9, 6)]
CHECKS = ["all_attacks", "with_left_out", "lambda_0.001", "lambda_0.1", "cut_25", "soft_25"]


@pytest.fixture
def tables():
    """The prediction follows the measured order for KL_S and the opposite order for KL_score."""
    rho = np.linspace(1, 4, 30)
    prediction = pd.DataFrame(GRID, columns=["selector", "k"]).assign(
        predicted_kl_s=rho ** 2, n_kl_s=27, predicted_kl_score=1 / rho, n_kl_score=26,
        predicted_kl_score_all_attacks=rho, **{f"predicted_kl_s_{c}": rho for c in CHECKS})
    primary = pd.DataFrame(GRID, columns=["selector", "k"]).assign(
        analysis="primary", detector="conformal_e", family="recon", ratio_median=rho, n=20)
    other = primary.assign(analysis="secondary", detector="cusum", ratio_median=99.0)
    rq1 = pd.concat([other, primary]).sample(frac=1, random_state=0)            # another row order
    return prediction, rq1


def test_spearman_agrees_with_scipy_and_handles_ties():
    rng = np.random.default_rng(1)
    x, y = rng.integers(0, 8, 30).astype(float), rng.normal(size=30)
    r, n = C.spearman(x, y)
    assert n == 30 and r == pytest.approx(spearmanr(x, y).statistic, abs=1e-12)
    assert C.spearman([0.1 + 0.2, 0.3, 1], [1, 2, 3])[0] == pytest.approx(np.sqrt(3) / 2)   # float noise is a tie


def test_spearman_infinite_missing_and_constant():
    inf, nan = np.inf, np.nan
    assert C.spearman([1, 2, inf], [1, 2, 3]) == (pytest.approx(1), 3)
    assert C.spearman([1, 2, inf, inf], [1, 2, 3, 4])[0] == pytest.approx(C.spearman([1, 2, 3, 3], [1, 2, 3, 4])[0])
    assert C.spearman([1, 2, 3, nan, 9], [3, 2, 1, 7, nan]) == (pytest.approx(-1), 3)
    r, n = C.spearman([1, 1, 1], [1, 2, 3])
    assert np.isnan(r) and n == 3
    assert C.spearman([nan], [1])[1] == 0


def test_compare(tables):
    cells, r = C.compare(*tables)
    assert list(zip(cells.selector, cells.k)) == GRID
    assert np.allclose(cells.measured_median, np.linspace(1, 4, 30))             # only the primary rows
    assert (cells.n_measured == 20).all() and (cells.n_kl_s == 27).all() and (cells.n_kl_score == 26).all()
    r = r.set_index(["first", "second"]).spearman
    assert r["predicted_kl_s", "measured_median"] == pytest.approx(1)
    assert r["predicted_kl_score", "measured_median"] == pytest.approx(-1)
    assert [a for a, b in r.index if b == "predicted_kl_s"] == [f"predicted_kl_s_{c}" for c in CHECKS]


def test_a_cell_without_pairs_is_left_out(tables):
    prediction, rq1 = tables
    gone = (rq1.analysis == "primary") & (rq1.selector == "a") & (rq1.k == 30)
    rq1.loc[gone, ["ratio_median", "n"]] = [np.nan, 0]
    cells, r = C.compare(prediction, rq1)
    assert len(cells) == 30 and list(r.n_cells) == [29, 29] + [30] * 6
    rq1.loc[gone, "n"] = 3
    with pytest.raises(ValueError, match="disagree"):
        C.compare(prediction, rq1)


def test_compare_stops_on_wrong_tables(tables):
    prediction, rq1 = tables
    with pytest.raises(ValueError, match="prediction: not one row"):
        C.compare(prediction.iloc[1:], rq1)
    with pytest.raises(ValueError, match="measured: not one row"):
        C.compare(prediction, pd.concat([rq1, rq1[rq1.analysis == "primary"].iloc[:1]]))
    with pytest.raises(ValueError, match="different cells"):
        C.compare(prediction.replace({"selector": {"a": "z"}}), rq1)
    with pytest.raises(ValueError, match="conformal_e"):
        C.compare(prediction, rq1.replace({"detector": {"conformal_e": "cusum"}}))


def test_main_to_the_end(tables, tmp_path, monkeypatch):
    """main() with the git helpers replaced: the tags, the fixed prediction and the single run."""
    files = {"kl_prediction.csv": tables[0].assign(protocol_sha256=P.sha256(), a12_sha256="A12"),
             "stats_rq1.csv": tables[1].assign(protocol_sha256=P.sha256(), plan_sha256="A9", a10_sha256="A10")}
    for name, t in files.items():
        t.to_csv(tmp_path / name, index=False, lineterminator="\n")
    signed = []
    monkeypatch.setattr(C, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(C, "A12", tmp_path / "a12.md")
    monkeypatch.setattr(C, "PREDICTION", tmp_path / "kl_prediction.csv")
    monkeypatch.setattr(C, "MEASURED", tmp_path / "stats_rq1.csv")
    monkeypatch.setattr(C, "OUT", {n: tmp_path / f"kl_{n}.csv" for n in C.OUT})
    monkeypatch.setattr(C.K, "_git", lambda *a: "abc")
    monkeypatch.setattr(C.K, "check_ready", lambda *a, **k: None)
    monkeypatch.setattr(C.K, "require_committed", lambda *a: None)
    monkeypatch.setattr(C.K, "plan_sha", lambda rev: "A9")
    monkeypatch.setattr(C.K, "require_signed", lambda rev: "A10")
    monkeypatch.setattr(C.K, "_signed_sha", lambda rev, text, name: signed.append(name) or name)
    monkeypatch.setattr(C.K, "_head", lambda rev, path: (tmp_path / path).read_bytes() if path.endswith(".csv") else b"")
    with pytest.raises(SystemExit, match="before the delays"):                  # another prediction than the fixed one
        C.main()
    sha = hashlib.sha256((tmp_path / "kl_prediction.csv").read_bytes()).hexdigest()
    monkeypatch.setattr(C, "PREDICTION_SHA", sha)
    monkeypatch.setattr(C.K, "plan_sha", lambda rev: "another plan")
    with pytest.raises(SystemExit, match="stats_rq1.csv: plan_sha256"):
        C.main()
    monkeypatch.setattr(C.K, "plan_sha", lambda rev: "A9")
    C.main()
    assert {"A12", "A12 comparison code"} <= set(signed)
    cells, r = (pd.read_csv(tmp_path / f"kl_{n}.csv") for n in ("comparison", "spearman"))
    assert len(cells) == 30 and len(r) == 8 and (r.git_sha == "abc").all()
    with pytest.raises(SystemExit, match="runs once"):
        C.main()


def test_the_committed_prediction_is_the_fixed_one():
    data = C.PREDICTION.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(data).hexdigest() == C.PREDICTION_SHA
