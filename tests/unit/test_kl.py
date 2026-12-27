"""RQ2 KL prediction (A12) on made-up data only. The right answers are known before the code runs."""
import hashlib

import numpy as np
import pandas as pd
import pytest

from iomt.info import predict
from iomt.info.kl import Device, cell, inflation, kl_left_out, kl_s, kl_score

NAMES = ["Number", "IAT", "Rate", "Telnet"]     # Rate copies Number, Telnet is always 0 in normal traffic


def traffic(rng, n, shift=(0, 0), telnet=0):
    """Normal data has mean 0 and SD 1 after the transform; shift is in SDs."""
    z = rng.normal(size=(n, 2)) + shift
    x = np.sign(z) * np.expm1(np.abs(z))
    return np.column_stack([x, x[:, 0], np.full(n, telnet)])


@pytest.fixture(scope="module")
def world():
    rng = np.random.default_rng(0)
    return rng, Device(traffic(rng, 50_000), NAMES), traffic(rng, 50_000, (2, 1), telnet=1)


@pytest.mark.parametrize("subset, want", [(["Number"], 2), (["IAT"], .5), (["Number", "IAT"], 2.5),
                                          (["Number", "IAT", "Rate"], 2.5), (NAMES, 2.5), (["Telnet"], 0)])
def test_kl_s(world, subset, want):
    assert kl_s(world[1], world[2], subset) == pytest.approx(want, abs=.06)


def test_noise_is_removed(world):
    rng, dev, _ = world
    assert np.mean([kl_s(dev, traffic(rng, 10, (2, 1)), NAMES) for _ in range(2000)]) == pytest.approx(2.5, abs=.1)


def test_left_out_features(world):
    assert kl_left_out(world[1], world[2], NAMES) == pytest.approx(np.log(50_002))


def test_kl_score(world):
    _, dev, attack = world
    silent = attack.copy()
    silent[:, 3] = 0
    assert kl_score(dev, attack, NAMES, [0]) == kl_score(dev, silent, NAMES, [0]) > .1   # Telnet is not seen
    assert kl_score(dev, np.zeros((1000, 4)), NAMES, [0]) == 0                          # calmer than normal


def test_inflation_and_cell():
    assert (inflation(6, 4), inflation(6, 0)) == (1.5, np.inf) and np.isnan(inflation(0, 0))
    assert cell([2, 3, 20, 99], [50, 60, 70, 2]) == (3, 3)
    assert cell([2, 3, 20, 99], [50, 60, 70, 2], 1) == (11.5, 4)
    assert cell([2, np.inf, np.inf], [50, 60, 70]) == (np.inf, 3)


def test_from_files_to_prediction(world, tmp_path, monkeypatch):
    rng = world[0]
    monkeypatch.setattr(predict, "PROCESSED", tmp_path)
    rows = []

    def save(name, kind, family, x, t0, start, end):
        path = tmp_path / f"{name}.parquet"
        pd.DataFrame(x, columns=NAMES).assign(t_abs=t0 + np.arange(len(x))).to_parquet(path)
        rows.append({"kind": kind, "family": family, "device_id": "cam", "attack_id": name, "file": path.name,
                     "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "row_start": start, "row_end": end})

    late, early = traffic(rng, 20_000), traffic(rng, 20_000)
    save("late", "benign", "benign", np.vstack([late, np.full((50, 4), 1e6)]), 9e5, 0, 20_000)  # rows after row_end
    save("early", "benign", "benign", early, 0, 0, 20_000)
    before = traffic(rng, 30)
    for i in range(3):
        save(f"a{i}", "attack", "recon", np.vstack([before, traffic(rng, 5000, (2, 1), 1)]), 0, 30, 5030)
    save("other", "attack", "arp_spoofing", before, 0, 0, 30)
    devices, attacks = predict.load_data(pd.DataFrame(rows), NAMES)
    assert np.array_equal(devices["cam"].raw, np.vstack([early, late]))             # time order, only the named rows
    assert sorted(attacks) == ["a0", "a1", "a2"] and all(len(x) == 5000 for _, x in attacks.values())

    sets = {("none", 39): NAMES, ("one", 6): ["Number", "Rate"], ("two", 6): ["IAT"], ("two", 12): ["IAT"]}
    out = predict.prediction_table(predict.attack_table(devices, attacks, sets, [0])).set_index(["selector", "k"])
    assert out.predicted_kl_s.to_dict() == pytest.approx({("one", 6): 1.25, ("two", 12): 5, ("two", 6): 5}, rel=.05)
    assert (out.n_kl_s == 3).all() and (out.predicted_kl_score > 0).all()

    (tmp_path / "a0.parquet").write_bytes(b"changed")
    with pytest.raises(SystemExit, match="SHA-256"):
        predict.load_data(pd.DataFrame(rows), NAMES)


def test_refuses_a_draft(monkeypatch):
    monkeypatch.setattr(predict.K, "_git", lambda *a: "HEAD")
    monkeypatch.setattr(predict.K, "_head", lambda rev, path: b"# A12\nStatus: DRAFT for review. Not signed.\n")
    with pytest.raises(SystemExit, match="draft"):
        predict.guard()