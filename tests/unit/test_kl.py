"""RQ2 KL prediction (A12) on made-up data only. The right answers are known before the code runs."""
import hashlib

import numpy as np
import pandas as pd
import pytest

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.info import kl, predict
from iomt.info.kl import Device, cell, inflation, kl_left_out, kl_s, kl_s_soft, kl_score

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
    assert np.mean([kl_s(dev, traffic(rng, 4, (2, 1)), NAMES) for _ in range(4000)]) == pytest.approx(2.5, abs=.1)


def test_left_out_features(world):
    assert kl_left_out(world[1], world[2], NAMES) == pytest.approx(np.log(50_002))


def rare(share, n=50_000):
    """Benign data of one feature that is 1 (0 otherwise) in this share of the windows, and an attack that is always 1."""
    x = np.zeros((n, 1))
    x[:round(share * n)] = np.expm1(1)          # 1 after the transform
    return Device(x, ["Telnet"]), np.full((1000, 1), np.expm1(1))


@pytest.mark.parametrize("share, main, second, soft", [(0, 0, 0, 0), (1 / 1000, 0, 0, 12), (1 / 250, 124.5, 0, 12),
                                                       (1 / 20, 9.5, 9.5, 9.5)])
def test_cuts(share, main, second, soft):
    """For a yes/no feature with share s, d = sqrt((1 - s) / s), so KL = (1 - s) / (2 s). Soft: times s / (1/25)."""
    dev, attack = rare(share)
    got = [kl_s(dev, attack, ["Telnet"]), kl_s(dev, attack, ["Telnet"], cut=kl.SECOND_CUT), kl_s_soft(dev, attack, ["Telnet"])]
    assert got == pytest.approx([main, second, soft], rel=.05)


def test_soft_exact():
    """s = 1/1000, m = 2, lambda = 0.01. d^2 W^2 = (1 - s) / s * 25 s = 24.975, and the noise term is W^2 / m = 25 s / 2."""
    dev, attack = rare(1 / 1000)
    assert kl_s_soft(dev, attack[:2], ["Telnet"]) == pytest.approx(0.5 * (24.975 - 0.0125) / 1.01, rel=1e-9)


def test_soft_equals_main_without_rare_features(world):
    _, dev, attack = world
    assert kl_s_soft(dev, attack, NAMES) == pytest.approx(kl_s(dev, attack, NAMES), rel=1e-12)


def test_kl_score_exact(monkeypatch):
    """Benign scores: mean 10, SD 2. Attack scores 15 and 17: d = 3, m = 2, so KL = (9 - 1/2) / 2 = 4.25."""
    class Model:
        def window_scores(self, x):
            return x[:, 0]

    monkeypatch.setattr(kl, "_score", lambda device, subset, seed: (Model(), [0], 10.0, 2.0))
    assert kl_score(None, np.array([[15.0], [17.0]]), ["Number"], [0, 1]) == 4.25
    assert kl_score(None, np.array([[5.0], [3.0]]), ["Number"], [0]) == 0       # the attack lowers the score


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


def test_main_to_the_end(tmp_path, monkeypatch):
    """main() on synthetic files: 31 attacks, two recon rankings and one ranking of another family.
    Telnet is unusual in 2 of 1,000 benign windows and SMTP in 10. Only the 4 short attacks use them."""
    rng = np.random.default_rng(3)
    names = features_for(P.load())
    rows = []

    def save(name, kind, family, shift, n):
        z = rng.normal(size=(n, len(names)))
        z[:, 0] += shift
        x = pd.DataFrame(np.sign(z) * np.expm1(np.abs(z)), columns=names)
        x["Telnet"], x["SMTP"] = 0.0, 0.0
        if kind == "benign":
            x.loc[:1, "Telnet"] = x.loc[2:11, "SMTP"] = 1.0
        elif n < 10:
            x["Telnet"] = x["SMTP"] = 1.0
        path = tmp_path / f"{name}.parquet"
        x.assign(t_abs=np.arange(n)).to_parquet(path)
        rows.append({"kind": kind, "family": family, "device_id": "cam", "attack_id": name, "file": path.name,
                     "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "row_start": 0, "row_end": n})

    save("benign", "benign", "benign", 0, 1000)
    for i in range(31):
        save(f"a{i}", "attack", "recon", 6, 5 if i < 4 else 40)
    pd.DataFrame(rows).to_csv(tmp_path / "feature_tables_index.csv", index=False)
    rankings = [{"selector": s, "held_out_family": f, "ranking": r} for s, f, r in
                [("first", "recon", names), ("last", "recon", names[::-1]), ("first", "arp_spoofing", names[::-1])]]
    monkeypatch.setattr(predict, "guard", lambda: ("abc", "def"))
    monkeypatch.setattr(predict.K, "load_rankings", lambda cfg: rankings)
    for name in ("PROCESSED", "HANDOFF", "AGG"):
        monkeypatch.setattr(predict, name, tmp_path)
    monkeypatch.setattr(predict, "OUT", {n: tmp_path / f"kl_{n}.csv" for n in predict.OUT})
    predict.main()

    out = pd.read_csv(tmp_path / "kl_prediction.csv").set_index(["selector", "k"])
    assert len(out) == 12 and (out.a12_sha256 == "def").all() and (out.git_sha == "abc").all()
    assert (out.n_kl_s_all_attacks == 31).all() and (out.loc["first"].n_kl_s == 27).all()
    assert (out.loc["first"].predicted_kl_s < 1.5).all()                # these sets keep the feature that moves
    assert (out.loc["last"].predicted_kl_s > 5).all()                   # these sets lose it
    table = pd.read_csv(tmp_path / "kl_attacks.csv")
    assert len(table) == 31 * 13
    short = table[(table.k == 39) & (table.n_windows == 5)]
    assert len(short) == 4 and (short.kl_s > short.kl_s_cut_25 + 30).all()          # the second cut also drops SMTP
    assert (short.kl_s_soft_25 > short.kl_s_cut_25 + 15).all()                      # the soft cut keeps both, about 12 each
    assert (short.kl_s_soft_25 < short.kl_s - 15).all()
    left_out = pd.read_csv(tmp_path / "kl_left_out.csv").iloc[0]
    assert (left_out.n_left_out, left_out.n_constant, left_out.n_left_out_cut_25) == (1, 0, 2)


def test_refuses_a_draft(monkeypatch):
    monkeypatch.setattr(predict.K, "_git", lambda *a: "HEAD")
    monkeypatch.setattr(predict.K, "_head", lambda rev, path: b"# A12\nStatus: DRAFT for review. Not signed.\n")
    with pytest.raises(SystemExit, match="draft"):
        predict.guard()