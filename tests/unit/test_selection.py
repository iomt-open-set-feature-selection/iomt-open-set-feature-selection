"""Selectors and ranking files, on synthetic data only."""
import json

import numpy as np
import pandas as pd
import pytest

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.selection import rank, selectors as S
from iomt.streams import build
from iomt.validity import run_length_k as K
from test_feature_tables import ATTACK, CAP, HOST, INV


@pytest.fixture
def data(cfg):
    """syn_count marks recon, ARP marks arp_spoofing, DNS marks malformed_mqtt, SSH marks the device only."""
    rng, feats, rows = np.random.default_rng(0), features_for(cfg), []
    for lab, n, mark in [("benign", 3000, None), ("recon", 300, "syn_count"), ("arp_spoofing", 60, "ARP"),
                         ("malformed_mqtt", 200, "DNS")]:
        d = pd.DataFrame(rng.normal(size=(n, len(feats))), columns=feats)
        d["device"] = rng.choice(["a", "b"], n, p=[0.9, 0.1] if lab == "benign" else [0.1, 0.9])
        d["SSH"] = (d["device"] == "b") * 5.0
        if mark:
            d[mark] += 6
        rows.append(d.assign(label=lab, capture=rank.BENIGN_TRAIN))
    return pd.concat(rows, ignore_index=True)


def test_weights_balance_families_and_devices(data):
    y, dev = data["label"].to_numpy(str), data["device"].to_numpy(str)
    w = S.training_weights(y, dev)
    assert w.sum() == pytest.approx(1) and w[y == "benign"].sum() == pytest.approx(0.5)
    for f in ("recon", "arp_spoofing", "malformed_mqtt"):
        assert w[y == f].sum() == pytest.approx(1 / 6)
    for d in "ab":
        assert w[(y == "benign") & (dev == d)].sum() == pytest.approx(w[(y != "benign") & (dev == d)].sum())
    with pytest.raises(ValueError):
        S.training_weights(np.array(["benign", "recon"]), np.array(["a", "b"]))

def test_mi_known_values():
    y = np.array(["benign", "x"] * 500)
    X = np.column_stack([y == "x", np.zeros(1000), np.where(y == "x", 1.0, 1.0)]).astype(float)
    X[::20, 2] = 0.5                                     # a rare value below a heavy 1.0, benign only
    s = S.mi_scores(X, y, np.ones(1000), np.full(1000, "a"))
    assert s[0] == pytest.approx(np.log(2)) and s[1] == pytest.approx(0) and s[2] > 0.01


def test_benign_variance_and_ties():
    x = np.arange(100.0)
    rare, rarer = np.r_[np.zeros(90), np.ones(10)], np.r_[np.zeros(97), np.full(3, 50.0)]
    s = S.benign_variance_scores(np.column_stack([np.full(100, 0.1), rarer, rare, x, x * 1000]))
    assert s[3] == pytest.approx(s[4]) and s[3] > 1
    assert s[:3] == pytest.approx([0, 0.03, 0.10])       # IQR 0: share off the median, not the variance
    assert S.to_ranking([1, 2, 1 + 1e-14, 2], list("abcd")) == ["b", "d", "a", "c"]


def test_device_marker_loses_when_a_family_is_on_one_device():
    """malformed_mqtt only on the broker, as in the real data: a broker marker must not look like a signal."""
    pytest.importorskip("lightgbm")
    rng = np.random.default_rng(1)
    dev = np.r_[rng.choice(["broker", "cam1", "cam2"], 6000), np.full(120, "broker"), rng.choice(["cam1", "cam2"], 230)]
    y = np.r_[np.full(6000, "benign"), np.full(120, "malformed_mqtt"), np.full(230, "arp_spoofing")]
    X = np.column_stack([dev == "broker", rng.normal(size=(len(y), 5))]).astype(float)
    X[y == "malformed_mqtt", 1] += 2
    X[y == "arp_spoofing", 2] += 2
    w = S.training_weights(y, dev)
    assert S.mi_scores(X, y, w, np.full(len(y), "one"))[0] > 0.3     # without the device, the marker leaks
    s, g = S.mi_scores(X, y, w, dev), S.lgbm_scores(X, y, w, dev, [0, 1])
    assert s[0] == pytest.approx(0) and set(np.argsort(-s)[:2]) == {1, 2}
    assert g[0] < min(g[1], g[2]) and set(np.argsort(-g)[:2]) == {1, 2}
    # one family per device: the family adds nothing to benign vs attack, so mi and binary_mi are equal
    assert s == pytest.approx(S.mi_scores(X, np.where(y == "benign", "benign", "attack"), w, dev))


def test_holdout_never_reaches_a_ranking(cfg, data):
    pytest.importorskip("lightgbm")
    out = {(r["selector"], r["held_out_family"]): r["ranking"] for r in rank.rank_all(cfg, data)}
    for s in ("mi", "binary_mi", "lgbm_importance"):
        assert set(out[s, "recon"][:2]) == {"ARP", "DNS"}
        assert out[s, "recon"].index("SSH") > 1          # the device marker does not win
    changed = data.copy()
    changed.loc[changed["label"] == "recon", features_for(cfg)] = 1e6
    again = {(r["selector"], r["held_out_family"]): r["ranking"] for r in rank.rank_all(cfg, changed)}
    for s in P.require(cfg, "selection.selectors"):
        assert again[s, "recon"] == out[s, "recon"]


def test_attacker_windows_match_the_stream_builder(cfg):
    df, info = build.attack_windows(cfg, INV, HOST, CAP, ATTACK, "recon", "x")
    win, n = rank.attacker_windows(ATTACK, INV, HOST, CAP, 1.0)
    assert win.tolist() == [5, 8] and n == info["n_attacker_packets"]
    assert (df["n_pkts"].iloc[win] > 0).all()


def test_files_pass_the_audit_loader(cfg, data, tmp_path, monkeypatch):
    pytest.importorskip("lightgbm")
    monkeypatch.setattr(rank, "RANKINGS", tmp_path)
    monkeypatch.setattr(K, "RANKINGS", tmp_path)
    monkeypatch.setattr(rank, "load_training", lambda cfg: data)
    monkeypatch.setattr(rank, "_git", lambda *a: "" if a[0] == "status" else "abc")
    rank.main(["run"])
    assert len(K.load_rankings(cfg)) == 15
    assert all(json.loads(f.read_text())["git_sha"] == "abc" for f in tmp_path.glob("*.json"))