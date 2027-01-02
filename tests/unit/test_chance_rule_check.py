"""scripts/chance_rule_check.py: the A13 rule by hand, the committed results, checkpoints. Synthetic data only."""
import csv
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("chance_rule_check", ROOT / "scripts" / "chance_rule_check.py")
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


def study(u, dev, m=None):
    """A study with only what version 21 reads: u, device and number of placebo onsets of each attack."""
    u, dev = np.array(u, float), np.array(dev)
    m = np.full(len(u), 100) if m is None else np.array(m)
    return SimpleNamespace(u=u, dev=dev, cap=dev, m=m)


def claims(a):
    return C.chance(a, 21, np.ones(len(a.u), bool))


def test_u_counts_a_tie_as_half():
    placebo = np.array([10., 20., 20., 30.])
    assert C.rank_share(placebo, 20.) == 0.5            # 1 below, 2 equal: (1 + 2/2) / 4
    assert C.rank_share(placebo, 10.) == 0.125
    assert C.rank_share(placebo, 31.) == 1.0
    assert C.rank_share(np.full(4, 1800.), 1800.) == 0.5            # all censored: no sign either way
    assert np.isnan(C.rank_share(np.empty(0), 20.))
    assert not claims(study([C.rank_share(np.full(4, 1800.), 1800.)] * 8, range(8)))


def test_device_flips():
    assert C.flips(np.full(8, 0.4), np.arange(8)) == 1 / 256
    assert C.flips(np.full(6, 0.4), np.arange(6)) == 1 / 64
    # the attacks of one device flip together: 8 positive device sums, although one attack is negative
    assert C.fd(np.array([-.1, .5] + [.4] * 7), np.array([0, 0, 1, 2, 3, 4, 5, 6, 7])) == 1 / 256
    assert claims(study([.1] * 8, range(8)))
    assert not claims(study([.9] * 8, range(8)))            # later than the placebos: one-sided


def test_fewer_than_6_devices_gives_no_claim():
    assert C.fd(np.full(5, 0.4), np.arange(5)) == 1.0
    assert not claims(study([0.] * 10, list(range(5)) * 2))
    assert claims(study([0.] * 6, range(6)))


def test_an_attack_without_an_onset_is_left_out():
    nan = float("nan")
    assert claims(study([.1] * 8 + [nan], list(range(8)) + [0], m=[100] * 8 + [0]))
    # the only attack of the sixth device has no onset, so 5 devices are left
    assert not claims(study([.1] * 5 + [nan], range(6), m=[100] * 5 + [0]))
    # version 35 also leaves out an attack with fewer than 10 onsets
    for onsets, claim in ((9, False), (10, True)):
        a = study([.1] * 6, range(6), m=[100] * 5 + [onsets])
        assert C.chance(a, 35, np.ones(6, bool)) == claim and claims(a)


def test_committed_rates_give_the_numbers_of_section_7():
    c = C.read_rates()
    first, second = C.SEEDS
    largest = lambda seed: max(c[seed, s, 21, n][0] / 2000 for s in C.NULL for n in (31, 23))
    assert (largest(first), largest(second)) == (85 / 2000, 83 / 2000)            # 0.043 and 0.042
    assert [C.half_up(85, 2000, 3), C.half_up(83, 2000, 3)] == ["0.043", "0.042"]
    assert C.half_up(*c[first, "P60", 21, 31]) == C.half_up(*c[second, "P60", 21, 31]) == "1.00"
    table = {"P120": "0.99 0.94", "P300": "0.50 0.38", "M75": "1.00 0.96", "M50": "0.92 0.76", "M25": "0.42 0.31",
             "S1": "0.22 0.17", "S2": "0.64 0.48", "S3": "0.96 0.86", "D1": "0.12 0.10", "D2": "0.47 0.36",
             "C2": "0.16 0.13", "C4": "0.36 0.30"}
    for setting, want in table.items():
        assert " ".join(C.half_up(*c[first, setting, 21, n]) for n in (31, 23)) == want, setting
    passed = {seed: [r for r in C.JUDGED if C.passes(C.judge(c, seed, r))] for seed in C.SEEDS}
    assert len(C.JUDGED) == 12 and len(passed[first]) == 11 and passed[first] == passed[second]
    assert 22 not in passed[first]
    assert C.judge(c, second, 21)[0][0] == "false claims, largest (A1, n=31)"          # a tie with A2, as in the run
    assert C.markdown(c) == (C.OUT / C.MD).read_text(encoding="utf-8")


def test_one_study_gives_the_committed_decisions(monkeypatch):
    """The simulation and all 18 versions against the committed file. A5 has an attack with under 10 onsets."""
    settings, seed = ("A0", "A5", "P120"), C.SEEDS[0]
    assert (C.simulate("A5", seed, 0).m < 10).any()                  # version 35 leaves it out
    monkeypatch.setattr(C, "RUNS", {seed: settings})
    D = {(seed, s): {k: np.array([v]) for k, v in C.one_study((seed, s, 0)).items()} for s in settings}
    with open(C.OUT / C.FIRST, encoding="utf-8", newline="") as f:
        committed = list(csv.reader(f))
    rows = list(C.first_rows(D, 1))[1:]
    assert len(rows) == 9 and C.differences(rows, committed) == []
    rows[0][3] = 1 - rows[0][3]
    assert C.differences(rows, committed) == [("A0", 0, 31, ["r1"])]


def test_a_stopped_run_resumes_from_its_checkpoints(tmp_path, monkeypatch):
    made, stop = [], [3]

    def fake(task):
        if len(made) == stop[0]:
            raise KeyboardInterrupt
        made.append(task)
        return {"r21_31": task[2] % 2 == 0}

    monkeypatch.setattr(C, "one_study", fake)
    monkeypatch.setattr(C, "RUNS", {1: ("A0", "P60")})
    monkeypatch.setattr(C, "CHUNK", 2)
    with pytest.raises(KeyboardInterrupt):
        C.run(4, 1, tmp_path)                           # stops in the second file
    assert sorted(p.name for p in tmp_path.iterdir()) == ["1_A0_0000.npz"]
    stop[0], made[:] = None, []
    D = C.run(4, 1, tmp_path)
    assert [t[1:] for t in made] == [("A0", 2), ("A0", 3), ("P60", 0), ("P60", 1), ("P60", 2), ("P60", 3)]
    assert D[1, "A0"]["r21_31"].tolist() == [True, False, True, False]
    np.savez(tmp_path / "1_P60_0002.npz", tag="other code", r21_31=np.zeros(2, bool))
    (tmp_path / "1_A0_0000.npz").write_bytes(b"cut")
    made[:] = []
    C.run(4, 1, tmp_path)
    assert [t[1:] for t in made] == [("A0", 0), ("A0", 1), ("P60", 2), ("P60", 3)]
