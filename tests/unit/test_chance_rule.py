"""The A13 rule (chance_rule.py). Synthetic data only."""
import hashlib
import importlib
import os
from pathlib import Path
from unittest import mock

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import chance_rule as C
from iomt.experiments import delay as D
from iomt.experiments import stats_inputs as SI
from iomt.validity import run_length_k as K

REPO = Path(__file__).resolve().parents[2]
NAN = float("nan")


# --- the rule, by hand ------------------------------------------------------------------------------

def r_rows(r, devices=None, captures=None):
    n = len(r)
    return pd.DataFrame({"attack_id": [f"x{i}" for i in range(n)], "device_id": devices or [f"d{i}" for i in range(n)],
                         "capture_id": captures or [f"c{i}" for i in range(n)], "r": r})


def onset_rows(attack, delays, k=39, segment=0, t=None):
    t = range(369, 369 + 10 * len(delays), 10) if t is None else t
    return pd.DataFrame({"attack_id": attack, "k": k, "segment": segment, "t": list(t), "delay_mean_s": delays})


def values_of(d, devices, captures=None, n_onsets=None):
    return pd.DataFrame({"device_id": devices, "capture_id": captures or devices, "d": d,
                         "n_onsets": n_onsets or [1] * len(d)})


def test_equal_delays_count_half():
    """5 is below 10. Both 10 and its rounding noise are equal. A delay 1e-6 s later is above."""
    onsets = onset_rows("x0", [5.0, 10.0, 10.0 + 1e-12, 10.0 + 1e-6, 20.0, 30.0])
    out = C.attack_values(r_rows([10.0]), onsets)
    assert out.u.tolist() == [(1 + .5 * 2) / 6]


def test_d_is_rounded_to_12_decimals():
    out = C.attack_values(r_rows([10.0]), onset_rows("x0", [5.0, 5.0, 20.0]))
    assert out.d.tolist() == [-0.166666666667]


def test_only_the_k_39_onsets_of_the_listed_attacks_count():
    onsets = pd.concat([onset_rows("x0", [5.0, 20.0]), onset_rows("x0", [1.0, 1.0, 1.0], k=6),
                        onset_rows("other_family", [1.0])])
    out = C.attack_values(r_rows([10.0]), onsets)
    assert out[["attack_id", "n_onsets", "u"]].values.tolist() == [["x0", 2, .5]]


def test_a_blank_placebo_delay_stops():
    with pytest.raises(SystemExit, match="a placebo delay is blank"):
        C.attack_values(r_rows([5.0]), onset_rows("a0", [1.0, np.nan]))


def test_one_onset_is_a_segment_and_a_t():
    onsets = pd.concat([onset_rows("x0", [5.0], segment=0, t=[369]), onset_rows("x0", [20.0], segment=1, t=[369])])
    out = C.attack_values(r_rows([10.0]), onsets)
    assert out[["n_onsets", "u"]].values.tolist() == [[2, .5]]


def test_an_attack_without_an_onset_has_no_u_and_is_left_out():
    """Six devices are in the input, but d5 has no onset. Then five devices stay, and there is no claim."""
    out = C.attack_values(r_rows([10.0] * 6), pd.concat([onset_rows(f"x{i}", [20.0]) for i in range(5)]))
    assert out.n_onsets.tolist() == [1, 1, 1, 1, 1, 0]
    assert np.isnan(out.u.iloc[5]) and np.isnan(out.d.iloc[5])
    got = C.decide(out)
    assert [got[c] for c in ("n_counted", "n_no_onset", "n_attacks", "n_devices", "n_captures")] == [6, 1, 5, 5, 5]
    assert np.isnan(got["p"]) and not got["claim"]


def test_the_signs_change_by_whole_device():
    """12 attacks on 6 devices in 7 captures: p = 1/64 by device, not 1/4,096 by attack or 1/128 by capture."""
    devices = [f"d{i // 2}" for i in range(12)]
    captures = [f"c{i // 2}" for i in range(11)] + ["c6"]
    got = C.decide(values_of([.5] * 12, devices, captures))
    assert (got["p"], got["claim"], got["n_devices"], got["n_captures"], got["sum_d"]) == (1 / 64, True, 6, 7, 6.0)


def test_the_test_is_one_sided():
    """Every real alarm is late. A two-sided test would claim."""
    got = C.decide(values_of([-.5] * 8, [f"d{i}" for i in range(8)]))
    assert (got["p"], got["claim"], got["result"]) == (1.0, False, "tested")


def test_the_claim_limit_with_6_devices():
    """One device with a negative sum: the observed sum is 2.0, and only 2 of 64 ways reach it (p = 2/64)."""
    got = C.decide(values_of([.5, .5, .4, .4, .3, -.1], list("abcdef")))
    assert (got["p"], got["claim"]) == (2 / 64, True)
    got = C.decide(values_of([.5, .1, .1, -.1, -.1, -.1], list("abcdef")))
    assert got["p"] > .05 and not got["claim"]


def test_fewer_than_6_devices_make_no_claim():
    got = C.decide(values_of([.5] * 5, list("abcde")))
    assert np.isnan(got["p"]) and not got["claim"]
    assert got["result"] == "no claim: fewer than 6 devices"


def test_two_sums_are_equal_within_the_tolerance():
    """All d are positive, so only the observed signs reach the observed sum: p = 1/64, not 0.

    The matrix product and sum() can differ in the last bit of the same number."""
    got = C.decide(values_of([.2, .4, .5, .3, .3, .1], list("abcdef")))
    assert (got["p"], got["claim"]) == (1 / 64, True)


def rho_rows(detector, family, delay_39, selector="mi", k=6):
    return [{"attack_id": a, "device_id": "a", "capture_id": "c", "detector": detector, "family": family,
             "selector": selector, "k": k, "delay_39_s": v, "delay_k_s": 1.0} for a, v in delay_39.items()]


def test_r_is_the_39_delay_of_the_conformal_e_recon_attacks():
    rho = pd.DataFrame(rho_rows("conformal_e", "recon", {"x": 10.0, "y": 20.0})
                       + rho_rows("conformal_e", "recon", {"x": 10.0, "y": 20.0}, k=8)
                       + rho_rows("cusum", "recon", {"x": 99.0, "y": 99.0})
                       + rho_rows("conformal_e", "arp_spoofing", {"z": 5.0}))
    assert C.attack_r(rho)[["attack_id", "r"]].values.tolist() == [["x", 10.0], ["y", 20.0]]


def test_two_39_delays_for_one_attack_stop():
    rho = pd.DataFrame(rho_rows("conformal_e", "recon", {"x": 10.0})
                       + rho_rows("conformal_e", "recon", {"x": 11.0}, k=8))
    with pytest.raises(SystemExit, match="more than one k = 39 delay"):
        C.attack_r(rho)


def test_a_missed_seed_counts_as_the_censoring_value():
    """One of the two seeds misses. r is (100 + 1,800) / 2, not 100."""
    cfg = W.test_cfg()
    cfg["detectors"]["names"] = ["conformal_e"]
    attacks = pd.DataFrame([{"attack_id": "x", "device_id": "a", "family": "recon", "counts": True, "capture_id": "c",
                             "first_attacker_packet_after_capture_start_s": .5}])
    delays = pd.DataFrame([{"attack_id": "x", "device_id": "a", "family": "recon", "detector": "conformal_e",
                            "selector": s, "k": k, "seed": seed, "held_out_family": "recon" if k == 6 else "none",
                            "delay_s": NAN if seed else 100.0, "detected_within_horizon": not seed,
                            "censoring_value_s": 1800.0, "delay_origin_t": 0.0, "attacker_active_s": 1800.0,
                            "observable_s": 3600.0} for s, k in (("mi", 6), ("none", 39)) for seed in (0, 1)])
    pairs = pd.DataFrame([{"device_id": "a", "detector": "conformal_e", "selector": "mi", "held_out_family": "recon",
                           "k": 6, "status": "matched", "alarms": 10, "alarms_39": 10, "ratio": 1.0, "ratio_39": 1.0,
                           "false_alarms_per_hour": 1.0, "false_alarms_per_hour_39": 1.0, "not_confirmed": False}])
    assert C.attack_r(S.attack_rho(delays, pairs, attacks, cfg)).r.tolist() == [950.0]


def test_the_onset_counts_of_the_two_files_must_agree():
    values = pd.DataFrame({"attack_id": ["x", "y"], "n_onsets": [3, 0]})
    table = pd.DataFrame([{"attack_id": a, "detector": "conformal_e", "k": k, "seed": s, "n_onsets": n}
                          for a, n in (("x", 3), ("y", 0)) for k, s in ((39, 0), (39, 1))]
                         + [{"attack_id": "x", "detector": "conformal_e", "k": 6, "seed": 0, "n_onsets": 99}])
    C.check_counts(values, table)
    for bad in (table.assign(n_onsets=[3, 2, 0, 0, 99]), table[table.attack_id == "x"]):      # one seed; no rows
        with pytest.raises(SystemExit, match="same number of onsets: [xy]$"):
            C.check_counts(values, bad)


# --- against the synthetic check, version 21 ----------------------------------------------------------

def test_the_module_agrees_with_version_21_of_the_synthetic_check(monkeypatch):
    monkeypatch.syspath_prepend(str(REPO / "scripts"))
    with mock.patch.dict(os.environ):       # the script sets the thread variables
        V = importlib.import_module("chance_rule_check")
    claims, tested = set(), 0
    for setting, study in (("P60", 0), ("P300", 1), ("A0", 0), ("M25", 2), ("S2", 3)):
        a = V.simulate(setting, V.SEEDS[0], study)
        names = [f"x{i:02d}" for i in range(len(a.dev))]
        r = r_rows(a.r.tolist(), [f"d{v}" for v in a.dev], [f"c{v}" for v in a.cap]).assign(attack_id=names)
        onsets = pd.concat([onset_rows(name, q) for name, q in zip(names, a.q) if len(q)])
        values = C.attack_values(r, onsets)
        np.testing.assert_array_equal(values.u.to_numpy(), a.u)
        for n in (31, 23, 11):
            keep = np.ones(len(a.dev), bool) if n == 31 else np.isin(a.dev, V.G.SUB[n][0])
            got, k = C.decide(values[keep]), keep & (a.m > 0)
            assert got["claim"] == V.chance(a, 21, keep), (setting, study, n)
            claims.add(got["claim"])
            if len(np.unique(a.dev[k])) >= 6:
                tested += 1
                assert got["p"] == V.flips(np.round(.5 - a.u[k], 12), a.dev[k]), (setting, study, n)
            else:
                assert np.isnan(got["p"])
    assert claims == {True, False} and tested >= 5


# --- part l, by hand --------------------------------------------------------------------------------

#        attack: matched, rho, censored in both arms, onsets, detected per seed, alarm share per seed,
#        share at or below real per seed, placebo rho, onsets kept
PART_L = {"x1": (True, 2.0, False, 4, (1, 1), (.5, .7), (.25, .25), 1.0, 4),
          "x2": (True, 1.0, True, 2, (0, 0), (0, 0), (1, 1), 100.0, 2),
          "x3": (True, 3.0, False, 0, (0, 0), (NAN, NAN), (NAN, NAN), NAN, 0),
          "x4": (False, 9.0, False, 8, (0, 0), (1, 1), (0, 0), 50.0, 8),
          "x5": (True, 5.0, False, 3, (1, 0), (1, .8), (.5, .5), 7.0, 1),
          "x6": (True, 4.0, False, 5, (1, 1), (.2, .2), (.5, 1), NAN, 0)}


def part_l_inputs(cases=PART_L):
    delays, placebo, rho, placebo_rho = [], [], [], []
    for a, (matched, ratio, both, n, det, alarm, le, p_rho, kept) in cases.items():
        for selector, k in (("mi", 6), ("none", 39)):
            for seed in (0, 1):
                unit = {"attack_id": a, "family": "recon", "detector": "conformal_e", "selector": selector, "k": k,
                        "seed": seed, "held_out_family": "recon" if k == 6 else "none"}
                delays.append(unit | {"detected_within_horizon": bool(det[seed])})
                placebo.append(unit | {"n_onsets": n, "alarm_share": alarm[seed], "share_le_real": le[seed]})
                # rows that no column may use
                delays.append(unit | {"detector": "cusum", "detected_within_horizon": False})
                placebo.append(unit | {"family": "arp_spoofing", "n_onsets": 1, "alarm_share": 1.0,
                                       "share_le_real": 1.0})
        rho.append({"attack_id": a, "device_id": "a", "detector": "conformal_e", "selector": "mi", "family": "recon",
                    "k": 6, "matched": matched, "rho": ratio, "censored_k": both, "censored_39": both,
                    "not_confirmed": False, "low_ceiling": False})
        if matched:
            placebo_rho.append({"attack_id": a, "selector": "mi", "held_out_family": "recon", "k": 6,
                                "placebo_rho": p_rho, "n_onsets_kept": kept})
    return [pd.DataFrame(t) for t in (delays, placebo, placebo_rho, rho)]


def test_part_l_by_hand():
    delays, placebo, placebo_rho, rho = part_l_inputs()
    out = C.part_l(delays, placebo, placebo_rho, rho, P.load())
    assert len(out) == 31 and out.k.tolist().count(39) == 1
    assert out.columns.tolist() == [
        "selector", "family", "k", "n_attacks", "n_attacks_with_onsets", "real_found", "placebo_found",
        "share_le_real_q25", "share_le_real_median", "share_le_real_q75", "n_real_rho", "real_rho_median",
        "n_placebo_rho", "placebo_rho_median", "onsets_kept_min", "onsets_kept_median"]
    rows = out.set_index(["selector", "k"])
    cell = rows.loc[("mi", 6)]
    assert (cell.n_attacks, cell.n_attacks_with_onsets) == (5, 4)            # x4 is not matched; x3 has no onset
    assert cell.real_found == (1 + 0 + 0 + .5 + 1) / 5                        # x3 counts here, but in no share
    assert cell.placebo_found == pytest.approx((.6 + 0 + .9 + .2) / 4)
    assert cell[["share_le_real_q25", "share_le_real_median", "share_le_real_q75"]].tolist() == [.4375, .625, .8125]
    assert (cell.n_real_rho, cell.real_rho_median) == (4, 3.5)              # without x2
    assert (cell.n_placebo_rho, cell.placebo_rho_median) == (2, 4.0)        # x1 and x5
    assert (cell.onsets_kept_min, cell.onsets_kept_median) == (0, 1)        # 4, 2, 0, 1, 0
    full = rows.loc[("none", 39)]
    assert (full.n_attacks, full.n_attacks_with_onsets) == (6, 5)
    assert full.real_found == (1 + 0 + 0 + 0 + .5 + 1) / 6
    assert full.share_le_real_median == .75 - .25          # 0, .25, .5, .75 and 1
    assert full[["n_real_rho", "real_rho_median", "n_placebo_rho", "placebo_rho_median", "onsets_kept_min",
                 "onsets_kept_median"]].isna().all()
    empty = rows.loc[("binary_mi", 6)]
    assert empty.n_attacks == 0 and np.isnan(empty.real_found) and pd.isna(empty.onsets_kept_min)


@pytest.mark.parametrize("case", ["one seed", "one attack", "one seed two times", "blank alarm_share",
                                  "blank share_le_real"])
def test_part_l_stops_on_an_incomplete_placebo_table(case):
    delays, placebo, placebo_rho, rho = part_l_inputs()
    first = (placebo.attack_id == "x1") & (placebo.family == "recon") & (placebo.k == 39)
    if case.startswith("blank"):
        placebo.loc[first & (placebo.seed == 1), case.split()[1]] = NAN
        message = "a placebo share is blank"
    else:
        two = placebo[first & (placebo.seed == 0)] if case.endswith("two times") else None      # hides the lost seed
        placebo = pd.concat([placebo[~(first if case == "one attack" else first & (placebo.seed == 1))], two])
        message = "does not have one row for each attack, arm and seed"
    with pytest.raises(SystemExit, match=message):
        C.part_l(delays, placebo, placebo_rho, rho, P.load())


def test_the_kept_onsets_use_all_matched_attacks():
    """x2 is censored in both arms, so it is in no rho median. It still gives the smallest number of kept onsets."""
    delays, placebo, placebo_rho, rho = part_l_inputs({"x1": PART_L["x1"], "x2": PART_L["x2"][:-1] + (1,)})
    cell = C.part_l(delays, placebo, placebo_rho, rho, P.load()).set_index(["selector", "k"]).loc[("mi", 6)]
    assert (cell.n_real_rho, cell.onsets_kept_min, cell.onsets_kept_median) == (1, 1, 2.5)


# --- the command, after a real synthetic delay run ----------------------------------------------------

A13_ROW = "A13"
OUTPUTS = (C.PART_L, C.ATTACKS, C.OUT)
SIGNED = {C.ROW: C.MODULE, "Statistics code": SI.STATS, "Primary test code": SI.PRIMARY, A13_ROW: C.A13}
EXTRA_TAGS = ["protocol_sha256", "plan_sha256", "a10_sha256", "git_sha", "a13_sha256", "placebo_onsets_sha256"]


def commit(root):
    W.git(root, "add", "-A", "protocol", "src", "results/stage1", "results/aggregated")
    W.git(root, "commit", "-q", "--allow-empty", "-m", "x")


def changelog(root, approved=None):
    """approved: row name -> the "Approved by" cell, or None for no row. The default is "A, B"."""
    rows = ["| Date | Version | Change | Why | Approved by | Invalidates |", "|---|---|---|---|---|---|"]
    for name, path in SIGNED.items():
        who = (approved or {}).get(name, "A, B")
        if who:
            rows.append(f"| 2027-01-02 | 2 | {name}, {path}. SHA-256 {P.sha256(root / path)}. | y | {who} | none |")
    (root / "protocol" / "CHANGELOG.md").write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    commit(root)


def record(root):
    data = (root / C.SEED_MEAN).read_bytes()
    (root / C.RECORD).write_text(f"{hashlib.sha256(data).hexdigest()} *{C.SEED_MEAN}\n", encoding="utf-8",
                                 newline="\n")


def patch(mp, root):
    W.patch(mp, root)
    mp.setattr(K, "CHANGELOG", root / "protocol" / "CHANGELOG.md")


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """As in a real run: the per-k tables and the signed code, then the delays and the record, then stats_rho.csv.

    attack_rho needs two things that the delay world does not have: capture_id and consistent alarm counts."""
    root = W.build(tmp_path_factory.mktemp("chance"))
    attacks = pd.read_csv(root / D.ATTACKS_CSV)
    attacks.assign(capture_id=attacks.attack_id).to_csv(root / D.ATTACKS_CSV, index=False)
    pairs = pd.read_csv(root / D.PAIRS_CSV)
    alarms = np.where(pairs.status == "matched", 100, 1000)
    pairs.assign(alarms=alarms, alarms_39=100, ratio=100 / alarms, ratio_39=1.0).to_csv(root / D.PAIRS_CSV, index=False)
    for path in SIGNED.values():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes((REPO / path).read_bytes())
    changelog(root)
    with pytest.MonkeyPatch.context() as mp, mock.patch.dict(os.environ):
        patch(mp, root)
        D.run(W.test_cfg(), jobs=1)
        record(root)
        commit(root)
        delays, pairs, attacks = (pd.read_csv(root / p) for p in (SI.DELAY_CSV, D.PAIRS_CSV, D.ATTACKS_CSV))
        tags = {c: delays[c].iloc[0] for c in ("protocol_sha256", "plan_sha256", "a10_sha256")}
        S.attack_rho(delays, pairs, attacks, W.test_cfg()).assign(
            **tags, git_sha=W.git(root, "rev-parse", "HEAD")).to_csv(root / SI.RHO_CSV, index=False)
        commit(root)
    return root


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    patch(monkeypatch, root)
    return root


def run(file_lost=False):
    C.run(W.test_cfg(), file_lost)


def read(root, path):
    return pd.read_csv(root / path)


def refused(root, message, file_lost=False):
    with pytest.raises(SystemExit, match=message):
        run(file_lost)
    assert not any((root / p).exists() for p in OUTPUTS)


def test_the_command_writes_the_three_tables_with_the_rule_last(world, monkeypatch, capsys):
    moved, real = [], os.replace
    monkeypatch.setattr(D.os, "replace", lambda a, b: moved.append(Path(b).name) or real(a, b))
    run()
    assert moved == ["chance_part_l.csv", "chance_rule_attacks.csv", "chance_rule.csv"]
    head = W.git(world, "rev-parse", "HEAD")
    sha = hashlib.sha256((world / C.SEED_MEAN).read_bytes()).hexdigest()
    for path in OUTPUTS:
        table = read(world, path)
        assert table.columns.tolist()[-6:] == EXTRA_TAGS
        assert (table.git_sha == head).all() and (table.placebo_onsets_sha256 == sha).all()
        assert (table.a13_sha256 == P.sha256(REPO / C.A13)).all()

    # by hand from the two input files: recon has two attacks, at k = 39 and with two seeds
    delays, mean = read(world, SI.DELAY_CSV), read(world, C.SEED_MEAN)
    low = delays[(delays.detector == "conformal_e") & (delays.family == "recon") & (delays.k == 39)]
    r = low.delay_s.fillna(low.censoring_value_s).groupby(low.attack_id).mean()
    got = read(world, C.ATTACKS).set_index("attack_id")
    assert got.index.tolist() == r.index.tolist() == ["recon__c__a", "recon__c__b"]
    assert (got.r == r).all() and got.device_id.tolist() == ["a", "b"]
    for attack, value in r.items():
        q = mean[(mean.attack_id == attack) & (mean.k == 39)].delay_mean_s
        assert got.n_onsets[attack] == len(q) == 5
        assert got.u[attack] == ((q < value - 1e-9) + .5 * ((q - value).abs() <= 1e-9)).mean()
        assert got.d[attack] == round(.5 - got.u[attack], 12)

    rule = read(world, C.OUT)
    counts = ["n_counted", "n_no_onset", "n_attacks", "n_devices", "n_captures"]
    assert rule[counts].values.tolist() == [[2, 0, 2, 2, 2]]
    assert rule.p.isna().all() and not rule.claim.any() and rule.result[0] == "no claim: fewer than 6 devices"
    assert "claim: False. no claim: fewer than 6 devices" in capsys.readouterr().out
    part = read(world, C.PART_L)
    assert part[["selector", "k", "n_attacks"]].values.tolist() == [["none", 39, 2], ["mi", 6, 1]]
    refused_again = [(world / p).read_bytes() for p in OUTPUTS]
    with pytest.raises(SystemExit, match="chance_rule.csv exists: a repeat needs a new dated amendment"):
        run()
    assert refused_again == [(world / p).read_bytes() for p in OUTPUTS]


def append(path, data):
    with open(path, "ab") as f:
        f.write(data)


LOST = {"one more byte": (lambda p: append(p, b"\n"), "does not have the recorded SHA-256"),
        "other line ends": (lambda p: p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n")),
                            "does not have the recorded SHA-256"),
        "a byte order mark": (lambda p: p.write_bytes(b"\xef\xbb\xbf" + p.read_bytes()),
                              "does not have the recorded SHA-256"),
        "no file": (Path.unlink, "is missing")}


@pytest.mark.parametrize("case", LOST)
def test_a_changed_or_missing_file_stops_and_with_file_lost_makes_no_claim(world, case, capsys):
    change, why = LOST[case]
    change(world / C.SEED_MEAN)
    refused(world, f"placebo_onsets_seed_mean.csv {why}: restore the file")
    run(file_lost=True)
    rule = read(world, C.OUT)
    assert not rule.claim.any() and rule.p.isna().all() and rule.n_attacks.isna().all()
    assert rule.result[0] == f"no chance claim (A13 section 3): {C.SEED_MEAN} {why}"
    assert why in capsys.readouterr().out
    attacks = read(world, C.ATTACKS)
    assert len(attacks) == 2 and attacks.r.notna().all() and attacks[["n_onsets", "u", "d"]].isna().all().all()
    part = read(world, C.PART_L)
    assert len(part) == 2 and part.placebo_found.notna().all() and part.share_le_real_median.notna().all()


def test_file_lost_stops_if_the_file_is_there(world):
    refused(world, "has the recorded SHA-256: run the command without --file-lost", file_lost=True)


def test_the_command_line_passes_file_lost(monkeypatch):
    got = []
    monkeypatch.setattr(C, "run", lambda cfg, file_lost: got.append(file_lost))
    C.main(["run"])
    C.main(["run", "--file-lost"])
    with pytest.raises(SystemExit):
        C.main(["run", "--f"])      # no short form
    assert got == [False, True]


def drop(root, *paths):
    """As the full reset: remove the files from the commit, keep their bytes for a later commit."""
    kept = {p: (root / p).read_bytes() for p in paths}
    W.git(root, "rm", "-q", *paths)
    W.git(root, "commit", "-q", "-m", "reset")
    return kept


def put(root, kept, path):
    (root / path).write_bytes(kept[path])
    commit(root)


def test_a_record_replaced_after_the_delay_commit_stops(world):
    append(world / C.SEED_MEAN, b"\n")
    record(world)                                   # the new record agrees with the changed file
    commit(world)
    refused(world, "is not the record of commit [0-9a-f]{40}, the last one that changed results/aggregated/delay.csv")


def test_a_record_of_a_later_commit_than_the_delay_tables_stops(world):
    kept = drop(world, SI.DELAY_CSV, C.RECORD)
    put(world, kept, SI.DELAY_CSV)
    put(world, kept, C.RECORD)
    refused(world, "is not the record of commit")


def test_a_new_run_with_both_in_one_commit_passes_also_after_a_merge(world):
    """A full reset, then a new run with another placebo file. A later merge of another branch changes nothing."""
    kept = drop(world, SI.DELAY_CSV, C.RECORD)
    append(world / C.SEED_MEAN, b"\n")
    (world / SI.DELAY_CSV).write_bytes(kept[SI.DELAY_CSV])
    record(world)
    commit(world)
    branch = W.git(world, "rev-parse", "--abbrev-ref", "HEAD")
    W.git(world, "checkout", "-q", "-b", "side", "HEAD~2")
    W.git(world, "commit", "-q", "--allow-empty", "-m", "side")
    W.git(world, "checkout", "-q", branch)
    W.git(world, "merge", "-q", "--no-ff", "-m", "merge", "side")
    run()
    assert (world / C.OUT).exists()


@pytest.mark.parametrize("case", ["not committed", "changed", "absent", "two spaces of another file"])
def test_a_record_that_can_be_corrected_stops_before_any_output(world, case):
    text = (world / C.RECORD).read_text(encoding="utf-8")
    if case == "not committed":
        W.git(world, "rm", "-q", "--cached", C.RECORD)
        W.git(world, "commit", "-q", "-m", "y")
    elif case == "changed":
        (world / C.RECORD).write_text("0" * 64 + text[64:], encoding="utf-8")
    elif case == "absent":
        (world / C.RECORD).unlink()
    else:
        (world / C.RECORD).write_text(f"{text[:64]}  delay.csv\n", encoding="utf-8")
        commit(world)
    refused(world, "not the sha256sum line" if case.startswith("two") else "is not committed at HEAD and unchanged")


def edit(root, path, **columns):
    table = pd.read_csv(root / path, dtype=str)
    for column, value in columns.items():
        table[column] = value
    table.to_csv(root / path, index=False, lineterminator="\n")


def test_a_delay_table_of_another_commit_stops(world):
    edit(world, C.PLACEBO_CSV, git_sha=W.git(world, "rev-parse", "HEAD~1"))
    commit(world)
    refused(world, "the delay tables come from more than one commit")


def test_a_seed_mean_file_of_another_commit_stops(world):
    other = W.git(world, "rev-parse", "HEAD~1")
    kept = drop(world, SI.DELAY_CSV, C.RECORD)
    edit(world, C.SEED_MEAN, git_sha=other)
    (world / SI.DELAY_CSV).write_bytes(kept[SI.DELAY_CSV])
    record(world)                                   # the record agrees with the file, in the commit of delay.csv
    commit(world)
    refused(world, "placebo_onsets_seed_mean.csv: git_sha is not the one of delay.csv")


def test_another_number_of_onsets_stops(world):
    edit(world, C.PLACEBO_CSV, n_onsets="4")
    commit(world)
    refused(world, "same number of onsets: recon__c__a, recon__c__b")


def new_text(root, path):
    append(root / path, b"\n")
    commit(root)


GUARDS = {
    "the code row is not signed": (lambda r: changelog(r, {C.ROW: "A"}), f"the {C.ROW} row is not approved"),
    "no code row": (lambda r: changelog(r, {C.ROW: None}), f"exactly one {C.ROW} row"),
    "the module changed after its row": (lambda r: new_text(r, C.MODULE),
                                         f"the {C.ROW} row must hold exactly one hash"),
    "the A13 row is not signed": (lambda r: changelog(r, {A13_ROW: "A"}), "the A13 row is not approved"),
    "no A13 row": (lambda r: changelog(r, {A13_ROW: None}), "exactly one A13 row"),
    "the A13 text changed after its row": (lambda r: new_text(r, C.A13), "the A13 row must hold exactly one hash"),
    "delay_placebo.csv changed": (lambda r: append(r / C.PLACEBO_CSV, b"\n"),
                                  "delay_placebo.csv is not committed at HEAD and unchanged"),
    "delay_placebo_rho.csv changed": (lambda r: append(r / C.PLACEBO_RHO_CSV, b"\n"),
                                      "delay_placebo_rho.csv is not committed at HEAD and unchanged"),
}


@pytest.mark.parametrize("case", GUARDS)
def test_the_guard_stops(world, case):
    change, message = GUARDS[case]
    change(world)
    refused(world, message)


def test_a_stop_between_two_tables_can_finish(world, monkeypatch):
    real = os.replace

    def stop(source, target):
        if Path(target).name == "chance_rule.csv":
            raise PermissionError("the file is open")
        real(source, target)

    with monkeypatch.context() as mp:
        mp.setattr(D.os, "replace", stop)
        with pytest.raises(SystemExit, match="the set is mixed"):
            run()
    assert [(world / p).exists() for p in OUTPUTS] == [True, True, False]
    first = [(world / p).read_bytes() for p in OUTPUTS[:2]]
    run()
    assert [(world / p).read_bytes() for p in OUTPUTS[:2]] == first and (world / C.OUT).exists()
