"""The contiguous check of A9 section 8 (e). Synthetic data only; test 2 reads the committed rankings."""
import json
import os
import shutil
from itertools import product
from unittest import mock

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt import protocol as P
from iomt.contracts import features_for
from iomt.detectors import make
from iomt.detectors.calibrate import calibrate_with
from iomt.experiments import contiguous_check as C
from iomt.experiments import delay as D
from iomt.experiments import stats_inputs as SI
from iomt.streams import load
from iomt.validity import run_length_k as K
from small_grid import small_grid_test
from test_iat_check import (benign, commit, edit_csv, module_changed, never_committed, only_at_head, put, spy)


def test_the_calibration_is_the_contiguous_candidate():
    assert C.calibration(P.load()) == {"method": "contiguous"}


def test_a_protocol_without_the_candidate_stops():
    cfg = P.load()
    cfg["detectors"]["calibration"]["candidates"] = [W.CALIB]
    with pytest.raises(SystemExit, match="not exactly one contiguous"):
        C.calibration(cfg)


def test_the_expected_passes_are_155():
    cfg = P.load()
    got = C.expected(cfg)
    assert len(got) == 155
    assert sorted(key for key in got if key[2] == 39) == [("none", "none", 39, s) for s in range(5)]
    assert sum(key[1] == "recon" and key[2] < 39 for key in got) == 150
    assert got.items() <= D.expected_passes(cfg).items()


# --- by hand: the full grid ---------------------------------------------------------------------

def by_hand(alarms=lambda device: 10):
    """12 recon attacks, one on each device, and one attack of another family. rho rises with the attack.

    alarms: the alarm count of a device below k = 39; at k = 39 each device has 10."""
    cfg = P.load()
    selectors = P.require(cfg, "selection.selectors")
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < 39]
    arms = [("none", 39), *product(selectors, ks)]
    delays, pooled, attacks = [], [], [{"attack_id": "other", "device_id": "d00", "family": "arp_spoofing"}]
    for i in range(12):
        attack, device = f"x{i:02d}", f"d{i:02d}"
        attacks.append({"attack_id": attack, "device_id": device, "family": "recon"})
        for selector, k in arms:
            held = "none" if k == 39 else "recon"
            delays += [{"attack_id": attack, "device_id": device, "family": "recon", "held_out_family": held,
                        "detector": "conformal_e", "selector": selector, "k": k, "seed": seed,
                        "delay_s": 100.0 if k == 39 else 110.0 + 5 * i, "detected_within_horizon": True,
                        "censoring_value_s": 1800.0, "delay_origin_t": 0.0, "attacker_active_s": 1800.0,
                        "observable_s": 3600.0} for seed in P.require(cfg, "selection.seeds")]
            n = 10 if k == 39 else alarms(device)
            pooled.append({"device_id": device, "detector": "conformal_e", "selector": selector,
                           "held_out_family": held, "k": k, "audit_blocks": 1000, "alarms": n, "E": 40.0,
                           "ratio": 1000 / n / 100, "false_alarms_per_hour": 1.0, "calibration_reached": True,
                           "not_confirmed": False})
    attacks = pd.DataFrame(attacks).assign(counts=True, capture_id=lambda t: t.attack_id,
                                           first_attacker_packet_after_capture_start_s=0.5)
    # in another order than the tests, and with rows of another analysis: only (selector, k) may join them
    rq1 = pd.DataFrame([{"analysis": analysis, "selector": s, "k": k, "n_admitted": j, "n": 100 * j + extra,
                         "n_devices": 7, "devices": f"{s}{k}", "ratio_median": 1.5, "hl_ratio": 1.25,
                         "hl_ci_low": 1.0, "hl_ci_high": 2.0, "p_diff_holm": 0.01, "p_tost_holm": 0.5,
                         "diff_result": "H0 rejected", "tost_result": "equivalence not shown"}
                        for analysis, extra in (("secondary", 1), ("primary", 0))
                        for j, (s, k) in enumerate(reversed(list(product(selectors, ks))))])
    pairs = K.pairs(pd.DataFrame(pooled), K.band_from(cfg))
    return pd.DataFrame(delays), pairs, attacks, rq1


def test_the_30_tests_by_hand():
    cfg = P.load()
    delays, pairs, attacks, rq1 = by_hand()
    rho, table = C.result(cfg, delays, pairs, attacks, rq1)
    assert len(table) == 30 and set(table.detector) == {"conformal_e"} and set(table.family) == {"recon"}
    assert set(table.n) == {12}
    assert table.p_diff_holm.tolist() == pytest.approx([30 * 2 / 4096] * 30)        # 0.0146
    assert set(table.diff_result) == {"H0 rejected"}
    assert set(table.analysis) == {"contiguous_calibration"} and set(table.calibration) == {"contiguous"}
    assert set(table.audit_split) == {"not blind (seen 11 Nov, protocol f5db6416, commit 8e0df96)"}
    assert len(rho) == 12 * 30 and set(rho.detector) == {"conformal_e"} and set(rho.family) == {"recon"}
    want = rq1[rq1.analysis == "primary"].set_index(["selector", "k"])
    for row in table.to_dict("records"):
        primary = want.loc[(row["selector"], row["k"])]
        assert {c: row[f"primary_{c}"] for c in C.PRIMARY_COLUMNS} == {c: primary[c] for c in C.PRIMARY_COLUMNS}


def test_a_device_outside_the_band_leaves_the_test():
    """At k = 39 each device has 10 alarms. 8 alarms give the ratio 1.25 (in the band), 7 give 1.43."""
    cfg = P.load()
    rho, table = C.result(cfg, *by_hand(lambda device: 7 if device == "d11" else 8))
    assert cfg == P.load()                                                  # the caller's cfg is not changed
    assert set(rho.status[rho.device_id == "d11"]) == {"unmatched_band"}
    assert set(rho.status[rho.device_id != "d11"]) == {"matched"}
    assert set(table.n) == {11} and not table.devices.str.contains("d11").any()
    assert table.primary_n.tolist() == C.result(cfg, *by_hand())[1].primary_n.tolist()


def test_the_command_has_its_own_folder():
    assert C.RAW == K.RAW.parent / "contiguous_check" != K.RAW


# --- the synthetic repository -------------------------------------------------------------------

HEAD = "| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n"


def changelog(root, own="A, B", statistics="A, B"):
    """One signed row for the module, stats.py and primary_test.py; own=None leaves the module row out."""
    rows = [f"| 2027-01-02 | 2 | {name}, {path}. SHA-256 {P.sha256(root / path)}. | y | {who} | none |\n"
            for name, path, who in ((C.ROW, C.MODULE, own), ("Statistics code", SI.STATS, statistics),
                                    ("Primary test code", SI.PRIMARY, "A, B")) if who]
    put(root, "protocol/CHANGELOG.md", HEAD + "".join(rows))
    commit(root)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """delay_world with its delays, then what this command also needs: capture ids, the statistics, the signed rows."""
    root = W.build(tmp_path_factory.mktemp("built"))
    with pytest.MonkeyPatch.context() as mp:
        W.patch(mp, root)
        D.run(W.test_cfg(), jobs=1)
    edit_csv(root, D.ATTACKS_CSV, lambda t: t.assign(capture_id="cap_" + t.attack_id), committed=False)
    put(root, SI.STATS, "# stats.py of the world\n")      # in the commit that makes the statistics
    put(root, SI.PRIMARY, "# primary_test.py of the world\n")
    put(root, "requirements.txt", (K.REPO_ROOT / "requirements.txt").read_text(encoding="utf-8-sig"))
    W.git(root, "add", "src", "requirements.txt")
    W.commit(root)
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": W.PLAN, "a10_sha256": W.A10,
            "git_sha": W.git(root, "rev-parse", "HEAD")}
    cell = {"analysis": "primary", "selector": "mi", "k": 6, "n_admitted": 9, "n": 8, "n_devices": 7,
            "devices": "a;b", "ratio_median": 1.2345678901234567, "hl_ratio": 1.25, "hl_ci_low": 1.0,
            "hl_ci_high": 2.0, "p_diff_holm": 0.01, "p_tost_holm": 0.5, "diff_result": "H0 rejected",
            "tost_result": "equivalence not shown"} | tags
    put(root, C.RQ1_CSV, pd.DataFrame([cell, cell | {"analysis": "secondary", "n": 99}]).to_csv(index=False))
    put(root, SI.RHO_CSV, pd.DataFrame([tags]).to_csv(index=False))
    put(root, C.MODULE, C.__loader__.get_data(C.__file__).decode("utf-8"))
    changelog(root)
    return root


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    W.patch(monkeypatch, root)
    for module, name, value in (
            (K, "CHANGELOG", root / "protocol" / "CHANGELOG.md"),
            (C, "RAW", root / "results" / "raw" / "contiguous_check"),
            (C.S, "primary_test", small_grid_test()),          # this world has one cell
            (load, "benign_segments", lambda: benign(root)), (K, "device_roles", lambda: {})):
        monkeypatch.setattr(module, name, value)
    with mock.patch.dict(os.environ):       # a pooled run leaves its thread variables set
        yield root


def tables(root):
    return [(root / p).read_bytes() for p in (C.RHO_OUT, C.OUT)]


def remove_tables(root):
    for path in (C.RHO_OUT, C.OUT):
        (root / path).unlink()


def body(path):
    return json.loads(path.read_bytes().split(b"\n", 1)[1])


# --- 5: the oracle ------------------------------------------------------------------------------

def test_with_the_primary_calibration_the_delays_and_alarms_are_the_committed_ones(world, monkeypatch):
    """The world's own passes use mbb10. With that candidate the command must give the committed numbers."""
    monkeypatch.setattr(C, "METHOD", "mbb")
    cfg = W.test_cfg()
    cfg["detectors"]["calibration"]["candidates"] = [W.CALIB]
    C.run(cfg, jobs=1)

    got = {}
    for path in C.RAW.glob("*.json"):
        _, _, k, seed = path.stem.split("__")
        got |= {(r["attack_id"], int(k[1:]), int(seed[1:])): r for r in body(path)["rows"]
                if r["detector"] == "conformal_e"}
    t = pd.read_csv(world / D.table_paths(False)[0].relative_to(world))
    want = t[(t.family == "recon") & (t.detector == "conformal_e")]
    assert len(got) == len(want) == 8                                   # two attacks, two arms, two seeds
    for row in want.itertuples():
        mine = got[row.attack_id, row.k, row.seed]
        np.testing.assert_array_equal(mine["delay_s"] if mine["delay_s"] is not None else np.nan, row.delay_s)
        assert (mine["censored"], mine["censoring_value_s"]) == (not row.detected_within_horizon,
                                                                 row.censoring_value_s)

    pairs = D.committed_csv(W.git(world, "rev-parse", "HEAD"), D.PAIRS_CSV)     # status is set by hand there
    pairs = pairs[(pairs.detector == "conformal_e") & (pairs.held_out_family == "recon")].set_index("device_id")
    rho = pd.read_csv(world / C.RHO_OUT)
    assert len(rho) == 2 and rho.alarms.sum() > 0
    assert rho.alarms.tolist() == pairs.alarms.loc[rho.device_id].tolist()
    assert rho.alarms_39.tolist() == pairs.alarms_39.loc[rho.device_id].tolist()


# --- 6: the thresholds --------------------------------------------------------------------------

def test_each_threshold_is_the_contiguous_one(world):
    C.run(W.test_cfg(), jobs=1)
    cfg = W.test_cfg()
    gamma = float(P.require(cfg, "detectors.nominal_arl_windows")) / 10
    saved, differs = sorted(C.RAW.glob("*.npz")), 0
    assert len(saved) == 4                                              # k = 39 and recon k = 6, two seeds
    for path in saved:
        selector, family, k, seed = path.stem.split("__")
        key = (selector, family, int(k[1:]), int(seed[1:]))
        mine, primary = K.read_pass(*key, C.RAW), K.read_pass(*key, K.RAW)
        assert mine["tags"]["calibration_method"] == "contiguous"
        assert body(path.with_suffix(".json"))["tags"]["calibration_method"] == "contiguous"
        for dev, d in mine["devices"].items():
            rng = np.random.default_rng()
            rng.bit_generator.state = d["rng_state"]
            for name in cfg["detectors"]["names"]:                      # one generator, in the order of the audit
                det = make(name, cfg).fit_reference(np.concatenate(d["ref"]))
                h = calibrate_with(det, d["tune"], gamma, rng, method="contiguous")["h"]
                det.prepare(np.concatenate(d["audit"]), rng)
                assert d["detectors"][name]["h"] == h
                differs += h != primary["devices"][dev]["detectors"][name]["h"]
    assert differs


def test_the_tables_come_from_the_contiguous_files(world):
    """Both arms, k = 39 too: the alarms of the saved passes and the delays of the checkpoints of this command."""
    C.run(W.test_cfg(), jobs=1)
    rows = pd.concat([pd.read_csv(p) for p in C.RAW.glob("*.csv")])
    rows = rows[(rows.detector == "conformal_e") & (rows.threshold_mode == "calibrated")]
    alarms = rows.groupby(["device_id", "k"]).alarms.sum()
    saved = pd.DataFrame([r | {"k": int(p.stem.split("__")[2][1:])} for p in C.RAW.glob("*.json")
                          for r in body(p)["rows"] if r["detector"] == "conformal_e"])
    delays = saved.assign(v=saved.delay_s.astype(float).fillna(saved.censoring_value_s)).groupby(
        ["attack_id", "k"]).v.mean()

    rho = pd.read_csv(world / C.RHO_OUT)
    for column, delay, k in (("alarms", "delay_k_s", 6), ("alarms_39", "delay_39_s", 39)):
        assert rho[column].tolist() == [alarms[device, k] for device in rho.device_id]
        assert rho[delay].tolist() == [delays[attack, k] for attack in rho.attack_id]

    # the primary k = 39 arm has other values here, so a table that takes it does not pass
    pairs = pd.read_csv(world / D.PAIRS_CSV)
    pairs = pairs[(pairs.detector == "conformal_e") & (pairs.held_out_family == "recon")].set_index("device_id")
    assert rho.alarms_39.tolist() != pairs.alarms_39.loc[rho.device_id].tolist()
    primary = pd.read_csv(world / D.table_paths(False)[0].relative_to(world))
    primary = primary[(primary.k == 39) & (primary.detector == "conformal_e") & (primary.family == "recon")]
    primary = primary.assign(v=primary.delay_s.fillna(primary.censoring_value_s)).groupby("attack_id").v.mean()
    assert rho.delay_39_s.tolist() != primary.loc[rho.attack_id].tolist()


# --- 7: no mix with the primary passes ----------------------------------------------------------

def plant(world, **extra):
    """Save the k = 39, seed 0 pass of the command with the mbb10 thresholds, the tags of HEAD and extra."""
    cfg = W.test_cfg()
    ctx = {"cfg": cfg, "segments": benign(world), "calib": W.CALIB, "b": 10, "roles": {},
           "tags": D.guard() | extra, "folder": C.RAW}
    K._one_pass(ctx, ("none", "none", features_for(cfg), 0))


def primary_files():
    return {p: p.read_bytes() for p in K.RAW.iterdir()}


def test_a_saved_pass_without_the_new_tag_is_computed_again(world, monkeypatch):
    plant(world)
    before, computed = primary_files(), spy(monkeypatch, K, "audit_pass")
    C.run(W.test_cfg(), jobs=1)
    assert len(computed) == 4
    assert K.read_pass("none", "none", 39, 0, C.RAW)["tags"]["calibration_method"] == "contiguous"
    rows = pd.read_csv(C.RAW / "none__none__k39__s0.csv")
    assert set(rows.calibration[rows.threshold_mode == "calibrated"]) == {"contiguous"}
    assert primary_files() == before


def test_a_saved_pass_of_another_calibration_stops_the_run(world, monkeypatch):
    plant(world, calibration_method="contiguous")
    before, units = primary_files(), spy(monkeypatch, D, "run_unit")
    with pytest.raises(SystemExit, match="none__none__k39__s0: the pass has another calibration than contiguous"):
        C.run(W.test_cfg(), jobs=1)
    assert not units and not (world / C.OUT).exists() and not (world / C.RHO_OUT).exists()
    assert primary_files() == before


# --- 8: the draws -------------------------------------------------------------------------------

def test_the_draw_keys_are_those_of_the_primary(world, monkeypatch):
    """A second selector comes first: mi then has the index 1, so one fixed index does not pass."""
    for path in (world / "results" / "rankings").glob("mi__*.json"):
        ranking = json.loads(path.read_text(encoding="utf-8")) | {"selector": "other"}
        path.with_name(path.name.replace("mi__", "other__")).write_text(json.dumps(ranking), encoding="utf-8")
    edit_csv(world, C.RQ1_CSV, lambda t: pd.concat([t, t.assign(selector="other")]))
    cfg = W.test_cfg()
    cfg["selection"]["selectors"] = ["other", "mi"]
    keys = spy(monkeypatch, D, "delay_rng")
    C.run(cfg, jobs=1)
    ids = sorted(W.ORIGINS)                                             # all four counted attacks
    recon = [ids.index(a) for a in ids if a.startswith("recon")]
    # (seed, attack, selector, family, k): recon is family 2 of the full cfg, and k = 39 uses (0, 0)
    assert set(keys) == {(seed, a, selector, family, k) for seed in (0, 1) for a in recon
                         for selector, family, k in ((0, 2, 6), (1, 2, 6), (0, 0, 39))}


# --- 9: stop and resume -------------------------------------------------------------------------

def test_a_stopped_run_resumes_to_the_same_bytes(world, monkeypatch):
    def dies_at_the_second(module, name):
        calls, real = [], getattr(module, name)

        def stop(*a, **kw):
            calls.append(a)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return real(*a, **kw)

        monkeypatch.setattr(module, name, stop)
        with pytest.raises(KeyboardInterrupt):
            C.run(W.test_cfg(), jobs=1)
        monkeypatch.setattr(module, name, real)
        assert not (world / C.OUT).exists()

    C.run(W.test_cfg(), jobs=1)
    unbroken = tables(world)
    remove_tables(world)
    shutil.rmtree(C.RAW)

    dies_at_the_second(K, "audit_pass")
    assert len(list(C.RAW.glob("*.npz"))) == 1 and not list(C.RAW.glob("*.json"))
    dies_at_the_second(D, "run_unit")
    assert len(list(C.RAW.glob("*.npz"))) == 4 and len(list(C.RAW.glob("*.json"))) == 1
    passes, units = spy(monkeypatch, K, "audit_pass"), spy(monkeypatch, D, "run_unit")
    C.run(W.test_cfg(), jobs=1)
    assert not passes and len(units) == 3 and tables(world) == unbroken


def test_a_run_stopped_between_its_two_tables_resumes(world, monkeypatch):
    C.run(W.test_cfg(), jobs=1)
    unbroken = tables(world)
    remove_tables(world)
    real = os.replace

    def stop(src, dst):
        if os.path.basename(dst) == "contiguous_check.csv":
            raise KeyboardInterrupt
        real(src, dst)

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", stop)
        with pytest.raises(KeyboardInterrupt):
            C.run(W.test_cfg(), jobs=1)
    assert (world / C.RHO_OUT).exists() and not (world / C.OUT).exists()
    C.run(W.test_cfg(), jobs=1)
    assert tables(world) == unbroken


def test_two_jobs_give_the_same_tables_as_one(world):
    C.run(W.test_cfg(), jobs=1)
    one = tables(world)
    remove_tables(world)
    shutil.rmtree(C.RAW)
    C.run(W.test_cfg(), jobs=2)
    assert tables(world) == one


# --- 10: the guard ------------------------------------------------------------------------------

def older_statistics(root):
    """stats_rq1.csv from another commit of the history than stats_rho.csv."""
    first = W.git(root, "rev-list", "--max-parents=0", "HEAD")
    edit_csv(root, C.RQ1_CSV, lambda t: t.assign(git_sha=first))


def primary_rows(change):
    """stats_rq1.csv with other rows or columns, committed."""
    return lambda root: edit_csv(root, C.RQ1_CSV, change)


def another_version(root):
    path = root / "requirements.txt"
    put(root, "requirements.txt", path.read_text(encoding="utf-8").replace("statsmodels==", "statsmodels==0."))
    W.git(root, "add", "requirements.txt")
    commit(root)


NOT_ONE = "stats_rq1.csv: not exactly one primary row for each selector and k"
GUARDS = {
    "no primary row": (primary_rows(lambda t: t[t.analysis != "primary"]), NOT_ONE),
    "two primary rows": (primary_rows(lambda t: pd.concat([t, t[t.analysis == "primary"]])), NOT_ONE),
    "no primary column": (primary_rows(lambda t: t.drop(columns="hl_ratio")), NOT_ONE),
    "another version": (another_version, "versions differ from requirements.txt: statsmodels"),
    "no code row": (lambda r: changelog(r, own=None), "exactly one Contiguous check code row"),
    "unsigned code row": (lambda r: changelog(r, own="A"), "the Contiguous check code row is not approved"),
    "module changed after the row": (lambda r: module_changed(r, C.MODULE), "exactly one hash"),
    "stats_rq1.csv not committed": (never_committed(C.RQ1_CSV), "stats_rq1.csv is not committed"),
    "stats_rho.csv not committed": (never_committed(SI.RHO_CSV), "stats_rho.csv is not committed"),
    "two statistics commits": (older_statistics, "stats_rq1.csv and .*stats_rho.csv are not from one commit"),
    "output on disk": (lambda r: put(r, C.OUT, "x\n"), "contiguous_check.csv exists"),
    "output at HEAD": (only_at_head(C.OUT), "contiguous_check.csv is at HEAD"),
    "rho table at HEAD": (only_at_head(C.RHO_OUT), "contiguous_check_rho.csv is at HEAD"),
}


@pytest.mark.parametrize("case", GUARDS)
def test_a_guard_stops_before_any_stream_is_read(world, monkeypatch, case):
    reads = [spy(monkeypatch, module, name) for module, name in (
        (pd, "read_parquet"), (load, "benign_segments"), (D, "stream_index"), (K, "audit_pass"), (D, "run_unit"))]
    change, message = GUARDS[case]
    change(world)
    before = sorted((world / "results").rglob("*contiguous_check*"))
    with pytest.raises(SystemExit, match=message):
        C.run(W.test_cfg(), jobs=1)
    assert reads == [[]] * 5
    assert sorted((world / "results").rglob("*contiguous_check*")) == before


# --- 11: the command ----------------------------------------------------------------------------

def test_the_command_writes_the_two_tables_and_no_other(world, monkeypatch):
    cfg = W.test_cfg()
    monkeypatch.setattr(P, "load", lambda: cfg)
    head = D.guard()["git_sha"]
    agg = world / "results" / "aggregated"
    before = primary_files(), {p: p.read_bytes() for p in agg.iterdir()}
    C.main(["run", "--jobs", "1"])
    assert primary_files() == before[0]
    assert {p: p.read_bytes() for p in agg.iterdir() if p in before[1]} == before[1]
    assert sorted(p.name for p in agg.iterdir() if p not in before[1]) == ["contiguous_check.csv",
                                                                           "contiguous_check_rho.csv"]
    table, rho = pd.read_csv(world / C.OUT), pd.read_csv(world / C.RHO_OUT)
    assert table[["detector", "selector", "family", "k"]].values.tolist() == [["conformal_e", "mi", "recon", 6]]
    assert (table.analysis[0], table.calibration[0]) == ("contiguous_calibration", "contiguous")
    want = pd.read_csv(world / C.RQ1_CSV).iloc[0]
    assert {c: table[f"primary_{c}"][0] for c in C.PRIMARY_COLUMNS} == {c: want[c] for c in C.PRIMARY_COLUMNS}
    assert rho.attack_id.tolist() == ["recon__c__a", "recon__c__b"] and set(rho.selector) == {"mi"}
    for t in (table, rho):
        assert set(t.git_sha) == {head} and set(t.protocol_sha256) == {P.sha256()}
        assert set(t.plan_sha256) == {W.PLAN} and set(t.a10_sha256) == {W.A10}


def test_the_command_runs_with_four_jobs_by_default(monkeypatch):
    seen = []
    monkeypatch.setattr(C, "run", lambda cfg, jobs: seen.append(jobs))
    C.main(["run"])
    C.main(["run", "--jobs", "2"])
    assert seen == [4, 2]
