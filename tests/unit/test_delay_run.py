"""delay.run on a synthetic repository: outputs, pool, checkpoints, reference subsets, placebo rho."""
import json
import math
import os
import shutil
from dataclasses import fields
from pathlib import Path
from unittest import mock

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt.contracts import DelayRecord
from iomt.experiments import delay as D
from iomt.validity import run_length_k as K

OUTPUTS = ("aggregated/delay.csv", "aggregated/delay_placebo.csv", "aggregated/delay_placebo_rho.csv",
           "raw/delay/placebo_onsets_seed_mean.csv")
REFERENCE_OUTPUTS = ("aggregated/delay_reference.csv", "aggregated/delay_placebo_reference.csv")
TAGS = ["protocol_sha256", "plan_sha256", "a10_sha256", "git_sha"]
INDEX = {"draw_01": 5, "number_only": 25}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    return W.build(tmp_path_factory.mktemp("built"))


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    W.patch(monkeypatch, root)
    with mock.patch.dict(os.environ):       # a pooled run leaves its thread variables set
        yield root


def read(root, name):
    return pd.read_csv(root / "results" / name)


def outputs(root, names=OUTPUTS):
    return [(root / "results" / name).read_bytes() for name in names]


def reference_kw(root):
    return {"folder": root / D.REFERENCE_RAW, "selector_index": INDEX}


def checkpoint_onsets(root, stem, attack):
    """(segment, t) -> (conformal_e placebo delay, censoring value), from the checkpoint file of one seed."""
    body = (root / "results" / "raw" / "delay" / f"{stem}.json").read_bytes().split(b"\n", 1)[1]
    [row] = [r for r in json.loads(body)["rows"] if r["attack_id"] == attack and r["detector"] == "conformal_e"]
    p = row["placebo"]
    return {(s, t): (d, row["censoring_value_s"]) for s, t, d in zip(p["segment"], p["t"], p["delay_s"])}


def expected_rho(root, family, attack):
    """(rho, kept onsets, onsets) of one attack at k = 6, by hand from the per-seed checkpoints."""
    arms = []
    for stem in (f"mi__{family}__k6", "none__none__k39"):
        seeds = [checkpoint_onsets(root, f"{stem}__s{s}", attack) for s in (0, 1)]
        arms.append({at: (sum(c if math.isnan(d) else d for d, c in (x[at] for x in seeds)) / 2,
                          any(math.isnan(x[at][0]) for x in seeds)) for at in seeds[0]})
    low, full = arms
    ratios = [low[at][0] / full[at][0] for at in low if not (low[at][1] and full[at][1])]
    return float(np.median(ratios)) if ratios else np.nan, len(ratios), len(low)


def spy(monkeypatch, name):
    calls, real = [], getattr(D, name)
    monkeypatch.setattr(D, name, lambda *a: calls.append(a) or real(*a))
    return calls


def test_run_end_to_end(world, monkeypatch):
    fits = spy(monkeypatch, "fit_score")
    D.run(W.test_cfg(), jobs=1)
    t = read(world, "aggregated/delay.csv")
    assert list(t.columns) == [f.name for f in fields(DelayRecord)] + TAGS
    run_tags = D.guard()
    for name in OUTPUTS:
        table = read(world, name)
        assert list(table.columns)[-4:] == TAGS
        assert all((table[c] == run_tags[c]).all() for c in TAGS), name
    assert len(t) == 4 * 3 * (2 + 2)                    # attacks x detectors x (k = 39 and k = 6, two seeds)
    assert not t.duplicated(["attack_id", "detector", "selector", "held_out_family", "k", "seed"]).any()
    full = t[t.k == 39]
    assert set(full.selector) == set(full.held_out_family) == {"none"} and len(full) == 4 * 3 * 2
    assert (t[t.k == 6].held_out_family == t[t.k == 6].family).all() and set(t[t.k == 6].selector) == {"mi"}

    planted = t[(t.detector == "threshold") & (t.attack_id != W.FAKE)]
    assert (planted.delay_s == 10 - planted.delay_origin_t % 10).all() and planted.detected_within_horizon.all()
    assert sorted(planted.delay_s.unique()) == [6.0, 7.0, 8.0]
    hit = t[t.detected_within_horizon]
    assert (hit.alarm_t - hit.delay_origin_t == hit.delay_s).all()
    miss = t[~t.detected_within_horizon]
    assert miss.delay_s.isna().all() and miss.alarm_t.isna().all()
    assert (t.censoring_value_s == W.N_CAPTURE - t.delay_origin_t).all()
    assert (t.delay_origin_t == t.attack_id.map(W.ORIGINS)).all() and (t.onset_t == 0).all()
    np.testing.assert_allclose(t.benign_hours, (t.delay_origin_t // 10) * 10 / 3600)
    assert (t.calibration_reached == (t.detector != "cusum")).all()
    assert (t.last_attacker_t == t.delay_origin_t + 20).all() and (t.attacker_active_s == 20.25).all()
    assert (t.observable_s == W.N_CAPTURE - 0.25 - (t.delay_origin_t + 0.5)).all()
    assert (t.stream_id == "attack__" + t.attack_id).all() and (t.device_id == t.attack_id.str[-1]).all()

    # one fit per device with attacks in the unit: k = 39 and recon have two devices, the other families one
    assert len(fits) == 2 * (2 + 2 + 1 + 1)

    p = read(world, "aggregated/delay_placebo.csv")
    assert len(p) == 4 * (2 + 2) and set(p.detector) == {"conformal_e"} and (p.n_onsets == 5).all()
    mean = read(world, "raw/delay/placebo_onsets_seed_mean.csv")
    assert len(mean) == 4 * 2 * 5                       # attacks x (k = 39, k = 6) x onsets, seeds averaged
    rho = read(world, "aggregated/delay_placebo_rho.csv")
    columns = ["attack_id", "device_id", "selector", "held_out_family", "k"]
    assert list(rho.columns) == columns + ["placebo_rho", "n_onsets_kept", "n_onsets"] + TAGS
    # conformal_e matches device a only; arp_spoofing has no attack on it
    assert rho[columns].values.tolist() == [["malformed_mqtt__c__a", "a", "mi", "malformed_mqtt", 6],
                                            ["recon__c__a", "a", "mi", "recon", 6]]
    for row in rho.itertuples():
        want, kept, n = expected_rho(world, row.held_out_family, row.attack_id)
        assert (row.n_onsets_kept, row.n_onsets) == (kept, n)
        np.testing.assert_allclose(row.placebo_rho, want)
    # malformed_mqtt at onset 360 misses in one seed only, so it is censored in both arms and dropped
    assert rho.n_onsets_kept.iloc[0] == 0 and np.isnan(rho.placebo_rho.iloc[0])
    assert rho.n_onsets_kept.sum()                                      # at least one attack has a value


def test_fake_attack_from_audit_windows_equals_its_placebo(tmp_path, monkeypatch):
    """The reserve rows and the capture repeat audit windows, so the run's sequence is the placebo slice at onset
    t = L. With one draw stream for both, the delays must be equal."""
    monkeypatch.setattr(D, "_rng", lambda *a: np.random.default_rng(0))
    root = W.build(tmp_path / "w", conformal_h=9.0)
    W.patch(monkeypatch, root)
    D.run(W.test_cfg(), jobs=1)
    t = read(root, "aggregated/delay.csv")
    real = t[(t.attack_id == W.FAKE) & (t.detector == "conformal_e")].set_index(["k", "seed"]).delay_s
    seen = []
    for (k, seed), delay in real.items():
        stem = f"none__none__k39__s{seed}" if k == 39 else f"mi__recon__k6__s{seed}"
        body = (root / "results" / "raw" / "delay" / f"{stem}.json").read_bytes().split(b"\n", 1)[1]
        rows = [r for r in json.loads(body)["rows"] if r["attack_id"] == W.FAKE and r["detector"] == "conformal_e"]
        p = rows[0]["placebo"]
        at = [d for s, onset, d in zip(p["segment"], p["t"], p["delay_s"]) if (s, onset) == (1, 359 + 3)]
        np.testing.assert_equal(at, [delay])
        seen.append(delay)
    assert any(not math.isnan(d) for d in seen)


def test_three_jobs_and_an_interrupted_run_give_the_same_bytes(world, monkeypatch):
    D.run(W.test_cfg(), jobs=3)
    pooled = outputs(world)
    shutil.rmtree(world / "results" / "raw" / "delay")
    for name in OUTPUTS[:3]:
        (world / "results" / name).unlink()

    calls, real = [], D.run_unit

    def dies_at_the_third(spec):
        if len(calls) == 2:
            raise KeyboardInterrupt
        calls.append(spec["key"])
        real(spec)

    monkeypatch.setattr(D, "run_unit", dies_at_the_third)
    with pytest.raises(KeyboardInterrupt):
        D.run(W.test_cfg(), jobs=1)
    assert not (world / "results" / "aggregated" / "delay.csv").exists()
    monkeypatch.setattr(D, "run_unit", real)
    done = spy(monkeypatch, "run_unit")
    D.run(W.test_cfg(), jobs=1)
    assert len(done) == 6 and outputs(world) == pooled


def test_only_a_damaged_or_stale_checkpoint_is_recomputed(world, monkeypatch):
    D.run(W.test_cfg(), jobs=1)
    first = outputs(world)
    done = spy(monkeypatch, "run_unit")
    D.run(W.test_cfg(), jobs=1)
    assert done == [] and outputs(world) == first

    checkpoint = world / "results" / "raw" / "delay" / "mi__recon__k6__s1.json"
    good = checkpoint.read_bytes()
    at = good.index(b'"censoring_value_s": 1') + len(b'"censoring_value_s": ')
    for damaged in (good[:at] + b"9" + good[at + 1:], good[: len(good) // 2], b"", None):
        done.clear()
        checkpoint.unlink() if damaged is None else checkpoint.write_bytes(damaged)
        D.run(W.test_cfg(), jobs=1)
        assert [a[0]["key"] for a in done] == [("mi", "recon", 6, 1)] and outputs(world) == first

    npz = K.RAW / "mi__recon__k6__s1.npz"               # same content, other bytes: the input hash changes
    with np.load(npz) as z:
        arrays = dict(z)
    with open(npz, "wb") as f:
        np.savez_compressed(f, **arrays)
    done.clear()
    D.run(W.test_cfg(), jobs=1)
    assert [a[0]["key"] for a in done] == [("mi", "recon", 6, 1)] and outputs(world) == first

    before = D.guard()["git_sha"].encode()
    W.commit(world)                                     # another HEAD: every checkpoint is stale
    head = D.guard()["git_sha"].encode()
    done.clear()
    D.run(W.test_cfg(), jobs=1)
    assert len(done) == 8 and head != before
    assert outputs(world) == [data.replace(before, head) for data in first]     # only the git_sha column moves


def test_a_refusal_in_a_worker_reaches_the_caller(world):
    npz = K.RAW / "mi__recon__k6__s1.npz"
    with np.load(npz) as z:
        arrays = dict(z)
    arrays["d0_tune_0"] = np.nextafter(arrays["d0_tune_0"], 1.0)
    with open(npz, "wb") as f:
        np.savez(f, **arrays)
    with pytest.raises(SystemExit, match="(?s)refitted tune.*no output table was written"):
        D.run(W.test_cfg(), jobs=3)
    assert not any((world / "results" / name).exists() for name in OUTPUTS)


def test_reference_without_any_reference_pass_says_what_is_missing(world):
    for npz in (world / D.REFERENCE_RAW).glob("*.npz"):
        npz.unlink()
    with pytest.raises(SystemExit) as stop:
        D.run(W.test_cfg(), jobs=1, **reference_kw(world))
    message = str(stop.value)
    assert "\n" not in message and "reference_subsets.py" in message and "RUNBOOK step 9" in message
    assert not any((world / "results" / name).exists() for name in REFERENCE_OUTPUTS)


def test_reference_subsets_go_to_their_own_files(world, monkeypatch):
    keys = spy(monkeypatch, "delay_rng")
    D.run(W.test_cfg(), jobs=1, **reference_kw(world))
    tags = D.guard()
    for name in REFERENCE_OUTPUTS:
        table = read(world, name)
        assert list(table.columns)[-4:] == TAGS and all((table[c] == tags[c]).all() for c in TAGS), name
    t = read(world, "aggregated/delay_reference.csv")
    arm, t = t[t.k == 39], t[t.k < 39]
    assert len(arm) == 4 * 3 and set(arm.selector) == set(arm.held_out_family) == {"none"}     # k = 39, seed 0
    assert len(t) == 2 * 3 * 2                          # recon attacks x detectors x passes
    assert set(t.family) == set(t.held_out_family) == {"recon"} and set(t.seed) == set(arm.seed) == {0}
    assert sorted(set(zip(t.selector, t.k))) == [("draw_01", 6), ("number_only", 1)]
    ids = sorted(W.ORIGINS)
    assert sorted(set(keys)) == sorted(
        [(0, ids.index(a), i, 2, k) for a in ("recon__c__a", "recon__c__b") for i, k in ((5, 6), (25, 1))]
        + [(0, ids.index(a), 0, 0, 39) for a in ids])
    planted = t[(t.detector == "threshold") & (t.attack_id == "recon__c__a") & (t.k == 6)]
    assert planted.delay_s.tolist() == [6.0]
    assert len(read(world, "aggregated/delay_placebo_reference.csv")) == 2 * 2 + 4
    for name in OUTPUTS:
        assert not (world / "results" / name).exists(), name


def test_reference_passes_are_the_121_of_a10_part_m(cfg):
    got = D.expected_passes(cfg, D.REFERENCE_INDEX)
    assert len(got) == 121 and D.REFERENCE_INDEX == {f"draw_{d:02d}": 4 + d for d in range(1, 21)} | {"number_only": 25}
    assert got[("number_only", "recon", 1, 0)] == ["Number"]
    # one draw pinned: the value a/reference-subsets (e180fda) gives for draw 7, k = 12
    assert got[("draw_07", "recon", 12, 0)] == [
        "Header_Length", "fin_flag_number", "syn_flag_number", "syn_count", "fin_count", "DNS", "ICMP", "Tot sum",
        "Max", "AVG", "IAT", "Variance"]


def test_placebo_rho_by_hand():
    def onsets(attack, k, seed, delays):
        selector, family = ("none", "none") if k == 39 else ("mi", "recon")
        return pd.DataFrame({"attack_id": attack, "selector": selector, "held_out_family": family, "k": k, "seed": seed,
                             "segment": 0, "t": [100, 110, 120, 130], "delay_s": delays, "censoring_value_s": 100.0})

    def flat(attack, ratio):
        return [onsets(attack, k, s, [10 * (ratio if k == 6 else 1)] * 4) for k in (6, 39) for s in (0, 1)]

    n = np.nan
    table = pd.concat([
        onsets("x", 6, 0, [20, n, 50, 90]), onsets("x", 6, 1, [40, n, 70, 90]),     # means 30, 100c, 60, 90
        onsets("x", 39, 0, [10, n, 20, 10]), onsets("x", 39, 1, [10, 100, n, 10]),  # means 10, 100c, 60c, 10
        *flat("y", 1), *flat("z", 8),
    ], ignore_index=True)
    pairs = pd.DataFrame({"device_id": ["d", "e", "f"], "detector": "conformal_e", "selector": "mi",
                          "held_out_family": "recon", "k": 6, "status": "matched"})
    attacks = [{"attack_id": a, "device_id": d, "family": "recon"} for a, d in (("x", "d"), ("y", "e"), ("z", "f"))]
    cells = {("mi", "recon", 6)}
    mean, rho = D.placebo_rho(table, pairs, attacks, cells, [0, 1])
    x = mean[(mean.attack_id == "x") & (mean.k == 6)]
    assert x.delay_mean_s.tolist() == [30, 100, 60, 90] and x.censored.tolist() == [False, True, False, False]
    # x: onset 110 is censored in both and dropped; ratios 3, 1, 9, median 3 (onset 120 is censored at 39 only)
    assert rho.values.tolist() == [["x", "d", "mi", "recon", 6, 3.0, 3, 4], ["y", "e", "mi", "recon", 6, 1.0, 4, 4],
                                   ["z", "f", "mi", "recon", 6, 8.0, 4, 4]]
    # only the conformal_e status counts: x is unmatched there, although another detector is matched on its device
    pairs.loc[0, "status"] = "unmatched_band"
    pairs = pd.concat([pairs, pairs.iloc[:1].assign(detector="cusum", status="matched")])
    assert D.placebo_rho(table, pairs, attacks, cells, [0, 1])[1].attack_id.tolist() == ["y", "z"]
    with pytest.raises(SystemExit, match="between seeds"):
        D.placebo_rho(table.iloc[1:], pairs, attacks, cells, [0, 1])
    with pytest.raises(SystemExit, match="between k"):
        D.placebo_rho(table[~((table.k == 39) & (table.t == 120))], pairs, attacks, cells, [0, 1])
    empty = D.placebo_rho(table.iloc[:0], pairs, attacks, cells, [0, 1])[1]
    assert empty.n_onsets.tolist() == empty.n_onsets_kept.tolist() == [0, 0] and empty.placebo_rho.isna().all()


def test_workers_get_one_blas_thread(tmp_path, monkeypatch):
    monkeypatch.setattr(D, "run_unit", W.record_threads)
    names = ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")
    with mock.patch.dict(os.environ, dict.fromkeys(names, "5")):
        D._compute([str(tmp_path / "a"), str(tmp_path / "b")], 2)
    assert {(tmp_path / n).read_text() for n in "ab"} == {"1 1 1"}


@pytest.mark.parametrize("name", OUTPUTS + REFERENCE_OUTPUTS)
def test_a_table_the_command_does_not_rewrite_needs_its_tags(world, monkeypatch, name):
    class Reached(Exception):
        """Every check passed and the run got to the delays."""

    def stop(specs, jobs):
        raise Reached

    monkeypatch.setattr(D, "_compute", stop)
    kw = {} if name in REFERENCE_OUTPUTS else reference_kw(world)       # the command that leaves this table alone
    tags, path = D.guard(), world / "results" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    good = pd.DataFrame([tags, tags])
    good.to_csv(path, index=False)
    with pytest.raises(Reached):                                        # same tags: the run goes on
        D.run(W.test_cfg(), jobs=1, **kw)
    for column in TAGS[:3]:
        for bad in (good.drop(columns=column), good.assign(**{column: [tags[column], "0" * 64]})):
            bad.to_csv(path, index=False)
            with pytest.raises(SystemExit, match="made with other tags"):
                D.run(W.test_cfg(), jobs=1, **kw)
    good.assign(git_sha="0" * 40).to_csv(path, index=False)             # tables committed, so HEAD has moved
    with pytest.raises(Reached):
        D.run(W.test_cfg(), jobs=1, **kw)


def test_each_command_replaces_its_own_tables_and_keeps_the_others_after_a_commit(world):
    D.run(W.test_cfg(), jobs=1)
    D.run(W.test_cfg(), jobs=1, **reference_kw(world))
    W.commit(world)
    head = D.guard()["git_sha"]
    for names, others, kw in ((REFERENCE_OUTPUTS, OUTPUTS, reference_kw(world)), (OUTPUTS, REFERENCE_OUTPUTS, {})):
        kept = outputs(world, others)
        D.run(W.test_cfg(), jobs=1, **kw)
        assert outputs(world, others) == kept
        for name in names:
            assert set(read(world, name).git_sha) == {head}, name


def test_a_set_of_tables_is_written_whole_or_not_at_all(world, monkeypatch):
    real_rho, real_to_csv = D.placebo_rho, pd.DataFrame.to_csv

    def no_rho(*a):
        raise SystemExit("rho failed")

    monkeypatch.setattr(D, "placebo_rho", no_rho)
    with pytest.raises(SystemExit, match="rho failed"):
        D.run(W.test_cfg(), jobs=1)
    assert not any((world / "results" / name).exists() for name in OUTPUTS)
    monkeypatch.setattr(D, "placebo_rho", real_rho)
    D.run(W.test_cfg(), jobs=1)
    old = outputs(world)
    W.commit(world)                                     # other tags: a new set would have other bytes
    written = []

    def disk_full(df, path, *a, **kw):
        written.append(path)
        if len(written) == 3:
            raise OSError("disk full")
        return real_to_csv(df, path, *a, **kw)

    monkeypatch.setattr(pd.DataFrame, "to_csv", disk_full)
    with pytest.raises(SystemExit, match="(?s)disk full.*no table was replaced"):
        D.run(W.test_cfg(), jobs=1)
    assert len(written) == 3 and outputs(world) == old and not list((world / "results").rglob("*.tmp"))


def test_a_table_that_cannot_be_replaced_leaves_a_named_mixed_set(world, monkeypatch):
    D.run(W.test_cfg(), jobs=1)
    old, real = outputs(world), os.replace
    W.commit(world)                                     # other tags: a new set has other bytes

    def locked(src, dst):
        if Path(dst).name == "delay_placebo.csv":       # the second table
            raise PermissionError("open in another program")
        return real(src, dst)

    monkeypatch.setattr(os, "replace", locked)
    said = r"(?s)another program.*replaced: delay\.csv; the set is mixed\. Rerun the same"
    with pytest.raises(SystemExit, match=said):
        D.run(W.test_cfg(), jobs=1)
    assert [a != b for a, b in zip(outputs(world), old)] == [True, False, False, False]
    assert not list((world / "results").rglob("*.tmp"))
    monkeypatch.setattr(os, "replace", real)
    D.run(W.test_cfg(), jobs=1)
    assert {read(world, name).git_sha.iloc[0] for name in OUTPUTS} == {D.guard()["git_sha"]}


def test_only_the_checked_npz_bytes_are_parsed(world, monkeypatch):
    real_read, real = Path.read_bytes, D.run_unit
    good = {path: path.read_bytes() for path in K.RAW.glob("*.npz")}

    def spoiled_once_read(path):
        data = real_read(path)
        if path in good:
            path.write_bytes(b"spoiled")
        return data

    def restored(spec):
        for path, data in good.items():
            path.write_bytes(data)
        real(spec)

    monkeypatch.setattr(Path, "read_bytes", spoiled_once_read)
    monkeypatch.setattr(D, "run_unit", restored)
    D.run(W.test_cfg(), jobs=1)             # a second look at a pass file, by the check or a worker, would find junk
    monkeypatch.setattr(Path, "read_bytes", real_read)
    for path, data in good.items():
        path.write_bytes(data)
    shutil.rmtree(world / "results" / "raw" / "delay")

    def changed_after_the_check(spec):
        with open(spec["folder"] / f"{K._stem(*spec['key'])}.npz", "ab") as f:
            f.write(b"x")
        real(spec)

    monkeypatch.setattr(D, "run_unit", changed_after_the_check)
    with pytest.raises(SystemExit, match="SHA-256 differs from the one checked"):
        D.run(W.test_cfg(), jobs=1)
