"""RQ6 self-audit on synthetic data only. Real streams are blocked by the autouse fixture."""
import builtins
import copy
import io
import json
import pathlib
import subprocess

import numpy as np
import pandas as pd
import pytest

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.detectors.conformal_e import ConformalE
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K
from iomt.validity import self_audit as S

PLAN = "p" * 64
A10 = "a" * 64
REV = "r" * 40
# written out, not taken from the module: 4 cameras and 6 controls (audited), the excluded broker, and a_short,
# which has too little data, so no pass holds it. DEVICES is in sorted order.
CAMERAS = ["Blink_Camera", "Ecobee_Camera", "M1T_Camera", "Owltron_Camera"]
CONTROLS = ["Multifunctional_Pager", "SenseU", "Singcall", "dev_192_168_137_185", "dev_192_168_137_210",
            "dev_192_168_137_59"]
HELD = sorted(CAMERAS + CONTROLS + ["broker"])
DEVICES = sorted(HELD + ["a_short"])
CALIB = {"method": "mbb", "mbb_len_blocks": 10}
ALLOWED = ["device_id", "selector", "held_out_family", "k", "seed", "block_length", "reject", "seconds_to_reject",
           "assessable", "a10_sha256", "passes_git_sha"]


@pytest.fixture(autouse=True)
def no_real_streams(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("a test touched real data")
    for mod, name in ((load, "benign_segments"), (load, "manifest"), (RL, "benign_segments"), (pd, "read_parquet")):
        monkeypatch.setattr(mod, name, boom)


@pytest.fixture(scope="module")
def cfg2():
    """One selector, one family, k in {39, 6}, two seeds: 4 passes."""
    c = copy.deepcopy(P.load())
    c["selection"].update(selectors=["mi"], k_grid=[39, 6], seeds=[0, 1])
    c["attack_set"]["non_flood"] = [{"id": "recon"}]
    c["detectors"]["nominal_arl_windows"] = 300                  # 30 blocks: 900 blocks give 30 expected alarms
    return c


def tags_of(job, **over):
    return {"protocol_sha256": P.sha256(), "plan_sha256": PLAN, "a10_sha256": A10, "git_sha": "3" * 40,
            "selector": job[0],
            "held_out_family": job[1], "k": job[2], "seed": job[3]} | over


def fake_pass(folder, job, devices=HELD, **over):
    """A pass of random block scores in the format of write_pass."""
    rng = np.random.default_rng([job[2], job[3]])
    kept = {d: {p: [rng.normal(size=n) for n in ns] for p, ns in
                (("ref", (150, 50)), ("tune", (200,)), ("audit", (120, 81)))}
            | {"rng_state": json.dumps(np.random.default_rng(job[3]).bit_generator.state),
               "detectors": {"conformal_e": {"h": 123.0, "reached": True}}}
            for d in devices}
    K.write_pass(pd.DataFrame([tags_of(job, **over)]), kept, tags_of(job, **over), ["f"], folder)


def patch(monkeypatch, tmp_path, cfg, raw):
    monkeypatch.setattr(P, "load", lambda: cfg)
    monkeypatch.setattr(S, "guard", lambda: (REV, PLAN, A10))
    monkeypatch.setattr(RL, "block_size", lambda: 10)
    monkeypatch.setattr(RL, "chosen_calibration", lambda c: CALIB)
    monkeypatch.setattr(RL, "load_inventory", lambda: {"hosts": [{"device_id": d, "role": "broker" if d == "broker"
                                                                  else "device"} for d in DEVICES]})
    monkeypatch.setattr(load, "benign_segments", lambda: dict.fromkeys(reversed(DEVICES)))
    monkeypatch.setattr(K, "RAW", raw)
    monkeypatch.setattr(S, "AGG", tmp_path / "agg")
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(S, "CKPT", tmp_path / "ckpt")
    monkeypatch.setattr(K, "AGG", tmp_path / "tables")          # blind asks only that the two pass tables exist
    (tmp_path / "tables").mkdir(exist_ok=True)
    for name in ("run_length_k.csv", "run_length_k_pairs.csv"):
        (tmp_path / "tables" / name).write_text("not a table", encoding="utf-8")


@pytest.fixture
def env(monkeypatch, tmp_path, cfg2):
    for job in S.jobs(cfg2):
        fake_pass(tmp_path / "raw", job)
    patch(monkeypatch, tmp_path, cfg2, tmp_path / "raw")
    monkeypatch.setattr(K, "_git", lambda *a: "")                                # no repository: nothing at HEAD
    return tmp_path


def wealth(*p):
    return np.exp(S.log_wealth(S.to_bins(p)[None])[0])


# --- martingale and level --------------------------------------------------------------------------

def test_wealth_hand_cases():
    assert wealth(0.05) == pytest.approx([1.0], abs=1e-12)                       # no earlier p-value: density 1
    assert wealth(0.05, 0.07)[1] == pytest.approx(1.5114, abs=5e-5)              # same bin: f = 20/11
    assert wealth(0.05, 0.55)[1] == pytest.approx(0.9432, abs=5e-5)              # another bin: f = 10/11
    assert list(S.to_bins([1e-300, 0.1, 0.999, 1.0])) == [0, 1, 9, 9]


def slow_wealth(bins):
    """The script's mixrun for one stream, one step at a time."""
    cnt, w, out = np.zeros(10), np.ones(4), []
    for t, b in enumerate(bins):
        w *= 1 - np.array([0.25, 0.5, 0.75, 1.0]) * (1 - 10 * (cnt[b] + 1) / (t + 10))
        cnt[b] += 1
        out.append(w.mean())
    return np.array(out)


def test_wealth_and_level_match_a_step_by_step_reference():
    p = np.random.default_rng(1).random(47) ** 1.5
    assert wealth(*p) == pytest.approx(slow_wealth(S.to_bins(p)), rel=1e-12)
    for n, block in ((95, 30), (20, 90)):                                        # both wrap around the 47 p-values
        starts = np.random.default_rng(5).integers(0, 47, (200, -(-n // block)))
        maxima = [max(1.0, slow_wealth(S.to_bins(np.array(
            [p[(s + j) % 47] for s in row for j in range(block)][:n]))).max()) for row in starts]
        got = S.bootstrap_level(p, n, block, np.random.default_rng(5))
        assert np.exp(got) == pytest.approx(np.percentile(maxima, 95), rel=1e-10)


def test_level_and_wealth_survive_overflow():
    level = S.bootstrap_level(np.full(50, 0.05), 3000, 30, np.random.default_rng(0))
    assert np.isfinite(level) and level > 800                                    # exp(level) is not a float64
    assert S.seconds_to_reject(np.full(3000, 0.05), level, 10) == 30000.0        # the last block, not never


def test_size_on_independent_p_values_is_near_five_percent():
    rng, reps = np.random.default_rng(11), 600
    hits = sum(S.seconds_to_reject(rng.random(200), S.bootstrap_level(rng.random(2000), 200, 30, rng), 10) is not None
               for _ in range(reps))
    assert 0.02 <= hits / reps <= 0.08                                           # 0.05, Monte Carlo SE 0.009


def test_seconds_to_reject_is_block_index_plus_one():
    p = [0.05] * 6
    assert S.seconds_to_reject(p, np.log(1.5), 10) == 20.0                       # wealth 1, 1.51: block index 1
    assert S.seconds_to_reject(p, float(S.log_wealth(S.to_bins(p)[None])[0, 3]), 10) == 40.0    # at the level counts
    assert S.seconds_to_reject(p, 50.0, 10) is None


# --- p-values, parts, halves -----------------------------------------------------------------------

def slow_p(ref, seq, rng):
    bag, out = list(ref), []
    for s in seq:
        bag.append(s)
        out.append((sum(b > s for b in bag) + rng.random() * sum(b == s for b in bag)) / len(bag))
    return np.array(out)


def test_p_values_use_ref_then_real_order_and_their_own_part(cfg2):
    saved = {"ref": [np.array([3.0, 1.0]), np.array([2.0])], "tune": [np.array([2.0, 5.0]), np.array([0.0])],
             "audit": [np.array([9.0]), np.array([1.0, 1.0])]}
    key = [20260101, 5, 4, 2, 1, 0, 6]
    got = S.pvalue_parts(saved, key, cfg2)
    for i, part in enumerate(("tune", "audit")):
        want = slow_p([3.0, 1.0, 2.0], np.concatenate(saved[part]), np.random.default_rng([*key, i]))
        assert got[i] == pytest.approx(want, rel=1e-12)


def rows_for(monkeypatch, cfg2, tune, audit, job=("none", "none", 39, 0, 0, 0), ref=None):
    ref = np.linspace(0, 1, 400) if ref is None else ref
    ctx = {"cfg": cfg2, "devices": DEVICES, "block_seconds": 10.0, "min_blocks": 900.0}
    data = {"tags": {"git_sha": "3" * 40, "a10_sha256": A10}, "devices": {"SenseU": {"ref": [ref], "tune": [tune], "audit": [audit]}}}
    return S._blind_rows(data, job, ctx)


def test_level_from_tune_and_martingale_on_the_first_half_of_audit(monkeypatch, cfg2):
    rng = np.random.default_rng(2)
    calm = lambda n: rng.random(n)
    odd = lambda n: np.full(n, 5.0)                                              # above every reference score: p near 0
    first = rows_for(monkeypatch, cfg2, calm(400), np.concatenate([odd(300), calm(300)]))
    assert [r["reject"] for r in first] == [True, True]
    second = rows_for(monkeypatch, cfg2, calm(400), np.concatenate([calm(300), odd(300)]))
    assert [r["reject"] for r in second] == [False, False]
    assert [r["seconds_to_reject"] for r in second] == [None, None]


def test_half_rounds_down_and_each_block_length_has_its_part(monkeypatch, cfg2):
    seen = []

    def level(p_tune, n, block, rng):
        seen.append((len(p_tune), n, block, rng.random()))
        return -1.0 if block == 30 else 1e9

    real = S.seconds_to_reject
    lengths = []
    monkeypatch.setattr(S, "bootstrap_level", level)
    monkeypatch.setattr(S, "seconds_to_reject", lambda p, *a: lengths.append(len(p)) or real(p, *a))
    rows = rows_for(monkeypatch, cfg2, np.zeros(9), np.zeros(7), job=("mi", "recon", 6, 3, 2, 1))
    assert lengths == [3, 3] and [(s[0], s[1], s[2]) for s in seen] == [(9, 3, 30), (9, 3, 90)]
    # key: 20260101, 5, seed, device index, selector index, family index, k, part
    assert [s[3] for s in seen] == [np.random.default_rng([20260101, 5, 3, 5, 2, 1, 6, p]).random() for p in (2, 3)]
    assert [(r["block_length"], r["reject"], r["seconds_to_reject"]) for r in rows] == [(30, True, 10.0),
                                                                                       (90, False, None)]


def test_assessable_needs_the_alarms_in_the_whole_audit_part(monkeypatch, cfg2):
    monkeypatch.setattr(S, "bootstrap_level", lambda *a: 1e9)
    for n, want in ((900, True), (899, False)):
        assert {r["assessable"] for r in rows_for(monkeypatch, cfg2, np.zeros(5), np.zeros(n))} == {want}


def test_jobs_are_the_passes_of_the_per_k_run():
    cfg = P.load()
    jobs = S.jobs(cfg)
    assert len(jobs) == 455 == len(set(jobs))
    assert jobs[0] == ("none", "none", 39, 0, 0, 0)
    assert ("random", "recon", 6, 4, 4, 2) in jobs and ("mi", "arp_spoofing", 30, 0, 0, 0) in jobs


def test_reading_rule():
    row = lambda d, hit, L=30, k=39, seed=0: {"device_id": d, "reject": hit, "block_length": L, "selector": "none",
                                              "k": k, "seed": seed}
    audited = set(S.CAMERAS) | {"c1", "c2"}
    rows = [row(d, i < 3) for i, d in enumerate(S.CAMERAS)] + [row("c1", True), row("c2", False), row("broker", True)]
    assert S.reading(rows, audited) == {30: (3, 1, True), 90: (0, 0, False)}
    assert S.reading(rows + [row("c2", True)], audited)[30] == (3, 2, False)
    assert S.reading(rows[1:], audited)[30] == (2, 1, False)
    assert S.reading(rows + [row("c2", True, k=6), row("c2", True, seed=1)], audited)[30] == (3, 1, True)


# --- blind -----------------------------------------------------------------------------------------

def forbid_csv_reads(monkeypatch):
    def check(path, mode="r"):
        if str(path).endswith((".csv", ".csv.tmp")) and not set(mode) & set("wax"):
            raise AssertionError(f"blind read a CSV: {path}")
    real_open, real_path_open = io.open, pathlib.Path.open

    def fake_open(file, mode="r", *a, **kw):
        check(file, mode)
        return real_open(file, mode, *a, **kw)

    def fake_path_open(self, mode="r", *a, **kw):
        check(self, mode)
        return real_path_open(self, mode, *a, **kw)
    monkeypatch.setattr(builtins, "open", fake_open)
    monkeypatch.setattr(io, "open", fake_open)
    monkeypatch.setattr(pathlib.Path, "open", fake_path_open)
    for name in ("read_csv", "read_table"):
        monkeypatch.setattr(pd, name, lambda *a, **kw: pytest.fail("blind read a CSV"))


def test_blind_reads_no_csv_no_detector_and_writes_only_the_allowed_fields(env, monkeypatch, capsys):
    forbid_csv_reads(monkeypatch)
    for obj, name in ((RL, "calibrate_with"), (ConformalE, "alarms"), (ConformalE, "prepare")):
        monkeypatch.setattr(obj, name, lambda *a, **kw: pytest.fail("blind ran a detector audit"))
    real = K.read_pass

    def scores_only(*a, **kw):                                                   # no threshold, flag or rng state
        data = real(*a, **kw)
        data["devices"] = {d: {p: v[p] for p in K.PARTS} for d, v in data["devices"].items()}
        return data
    monkeypatch.setattr(K, "read_pass", scores_only)

    assert S.blind(processes=1) is None
    monkeypatch.undo()                                                           # the test itself may read the CSV
    out = pd.read_csv(env / "agg" / S.OUT)
    assert list(out.columns) == ALLOWED
    assert len(out) == 4 * 11 * 2 and set(out.block_length) == {30, 90}
    assert set(out.passes_git_sha.astype(str)) == {"3" * 40} and set(out.a10_sha256) == {A10}
    assert [f.name for f in (env / "agg").iterdir()] == [S.OUT]
    saved = sorted((env / "ckpt").iterdir())
    assert len(saved) == 4
    for f in saved:
        content = json.loads(f.read_text(encoding="utf-8"))
        assert set(content) == {"tags", "rows"} and all(list(r) == ALLOWED for r in content["rows"])
    screen = capsys.readouterr().out.lower()
    assert "benign seconds needed for 30 expected alarms: 9000" in screen
    assert "of 4 cameras and" in screen and "of 6 controls" in screen
    assert "broker                       excluded" in screen
    for word in ("ratio", "threshold", "reached", "h=", "level"):
        assert word not in screen


@pytest.mark.parametrize("name", ["run_length_k.csv", "run_length_k_pairs.csv"])
def test_blind_refuses_until_both_pass_tables_exist(env, name):
    (env / "tables" / name).unlink()
    with pytest.raises(SystemExit, match=f"{name} is missing"):
        S.blind(processes=1)
    assert not (env / "agg").exists() and not (env / "ckpt").exists()


def test_blind_device_index_counts_devices_with_too_little_data(env, monkeypatch):
    keys = []
    real = S.pvalue_parts
    monkeypatch.setattr(S, "pvalue_parts", lambda d, key, cfg: keys.append(key) or real(d, key, cfg))
    S.blind(processes=1)
    assert DEVICES.index("a_short") == 7
    assert [k[3] for k in keys[:11]] == [0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11]      # a_short holds index 7
    assert keys[-1] == [20260101, 5, 1, 11, 0, 0, 6]


def test_resume_uses_checkpoints_and_recomputes_a_damaged_or_stale_one(env, monkeypatch):
    S.blind(processes=1)
    first = (env / "agg" / S.OUT).read_bytes()
    calls, real = [], S._blind_rows
    monkeypatch.setattr(S, "_blind_rows", lambda data, job, ctx: calls.append(job) or real(data, job, ctx))
    S.blind(processes=1)
    assert calls == [] and (env / "agg" / S.OUT).read_bytes() == first
    sorted((env / "ckpt").iterdir())[0].write_text("{", encoding="utf-8")
    S.blind(processes=1)
    assert len(calls) == 1 and (env / "agg" / S.OUT).read_bytes() == first
    monkeypatch.setattr(S, "guard", lambda: ("s" * 40, PLAN, A10))               # another commit of the code
    S.blind(processes=1)
    assert len(calls) == 5


@pytest.mark.parametrize("over,msg", [({"plan_sha256": "q" * 64}, "other tags"),
                                      ({"protocol_sha256": "q"}, "other tags"),
                                      ({"a10_sha256": "q" * 64}, "other tags"),
                                      ({"git_sha": "4" * 40}, "one single git_sha")])
def test_blind_refuses_passes_with_wrong_tags(env, cfg2, over, msg):
    fake_pass(env / "raw", S.jobs(cfg2)[3], **over)
    with pytest.raises(SystemExit, match=msg):
        S.blind(processes=1)
    assert not (env / "agg").exists() and not (env / "ckpt").exists()


@pytest.mark.parametrize("command", [S.blind, S.compare])
@pytest.mark.parametrize("gate", ["plan_sha", "check_ready", "require_signed"])
def test_both_commands_stop_at_the_guard_before_any_read(monkeypatch, command, gate):
    def stop(*a, **kw):
        raise SystemExit(gate)
    monkeypatch.setattr(K, "_git", lambda *a: REV)
    for name in ("plan_sha", "check_ready", "require_signed"):
        monkeypatch.setattr(K, name, stop if name == gate else lambda rev: PLAN)
    monkeypatch.setattr(K, "read_pass", lambda *a, **kw: pytest.fail("a pass was read"))
    with pytest.raises(SystemExit, match=gate):
        command(processes=1)


def test_same_blind_output_with_1_and_3_processes(env):
    S.blind(processes=1)
    one = (env / "agg" / S.OUT).read_bytes()
    for f in (env / "ckpt").iterdir():
        f.unlink()
    S.blind(processes=3)
    assert (env / "agg" / S.OUT).read_bytes() == one and len(list((env / "ckpt").iterdir())) == 4


# --- compare ---------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def audited(tmp_path_factory, cfg2):
    """Real audit_pass output on synthetic streams, saved by write_pass: what compare has to replay."""
    folder = tmp_path_factory.mktemp("raw")
    mp = pytest.MonkeyPatch()
    mp.setattr(RL, "block_size", lambda: 10)
    mp.setattr(RL, "chosen_calibration", lambda c: CALIB)
    mp.setattr(RL, "load_inventory", lambda: {"hosts": []})
    feats, rng = features_for(cfg2), np.random.default_rng(123)
    mk = lambda n: pd.DataFrame(rng.lognormal(size=(n, len(feats))), columns=feats)
    segs = {d: [mk(2000), mk(1010)] if d == "Blink_Camera" else [mk(3000)] for d in CAMERAS + CONTROLS}
    segs["a_short"] = [mk(15)]
    for job in S.jobs(cfg2):
        selector, family, k, seed = job[:4]
        tags, kept = tags_of(job), {}
        df = K.audit_pass(cfg2, segs, feats[:k], seed, keep=kept)
        df = df.assign(**{c: tags[c] for c in tags})
        K.write_pass(df, kept, tags, feats[:k], folder)
    mp.undo()
    return folder


@pytest.fixture
def repo(monkeypatch, tmp_path, cfg2, audited):
    """A real git repository that holds the blind output; the passes are the audited ones."""
    patch(monkeypatch, tmp_path, cfg2, tmp_path / "raw")
    (tmp_path / "raw").mkdir()
    for f in audited.iterdir():
        (tmp_path / "raw" / f.name).write_bytes(f.read_bytes())
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)

    def git(*a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=tmp_path, check=True,
                       capture_output=True, env=K._git_env())
    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "start")

    def commit():
        git("add", "agg")
        git("commit", "-q", "-m", "blind output")
    monkeypatch.setattr(S, "guard", lambda: (K._git("rev-parse", "HEAD"), PLAN, A10))
    return type("Repo", (), {"path": tmp_path, "commit": staticmethod(commit)})


def test_compare_calls_the_commit_check_before_any_read(repo, monkeypatch):
    monkeypatch.setattr(K, "read_pass", lambda *a, **kw: pytest.fail("a pass was read"))
    out = repo.path / "agg" / S.OUT
    refused = lambda: pytest.raises(SystemExit, match="not committed at HEAD and unchanged")
    out.parent.mkdir()
    out.write_text("a,b\n1,2\n", encoding="utf-8")
    with refused():
        S.compare(processes=1)                                                   # untracked
    repo.commit()
    out.write_text("a,b\n1,3\n", encoding="utf-8")
    with refused():
        S.compare(processes=1)                                                   # changed in the tree


def test_compare_replays_the_audit_in_order_and_counts_the_second_half(repo, monkeypatch, cfg2):
    S.blind(processes=1)
    repo.commit()
    thresholds, real = [], RL.calibrate_with

    def spy(det, *a, **kw):
        cal = real(det, *a, **kw)
        thresholds.append((det.name, cal["h"]))
        return cal
    monkeypatch.setattr(RL, "calibrate_with", spy)
    S.compare(processes=1)
    got = pd.read_csv(repo.path / "agg" / S.SECOND)
    assert list(got.columns) == ["device_id", "detector", "selector", "held_out_family", "k", "seed",
                                 "second_half_alarms", "expected_alarms", "a10_sha256"]
    assert len(got) == len(thresholds) == 4 * 10 * 3
    assert sorted(f.name for f in (repo.path / "ckpt").iterdir()) == sorted(
        f"{K._stem(*job[:4])}.{c}.json" for job in S.jobs(cfg2) for c in ("blind", "compare"))
    want_h, want_second = [], []
    for job in S.jobs(cfg2):
        for dev, saved in K.read_pass(*job[:4], folder=repo.path / "raw")["devices"].items():
            rng = np.random.default_rng()
            rng.bit_generator.state = saved["rng_state"]
            seq, starts = RL.concat(saved["audit"])
            for name, d in saved["detectors"].items():                           # the saved state and thresholds
                det = RL.make(name, cfg2).fit_reference(np.concatenate(saved["ref"]))
                real(det, saved["tune"], 30.0, rng, **CALIB)
                alarms = det.alarms(det.prepare(seq, rng), d["h"], starts)
                want_h.append((name, d["h"]))
                want_second.append((int(sum(a >= len(seq) // 2 for a in alarms)), (len(seq) - len(seq) // 2) / 30.0))
    assert thresholds == want_h                                                  # same call order as device_audit
    assert list(zip(got.second_half_alarms, got.expected_alarms)) == want_second
    assert set(got.a10_sha256) == {A10}
    assert 0 < got.second_half_alarms.sum()

    one = (repo.path / "agg" / S.SECOND).read_bytes()
    for f in (repo.path / "ckpt").glob("*.compare.json"):
        f.unlink()
    monkeypatch.setattr(RL, "calibrate_with", real)
    S.compare(processes=3)
    assert (repo.path / "agg" / S.SECOND).read_bytes() == one


def test_compare_stops_on_a_wrong_alarm_total(repo):
    S.blind(processes=1)
    repo.commit()
    path = repo.path / "raw" / "none__none__k39__s0.csv"
    table = pd.read_csv(path)
    i = table[table.threshold_mode == "calibrated"].index[-1]
    table.loc[i, "alarms"] += 1
    table.to_csv(path, index=False)
    with pytest.raises(SystemExit, match="does not give the alarm total"):
        S.compare(processes=1)
    assert not (repo.path / "agg" / S.SECOND).exists()


# --- the review rules ------------------------------------------------------------------------------

def test_cameras_and_controls_are_the_expected_ones():
    assert set(S.CAMERAS) == {"Blink_Camera", "Ecobee_Camera", "M1T_Camera", "Owltron_Camera"}
    assert S.N_CONTROLS == 6


def test_second_half_starts_at_the_half(monkeypatch, tmp_path):
    class Fake:
        fit_reference = lambda self, ref: self
        prepare = lambda self, seq, rng: seq
        alarms = lambda self, x, h, starts: np.array([2, 3, 5])                  # 7 blocks: the half is at index 3
    monkeypatch.setattr(S, "make", lambda name, cfg: Fake())
    monkeypatch.setattr(RL, "calibrate_with", lambda *a, **kw: {"h": 1.5})
    pd.DataFrame([{"device_id": "SenseU", "detector": "cusum", "threshold_mode": "calibrated", "alarms": 3}]).to_csv(
        tmp_path / "mi__recon__k6__s0.csv", index=False)
    saved = {"ref": [np.zeros(5)], "tune": [np.zeros(5)], "audit": [np.zeros(4), np.zeros(3)],
             "rng_state": np.random.default_rng(0).bit_generator.state, "detectors": {"cusum": {"h": 1.5}}}
    row, = S._replay_rows({"tags": {"a10_sha256": A10}, "devices": {"SenseU": saved}}, ("mi", "recon", 6, 0),
                          {"folder": tmp_path, "cfg": {}, "gamma": 2.0, "calib": {}})
    assert (row["second_half_alarms"], row["expected_alarms"]) == (2, 2.0)


@pytest.mark.parametrize("maxima,want", [
    # the 190th and 191st of 200 maxima are 0 and 20: the percentile of the wealth is 1 + 0.05 * (e^20 - 1)
    ([0.0] * 190 + [20.0] * 10, np.log1p(0.05 * np.expm1(20.0))),
    # a gap beyond float64 is clipped at e^700, so the level stays finite
    ([0.0] * 190 + [800.0] * 10, 700.0 + np.log(0.05))])
def test_level_when_the_two_maxima_around_the_percentile_are_far_apart(monkeypatch, maxima, want):
    monkeypatch.setattr(S, "log_wealth", lambda bins: np.array(maxima)[:, None])
    assert S.bootstrap_level(np.full(20, 0.5), 10, 5, np.random.default_rng(0)) == pytest.approx(want, rel=1e-9)


@pytest.mark.parametrize("devices", [
    [d for d in HELD if d != "SenseU"],                                          # 5 controls
    HELD + ["extra"],                                                            # 7 controls
    [d for d in HELD if d != "M1T_Camera"] + ["extra"],                          # 10 audited, but 3 cameras
    [d for d in HELD if d != "M1T_Camera"]])                                     # a camera missing
def test_blind_refuses_other_devices_than_4_cameras_and_6_controls(env, cfg2, devices):
    fake_pass(env / "raw", S.jobs(cfg2)[3], devices=devices)
    with pytest.raises(SystemExit, match="mi__recon__k6__s1 does not audit exactly the 4 cameras and 6 controls"):
        S.blind(processes=1)
    assert not (env / "agg").exists() and not (env / "ckpt").exists()


def test_blind_names_a_missing_pass(env, cfg2):
    (env / "raw" / "mi__recon__k6__s1.npz").unlink()
    with pytest.raises(SystemExit, match="pass mi__recon__k6__s1 is missing"):
        S.blind(processes=1)


def test_blind_refuses_once_the_second_half_file_is_on_disk_or_at_head(repo):
    second = repo.path / "agg" / S.SECOND
    second.parent.mkdir()
    second.write_text("x\n", encoding="utf-8")
    refused = lambda: pytest.raises(SystemExit, match="rq6_second_half.csv exists")
    with refused():
        S.blind(processes=1)                                                     # on disk, not committed
    repo.commit()
    second.unlink()
    with refused():
        S.blind(processes=1)                                                     # at HEAD, not on disk
    assert not (repo.path / "agg" / S.OUT).exists()


def test_blind_refuses_after_a_compare_that_stopped_midway(blinded):
    path = blinded.path / "raw" / "mi__recon__k6__s1.csv"                        # the last pass
    table = pd.read_csv(path)
    table.loc[table.threshold_mode == "calibrated", "alarms"] += 1
    table.to_csv(path, index=False)
    with pytest.raises(SystemExit, match="does not give the alarm total"):
        S.compare(processes=1)
    assert not (blinded.path / "agg" / S.SECOND).exists()
    assert len(list((blinded.path / "ckpt").glob("*.compare.json"))) == 3
    before = (blinded.path / "agg" / S.OUT).read_bytes()
    with pytest.raises(SystemExit, match="holds compare checkpoints"):
        S.blind(processes=1)
    assert (blinded.path / "agg" / S.OUT).read_bytes() == before


def edit_npz(path, edit):
    """Rewrite a pass npz with edit(meta) applied."""
    with np.load(path) as z:
        arrays = dict(z)
    meta = json.loads(arrays["meta"].item())
    edit(meta)
    arrays["meta"] = np.array(json.dumps(meta))
    with open(path, "wb") as f:
        np.savez(f, **arrays)


@pytest.fixture
def blinded(repo):
    """The blind output of the audited passes, committed. change(edit) commits an edited copy of it."""
    S.blind(processes=1)
    repo.commit()
    out = repo.path / "agg" / S.OUT
    good = pd.read_csv(out, dtype={"passes_git_sha": str})

    def change(edit):
        edit(good.copy()).to_csv(out, index=False)
        repo.commit()
    repo.change = change
    return repo


def nothing_replayed(monkeypatch):
    monkeypatch.setattr(RL, "calibrate_with", lambda *a, **kw: pytest.fail("compare replayed an audit"))


@pytest.mark.parametrize("edit", [
    lambda t: t.assign(alarms=1),                                                # a column too many
    lambda t: t.drop(columns="assessable"),
    lambda t: t[[*t.columns[1:], t.columns[0]]],                                 # other order
    lambda t: t.iloc[:-1],                                                       # a row missing
    lambda t: pd.concat([t, t.iloc[:1]]),                                        # a row twice
    lambda t: t.assign(seed=t.seed.where(t.index != 0, 7)),                      # a row of another pass
    lambda t: t.assign(passes_git_sha="4" * 40),                                 # other passes
    lambda t: t.assign(a10_sha256="4" * 64),                                     # another A10
    lambda t: t.assign(a10_sha256=t.a10_sha256.where(t.index != 0, "4" * 64)),
    lambda t: t.drop(columns="a10_sha256"),
    lambda t: t.assign(passes_git_sha=t.passes_git_sha.where(t.index != 0, "4" * 40))])
def test_compare_refuses_a_committed_file_that_is_not_the_blind_output_of_these_passes(blinded, monkeypatch, edit):
    nothing_replayed(monkeypatch)
    blinded.change(edit)
    with pytest.raises(SystemExit, match="is not the blind output of these passes"):
        S.compare(processes=1)
    assert not (blinded.path / "agg" / S.SECOND).exists()


def test_compare_reads_the_blind_output_from_the_commit(blinded, monkeypatch):
    monkeypatch.setattr(K, "require_committed", lambda rev, path: None)
    (blinded.path / "agg" / S.OUT).write_text("junk\n", encoding="utf-8")
    S.compare(processes=1)
    assert (blinded.path / "agg" / S.SECOND).exists()


@pytest.mark.parametrize("content", [b"", b"\n"])
def test_compare_refuses_an_empty_committed_file(blinded, monkeypatch, content):
    nothing_replayed(monkeypatch)
    (blinded.path / "agg" / S.OUT).write_bytes(content)
    blinded.commit()
    with pytest.raises(SystemExit, match="is not the blind output of these passes"):
        S.compare(processes=1)


@pytest.mark.parametrize("edit,msg", [
    (lambda m: m["tags"].update(plan_sha256="q" * 64), "other tags"),
    (lambda m: m["tags"].update(a10_sha256="q" * 64), "other tags"),
    (lambda m: m["tags"].pop("a10_sha256"), "other tags"),
    (lambda m: m["tags"].update(git_sha="4" * 40), "one single git_sha"),
    (lambda m: m["devices"].pop("SenseU"), "4 cameras and 6 controls")])
def test_compare_checks_the_passes(blinded, monkeypatch, edit, msg):
    nothing_replayed(monkeypatch)
    edit_npz(blinded.path / "raw" / "mi__recon__k6__s1.npz", edit)
    with pytest.raises(SystemExit, match=msg):
        S.compare(processes=1)


@pytest.mark.parametrize("ext", ["npz", "csv"])
def test_compare_names_a_missing_pass(blinded, monkeypatch, ext):
    nothing_replayed(monkeypatch)
    (blinded.path / "raw" / f"mi__recon__k6__s1.{ext}").unlink()
    with pytest.raises(SystemExit, match=f"pass mi__recon__k6__s1 is missing: no mi__recon__k6__s1.{ext}"):
        S.compare(processes=1)


def test_compare_needs_the_saved_threshold_exactly(blinded):
    def one_ulp(meta):
        d = meta["devices"]["Blink_Camera"]["detectors"]["cusum"]
        d["h"] = float(np.nextafter(d["h"], np.inf))                             # same alarms, another number
    edit_npz(blinded.path / "raw" / "none__none__k39__s0.npz", one_ulp)
    with pytest.raises(SystemExit, match="Blink_Camera cusum does not give the saved threshold"):
        S.compare(processes=1)
    assert not (blinded.path / "agg" / S.SECOND).exists()
