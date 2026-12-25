"""A9 section 9 quantiles on synthetic scores only."""
import subprocess

import numpy as np
import pandas as pd
import pytest

from iomt import protocol as P
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K
from iomt.validity import score_quantiles as Q

PLAN, A10, REV = "p" * 64, "a" * 64, "r" * 40
AUDITED = ["Blink_Camera", "Ecobee_Camera", "M1T_Camera", "Owltron_Camera", "Multifunctional_Pager", "SenseU",
           "Singcall", "dev_192_168_137_185", "dev_192_168_137_210", "dev_192_168_137_59"]


def write_base(folder, devices, a10=A10):
    """The k = 39, seed 0 pass: tuning scores 1 to 1000, audit scores twice as large, each in two segments."""
    tune = np.random.default_rng(0).permutation(np.arange(1.0, 1001.0))
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": PLAN, "a10_sha256": a10, "git_sha": "3" * 40,
            "selector": "none", "held_out_family": "none", "k": 39, "seed": 0}
    kept = {d: {"ref": [tune], "tune": [tune[:300], tune[300:]], "audit": [2 * tune[:700], 2 * tune[700:]],
                "rng_state": "{}", "detectors": {}} for d in devices}
    K.write_pass(pd.DataFrame([tags]), kept, tags, ["f"], folder)


def commit_tables(root, **files):
    """Write the two committed tables of the other readers into the git repository at root, and commit them."""
    def git(*a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *a], cwd=root,
                       check=True, capture_output=True, env=K._git_env())
    git("init", "-q")
    (root / "agg").mkdir(exist_ok=True)
    for name, text in files.items():
        (root / "agg" / f"{name}.csv").write_text(text, encoding="utf-8")
    git("add", "-A", "agg")
    git("commit", "-q", "--allow-empty", "-m", "tables")


RQ6 = f"a10_sha256,passes_git_sha\n{A10},{'3' * 40}\n"
PAIRS = f"a10_sha256,git_sha\n{A10},{'3' * 40}\n"


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(K, "RAW", tmp_path / "raw")
    monkeypatch.setattr(Q, "AGG", tmp_path / "agg")
    monkeypatch.setattr(RL, "load_inventory",
                        lambda: {"hosts": [{"device_id": "broker", "role": "broker"}]})
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(Q.S, "guard", lambda: ("HEAD", PLAN, A10))
    return tmp_path


def test_ratios_and_counts_of_the_ten_audited_devices(env):
    commit_tables(env, rq6_self_audit=RQ6, run_length_k_pairs=PAIRS)
    write_base(env / "raw", AUDITED + ["broker"])
    Q.main()
    out = pd.read_csv(env / "agg" / Q.OUT, dtype={"protocol_sha256": str, "plan_sha256": str, "a10_sha256": str,
                                                 "passes_git_sha": str})
    assert sorted(out.device_id) == sorted(AUDITED * 4)                     # the excluded broker has no row
    assert set(out.a10_sha256) == {A10} and set(out.passes_git_sha) == {"3" * 40}
    assert set(out.protocol_sha256) == {P.sha256()} and set(out.plan_sha256) == {PLAN}
    one = out[out.device_id == "SenseU"]
    assert list(one.q) == pytest.approx([0.5, 0.9, 0.99, 1 - 1 / 180])
    assert list(one.q_tuning) == pytest.approx([500.5, 900.1, 990.01, 1 + 999 * 179 / 180])     # method "linear"
    assert list(one.ratio) == pytest.approx([2.0] * 4)
    assert list(one.tuning_blocks_beyond) == list(one.audit_blocks_beyond) == [500, 100, 10, 6]
    assert list(one.extra_audit_blocks_beyond_q_tuning) == [750, 550, 505, 503]
    assert list(one.extra_tuning_blocks_beyond_q_audit) == [0, 0, 0, 0]


@pytest.mark.parametrize("gate", ["plan_sha", "check_ready", "require_signed"])
def test_stops_before_any_read_without_a_committed_condition(monkeypatch, tmp_path, gate):
    monkeypatch.setattr(K, "_git", lambda *a: REV)
    for name in ("plan_sha", "check_ready", "require_signed"):
        monkeypatch.setattr(K, name, lambda rev: PLAN)

    def refuse(rev):
        raise SystemExit(gate)
    monkeypatch.setattr(K, gate, refuse)
    monkeypatch.setattr(K, "read_pass", lambda *a, **kw: pytest.fail("a pass was read"))
    monkeypatch.setattr(Q, "AGG", tmp_path / "agg")
    with pytest.raises(SystemExit, match=gate):
        Q.main()
    assert not (tmp_path / "agg").exists()


@pytest.mark.parametrize("devices,a10,msg", [(AUDITED, "b" * 64, "other tags"),
                                             (AUDITED[1:], A10, "4 cameras and 6 controls")])
def test_refuses_a_wrong_pass_and_writes_nothing(env, devices, a10, msg):
    commit_tables(env, rq6_self_audit=RQ6, run_length_k_pairs=PAIRS)
    write_base(env / "raw", devices, a10)
    with pytest.raises(SystemExit, match=msg):
        Q.main()
    assert not (env / "agg" / Q.OUT).exists()


@pytest.mark.parametrize("tables,msg", [
    ({"run_length_k_pairs": PAIRS}, "rq6_self_audit.csv is not committed"),
    ({"rq6_self_audit": RQ6}, "run_length_k_pairs.csv is not committed"),
    ({"rq6_self_audit": RQ6.replace("3" * 40, "4" * 40), "run_length_k_pairs": PAIRS.replace("3" * 40, "4" * 40)},
     "not from the commit of run_length_k_pairs.csv")])
def test_needs_the_committed_tables_of_these_passes(env, tables, msg):
    commit_tables(env, **tables)
    write_base(env / "raw", AUDITED)
    with pytest.raises(SystemExit, match=msg):
        Q.main()
    assert not (env / "agg" / Q.OUT).exists()


def test_refuses_a_missing_pass(env):
    commit_tables(env, rq6_self_audit=RQ6, run_length_k_pairs=PAIRS)
    with pytest.raises(SystemExit, match="is missing"):
        Q.main()
