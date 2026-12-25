"""A9 per-k audit code on synthetic data only. Real streams are blocked by the autouse fixture."""
import copy
import faulthandler
import io
import json
import multiprocessing.context
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
from fractions import Fraction
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

BAND = (Fraction(4, 5), Fraction(5, 4))
REV = "r" * 40                          # the commit main resolves once; every git call below is faked
PATHS = ["src", "protocol", "results/rankings", "results/audit", "results/stage1"]


@pytest.fixture(autouse=True)
def no_real_streams(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("a test touched real data")
    for mod, name in ((load, "benign_segments"), (load, "manifest"), (RL, "benign_segments"), (pd, "read_parquet")):
        monkeypatch.setattr(mod, name, boom)


@pytest.fixture
def cfg():
    return P.load()


@pytest.fixture
def synth(monkeypatch, cfg):
    """Fake block size, calibration and inventory for gate 5's functions; return synthetic segments."""
    inv = {"hosts": [{"device_id": "a", "role": "device"}, {"device_id": "b", "role": "device"},
                     {"device_id": "broker", "role": "broker"}, {"device_id": "a_short", "role": "device"}]}
    monkeypatch.setattr(RL, "load_inventory", lambda: inv)
    monkeypatch.setattr(RL, "block_size", lambda: 10)
    monkeypatch.setattr(RL, "chosen_calibration", lambda c: {"method": "mbb", "mbb_len_blocks": 10})
    feats = features_for(cfg)
    rng = np.random.default_rng(123)
    mk = lambda n: pd.DataFrame(rng.lognormal(size=(n, len(feats))), columns=feats)
    # not in sorted order, and the short device sorts between two real ones: a < a_short < b
    segs = {"broker": [mk(4000)], "b": [mk(4000)], "a_short": [mk(15)], "a": [mk(2500), mk(1500)]}
    monkeypatch.setattr(RL, "benign_segments", lambda: segs)
    return segs


def shuffled(cfg, seed=0):
    r = list(features_for(cfg))
    np.random.default_rng(seed).shuffle(r)
    return r


# --- 1. guard ---------------------------------------------------------------------------------

def guard_files(tmp_path, monkeypatch, plan_text="# plan\n", rows=("",), sha=None, approved="A, B", sha_in="change"):
    """rows: one indent per A9 row. sha_in: the changelog cell that holds the hash."""
    plan = tmp_path / "analysis_plan_A9.md"
    plan.write_bytes(plan_text.encode())
    sha = sha or P.sha256(plan)
    change, why = ("A9, per-k audit. plan " + sha, "y") if sha_in == "change" else ("A9, per-k audit", sha)
    log = ["| Date | Version | Change | Why | Approved by | Invalidates |", "|---|---|---|---|---|---|",
           "| 2026-11-29 | 2 | A8, delay origin | x | A (29 Nov); B pending (PR #3) | none |"]
    log += [f"{ind}| 2026-12-09 | 3 (proposed) | {change} | {why} | {approved} | none |" for ind in rows]
    (tmp_path / "CHANGELOG.md").write_text("\n".join(log) + "\n", encoding="utf-8")
    files = {"protocol/analysis_plan_A9.md": plan, "protocol/CHANGELOG.md": tmp_path / "CHANGELOG.md"}
    def head(rev, path):
        """The seam for what the guard reads from HEAD; a missing file reads as None, as in git show."""
        assert rev == REV
        return files[path].read_bytes() if files[path].exists() else None
    monkeypatch.setattr(K, "_head", head)
    monkeypatch.setattr(K.subprocess, "run", lambda *a, **kw: pytest.fail("the guard ran git outside _head"))
    return plan


def test_guard_accepts_the_hashed_plan(tmp_path, monkeypatch):
    plan = guard_files(tmp_path, monkeypatch)
    assert K.plan_sha(REV) == P.sha256(plan)


def test_guard_sha_ignores_bom_and_crlf(tmp_path, monkeypatch):
    plan = guard_files(tmp_path, monkeypatch, plan_text="# plan\nline\n")
    sha = K.plan_sha(REV)
    plan.write_bytes(b"\xef\xbb\xbf" + plan.read_bytes().replace(b"\n", b"\r\n"))
    assert K.plan_sha(REV) == sha


def test_guard_stops_on_each_failure(tmp_path, monkeypatch):
    for kw, msg in (({"rows": ()}, "exactly one A9 row"),                                # no A9 row
                    ({"rows": ("", "")}, "exactly one A9 row"),                          # two A9 rows
                    ({"rows": ("", "  ")}, "exactly one A9 row"),                        # an indented second row still counts
                    ({"sha": "0" * 64}, "exactly one hash"),                             # wrong hash
                    ({"sha_in": "why"}, "exactly one hash"),                             # hash only in another cell
                    ({"approved": "A (29 Nov); B pending"}, "not approved"),             # pending
                    ({"approved": "A, B (B: Pending)"}, "not approved"),
                    ({"approved": "A (29 Nov); B pending (PR #3)"}, "not approved"),     # the real A8 row
                    ({"approved": "A"}, "not approved"),                                 # B missing
                    ({"approved": "A; B: waiting"}, "not approved"),
                    ({"approved": "N/A, B"}, "not approved"),
                    ({"approved": "A (date); B pending"}, "not approved"),
                    ({"approved": "A, B (B: 11 Nov, PR #3; the 15 Nov sentences wait for B)"}, "not approved"),
                    ({"approved": "TBD"}, "not approved"),
                    ({"approved": "A, B?"}, "not approved"),
                    ({"approved": "A, B (not yet)"}, "not approved"),
                    ({"approved": "A, B (approval withdrawn)"}, "not approved"),
                    ({"approved": "A, B (B: withdrawn 8 Dec)"}, "not approved"),         # dated, so only the denylist stops it
                    ({"approved": "A, B (B: 11 Nov; rejected)"}, "not approved"),
                    ({"approved": "A, B (A: 29 Nov; PR #3)"}, "not approved"),           # a bracket with no B: item
                    ({"approved": "A, B (B approved 11 Nov)"}, "not approved"),
                    # free text the denylist does not know: only the allowlist stops these
                    ({"approved": "A, B (B: declined 9 Dec)"}, "not approved"),
                    ({"approved": "A, B (B: TBD 9 Dec)"}, "not approved"),
                    ({"approved": "A, B (B: TBD)"}, "not approved"),
                    ({"approved": "A, B (B: on hold 9 Dec)"}, "not approved"),
                    ({"approved": "A, B (B: changes requested 8 Dec)"}, "not approved"),
                    ({"approved": "A, B (B: 99 Dec)"}, "not approved"),
                    ({"approved": "A, B (B: ١٢ Dec)"}, "not approved"),         # Arabic-Indic digits
                    ({"approved": "A, B (B: PR #٣)"}, "not approved"),          # fails only without re.ASCII
                    ({"approved": "A, B (B: 1 Jan; B: blocked 2 Jan)"}, "not approved"),
                    ({"plan_text": "Holm family [OPEN-B]\n"}, "OPEN-B")):               # blank item
        guard_files(tmp_path, monkeypatch, **kw)
        with pytest.raises(SystemExit, match=msg):
            K.plan_sha(REV)
    (tmp_path / "analysis_plan_A9.md").unlink()
    with pytest.raises(SystemExit, match="analysis_plan_A9.md missing"):
        K.plan_sha(REV)                                                  # plan missing


def test_guard_reads_head_not_the_working_tree(tmp_path, monkeypatch):
    real_head = K._head
    plan = guard_files(tmp_path, monkeypatch)
    sha = P.sha256(plan)
    committed = {"protocol/analysis_plan_A9.md": plan.read_bytes(), "protocol/CHANGELOG.md": (tmp_path / "CHANGELOG.md").read_bytes()}
    monkeypatch.setattr(K, "_head", real_head)                              # back to git show, with a fake git
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        path = cmd[2].split(":", 1)[1]
        return types.SimpleNamespace(stdout=committed.get(path, b""), returncode=0 if path in committed else 128)
    monkeypatch.setattr(K.subprocess, "run", fake)
    plan.write_bytes(b"# plan edited after the commit, [OPEN-B]\n")        # the working tree moves on
    (tmp_path / "CHANGELOG.md").write_bytes(b"")

    assert K.plan_sha(REV) == sha                                           # the hash of the committed bytes
    # one commit for both files, posix paths, nothing read from the working tree
    assert calls == [["git", "show", REV + ":protocol/analysis_plan_A9.md"], ["git", "show", REV + ":protocol/CHANGELOG.md"]]
    committed.pop("protocol/analysis_plan_A9.md")
    with pytest.raises(SystemExit, match="analysis_plan_A9.md missing"):
        K.plan_sha(REV)


def test_head_uses_git_show(monkeypatch):
    seen = []
    ok = {"returncode": 0}

    def fake(cmd, **kw):
        seen.append((cmd, kw))
        return types.SimpleNamespace(stdout=b"\xef\xbb\xbfa\r\nb", returncode=ok["returncode"])
    monkeypatch.setattr(K.subprocess, "run", fake)
    assert K._head("abc", "protocol/x.md") == b"\xef\xbb\xbfa\r\nb"        # bytes: no newline or BOM translation
    cmd, kw = seen[0]
    assert cmd == ["git", "show", "abc:protocol/x.md"] and not kw.get("text") and "encoding" not in kw and "check" not in kw
    ok["returncode"] = 128
    assert K._head("abc", "protocol/x.md") is None


def test_git_runs_with_a_clean_environment(monkeypatch):
    envs = []
    monkeypatch.setattr(K.subprocess, "run", lambda cmd, **kw: envs.append(kw["env"]) or types.SimpleNamespace(stdout="", returncode=0))
    for k, v in (("GIT_DIR", "/elsewhere"), ("GIT_INDEX_FILE", "/x"), ("GIT_NO_REPLACE_OBJECTS", "0"), ("KEEP_ME", "1")):
        monkeypatch.setenv(k, v)
    K._git("status")
    K._head(REV, "protocol/x.md")
    assert len(envs) == 2
    for env in envs:
        assert not {k for k in env if k.startswith("GIT_")} - {"GIT_NO_REPLACE_OBJECTS"}
        assert env["GIT_NO_REPLACE_OBJECTS"] == "1" and env["KEEP_ME"] == "1" and "PATH" in env


def test_guard_stops_on_an_escaped_pipe_that_shifts_the_columns(tmp_path, monkeypatch):
    plan = guard_files(tmp_path, monkeypatch, approved="pending")
    log = tmp_path / "CHANGELOG.md"
    text = log.read_text(encoding="utf-8")
    shifted = text.replace(f"plan {P.sha256(plan)} | y | pending", f"plan {P.sha256(plan)} \\| z | A, B | pending")
    assert shifted != text                                            # the "Approved by" read would now land on "A, B"
    log.write_text(shifted, encoding="utf-8")
    with pytest.raises(SystemExit, match="exactly 6 cells"):
        K.plan_sha(REV)


def test_guard_accepts_the_changelog_conventions(tmp_path, monkeypatch):
    # the two forms in the real CHANGELOG that are approvals, then the same shapes with one item
    for approved in ("A, B", "A, B (B: 11 Nov, PR #3)", "A, B (B: 11 Nov)", "A, B (B: 11 Nov; PR #3)",
                     # protocol-freeze, after c184faf
                     "A, B (B: 11 Nov; the 15 Nov sentences 8 Dec; PR #3)", "A, B (B: rule 11 Nov, row text 8 Dec; PR #3)",
                     "A, B (A: 29 Nov; B: 7 Dec; PR #3)", "A, B (B: PR #6)"):
        plan = guard_files(tmp_path, monkeypatch, approved=approved, rows=("  ",))
        assert K.plan_sha(REV) == P.sha256(plan)
    plan = guard_files(tmp_path, monkeypatch, plan_text="Open for B: Holm family, to be filled\n")
    assert K.plan_sha(REV) == P.sha256(plan)                             # only the marker blocks


def test_check_ready(monkeypatch):
    calls, state = [], {"porcelain": "", "cat_file_fails": False}

    def fake(cmd, **kw):
        calls.append(cmd)
        if cmd[1] == "cat-file" and state["cat_file_fails"]:
            raise subprocess.CalledProcessError(128, cmd)
        out = {"status": state["porcelain"], "rev-parse": "h" * 40}.get(cmd[1], "")
        return types.SimpleNamespace(stdout=out)
    monkeypatch.setattr(K.subprocess, "run", fake)

    assert K.check_ready(REV) is None                                       # all clean
    assert ["git", "cat-file", "-e", f"{K.GATE5_COMMIT}^{{commit}}"] in calls and len(K.GATE5_COMMIT) == 40
    status = next(c for c in calls if c[1] == "status")
    assert "--untracked-files=all" in status
    assert status[status.index("--") + 1:] == PATHS
    assert ["git", "ls-files", "-v", "--", *PATHS] in calls
    assert not [c for c in calls if c[1] == "rev-parse"]                    # no pin asked for, no rev-parse

    state["porcelain"] = "?? results/rankings/new.json"
    with pytest.raises(SystemExit, match="uncommitted or untracked"):
        K.check_ready(REV)
    state["porcelain"], state["cat_file_fails"] = "", True
    with pytest.raises(SystemExit, match="gate 5 commit"):
        K.check_ready(REV)
    state["cat_file_fails"] = False
    monkeypatch.setattr(K.P, "sha256", lambda *a: "0" * 64)
    with pytest.raises(SystemExit, match="not the frozen protocol"):
        K.check_ready(REV)


def test_check_ready_refuses_a_path_missing_at_the_revision(monkeypatch):
    missing = {}

    def fake(cmd, **kw):
        if cmd[1] == "cat-file" and cmd[3] == f"{REV}:{missing.get('path')}":
            raise subprocess.CalledProcessError(128, cmd)
        return types.SimpleNamespace(stdout="")
    monkeypatch.setattr(K.subprocess, "run", fake)
    assert K.check_ready(REV) is None
    for missing["path"] in PATHS:
        with pytest.raises(SystemExit, match=f"{missing['path']} does not exist at {REV}"):
            K.check_ready(REV)


def fake_git(monkeypatch, tree="h" * 40, **out):
    """git prints out[subcommand] (an empty string if absent); rev-parse prints tree and must be asked for REV's rankings tree."""
    def fake(cmd, **kw):
        if cmd[1] == "rev-parse":
            assert cmd == ["git", "rev-parse", f"{REV}:results/rankings"]
        if cmd[1] == "ls-files":
            assert cmd == ["git", "ls-files", "-v", "--", *PATHS]
        return types.SimpleNamespace(stdout=tree if cmd[1] == "rev-parse" else out.get(cmd[1], ""))
    monkeypatch.setattr(K.subprocess, "run", fake)


def test_check_ready_refuses_files_git_hides(monkeypatch):
    fake_git(monkeypatch, **{"ls-files": "H src/a.py\nH protocol/protocol.yaml"})
    assert K.check_ready(REV) is None
    for hidden in ("h src/a.py", "H src/a.py\nS protocol/x.md"):            # assume-unchanged, skip-worktree
        fake_git(monkeypatch, **{"ls-files": hidden})
        with pytest.raises(SystemExit, match="assume-unchanged or skip-worktree"):
            K.check_ready(REV)


def test_check_ready_pins_the_rankings_tree_for_run_only(monkeypatch):
    fake_git(monkeypatch)
    monkeypatch.setattr(K, "RANKINGS_TREE", None)                          # not the committed pin
    assert K.check_ready(REV) is None                                       # reproduce does not need the pin
    for pin in (None, "x" * 40):
        monkeypatch.setattr(K, "RANKINGS_TREE", pin)
        with pytest.raises(SystemExit, match="pinned tree"):
            K.check_ready(REV, True)
    monkeypatch.setattr(K, "RANKINGS_TREE", "h" * 40)
    assert K.check_ready(REV, True) is None


@pytest.mark.parametrize("cmd,need", [("run", True), ("reproduce", False)])
def test_main_asks_for_the_pin_only_on_run(cmd, need, monkeypatch):
    seen = []
    monkeypatch.setattr(K, "_git", lambda *a: REV if a == ("rev-parse", "HEAD") else pytest.fail(f"git {a}"))
    monkeypatch.setattr(K, "plan_sha", lambda rev: seen.append(rev) or "p" * 64)

    def stop(rev, n):
        seen.extend([rev, n])
        raise SystemExit("stop")
    monkeypatch.setattr(K, "check_ready", stop)
    with pytest.raises(SystemExit, match="stop"):
        K.main([cmd])
    assert seen == [REV, REV, need]                                         # HEAD resolved once, passed to both


def test_require_committed(tmp_path, monkeypatch):
    def git(*a):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *a],
                       cwd=tmp_path, check=True, capture_output=True, env=K._git_env())
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)
    git("init", "-q")
    git("config", "core.autocrlf", "true")
    git("commit", "-q", "--allow-empty", "-m", "start")
    out = tmp_path / "out.csv"
    out.write_bytes(b"a,b\n1,2\n")
    refused = lambda: pytest.raises(SystemExit, match="out.csv is not committed at HEAD and unchanged")
    with refused():
        K.require_committed("HEAD", out)                                    # on disk, missing at HEAD
    git("add", "out.csv")
    git("commit", "-q", "-m", "output")
    assert K.require_committed("HEAD", out) is None
    out.write_bytes(b"a,b\r\n1,2\r\n")                                       # git would store the same content
    assert K.require_committed("HEAD", out) is None
    out.write_bytes(b"a,b\n1,3\n")
    with refused():
        K.require_committed("HEAD", out)                                    # changed on disk
    out.unlink()
    with refused():
        K.require_committed("HEAD", out)                                    # missing on disk


# --- 2. refusal before any data ---------------------------------------------------------------

@pytest.mark.parametrize("cmd", ["run", "reproduce"])
def test_commands_refuse_before_touching_data(cmd, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(K, "_git", lambda *a: REV)
    monkeypatch.setattr(K, "_head", lambda rev, path: None)                 # the plan is not at HEAD
    monkeypatch.setattr(load, "benign_segments", lambda: calls.append("benign_segments"))
    monkeypatch.setattr(RL, "benign_segments", lambda: calls.append("benign_segments"))
    with pytest.raises(SystemExit, match="analysis_plan_A9.md missing"):
        K.main([cmd])
    assert calls == []


# --- 3 to 5. the pass is gate 5's run() ---------------------------------------------------------

def test_k39_pass_equals_gate5_run(synth, cfg):
    _, gate5 = RL.run(cfg)
    ours = K.audit_pass(cfg, synth, K.subset(shuffled(cfg), 39, cfg), 0)
    pd.testing.assert_frame_equal(ours, gate5.drop(columns="verdict"), check_like=True)
    assert set(ours.status) == {"ok", "too little benign data"}


def spy_device_audit(monkeypatch):
    log, real = [], RL.device_audit

    def spy(dev, bs, features, b, cfg, rng, calib, seed=0):
        log.append((dev, tuple(features), b, seed, copy.deepcopy(rng).random()))   # peek, do not consume
        return real(dev, bs, features, b, cfg, rng, calib, seed)
    monkeypatch.setattr(RL, "device_audit", spy)
    return log


def test_pass_makes_the_same_calls_as_gate5(synth, cfg, monkeypatch):
    log = spy_device_audit(monkeypatch)
    RL.run(cfg)
    gate5, log[:] = list(log), []
    K.audit_pass(cfg, synth, features_for(cfg), 0)
    assert log == gate5 and [x[0] for x in log] == ["a", "b", "broker"]
    assert len({x[4] for x in log}) == 3                                    # the rng stream moves between devices


def test_pass_does_not_depend_on_the_passes_before_it(synth, cfg):
    feats = K.subset(shuffled(cfg, 1), 12, cfg)
    first = K.audit_pass(cfg, synth, feats, 3)
    K.audit_pass(cfg, synth, features_for(cfg), 0)
    K.audit_pass(cfg, synth, feats, 1)
    pd.testing.assert_frame_equal(K.audit_pass(cfg, synth, feats, 3), first)


# --- 6. subset ----------------------------------------------------------------------------------

def test_subset_keeps_protocol_order_and_k39_is_invariant(cfg):
    feats = features_for(cfg)
    for s in range(3):
        assert K.subset(shuffled(cfg, s), 39, cfg) == feats
    r = shuffled(cfg, 5)
    assert K.subset(r, 6, cfg) == [f for f in feats if f in set(r[:6])] and len(K.subset(r, 6, cfg)) == 6


def test_subset_rejects_a_ranking_that_is_not_a_permutation(cfg):
    r = shuffled(cfg)
    for bad in (r + ["x"] * 6, r[:-1] + ["x"], r[:-1] + [r[0]], r[:-1]):
        with pytest.raises(ValueError):
            K.subset(bad, 6, cfg)


# --- 7. rankings --------------------------------------------------------------------------------

def write_ranking(d, cfg, name=None, **over):
    r = {"selector": "mi", "held_out_family": "recon", "trained_on_families": ["arp", "dos"],
         "ranking": shuffled(cfg), "protocol_sha256": K.PROTOCOL_SHA, "git_sha": "x"} | over
    (d / (name or f"{r['selector']}__holdout-{r['held_out_family']}.json")).write_text(json.dumps(r), encoding="utf-8")


def write_all(d, cfg):
    """Every selector x family, as B's rankings PR must have them."""
    for s in P.require(cfg, "selection.selectors"):
        for fam in K.families(cfg):
            write_ranking(d, cfg, selector=s, held_out_family=fam,
                          ranking=K.random_ranking(cfg, fam) if s == "random" else shuffled(cfg))


def test_load_rankings(tmp_path, monkeypatch, cfg):
    monkeypatch.setattr(K, "RANKINGS", tmp_path)
    with pytest.raises(SystemExit):
        K.load_rankings(cfg)                                                # empty folder
    write_ranking(tmp_path, cfg)
    with pytest.raises(SystemExit, match="missing"):
        K.load_rankings(cfg)                                                # one file is not selectors x families
    write_all(tmp_path, cfg)
    assert len(K.load_rankings(cfg)) == 15
    for over in ({"protocol_sha256": "0" * 64}, {"trained_on_families": ["arp", "recon"]},
                 {"selector": "nope"}, {"ranking": shuffled(cfg) + ["x"] * 6}):
        write_ranking(tmp_path, cfg, **over)
        with pytest.raises(SystemExit):
            K.load_rankings(cfg)
        for f in tmp_path.glob("nope*"):
            f.unlink()
        write_ranking(tmp_path, cfg)


def test_families_come_from_the_protocol_sorted(cfg):
    assert K.families(cfg) == ["arp_spoofing", "malformed_mqtt", "recon"]


def test_load_rankings_needs_exactly_selectors_times_families(tmp_path, monkeypatch, cfg):
    monkeypatch.setattr(K, "RANKINGS", tmp_path)
    write_all(tmp_path, cfg)
    (tmp_path / "mi__holdout-recon.json").unlink()
    with pytest.raises(SystemExit, match=r"missing \[\('mi', 'recon'\)\]"):
        K.load_rankings(cfg)
    write_ranking(tmp_path, cfg)
    write_ranking(tmp_path, cfg, held_out_family="zzz")                     # a family the protocol does not have
    with pytest.raises(SystemExit, match=r"extra \[\('mi', 'zzz'\)\]"):
        K.load_rankings(cfg)


def test_random_ranking_is_recomputed_and_checked(tmp_path, monkeypatch, cfg):
    feats, fams = features_for(cfg), K.families(cfg)
    got = [K.random_ranking(cfg, f) for f in fams]
    assert all(sorted(g) == sorted(feats) for g in got) and got[0] != got[1] != got[2]
    for i, g in enumerate(got):                                             # the documented recipe
        assert g == np.random.default_rng(np.random.SeedSequence([20260101, i])).permutation(feats).tolist()
    monkeypatch.setattr(K, "RANKINGS", tmp_path)
    write_all(tmp_path, cfg)
    write_ranking(tmp_path, cfg, selector="random", held_out_family="recon", ranking=shuffled(cfg))
    with pytest.raises(SystemExit, match="random__holdout-recon.json: the random ranking is not"):
        K.load_rankings(cfg)


@pytest.mark.parametrize("name,over,msg", [
    ("mi__holdout-recon.json", {"held_out_family": "../evil"}, "bad held_out_family"),      # path traversal
    ("mi__holdout-recon.json", {"held_out_family": "a/b"}, "bad held_out_family"),
    ("mi__holdout-other.json", {}, "filename"),                                           # name does not match the content
    ("lgbm_importance__holdout-recon.json", {}, "filename"),
    ("mi__recon.json", {}, "filename"),                                                   # misnamed: not skipped by the glob
    (None, {"ranking": "abc"}, "must be lists"),                                          # string instead of list
    (None, {"trained_on_families": "arp"}, "must be lists"),
])
def test_load_rankings_rejects(tmp_path, monkeypatch, cfg, name, over, msg):
    monkeypatch.setattr(K, "RANKINGS", tmp_path)
    write_ranking(tmp_path, cfg, name, **over)
    with pytest.raises(SystemExit, match=msg):
        K.load_rankings(cfg)


# --- 8. reproduction ----------------------------------------------------------------------------

def frame(**over):
    rows = [{"device_id": "a", "detector": "cusum", "threshold_mode": m, "audit_blocks": 5400, "alarms": 30,
             "ratio": 1.0, "calibration_reached": r} for m, r in (("calibrated", True), ("theory", None))]
    rows.append({"device_id": "short", "status": "too little benign data"})
    df = pd.DataFrame(rows)
    for c, (i, v) in over.items():
        df.loc[i, c] = v
    return df


def test_reproduction_diffs():
    assert K.reproduction_diffs(frame(), frame()) == []                     # NaN equals NaN
    assert len(K.reproduction_diffs(frame(alarms=(0, 31)), frame())) == 1
    assert K.reproduction_diffs(frame(ratio=(0, 1 + 1e-10)), frame()) == []
    assert len(K.reproduction_diffs(frame(ratio=(0, 1 + 1e-8)), frame())) == 1
    assert K.reproduction_diffs(frame(ratio=(0, np.inf)), frame(ratio=(0, np.inf))) == []
    assert len(K.reproduction_diffs(frame(ratio=(0, np.inf)), frame())) == 1
    assert len(K.reproduction_diffs(frame(calibration_reached=(0, False)), frame())) == 1
    assert len(K.reproduction_diffs(frame(audit_blocks=(0, 5410)), frame())) == 1
    assert len(K.reproduction_diffs(frame().iloc[:2], frame())) == 1        # a missing row
    assert len(K.reproduction_diffs(frame(), frame().iloc[:2])) == 1        # an extra row
    new, old = frame().assign(status="ok", audit_excluded=False), frame().assign(status="ok", audit_excluded=False)
    assert K.reproduction_diffs(new, old) == []
    assert len(K.reproduction_diffs(new.assign(status="x"), old)) == 3      # a shared column outside the old three
    assert len(K.reproduction_diffs(new.assign(audit_excluded=True), old)) == 3
    new, old = new.assign(selector="none", k=39, seed=0), old.assign(selector="none", k=39, seed=0)
    assert K.reproduction_diffs(new, old) == []
    for c, v in (("k", 6), ("seed", 1), ("selector", "mi")):                 # compared, not dropped
        diffs = K.reproduction_diffs(new.assign(**{c: v}), old)
        assert len(diffs) == 3 and all(f" {c}: new {v} old " in d for d in diffs)
    assert K.reproduction_diffs(new.assign(extra=1), old) == []             # a column only one frame has


# --- 9. pooling ---------------------------------------------------------------------------------

def seed_rows(alarms, reached=True, e=30.0, excluded=False, k=6, seeds=range(5)):
    return pd.DataFrame([{"device_id": "a", "detector": "cusum", "selector": "mi", "held_out_family": "f", "k": k,
                          "threshold_mode": "calibrated", "status": "ok", "seed": s, "audit_blocks": 5400,
                          "alarms": n, "nominal_arl_blocks": 180.0, "expected_alarms": e,
                          "false_alarms_per_hour": 2.0, "calibration_reached": reached or s != 2,
                          "audit_excluded": excluded} for s, n in zip(seeds, alarms)])


def test_pool_seeds_sums_blocks_and_alarms():
    p = K.pool_seeds(seed_rows([30, 20, 40, 30, 30]), range(5), 30).iloc[0]
    assert (p.audit_blocks, p.alarms, p.E) == (27000, 150, 30.0)
    assert p.ratio == pytest.approx(27000 / 150 / 180) and bool(p.calibration_reached) and not p.not_confirmed


def test_pool_seeds_edge_cases():
    assert K.pool_seeds(seed_rows([0] * 5), range(5), 30).ratio.iloc[0] == float("inf")
    assert not K.pool_seeds(seed_rows([30] * 5, reached=False), range(5), 30).calibration_reached.iloc[0]
    p = K.pool_seeds(seed_rows([30] * 5, e=17.95), range(5), 30).iloc[0]
    assert p.E == 17.95 and p.not_confirmed
    assert K.pool_seeds(seed_rows([30] * 5, excluded=True), range(5), 30).not_confirmed.iloc[0]
    with pytest.raises(ValueError):
        K.pool_seeds(seed_rows([30] * 4, seeds=range(4)), range(5), 30)     # missing seed
    with pytest.raises(ValueError):
        K.pool_seeds(seed_rows([30] * 5, seeds=[0, 1, 2, 3, 3]), range(5), 30)   # duplicate seed
    bad = seed_rows([30] * 5)
    bad.loc[0, "expected_alarms"] = 31.0
    with pytest.raises(ValueError):
        K.pool_seeds(bad, range(5), 30)                                     # E differs across seeds


# --- 10. pairing --------------------------------------------------------------------------------

def unit(alarms, reached=True, blocks=5400):
    return {"audit_blocks": blocks, "alarms": alarms, "calibration_reached": reached}


def test_in_band_endpoints_are_inclusive_and_exact():
    assert K.in_band(Fraction(5400, 150), Fraction(5400, 120), BAND)       # ratio 0.8
    assert K.in_band(Fraction(5400, 120), Fraction(5400, 150), BAND)       # ratio 1.25
    assert not K.in_band(Fraction(5400, 151), Fraction(5400, 120), BAND)
    assert K.band_from(P.load()) == BAND


def test_pair_status_endpoints_and_symmetry():
    for a, b in ((150, 120), (120, 150)):
        assert K.pair_status(unit(a), unit(b), BAND) == "matched"
    assert K.pair_status(unit(151), unit(120), BAND) == "unmatched_band"
    assert K.pair_status(unit(120), unit(151), BAND) == K.pair_status(unit(151), unit(120), BAND)


def test_pair_status_precedence():
    assert K.pair_status(unit(0, reached=False), unit(120), BAND) == "unmatched_calibration"
    assert K.pair_status(unit(0), unit(120, reached=False), BAND) == "unmatched_calibration"
    assert K.pair_status(unit(0), unit(120), BAND) == "unmatched_zero_alarms"
    assert K.pair_status(unit(120), unit(0), BAND) == "unmatched_zero_alarms"
    assert K.pair_status(unit(1), unit(120), BAND) == "unmatched_band"


def test_pairs_join_on_device_and_detector_and_need_k39():
    mk = lambda k, n, det="cusum": {"device_id": "a", "detector": det, "selector": "mi" if k < 39 else "none",
                                    "held_out_family": "f" if k < 39 else "none", "k": k, "audit_blocks": 5400,
                                    "alarms": n, "ratio": 5400 / n / 180 if n else np.inf, "not_confirmed": False,
                                    "calibration_reached": True, "E": 30.0, "false_alarms_per_hour": 2.0 + k}
    out = K.pairs(pd.DataFrame([mk(39, 120), mk(6, 150), mk(12, 200)]), BAND)
    assert list(out.status) == ["matched", "unmatched_band"] and list(out.alarms_39) == [120, 120]
    assert list(out.false_alarms_per_hour) == [8.0, 14.0] and list(out.false_alarms_per_hour_39) == [41.0, 41.0]
    assert list(out.E) == [30.0, 30.0]
    with pytest.raises(ValueError):
        K.pairs(pd.DataFrame([mk(39, 120, "cusum"), mk(6, 150, "threshold")]), BAND)


# --- 11. main(["run"]) end to end ---------------------------------------------------------------

@pytest.fixture
def e2e(monkeypatch, tmp_path, synth, cfg):
    """main() with the guard and git patched, two seeds, k grid [39, 6], outputs in tmp_path."""
    cfg2 = copy.deepcopy(cfg)
    cfg2["selection"]["seeds"], cfg2["selection"]["k_grid"] = [0, 1], [39, 6]
    monkeypatch.setattr(K.P, "load", lambda: cfg2)
    cfg2["selection"]["selectors"], cfg2["attack_set"]["non_flood"] = ["mi"], [{"id": "recon"}]   # one ranking is the full set
    monkeypatch.setattr(K, "_git", lambda *a: "g" * 40)                     # HEAD
    monkeypatch.setattr(K, "plan_sha", lambda rev: "p" * 64)
    monkeypatch.setattr(K, "check_ready", lambda rev, need_rankings=False: None)
    monkeypatch.setattr(K, "require_signed", lambda rev: "s" * 64)
    monkeypatch.setattr(K, "_head", lambda rev, path: None)                 # no RQ6 output at HEAD
    monkeypatch.setattr(K.load, "benign_segments", lambda: synth)
    for name in ("RAW", "AGG", "RANKINGS"):
        monkeypatch.setattr(K, name, tmp_path / name.lower())
    (tmp_path / "rankings").mkdir()
    write_ranking(tmp_path / "rankings", cfg)
    gate5 = RL.run(cfg)[1].assign(selector="none", k=39, seed=0)           # as in the real baseline: every row has them
    calls = []
    real = K.audit_pass
    monkeypatch.setattr(K, "audit_pass", lambda *a, **kw: calls.append(a[3]) or real(*a, **kw))

    def git_show(old):
        def fake(cmd, **kw):
            assert cmd[:2] == ["git", "show"] and cmd[2].startswith(K.GATE5_COMMIT + ":") and kw["encoding"] == "utf-8"
            assert kw["env"] == K._git_env()
            return types.SimpleNamespace(stdout=old.to_csv(index=False))
        monkeypatch.setattr(K.subprocess, "run", fake)
    return types.SimpleNamespace(tmp=tmp_path, gate5=gate5, calls=calls, git_show=git_show)


def test_main_run_end_to_end(e2e):
    e2e.git_show(e2e.gate5)
    K.main(["run"])
    allrows = pd.read_csv(e2e.tmp / "agg" / "run_length_k.csv")
    assert set(zip(allrows.selector, allrows.held_out_family, allrows.k, allrows.seed)) == {
        ("none", "none", 39, 0), ("none", "none", 39, 1), ("mi", "recon", 6, 0), ("mi", "recon", 6, 1)}
    assert e2e.calls == [0, 1, 0, 1]
    assert (allrows.plan_sha256 == "p" * 64).all() and (allrows.git_sha == "g" * 40).all()
    assert (allrows.protocol_sha256 == P.sha256()).all() and (allrows.a10_sha256 == "s" * 64).all()
    assert (allrows[allrows.k == 39].threshold_mode == "theory").any()
    assert not (allrows[allrows.k < 39].threshold_mode == "theory").any()
    assert sorted(f.name for f in (e2e.tmp / "raw").iterdir()) == [
        f"{stem}.{ext}" for stem in ("mi__recon__k6__s0", "mi__recon__k6__s1", "none__none__k39__s0", "none__none__k39__s1")
        for ext in ("csv", "npz")]
    pairs = pd.read_csv(e2e.tmp / "agg" / "run_length_k_pairs.csv")
    assert len(pairs) and set(pairs.k) == {6} and set(pairs.selector) == {"mi"}
    assert {"E", "false_alarms_per_hour", "false_alarms_per_hour_39", "status"} <= set(pairs.columns)
    assert (pairs.plan_sha256 == "p" * 64).all() and (pairs.git_sha == "g" * 40).all()
    assert (pairs.a10_sha256 == "s" * 64).all()
    assert K.read_pass("mi", "recon", 6, 1, folder=e2e.tmp / "raw")["tags"]["a10_sha256"] == "s" * 64


def test_main_run_writes_the_two_tables_through_replace_pairs_last(e2e, monkeypatch):
    e2e.git_show(e2e.gate5)
    names, real = [], K._replace
    monkeypatch.setattr(K, "_replace", lambda path, write: names.append(path.name) or real(path, write))
    K.main(["run"])
    assert names[-2:] == ["run_length_k.csv", "run_length_k_pairs.csv"]
    assert sorted(f.name for f in (e2e.tmp / "agg").iterdir()) == names[-2:]


def test_main_reads_block_size_calibration_and_inventory_once(e2e, monkeypatch):
    e2e.git_show(e2e.gate5)
    reads = []
    for name in ("block_size", "load_inventory"):
        monkeypatch.setattr(RL, name, (lambda real, n: lambda *a: reads.append(n) or real(*a))(getattr(RL, name), name))
    real_calib = RL.chosen_calibration
    monkeypatch.setattr(RL, "chosen_calibration", lambda c: reads.append("calibration") or real_calib(c))
    K.main(["run"])
    assert len(e2e.calls) == 4 and sorted(reads) == ["block_size", "calibration", "load_inventory"]


def test_main_reproduce_succeeds_and_writes_nothing(e2e):
    e2e.git_show(e2e.gate5)
    assert K.main(["reproduce"]) is None
    assert e2e.calls == [0]
    assert not (e2e.tmp / "raw").exists() and not (e2e.tmp / "agg").exists()


def test_main_reproduce_names_the_baseline_columns_it_does_not_compare(e2e, capsys):
    e2e.git_show(e2e.gate5.assign(verdict="ok", only_old=1))
    K.main(["reproduce"])
    assert "baseline columns not compared (not in the new table): verdict, only_old" in capsys.readouterr().out


@pytest.mark.parametrize("col,val", [("k", 6), ("seed", 1)])
def test_main_run_stops_when_k_or_seed_differs(e2e, col, val, capsys):
    e2e.git_show(e2e.gate5.assign(**{col: val}))
    with pytest.raises(SystemExit):
        K.main(["run"])
    assert f" {col}: new " in capsys.readouterr().out and e2e.calls == [0]


def test_main_run_stops_when_the_reproduction_differs(e2e):
    old = e2e.gate5.copy()
    old.loc[old.alarms.notna().idxmax(), "alarms"] += 1
    e2e.git_show(old)
    with pytest.raises(SystemExit):
        K.main(["run"])
    assert e2e.calls == [0]                                                 # one pass, then stop
    assert not (e2e.tmp / "raw").exists() and not (e2e.tmp / "agg").exists()


# --- 12. the pass files --------------------------------------------------------------------------

def tags_for(**over):
    return {"protocol_sha256": "1" * 64, "plan_sha256": "2" * 64, "a10_sha256": "5" * 64, "git_sha": "3" * 40,
            "selector": "mi",
            "held_out_family": "recon", "k": 12, "seed": 3} | over


def save_pass(folder, cfg, segments, k=12, seed=3):
    """audit_pass + write_pass, tagged as main tags them."""
    feats = K.subset(shuffled(cfg, 1), k, cfg)
    tags, kept = tags_for(k=k, seed=seed), {}
    df = K.audit_pass(cfg, segments, feats, seed, keep=kept)
    df = df.assign(selector="mi", held_out_family="recon", k=k, seed=seed,
                   **{c: tags[c] for c in ("protocol_sha256", "plan_sha256", "a10_sha256", "git_sha")})
    K.write_pass(df, kept, tags, feats, folder)
    return df, kept, tags, feats


@pytest.mark.parametrize("k", [12, 39])
def test_keep_does_not_change_the_rows(synth, cfg, k):
    feats, kept = K.subset(shuffled(cfg, 1), k, cfg), {}
    plain = K.audit_pass(cfg, synth, feats, 2)
    pd.testing.assert_frame_equal(K.audit_pass(cfg, synth, feats, 2, keep=kept), plain, check_exact=True)
    assert list(kept) == ["a", "b", "broker"]                              # the device with too little data is absent
    assert all(d["features"] == feats for d in kept.values())


@pytest.mark.parametrize("k", [12, 39])
def test_saved_pass_rebuilds_the_rows(synth, cfg, tmp_path, monkeypatch, k):
    df, kept, tags, feats = save_pass(tmp_path, cfg, synth, k=k)
    (tmp_path / f"mi__recon__k{k}__s3.csv").unlink()                        # read_pass must not need the CSV
    monkeypatch.setattr(pd, "read_csv", lambda *a, **kw: pytest.fail("read_pass opened a CSV"))
    got = K.read_pass("mi", "recon", k, 3, folder=tmp_path)
    assert got["features"] == feats and got["tags"] == tags
    assert list(got["tags"]) == ["protocol_sha256", "plan_sha256", "a10_sha256", "git_sha", "selector",
                                 "held_out_family", "k", "seed"]
    assert [type(v) for v in got["tags"].values()] == [str] * 6 + [int] * 2
    assert list(got["devices"]) == ["a", "b", "broker"]
    assert len(got["devices"]["a"]["audit"]) == 2 and len(got["devices"]["b"]["audit"]) == 1   # one list entry per segment
    assert got["devices"]["a"]["rng_state"] == np.random.default_rng(3).bit_generator.state   # before the first device
    calib, b = {"method": "mbb", "mbb_len_blocks": 10}, 10
    gamma = float(P.require(cfg, "detectors.nominal_arl_windows")) / b
    for dev, d in got["devices"].items():
        for part in K.PARTS:
            assert all(x.dtype == np.float64 and x.ndim == 1 for x in d[part])
            assert all(np.array_equal(x, y) for x, y in zip(d[part], kept[dev][part], strict=True))
        rows = df[(df.device_id == dev) & (df.threshold_mode == "calibrated")].set_index("detector")
        rng = np.random.default_rng()
        rng.bit_generator.state = d["rng_state"]
        audit_seq, starts = RL.concat(d["audit"])
        assert list(d["detectors"]) == list(rows.index)
        for name, saved in d["detectors"].items():                          # the order of device_audit
            det = RL.make(name, cfg).fit_reference(np.concatenate(d["ref"]))
            cal = RL.calibrate_with(det, d["tune"], gamma, rng, **calib)
            assert cal["h"] == rows.loc[name, "threshold"] == saved["h"]
            assert saved["reached"] is bool(rows.loc[name, "calibration_reached"])
            assert len(det.alarms(det.prepare(audit_seq, rng), saved["h"], starts)) == rows.loc[name, "alarms"]
    if k == 39:                                                             # never the theory threshold
        theory = df[(df.threshold_mode == "theory") & (df.device_id == "a")].threshold.iloc[0]
        assert got["devices"]["a"]["detectors"]["conformal_e"]["h"] != theory


def test_write_pass_writes_the_npz_before_the_csv(tmp_path, monkeypatch):
    moved, real = [], K.os.replace
    monkeypatch.setattr(K.os, "replace", lambda a, b: moved.append((a.name, b.name)) or real(a, b))
    df = pd.DataFrame([tags_for()])
    K.write_pass(df, {}, tags_for(), ["f"], tmp_path)
    stem = "mi__recon__k12__s3"
    assert moved == [(f"{stem}.npz.tmp", f"{stem}.npz"), (f"{stem}.csv.tmp", f"{stem}.csv")]
    assert sorted(f.name for f in tmp_path.iterdir()) == [f"{stem}.csv", f"{stem}.npz"]

    def crash(*a, **kw):
        raise KeyboardInterrupt
    monkeypatch.setattr(K.np, "savez", crash)
    with pytest.raises(KeyboardInterrupt):
        K.write_pass(df, {}, tags_for(), ["f"], tmp_path / "new")
    assert not (tmp_path / "new" / f"{stem}.csv").exists() and not (tmp_path / "new" / f"{stem}.npz").exists()


def test_resumed_floats_are_exact(tmp_path):
    x = np.random.default_rng(0).random(100_000) * 1e3
    x[:50_000] *= 10.0 ** np.random.default_rng(1).integers(-300, 300, 50_000)
    x[:6] = 1e9, np.inf, np.nan, 5e-324, np.finfo(float).max, 0.1 + 0.2
    K.write_pass(pd.DataFrame({"x": x}).assign(**tags_for()), {}, tags_for(), ["f"], tmp_path)
    got = K.resume_pass(tags_for(), tmp_path)
    assert np.array_equal(got.x.to_numpy(), x, equal_nan=True)


def test_resume_keeps_text_tags_that_look_like_numbers(tmp_path):
    tags = tags_for(git_sha="1" * 39 + "7", plan_sha256="12e4", a10_sha256="13e4")
    K.write_pass(pd.DataFrame([tags]), {}, tags, ["f"], tmp_path)
    assert K.resume_pass(tags, tmp_path) is not None


def test_resume_refuses_missing_damaged_or_retagged_files(tmp_path):
    tags = tags_for()
    npz, csv = tmp_path / "mi__recon__k12__s3.npz", tmp_path / "mi__recon__k12__s3.csv"
    kept = {"a": {"ref": [np.arange(50.0)], "tune": [np.arange(50.0)], "audit": [np.arange(50.0)],
                  "rng_state": "{}", "detectors": {}}}

    def fresh():
        K.write_pass(pd.DataFrame([tags, tags]), kept, tags, ["f"], tmp_path)
    fresh()
    assert len(K.resume_pass(tags, tmp_path)) == 2
    good = npz.read_bytes()
    flipped = bytearray(good)
    flipped[good.index(np.arange(50.0).tobytes()) + 17] ^= 1                # one bit inside a score array
    for path, data in ((npz, None), (csv, None), (npz, b""), (npz, b"junk"), (npz, good[:len(good) // 2]),
                       (npz, bytes(flipped)), (csv, b""), (csv, b"a,b\n1,2\n"), (csv, csv.read_bytes().split(b"\n")[0] + b"\n")):
        fresh()
        path.unlink() if data is None else path.write_bytes(data)
        assert K.resume_pass(tags, tmp_path) is None, (path.suffix, data and data[:20])
    for tag in tags:
        other = 99 if tag in ("k", "seed") else "9" * 40
        fresh()                                                             # the CSV carries another value
        pd.DataFrame([tags, tags | {tag: other}]).to_csv(csv, index=False)
        assert K.resume_pass(tags, tmp_path) is None, tag
        K.write_pass(pd.DataFrame([tags, tags | {tag: other}]), kept, tags, ["f"], tmp_path)    # the hash matches this CSV
        assert K.resume_pass(tags, tmp_path) is None, tag
        fresh()                                                             # the npz carries another value
        K.write_pass(pd.DataFrame([tags, tags]), kept, tags, ["f"], tmp_path / "other")   # same CSV bytes, same hash
        with np.load(tmp_path / "other" / npz.name) as z:
            arrays = dict(z)
        meta = json.loads(arrays["meta"].item())
        meta["tags"][tag] = other
        arrays["meta"] = np.array(json.dumps(meta))
        with open(npz, "wb") as f:
            np.savez(f, **arrays)
        assert K.resume_pass(tags, tmp_path) is None, tag


@pytest.mark.parametrize("damage", [lambda b: b.replace(b",30", b",31", 1),          # one alarm cell edited
                                    lambda b: b"".join(b.splitlines(keepends=True)[:-1])],  # the last row gone
                         ids=["edited_cell", "missing_last_row"])
def test_resume_refuses_a_csv_that_differs_from_the_saved_hash(tmp_path, capsys, damage):
    tags = tags_for()
    K.write_pass(pd.DataFrame([tags | {"alarms": 30}, tags | {"alarms": 40}]), {}, tags, ["f"], tmp_path)
    csv = tmp_path / "mi__recon__k12__s3.csv"
    assert list(K.resume_pass(tags, tmp_path).alarms) == [30, 40] and capsys.readouterr().out == ""
    bad = damage(csv.read_bytes())
    assert bad != csv.read_bytes() and len(pd.read_csv(io.BytesIO(bad)))       # still a readable table with the tags
    csv.write_bytes(bad)
    assert K.resume_pass(tags, tmp_path) is None
    assert capsys.readouterr().out.startswith("mi__recon__k12__s3: saved pass not used, ValueError: the CSV does not match")


def test_resume_prints_one_line_for_a_saved_file_it_cannot_use_and_nothing_for_none(tmp_path, capsys):
    tags, stem = tags_for(), "mi__recon__k12__s3"
    assert K.resume_pass(tags, tmp_path) is None and capsys.readouterr().out == ""      # nothing saved
    for ext, data in (("npz", b"junk"), ("csv", b"a,b\n1,2\n")):                         # damaged, then half saved
        (tmp_path / f"{stem}.{ext}").write_bytes(data)
        assert K.resume_pass(tags, tmp_path) is None
        out = capsys.readouterr().out.splitlines()
        assert len(out) == 1 and out[0].startswith(f"{stem}: saved pass not used, ") and "Error: " in out[0]
        (tmp_path / f"{stem}.{ext}").unlink()
    K.write_pass(pd.DataFrame([tags]), {}, tags, ["f"], tmp_path)
    assert K.resume_pass(tags | {"git_sha": "4" * 40}, tmp_path) is None               # saved by another commit
    assert capsys.readouterr().out == f"{stem}: saved pass not used, ValueError: the npz has other tags\n"


# --- 13. resume through main(["run"]) ------------------------------------------------------------

def tables(e2e):
    return [(e2e.tmp / "agg" / n).read_bytes() for n in ("run_length_k.csv", "run_length_k_pairs.csv")]


@pytest.fixture
def unreached(e2e, monkeypatch):
    """cusum never reaches calibration, so a saved CSV holds True, False and empty cells in one column."""
    real = RL.calibrate_with
    monkeypatch.setattr(RL, "calibrate_with",
                        lambda det, *a, **kw: real(det, *a, **kw) | ({"reached": False} if det.name == "cusum" else {}))
    e2e.git_show(RL.run(K.P.load())[1].assign(selector="none", k=39, seed=0))
    return e2e


def test_interrupted_and_full_runs_give_byte_identical_tables(unreached, monkeypatch, tmp_path):
    e2e = unreached
    K.main(["run"])
    full = tables(e2e)
    assert b"unmatched_calibration" in full[1]
    K.main(["run"])                                                         # everything saved: only the base is recomputed
    assert e2e.calls == [0, 1, 0, 1, 0] and tables(e2e) == full

    for name in ("RAW", "AGG"):
        monkeypatch.setattr(K, name, tmp_path / f"cut_{name.lower()}")
    spy = K.audit_pass

    def dies_at_the_third_pass(*a, **kw):
        if len(e2e.calls) == 2:
            raise KeyboardInterrupt
        return spy(*a, **kw)
    monkeypatch.setattr(K, "audit_pass", dies_at_the_third_pass)
    e2e.calls.clear()
    with pytest.raises(KeyboardInterrupt):
        K.main(["run"])
    monkeypatch.setattr(K, "audit_pass", spy)
    e2e.calls.clear()
    K.main(["run"])
    assert e2e.calls == [0, 0, 1]                                           # base, then the two passes not yet saved
    assert [(tmp_path / "cut_agg" / n).read_bytes() for n in ("run_length_k.csv", "run_length_k_pairs.csv")] == full


def test_run_recomputes_a_damaged_or_stale_pass(e2e, monkeypatch):
    e2e.git_show(e2e.gate5)
    K.main(["run"])
    full = tables(e2e)
    (e2e.tmp / "raw" / "mi__recon__k6__s1.npz").write_bytes(b"junk")
    e2e.calls.clear()
    K.main(["run"])
    assert e2e.calls == [0, 1] and tables(e2e) == full
    monkeypatch.setattr(K, "_git", lambda *a: "h" * 40)                     # another commit: every tag is stale
    e2e.calls.clear()
    K.main(["run"])
    assert e2e.calls == [0, 1, 0, 1]
    assert K.read_pass("none", "none", 39, 0, folder=e2e.tmp / "raw")["tags"]["git_sha"] == "h" * 40


def test_only_run_asks_for_the_signed_a10(e2e, monkeypatch):
    e2e.git_show(e2e.gate5)
    seen = []

    def unsigned(rev):
        seen.append(rev)
        raise SystemExit("unsigned")
    monkeypatch.setattr(K, "require_signed", unsigned)
    reads, real = [], K.load.benign_segments
    monkeypatch.setattr(K.load, "benign_segments", lambda: reads.append(1) or real())
    with pytest.raises(SystemExit, match="unsigned"):
        K.main(["run"])
    assert seen == ["g" * 40] and e2e.calls == [] and reads == []           # refused before any data is read
    K.main(["reproduce"])
    assert len(seen) == 1 and e2e.calls == [0] and reads == [1]


@pytest.mark.parametrize("where", ["on disk", "at HEAD"])
def test_run_stops_once_the_rq6_output_exists(e2e, monkeypatch, where):
    e2e.git_show(e2e.gate5)
    if where == "on disk":
        (e2e.tmp / "agg").mkdir()
        (e2e.tmp / "agg" / "rq6_self_audit.csv").write_text("x", encoding="utf-8")
    else:                                                                   # the file is gone from the tree
        monkeypatch.setattr(K, "_head", lambda rev, path: b"x" if (rev, path) == ("g" * 40, K.RQ6) else None)
    reads, real = [], K.load.benign_segments
    monkeypatch.setattr(K.load, "benign_segments", lambda: reads.append(1) or real())
    with pytest.raises(SystemExit, match="rq6_self_audit.csv exists: it was made from the saved passes"):
        K.main(["run"])
    assert e2e.calls == [] and reads == [] and not (e2e.tmp / "raw").exists()
    K.main(["reproduce"])                                                   # writes no pass, so it still works
    assert e2e.calls == [0]


# --- 14. require_signed --------------------------------------------------------------------------

def a10_files(tmp_path, monkeypatch, text="# A10\n", rows=("A10, delays. plan {sha}",), approved="A, B", why="y",
              extra_cell="", log=True):
    plan = tmp_path / "analysis_plan_amendment_a10.md"
    plan.write_bytes(text.encode())
    sha = P.sha256(plan)
    lines = ["| Date | Version | Change | Why | Approved by | Invalidates |", "|---|---|---|---|---|---|"]
    lines += [f"| 2027-01-02 | 2 | {r.format(sha=sha)} | {why.format(sha=sha)} | {approved} | none |{extra_cell}" for r in rows]
    (tmp_path / "CHANGELOG.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    files = {"protocol/analysis_plan_amendment_a10.md": plan}
    if log:
        files["protocol/CHANGELOG.md"] = tmp_path / "CHANGELOG.md"

    def head(rev, path):
        assert rev == REV
        return files[path].read_bytes() if path in files and files[path].exists() else None
    monkeypatch.setattr(K, "_head", head)
    return sha


def test_require_signed_accepts_the_signed_amendment(tmp_path, monkeypatch):
    sha = a10_files(tmp_path, monkeypatch)
    assert K.require_signed(REV) == sha
    sha = a10_files(tmp_path, monkeypatch, approved="A, B (B: 2 Jan, PR #9)", text="# A10\nsee [A] and (B)\n",
                    rows=("A10 splice rule, plan " + "0" * 64, "A10, delays. plan {sha}", "A9, per-k. plan " + "1" * 64))
    assert K.require_signed(REV) == sha                                     # the splice rule row is another amendment
    plan = tmp_path / "analysis_plan_amendment_a10.md"
    plan.write_bytes(b"\xef\xbb\xbf" + plan.read_bytes().replace(b"\n", b"\r\n"))
    assert K.require_signed(REV) == sha


@pytest.mark.parametrize("kw,msg", [
    ({"rows": ()}, "exactly one A10 row"),
    ({"rows": ("A10 splice rule, plan {sha}",)}, "exactly one A10 row"),
    ({"rows": ("A10, x {sha}", "A10, y {sha}")}, "exactly one A10 row"),
    ({"rows": ("A9, x {sha}",)}, "exactly one A10 row"),
    ({"extra_cell": " more |"}, "exactly 6 cells"),
    ({"rows": ("A10, delays",), "why": "{sha}"}, "exactly one hash"),
    ({"rows": ("A10, plan " + "0" * 64,)}, "exactly one hash"),
    ({"rows": ("A10, plan {sha} and " + "0" * 64,)}, "exactly one hash"),
    ({"approved": "A"}, "A10 row is not approved"),
    ({"approved": "A (2 Jan); B pending"}, "not approved"),
    ({"approved": "A, B (B: TBD)"}, "not approved"),
    ({"text": "value: [B to confirm]\n"}, "marker"),
    ({"text": "value: [B: horizon]\n"}, "marker"),
    ({"text": "value: [A: horizon]\n"}, "marker"),
    ({"log": False}, "CHANGELOG.md missing"),
])
def test_require_signed_refuses(tmp_path, monkeypatch, kw, msg):
    a10_files(tmp_path, monkeypatch, **kw)
    with pytest.raises(SystemExit, match=msg):
        K.require_signed(REV)


def test_require_signed_refuses_a_missing_amendment(tmp_path, monkeypatch):
    a10_files(tmp_path, monkeypatch)
    (tmp_path / "analysis_plan_amendment_a10.md").unlink()
    with pytest.raises(SystemExit, match="analysis_plan_amendment_a10.md missing"):
        K.require_signed(REV)


# --- run --jobs: the same numbers from a process pool -----------------------------------------------

def per_k_output(e2e, monkeypatch, name, *extra):
    """main(["run", ...]) into its own folders; every npz array, pass CSV and table that it wrote."""
    monkeypatch.setattr(K, "RAW", e2e.tmp / name / "raw")
    monkeypatch.setattr(K, "AGG", e2e.tmp / name / "agg")
    K.main(["run", *extra])
    return read_output(e2e.tmp / name)


def read_output(folder):
    out = {}
    for path in sorted(folder.glob("*/*")):
        if path.suffix == ".npz":
            with np.load(path, allow_pickle=False) as z:
                out[path.name] = {n: (z[n].dtype.str, z[n].shape, z[n].tobytes()) for n in z.files}
        else:
            out[path.name] = path.read_bytes()
    return out


@pytest.fixture
def pool_env(monkeypatch):
    """The pool sets thread variables for its workers; put the old values back after the test."""
    for name in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "LOKY_MAX_CPU_COUNT"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)


def test_jobs_give_the_arrays_rows_and_tables_of_one_job(e2e, monkeypatch, pool_env):
    e2e.git_show(e2e.gate5)
    one = per_k_output(e2e, monkeypatch, "one")
    assert e2e.calls == [0, 1, 0, 1]
    three = per_k_output(e2e, monkeypatch, "three", "--jobs", "2")
    assert e2e.calls == [0, 1, 0, 1, 0]                 # only the base pass ran in this process
    assert len(one) == 4 * 2 + 2 and one.keys() == three.keys()
    for name in one:
        assert one[name] == three[name], name
    assert K.os.environ["OMP_NUM_THREADS"] == "1"
    assert int(K.os.environ["LOKY_MAX_CPU_COUNT"]) == max(1, K.os.cpu_count() // 2)


def test_a_failing_pass_stops_the_pool_and_another_jobs_number_resumes(e2e, monkeypatch, pool_env):
    e2e.git_show(e2e.gate5)
    clean = per_k_output(e2e, monkeypatch, "clean")
    raw = e2e.tmp / "stopped" / "raw"
    blocker = raw / "mi__recon__k6__s0.npz.tmp"         # write_pass cannot write over a folder
    blocker.mkdir(parents=True)
    with pytest.raises(SystemExit, match="pass mi__recon__k6__s0 failed: PermissionError"):
        per_k_output(e2e, monkeypatch, "stopped", "--jobs", "2")
    assert not (e2e.tmp / "stopped" / "agg").exists()
    kept = {p: p.stat().st_mtime_ns for p in raw.glob("none__none__*")}
    assert len(kept) == 4                               # the base pass and the pass that ran beside the failed one
    blocker.rmdir()
    assert per_k_output(e2e, monkeypatch, "stopped", "--jobs", "1") == clean
    base = "none__none__k39__s0"                        # written again on every run; the other saved pass is not
    assert all(p.stat().st_mtime_ns == t for p, t in kept.items() if p.stem != base)


def _mark_and_fail(job):
    """In a worker: note that the pass ran, and fail for seed 0."""
    seed = job[3]
    Path(os.environ["POOL_MARK"], str(seed)).write_text(os.environ.get("LOKY_MAX_CPU_COUNT", ""))
    if seed == 0:
        raise ValueError("boom in the first pass")
    time.sleep(0.3)


def _fail_one_hold_the_rest(job):
    """In a worker: the k = 39, seed 1 pass fails at once; every other pass stays busy until it is ended."""
    if (len(job[2]), job[3]) == (39, 1):
        Path(os.environ["POOL_MARK"], "failed").write_text("x")
        raise ValueError("boom")
    time.sleep(60)


def test_a_failed_pass_drops_the_queued_passes_and_keeps_its_error(cfg, tmp_path, pool_env, monkeypatch):
    monkeypatch.setenv("POOL_MARK", str(tmp_path))
    monkeypatch.setenv("LOKY_MAX_CPU_COUNT", "1")                  # a set value wins over the share of one worker
    monkeypatch.setattr(K, "_worker_pass", _mark_and_fail)
    todo = [("mi", "recon", features_for(cfg)[:6], s) for s in range(30)]
    with pytest.raises(SystemExit, match="pass mi__recon__k6__s0 failed: ValueError: boom in the first pass"):
        K._pool_passes({"cfg": cfg, "segments": {}}, todo, 2)
    ran = list(tmp_path.iterdir())
    assert 1 <= len(ran) < 12                                      # the pool holds back only a few queued passes
    assert {p.read_text() for p in ran} == {"1"} and os.environ["LOKY_MAX_CPU_COUNT"] == "1"


# Forced faults. Every case has its own time limit: a watchdog ends the workers and empties the pipes, so that a bug
# that hangs the pool makes the test fail. faulthandler ends the whole process if even that does not help.

WINDOWS = pytest.mark.skipif(sys.platform != "win32", reason="the faults act on spawned Windows workers")


@pytest.fixture
def faults(tmp_path):
    """arm(fault, n): the fault happens at the n-th worker that starts. check(): all clean. undo(): no more faults."""
    import _winapi
    from multiprocessing import popen_spawn_win32
    mp, at, started, popens = pytest.MonkeyPatch(), {}, [], []
    hung, finished = threading.Event(), threading.Event()
    real_start, real_popen = multiprocessing.context.SpawnProcess.start, popen_spawn_win32.set_spawning_popen

    def set_popen(popen):                               # called just before the parent writes the worker's data
        real_popen(popen)
        if popen is not None:
            popens.append(popen)
            if len(popens) == at.get("dies_before_read"):
                _winapi.TerminateProcess(int(popen._handle), 1)
                _winapi.WaitForSingleObject(int(popen._handle), 10_000)

    def start(self):
        real_start(self)
        started.append(self)
        if len(started) == at.get("dies_in_start"):     # worker 1 ends while this one is not yet in the pool's list
            at.get("wait", lambda: None)()
            started[0].terminate()
            time.sleep(1.5)
        if len(started) == at.get("ctrl_c_in_start"):
            raise KeyboardInterrupt

    def watchdog():
        if finished.wait(30):
            return
        hung.set()
        while not finished.wait(0.05):
            for p in list(started):
                p.terminate()
            for popen in list(popens):
                try:
                    pipe = popen.finalizer._args[1]     # the parent's read end: a blocked write ends when it is read
                    while _winapi.PeekNamedPipe(pipe)[0]:
                        _winapi.ReadFile(pipe, _winapi.PeekNamedPipe(pipe)[0])
                except (OSError, AttributeError, TypeError):
                    pass

    def arm(fault, n=2):
        (tmp_path / "tmp").mkdir()
        mp.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
        mp.setattr(popen_spawn_win32, "set_spawning_popen", set_popen)
        mp.setattr(multiprocessing.context.SpawnProcess, "start", start)
        if fault == "ctrl_c_in_middle":
            real = K.as_completed

            def interrupted(futures):
                yield next(iter(real(futures)))
                raise KeyboardInterrupt
            mp.setattr(K, "as_completed", interrupted)
        else:
            at[fault] = n
        faulthandler.dump_traceback_later(120, exit=True)
        threading.Thread(target=watchdog, daemon=True).start()

    def check():
        assert not hung.is_set(), "the pool did not stop"
        assert popens, "no worker was made"         # a worker whose start failed is not in started
        assert not any(p.is_alive() for p in started) and not multiprocessing.active_children(), "a worker is alive"
        assert not list((tmp_path / "tmp").iterdir()), "a temporary file is left"

    yield types.SimpleNamespace(arm=arm, check=check, undo=mp.undo, at=at, patch=mp)
    finished.set()
    faulthandler.cancel_dump_traceback_later()
    for p in started:
        p.terminate()
    mp.undo()


@WINDOWS
@pytest.mark.parametrize("fault,n", [("dies_before_read", 1), ("dies_before_read", 2), ("dies_in_start", 2),
                                     ("ctrl_c_in_start", 1), ("ctrl_c_in_start", 2), ("ctrl_c_in_middle", 0)])
def test_a_fault_with_large_data_and_long_passes_stops_at_once(cfg, pool_env, faults, monkeypatch, fault, n):
    segments = {"d": [pd.DataFrame(np.zeros((180_000, 39)), columns=features_for(cfg))]}
    assert segments["d"][0].memory_usage().sum() > 50e6            # far more than a pipe holds
    monkeypatch.setattr(K, "_worker_pass", time.sleep)             # a job is a number of seconds
    faults.arm(fault, n)
    interrupt = fault.startswith("ctrl_c")
    with pytest.raises(KeyboardInterrupt if interrupt else SystemExit, match=None if interrupt else "worker process stopped"):
        K._pool_passes({"cfg": cfg, "segments": segments}, [0.1, 60, 60, 60], 2)
    faults.check()


@WINDOWS
def test_a_held_pool_file_does_not_stop_a_good_run(cfg, tmp_path, pool_env, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(K, "_worker_pass", time.sleep)
    real, held = K.as_completed, []

    def hold(futures):                                  # Windows cannot remove a file that is open
        held.extend(open(p, "rb") for p in tmp_path.glob("per_k_ctx_*.pkl"))
        return real(futures)
    monkeypatch.setattr(K, "as_completed", hold)
    try:
        assert K._pool_passes({"cfg": cfg, "segments": {}}, [0.1], 1) == [None]
        assert len(held) == 1 and list(tmp_path.glob("per_k_ctx_*.pkl"))
    finally:
        for f in held:
            f.close()


def _wait_for(path):
    end = time.time() + 20
    while not path.exists() and time.time() < end:
        time.sleep(0.1)
    time.sleep(1.0)                                     # until the parent has the result


@WINDOWS
def test_a_failed_pass_seen_first_still_ends_a_worker_that_the_pool_missed(cfg, tmp_path, pool_env, faults, monkeypatch):
    mark = tmp_path / "mark"                            # every pass is submitted before the parent sees an error
    mark.mkdir()
    monkeypatch.setenv("POOL_MARK", str(mark))
    monkeypatch.setattr(K, "_worker_pass", _fail_one_hold_the_rest)
    real = K.as_completed
    monkeypatch.setattr(K, "as_completed", lambda futures: sorted(
        real(futures), key=lambda f: isinstance(f.exception(), K.BrokenProcessPool)))
    faults.arm("dies_in_start")
    faults.at["wait"] = lambda: _wait_for(mark / "failed")
    feats = features_for(cfg)
    todo = [("none", "none", feats, 1), ("mi", "recon", feats[:6], 0)]
    with pytest.raises(SystemExit, match="pass none__none__k39__s1 failed: ValueError: boom"):
        K._pool_passes({"cfg": cfg, "segments": {}}, todo, 2)
    faults.check()


@WINDOWS
@pytest.mark.parametrize("fault", ["failed_pass_and_dead_worker", "ctrl_c_in_middle"])
def test_after_a_fault_the_same_command_resumes_to_the_same_tables(e2e, tmp_path, monkeypatch, pool_env, faults, fault):
    e2e.git_show(e2e.gate5)
    clean = per_k_output(e2e, monkeypatch, "clean")
    error, match = SystemExit, "a worker process stopped"
    if fault == "failed_pass_and_dead_worker":          # the pass fails first, then a worker dies as the next one starts
        mark = tmp_path / "mark"
        mark.mkdir()
        faults.patch.setenv("POOL_MARK", str(mark))
        faults.patch.setattr(K, "_worker_pass", _fail_one_hold_the_rest)
        faults.arm("dies_in_start")
        faults.at["wait"] = lambda: _wait_for(mark / "failed")
        match = "pass none__none__k39__s1 failed: ValueError: boom"
    else:
        faults.arm(fault)
        error, match = KeyboardInterrupt, None
    with pytest.raises(error, match=match):
        per_k_output(e2e, monkeypatch, "stopped", "--jobs", "2")
    faults.check()
    assert not (e2e.tmp / "stopped" / "agg").exists()
    faults.undo()
    assert per_k_output(e2e, monkeypatch, "stopped", "--jobs", "2") == clean
    assert not list((e2e.tmp / "stopped").glob("*/*.tmp"))


def test_jobs_must_be_positive(capsys):
    with pytest.raises(SystemExit):
        K.main(["run", "--jobs", "0"])
    assert "--jobs must be 1 or more" in capsys.readouterr().err
