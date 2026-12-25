"""Testability counts on hand-made tables only."""
import hashlib

import pandas as pd
import pytest

from iomt import protocol as P
from iomt.validity import run_length_k as K
from iomt.validity import testability as T

REV = "r" * 40
PLAN = "p" * 64
A10 = "s" * 64
RQ6_TABLE = f"a10_sha256,passes_git_sha\n{A10},{'g' * 40}\n"


def attack_table():
    """Counted recon: 10 on device a (6 in c1, 4 in c2), 1 on b (c2), 3 on u (c1). Plus one uncounted recon and one
    counted arp_spoofing, both on a."""
    rows = [("recon", "c1", "a", True)] * 6 + [("recon", "c2", "a", True)] * 4 + [("recon", "c2", "b", True)]
    rows += [("recon", "c1", "u", True)] * 3 + [("recon", "c1", "a", False), ("arp_spoofing", "c3", "a", True)]
    return pd.DataFrame(rows, columns=["family", "capture_id", "device_id", "counts"])


def pair_table():
    """(mi, 30): a and b matched; u unmatched, though matched for cusum, under arp_spoofing and for another selector.
    (mi, 24): a only."""
    rows = [("a", "conformal_e", "mi", "recon", 30, "matched"), ("b", "conformal_e", "mi", "recon", 30, "matched"),
            ("u", "conformal_e", "mi", "recon", 30, "unmatched_band"), ("u", "cusum", "mi", "recon", 30, "matched"),
            ("u", "conformal_e", "mi", "arp_spoofing", 30, "matched"),
            ("u", "conformal_e", "random", "recon", 30, "matched"),
            ("a", "conformal_e", "mi", "recon", 24, "matched"), ("b", "conformal_e", "mi", "recon", 24, "unmatched_zero_alarms"),
            ("u", "conformal_e", "mi", "recon", 24, "unmatched_calibration")]
    df = pd.DataFrame(rows, columns=["device_id", "detector", "selector", "held_out_family", "k", "status"])
    return df.assign(protocol_sha256=P.sha256(), plan_sha256=PLAN, a10_sha256=A10, git_sha="g" * 40)


def cell(out, selector, k):
    return out[(out.selector == selector) & (out.k == k)].iloc[0]


def test_min_p():
    assert T.min_p(10) == pytest.approx(0.001953, abs=5e-7) and T.min_p(11) == pytest.approx(0.000977, abs=5e-7)
    assert T.min_p(0) == 1.0 and T.min_p(1) == 1.0 and T.min_p(2) == 0.5
    # the equivalence test is one-sided
    assert T.min_p(0, tails=1) == 1.0 and T.min_p(9, tails=1) == 1 / 512 and T.min_p(10, tails=1) == 1 / 1024


def test_count_cells():
    out = T.count_cells(pair_table(), attack_table())
    assert len(out) == 30 and set(out.k) == {30, 24, 18, 12, 9, 6}
    assert list(out.selector.unique()) == ["mi", "lgbm_importance", "binary_mi", "benign_variance", "random"]
    c = cell(out, "mi", 30)
    assert (c.n, c.min_p) == (11, T.min_p(11)) and c.testable
    c = cell(out, "mi", 24)
    assert (c.n, c.min_p) == (10, T.min_p(10)) and not c.testable          # 0.00195 is above 0.05 / 30
    assert c.min_p_eq == 1 / 1024 and c.testable_eq                       # 10 pairs are enough for equivalence
    assert not cell(out, "random", 30).testable_eq and not cell(out, "random", 6).testable_eq
    assert cell(out, "random", 30).n == 3
    assert cell(out, "random", 6).n == 0 and not cell(out, "random", 6).testable


def test_count_cells_without_a_capture():
    out = T.count_cells(pair_table(), attack_table(), drop_captures=("c2",))
    c = cell(out, "mi", 30)
    assert (c.n, c.n_without) == (11, 6) and c.testable and not c.testable_without
    assert c.min_p_without == T.min_p(6) and cell(out, "mi", 24).n_without == 6
    assert c.testable_eq and not c.testable_eq_without and c.min_p_eq_without == 1 / 64
    for capture in ("c9", "c3"):                        # no such capture; c3 has only an arp_spoofing attack
        with pytest.raises(SystemExit, match=f"no counted recon attack in: .*{capture}"):
            T.count_cells(pair_table(), attack_table(), drop_captures=("c2", capture))
    attacks = attack_table()
    attacks.loc[len(attacks)] = ["recon", "c4", "a", False]      # recon, but not counted
    with pytest.raises(SystemExit, match="c4"):
        T.count_cells(pair_table(), attacks, drop_captures=("c4",))


def fake_git(monkeypatch, root, committed):
    """K's git, for a tree at root whose commit REV holds the files in committed (path -> bytes)."""
    sha = lambda data: hashlib.sha1(data).hexdigest()

    def git(*a):
        if a == ("rev-parse", "HEAD"):
            return REV
        if a[0] == "hash-object":
            return sha((root / a[1]).read_bytes())
        if a[0] == "rev-parse":
            rel = a[1].removeprefix(REV + ":")
            return sha(committed[rel]) if rel in committed else "t" * 40      # the only other one: results/rankings
        return ""                                                            # cat-file, status, ls-files: clean
    monkeypatch.setattr(K, "REPO_ROOT", root)
    monkeypatch.setattr(K, "_git", git)
    monkeypatch.setattr(K, "_head", lambda rev, path: committed.get(path))


PAIRS = "results/aggregated/run_length_k_pairs.csv"


@pytest.fixture
def ready(monkeypatch, tmp_path):
    """Every guard passes; the hand-made tables are in tmp_path, the pairs table and RQ6 file committed."""
    (tmp_path / "results" / "aggregated").mkdir(parents=True)
    pair_table().to_csv(tmp_path / PAIRS, index=False)
    attack_table().to_csv(tmp_path / "attacks.csv", index=False)
    (tmp_path / T.RQ6).write_bytes(RQ6_TABLE.encode())
    committed = {rel: (tmp_path / rel).read_bytes() for rel in (PAIRS, T.RQ6)}
    fake_git(monkeypatch, tmp_path, committed)
    monkeypatch.setattr(K, "plan_sha", lambda rev: PLAN)
    monkeypatch.setattr(K, "require_signed", lambda rev: "s" * 64)
    monkeypatch.setattr(K, "RANKINGS_TREE", "t" * 40)
    monkeypatch.setattr(T, "AGG", tmp_path / "results" / "aggregated")
    monkeypatch.setattr(T, "STAGE1", tmp_path)
    return tmp_path, committed


def test_rq6_path():
    assert T.RQ6 == "results/aggregated/rq6_self_audit.csv"


def test_main_prints_both_counts_and_says_upper_bound(ready, capsys):
    T.main(["--drop-capture", "c2"])
    out = capsys.readouterr().out
    assert "upper bounds" in out and "n_without" in out and "c2" in out
    assert "for the exact test; with ties or zeros the approximate test can differ" in out
    row = next(l.split() for l in out.splitlines() if l.split()[:2] == ["mi", "30"])
    assert row == ["mi", "30", "11", "0.000977", "True", "0.000488", "True", "6", "0.0312", "False", "0.0156", "False"]
    assert "11 non-zero pairs" in out and "10" in out and "open" in out
    T.main([])
    out = capsys.readouterr().out
    assert "upper bounds" in out and "without" not in out


@pytest.mark.parametrize("col,value,msg", [("protocol_sha256", "0" * 64, "another protocol or plan"),
                                           ("plan_sha256", "0" * 64, "another protocol or plan"),
                                           ("git_sha", "h" * 40, "mixes commits"),
                                           ("a10_sha256", "0" * 64, "not made under the signed A10")])
def test_main_refuses_a_stale_or_mixed_pairs_table(ready, col, value, msg):
    root, committed = ready
    pairs = pair_table()
    pairs.loc[0, col] = value
    pairs.to_csv(root / PAIRS, index=False)
    committed[PAIRS] = (root / PAIRS).read_bytes()
    with pytest.raises(SystemExit, match=msg):
        T.main([])


@pytest.mark.parametrize("fails,msg", [
    ("plan_sha", "refused"), ("check_ready", "refused"), ("require_signed", "refused"), ("no pin", "pinned tree"),
    *((f"{file} {how}", f"{file}.* is not committed") for file in ("rq6_self_audit", "run_length_k_pairs")
      for how in ("uncommitted", "changed", "absent"))])
def test_every_guard_refuses_before_data_is_read(ready, monkeypatch, fails, msg):
    root, committed = ready

    def refuse(*a, **kw):
        raise SystemExit("refused")
    if fails == "no pin":
        monkeypatch.setattr(K, "RANKINGS_TREE", None)
    elif " " in fails:
        file, how = fails.split()
        rel = f"results/aggregated/{file}.csv"
        if how == "uncommitted":
            del committed[rel]
        elif how == "changed":
            (root / rel).write_text("edited", encoding="utf-8")
        else:
            (root / rel).unlink()
    else:
        monkeypatch.setattr(K, fails, refuse)
    monkeypatch.setattr(pd, "read_csv", lambda *a, **kw: pytest.fail("data was read"))
    with pytest.raises(SystemExit, match=msg):
        T.main([])


@pytest.mark.parametrize("content,msg", [
    (RQ6_TABLE.replace(A10, "t" * 64), "rq6_self_audit.csv was not made under the signed A10"),
    (RQ6_TABLE.replace("g" * 40, "h" * 40), "passes_git_sha is not the git_sha of run_length_k_pairs.csv")])
def test_main_refuses_a_stale_rq6_output(ready, content, msg):
    root, committed = ready
    (root / T.RQ6).write_bytes(content.encode())
    committed[T.RQ6] = content.encode()
    with pytest.raises(SystemExit, match=msg):
        T.main([])
