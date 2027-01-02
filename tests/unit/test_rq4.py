"""RQ4: the run program of A14, on synthetic data only."""
import hashlib
import sys
import types

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.selection import delay_score as S
from iomt.selection import random_sets as R
from iomt.selection import rq4
from iomt.selection import search as Q
from iomt.streams import load
from iomt.validity import run_length_k as K

TAGS = {"protocol_sha256": "p", "a14_sha256": "a", "code_sha256": "c", "git_sha": "g"}
SIGNED = "A, B (A: PR #30; B: PR #30)"


# --- the guard ----------------------------------------------------------------------------------

@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A git repository with the A14 text, the code files and a CHANGELOG where both rows are signed."""
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(K, "CHANGELOG", tmp_path / "protocol" / "CHANGELOG.md")
    monkeypatch.setattr(K, "check_ready", lambda rev, need_rankings=False: None)
    W.git(tmp_path, "init", "-q")
    for path in (rq4.A14, *rq4.CODE):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(f"text of {path}\n", encoding="utf-8")
    save(tmp_path)
    sign(tmp_path)
    return tmp_path


def save(root):
    W.git(root, "add", "-A")
    W.git(root, "commit", "-q", "-m", "x")


def sign(root, who=SIGNED):
    a14 = hashlib.sha256((root / rq4.A14).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    code = hashlib.sha256(rq4.code_manifest("HEAD")).hexdigest()
    (root / "protocol" / "CHANGELOG.md").write_text(
        f"| 2027-01-01 | 2 | A14, RQ4. Its SHA-256 is {a14}. | why | {SIGNED} | none |\n"
        f"| 2027-01-02 | 2 | {rq4.ROW}, the hash is {code}. | why | {who} | none |\n", encoding="utf-8")
    save(root)


def write_result(root, exam):
    for name in rq4.TABLES:
        path = rq4.table_path(exam, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n1\n", encoding="utf-8")


def test_guard_passes_when_all_is_signed(repo, cfg):
    tags = rq4.guard("recon", False, cfg)
    assert tags["git_sha"] == K._git("rev-parse", "HEAD") and len(tags["code_sha256"]) == 64


@pytest.mark.parametrize("path", rq4.CODE)
def test_a_change_of_any_code_file_needs_a_new_signature(repo, cfg, path):
    (repo / path).write_text("changed\n", encoding="utf-8")
    save(repo)
    with pytest.raises(SystemExit, match=rq4.ROW):
        rq4.guard("recon", False, cfg)


def test_guard_needs_both_signatures_and_the_signed_text(repo, cfg):
    sign(repo, who="B")
    with pytest.raises(SystemExit, match="not approved"):
        rq4.guard("recon", False, cfg)
    sign(repo)
    (repo / rq4.A14).write_text("changed\n", encoding="utf-8")
    save(repo)
    with pytest.raises(SystemExit, match="A14"):
        rq4.guard("recon", False, cfg)


def test_the_code_must_be_complete(repo, cfg):
    W.git(repo, "rm", "-q", "src/iomt/info/kl.py")
    save(repo)
    with pytest.raises(SystemExit, match="kl.py is not committed"):
        rq4.guard("recon", False, cfg)


def test_recon_is_first_and_each_search_runs_once(repo, cfg):
    with pytest.raises(SystemExit, match="not committed"):
        rq4.guard("arp_spoofing", False, cfg)
    with pytest.raises(SystemExit, match="not committed"):
        rq4.guard("recon", True, cfg)                                           # nothing to repeat yet
    write_result(repo, "recon")
    with pytest.raises(SystemExit, match="exists already"):
        rq4.guard("recon", False, cfg)
    with pytest.raises(SystemExit, match="not committed"):
        rq4.guard("arp_spoofing", False, cfg)                                   # written, but not committed
    save(repo)
    assert rq4.guard("arp_spoofing", False, cfg) and rq4.guard("recon", True, cfg)
    for name in rq4.TABLES:
        rq4.table_path("recon", name).unlink()
    for name in rq4.TABLES[1:]:                                                 # one table in the commit is enough
        W.git(repo, "rm", "-q", f"results/aggregated/rq4_{name}__exam-recon.csv")
    W.git(repo, "commit", "-q", "-m", "x")
    with pytest.raises(SystemExit, match="exists already"):                     # deleted on disk, still in the commit
        rq4.guard("recon", False, cfg)
    with pytest.raises(SystemExit, match="not an attack family"):
        rq4.guard("reconn", False, cfg)


def test_a_run_that_stopped_between_the_tables_can_finish(repo, cfg):
    write_result(repo, "recon")
    rq4.table_path("recon", "choice").unlink()                                  # it is written last
    assert rq4.guard("recon", False, cfg)


def test_gate_5_thresholds_must_be_reproduced(monkeypatch):
    old = pd.DataFrame({"device_id": ["x", "x", "y"], "detector": ["conformal_e", "cusum", "conformal_e"],
                        "threshold_mode": "calibrated", "threshold": [176.25, 3.0, 180.0]})
    monkeypatch.setattr(D, "committed_csv", lambda rev, path: old)
    full = lambda h: S.Measure((), (0,), {}, {}, {("x", 0): (h, True), ("y", 0): (180.0, True)})
    rq4.check_gate5(full(176.25))
    with pytest.raises(SystemExit, match="x: the threshold"):
        rq4.check_gate5(full(176.26))


# --- measuring ----------------------------------------------------------------------------------

def test_processes_and_saved_sets_change_no_result(tmp_path, monkeypatch):
    W.patch(monkeypatch, W.build(tmp_path / "world"))
    cfg = W.test_cfg()
    practice = S.load_practice("HEAD", "recon", cfg)
    jobs = [(("IAT",), 0), (("IAT", "Number"), 1), (("IAT",), 0)]
    want = [S.measure(practice, s, seed, cfg, W.CALIB) for s, seed in jobs]
    for n in (1, 2):
        with rq4.Measurer(practice, cfg, W.CALIB, TAGS, tmp_path / f"raw{n}", n) as measure:
            assert measure(jobs) == want
    assert len(list((tmp_path / "raw2").iterdir())) == 2
    # a new program with the same tags reads the files; other tags or a damaged file mean: measure again
    asked = []
    monkeypatch.setattr(rq4, "_measure", lambda job: asked.append(job) or want[jobs.index(job)])
    with rq4.Measurer(practice, cfg, W.CALIB, TAGS, tmp_path / "raw2") as measure:
        assert measure(jobs) == want and not asked
        measure.path(jobs[0]).write_text("damaged", encoding="utf-8")
    with rq4.Measurer(practice, cfg, W.CALIB, TAGS, tmp_path / "raw2") as measure:
        assert measure(jobs) == want and asked == [jobs[0]]
    with rq4.Measurer(practice, cfg, W.CALIB, TAGS | {"git_sha": "h"}, tmp_path / "raw2") as measure:
        assert measure(jobs) == want and len(asked) == 3


def test_a_threshold_without_calibration_is_saved_exactly():
    m = S.Measure(("IAT",), (3,), {"a": 1 / 3}, {"x": 0}, {("x", 3): (float("inf"), False)})
    assert rq4._unpack(rq4._pack(m)) == m


# --- KL_score -----------------------------------------------------------------------------------

@pytest.fixture
def kl_module(monkeypatch):
    """Stands in for iomt.info.kl. The score is the mean of the attack minus the mean of normal traffic."""
    class Device:
        def __init__(self, benign, names):
            self.mean = benign.mean()

    def kl_score(device, attack, subset, seeds):
        assert tuple(seeds) == (0,)
        return attack.mean() - device.mean + len(subset)
    module = types.ModuleType("iomt.info.kl")
    module.Device, module.kl_score = Device, kl_score
    monkeypatch.setitem(sys.modules, "iomt.info.kl", module)


def test_kl_score_is_the_smallest_family_mean(tmp_path, kl_module):
    family = {"a1": "arp_spoofing", "a2": "arp_spoofing", "m": "malformed_mqtt"}
    practice = S.Practice("recon", {a: {"family": f, "device_id": "x"} for a, f in family.items()}, {}, {})
    dev = sys.modules["iomt.info.kl"].Device(np.zeros((2, 2)), [])
    data = {"a1": (dev, np.full((1, 1), 1.0)), "a2": (dev, np.full((1, 1), 5.0)), "m": (dev, np.full((1, 1), 9.0))}
    kl = rq4.ThirdScore(data, practice, TAGS, tmp_path)
    assert kl(("IAT",), ("a1", "a2", "m")) == 4.0                               # means 3 and 9, and one feature
    assert kl(("IAT",), ("a2", "m")) == 6.0                                     # only the named attacks
    assert kl(("IAT",), ("m",)) == 10.0
    again = rq4.ThirdScore({}, practice, TAGS, tmp_path)                        # read from the file
    assert again(("IAT",), ("a1", "a2", "m")) == 4.0


def test_kl_scores_device_by_device(tmp_path, monkeypatch, kl_module):
    """The signed kl_score keeps its last 5 fits only, so mixed devices would fit each of them again."""
    asked = []
    monkeypatch.setattr(sys.modules["iomt.info.kl"], "kl_score", lambda dev, x, s, seeds: asked.append(dev) or 1.0)
    device = {"a1": "y", "a2": "x", "a3": "y", "m1": "x"}
    practice = S.Practice("recon", {a: {"family": "arp_spoofing", "device_id": d} for a, d in device.items()}, {}, {})
    rq4.ThirdScore({a: (d, None) for a, d in device.items()}, practice, TAGS, tmp_path)(("IAT",), tuple(device))
    assert asked == ["x", "x", "y", "y"]


def test_kl_uses_the_windows_of_the_index_and_no_exam_attack(tmp_path, monkeypatch, cfg, kl_module):
    monkeypatch.setattr(load, "PROCESSED", tmp_path)
    feats = features_for(cfg)

    def stream(name, values, t):
        df = pd.DataFrame({f: values for f in feats}).assign(t_abs=t + np.arange(len(values)))
        df.to_parquet(tmp_path / name)
        return {"file": name, "sha256": D._file_sha(tmp_path / name), "row_start": 1, "row_end": 3, "device_id": "x"}
    index = pd.DataFrame([stream("b2", [90.0, 2, 2, 90], 50) | {"kind": "benign"},
                          stream("b1", [90.0, 1, 1, 90], 10) | {"kind": "benign"},
                          {"kind": "attack", "attack_id": "a", "device_id": "x", "row_start": 1, "row_end": 3},
                          {"kind": "attack", "attack_id": "exam", "device_id": "x", "file": "missing"}])
    monkeypatch.setattr(D, "committed_csv", lambda rev, path: index)
    capture = pd.DataFrame({f: [7.0, 3, 5, 7] for f in feats})
    practice = S.Practice("recon", {"a": {"family": "arp_spoofing", "device_id": "x", "capture": capture}}, {}, {})
    got = rq4.load_kl("HEAD", practice, cfg)
    assert set(got) == {"a"} and got["a"][0].mean == 1.5
    assert got["a"][1].tolist() == [[3.0] * 39, [5.0] * 39]


def test_kl_with_the_signed_code(tmp_path):
    kl = pytest.importorskip("iomt.info.kl", reason="kl.py comes with PR #21")
    rng = np.random.default_rng(0)
    dev, x = kl.Device(rng.normal(size=(500, 2)), ["IAT", "Number"]), rng.normal(size=(50, 2)) + 5
    practice = S.Practice("recon", {"a": {"family": "arp_spoofing", "device_id": "x"}}, {}, {})
    assert rq4.ThirdScore({"a": (dev, x)}, practice, TAGS, tmp_path)(("IAT",), ("a",)) == kl.kl_score(
        dev, x, ("IAT",), (0,)) > 0


# --- the whole program --------------------------------------------------------------------------

def number(*key):
    return int(hashlib.sha256(repr(key).encode()).hexdigest()[:12], 16) / 16 ** 12


def fake_measure(practice, features, seed, cfg, calib):
    """Random-looking delays with a planted good pair, IAT and Number. 39 features: 100 s and 40 alarms."""
    features, attacks = tuple(features), practice.attacks
    full = len(features) == 39
    speed = 1.0 if full else 0.6 - 0.3 * ({"IAT", "Number"} <= set(features))
    return S.Measure(features, (seed,), {a: 100 * speed * (1 if full else 1 + number(features, seed, a) / 3)
                                         for a in attacks},
                     {d: 40 if full else 34 + int(20 * number(features, seed, d)) for d in ("x", "broker")},
                     {(d, seed): (1.0, True) for d in ("x", "broker")})


@pytest.fixture
def fakes(monkeypatch):
    """Made-up practice data, measures and KL values. The guard and the gate 5 check stay real."""
    def practice(rev, exam, cfg):
        names = [f for f in K.families(cfg) if f != exam]
        return S.Practice(exam, {f"{f}{i}": {"family": f, "device_id": d} for f, d in zip(names, ("x", "broker"))
                                 for i in (1, 2)}, {}, {})
    monkeypatch.setattr(S, "load_practice", practice)
    monkeypatch.setattr(S, "measure", fake_measure)
    monkeypatch.setattr(rq4, "load_kl", lambda rev, practice, cfg: {})
    monkeypatch.setattr(rq4.ThirdScore, "values", lambda self, s: {a: number("kl", s, a) for a in self.family})


@pytest.fixture
def program(tmp_path, monkeypatch, fakes):
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(rq4, "guard", lambda exam, repeat, cfg: dict(TAGS))
    monkeypatch.setattr(rq4, "check_gate5", lambda full: None)
    monkeypatch.setattr(D, "committed_csv", lambda rev, path: pd.read_csv(tmp_path / path))


def test_run_and_repeat_for_recon(program, cfg, capsys):
    rq4.run("recon", 1, cfg)
    sets, path, final, choice = (pd.read_csv(rq4.table_path("recon", name)) for name in rq4.TABLES)
    assert list(sets) == ["exam_family", "step", "k", "features", "source", "seed", "first_score", "second_score",
                          "kl_score", "false_alarm_ratio_arp_spoofing", "false_alarm_ratio_malformed_mqtt", "allowed",
                          "git_sha"]                                            # A14 section 10
    zero = sets[sets.seed == 0]
    small = (zero.k <= 6) & (zero.source != "random")
    assert (zero.source == "random").sum() == small.sum() > 200
    assert not sets.duplicated(["features", "source", "seed"]).any()
    assert list(choice.k) == [6, 9, 12] and choice.s_star.notna().all() and choice.b_star.notna().all()
    assert choice.random.notna().tolist() == [True, False, False]
    for r in choice.itertuples():
        mine = final[(final.k == r.k) & final.chosen].set_index("group").features
        assert mine["search"] == r.s_star and mine["selector"] == r.b_star
        assert {"IAT", "Number"} <= set(r.s_star.split(";")) and len(r.s_star.split(";")) == r.k
        assert set(sets[sets.features == r.s_star].seed) == {0, 1, 2, 3, 4}
    assert (final.groupby(["k", "group"]).size().loc[:, "search"] == 5).all()
    assert path.k.max() == 12 and set(path.git_sha) == {"g"}
    # KL_score: the smallest family mean, and higher is better in a tie
    tied, final_tied = zero[zero.kl_score.notna()], final[final.kl_score.notna()]
    assert len(tied) and len(final_tied)
    for r in tied.itertuples():
        assert r.kl_score == pytest.approx(made_up_kl(r.features, ("arp_spoofing1", "arp_spoofing2", "malformed_mqtt1",
                                                                   "malformed_mqtt2")))
    for r in final_tied.itertuples():
        assert r.kl_score == pytest.approx(made_up_kl(r.features, r.matched.split(";")))
    for _, group in final_tied.groupby(["k", "group", "first_score", "second_score"]):
        if group.chosen.any():
            assert group.kl_score[group.chosen].item() == group.kl_score.max()

    rq4.repeat("recon", 1, cfg)
    assert "the same S* and B*" in capsys.readouterr().out


def made_up_kl(features, attacks):
    values = {}
    for a in attacks:
        values.setdefault(a[:-1], []).append(number("kl", tuple(features.split(";")), a))
    return min(np.mean(v) for v in values.values())


def other_star(tables):
    tables["choice"].loc[0, "s_star"] = tables["choice"].b_star[0]


def other_final(tables):
    tables["final"].loc[3, "n_matched"] += 1


def other_scores(tables):
    """Every score of seed 0 a step higher: the order of the sets stays, so the choice and the final table stay."""
    zero = tables["sets"].seed == 0
    tables["sets"].loc[zero, "first_score"] += 0.05


def other_kl(tables):
    tables["sets"]["kl_score"] += 1


def other_seed(tables):
    tables["sets"].loc[tables["sets"].seed == 3, "second_score"] += 0.05


def other_code(tables):
    tables["choice"]["code_sha256"] = "old"


def other_plan(tables):
    tables["final"]["a14_sha256"] = "old"


@pytest.mark.parametrize("change, message", [
    (other_star, "choice: s_star"), (other_final, "final: n_matched"), (other_scores, "in: sets: first_score$"),
    (other_kl, "in: sets: kl_score$"), (other_seed, "in: sets: second_score$"), (other_code, "code_sha256 is not"),
    (other_plan, "a14_sha256 is not")])
def test_repeat_stops_if_a_committed_table_is_different(program, cfg, change, message):
    rq4.run("recon", 1, cfg)
    tables = {name: pd.read_csv(rq4.table_path("recon", name)) for name in rq4.TABLES}
    change(tables)
    for name, table in tables.items():
        table.to_csv(rq4.table_path("recon", name), index=False)
    with pytest.raises(SystemExit, match=message):
        rq4.repeat("recon", 1, cfg)


def gate5(root, h):
    path = root / rq4.GATE5
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame({"device_id": ["x", "broker"], "detector": S.DETECTOR, "threshold_mode": "calibrated",
                  "threshold": [1.0, h]}).to_csv(path, index=False)
    save(root)


def test_the_whole_order_with_the_real_guard(repo, fakes, cfg, monkeypatch):
    """Recon, its repeat, then the next family. The made-up measures have the threshold 1."""
    monkeypatch.setattr(K, "GATE5_COMMIT", "HEAD")
    gate5(repo, 1.01)
    for command in (rq4.run, rq4.repeat):
        with pytest.raises(SystemExit, match="not that of gate 5|not committed"):
            command("recon", 1, cfg)
    assert not rq4.table_path("recon", "sets").exists()
    gate5(repo, 1.0)
    with pytest.raises(SystemExit, match="not committed"):
        rq4.run("arp_spoofing", 1, cfg)
    rq4.run("recon", 1, cfg)
    with pytest.raises(SystemExit, match="exists already"):
        rq4.run("recon", 1, cfg)
    save(repo)
    rq4.repeat("recon", 1, cfg)
    gate5(repo, 1.01)
    with pytest.raises(SystemExit, match="not that of gate 5"):
        rq4.repeat("recon", 1, cfg)
    gate5(repo, 1.0)
    rq4.run("arp_spoofing", 1, cfg)
    assert rq4.table_path("arp_spoofing", "choice").exists()


def test_the_other_families_have_no_random_sets(program, cfg):
    rq4.run("arp_spoofing", 1, cfg)
    sets, choice = (pd.read_csv(rq4.table_path("arp_spoofing", name)) for name in ("sets", "choice"))
    assert set(sets.source) <= {"search", "selector"} and choice.random.isna().all()
    assert "false_alarm_ratio_recon" in sets


def test_a_stopped_run_ends_with_the_same_tables(program, cfg, monkeypatch, tmp_path):
    rq4.run("malformed_mqtt", 1, cfg)
    want = {name: rq4.table_path("malformed_mqtt", name).read_bytes() for name in rq4.TABLES}
    for name in rq4.TABLES:
        rq4.table_path("malformed_mqtt", name).unlink()
    files = sorted((tmp_path / "results" / "raw" / "rq4" / "malformed_mqtt").glob("*.json"))
    for path in files[::2]:
        path.unlink()
    left = iter(range(20))

    def stops(*args):
        if next(left, None) is None:
            raise KeyboardInterrupt
        return fake_measure(*args)
    monkeypatch.setattr(S, "measure", stops)
    with pytest.raises(KeyboardInterrupt):
        rq4.run("malformed_mqtt", 1, cfg)
    assert not rq4.table_path("malformed_mqtt", "choice").exists()
    monkeypatch.setattr(S, "measure", fake_measure)
    rq4.run("malformed_mqtt", 1, cfg)
    assert {name: rq4.table_path("malformed_mqtt", name).read_bytes() for name in rq4.TABLES} == want


def test_the_saved_list_gives_the_scores_back(cfg):
    ratio = {"arp_spoofing": 1.1, "malformed_mqtt": 0.5}
    s = Q.Scored(("IAT", "Number"), S.Score(-7, 3, {}, ratio, False, S.distance(ratio)), "selector", 4, 1 / 3)
    practice = S.Practice("recon", {f: {"family": f, "device_id": "x"} for f in ratio}, {}, {})
    table = rq4.sets_table("recon", [s], [], None, practice, cfg, "g")
    assert rq4.read_sets(table, sorted(ratio)) == [s]
    assert table.first_score[0] == -0.35 and table.second_score[0] == 0.15


def test_constants():
    assert (rq4.S_STAR, rq4.RANDOM, rq4.FIRST, R.EXAM) == (27, 28, "recon", "recon")
