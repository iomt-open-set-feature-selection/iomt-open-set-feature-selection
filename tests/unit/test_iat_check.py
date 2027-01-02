"""The IAT check of A10 part o. Synthetic data only; tests 1 and 2 read the committed rankings."""
import json
import os
import shutil
from unittest import mock

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from delay_reference import reference_delay
from iomt import protocol as P
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.experiments import iat_check as I
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

SIX = {"ARP", "Rate", "ack_count", "IPv", "Number", "Tot sum"}


def test_the_next_feature_takes_the_place_of_iat():
    cfg = P.load()
    assert I.features(cfg) == [f for f in features_for(cfg) if f in SIX]        # protocol order
    assert "IAT" in features_for(cfg)                                           # the 39 keep it


def test_a_dropped_feature_outside_the_top_6_stops(monkeypatch):
    monkeypatch.setattr(I, "DROPPED", "Tot sum")                                # rank 7
    with pytest.raises(SystemExit, match="not in the top 6"):
        I.features(P.load())


def by_hand():
    """Five recon attacks: rho 1, 2, 8, one on an unmatched device (rho 100) and one censored in both arms."""
    delays = {"x1": (10.0, 10.0), "x2": (20.0, 10.0), "x3": (80.0, 10.0), "x4": (1000.0, 10.0), "x5": (np.nan, np.nan)}
    attacks = pd.DataFrame([{"attack_id": a, "device_id": f"d{a}", "family": "recon", "counts": True,
                             "capture_id": a, "first_attacker_packet_after_capture_start_s": 0.5} for a in delays]
                           + [{"attack_id": "other", "device_id": "dx1", "family": "arp_spoofing", "counts": True,
                               "capture_id": "other", "first_attacker_packet_after_capture_start_s": 0.5}])
    rows, pairs = [], []
    for a, (low, full) in delays.items():
        for selector, k, delay in ((I.SELECTOR, 6, low), ("none", 39, full)):
            rows += [{"attack_id": a, "device_id": f"d{a}", "family": "recon",
                      "held_out_family": "recon" if k == 6 else "none", "detector": "conformal_e",
                      "selector": selector, "k": k, "seed": seed, "delay_s": delay,
                      "detected_within_horizon": not np.isnan(delay), "censoring_value_s": 1800.0,
                      "delay_origin_t": 0.0, "attacker_active_s": 1800.0, "observable_s": 3600.0} for seed in (0, 1)]
        zero = a == "x4"
        pairs.append({"device_id": f"d{a}", "detector": "conformal_e", "selector": I.SELECTOR,
                      "held_out_family": "recon", "k": 6, "status": "unmatched_zero_alarms" if zero else "matched",
                      "alarms": 0 if zero else 10, "alarms_39": 10, "ratio": np.inf if zero else 1.0, "ratio_39": 1.0,
                      "false_alarms_per_hour": 1.0, "false_alarms_per_hour_39": 1.0, "not_confirmed": False})
    cell = {"detector": "conformal_e", "selector": I.SOURCE, "family": "recon", "k": 6, "analysis": "primary",
            "n_admitted": 9, "n_censored_both": 1, "n_censored_num_only": 2, "n_censored_den_only": 3, "n": 8,
            "ratio_median": 1.5, "hl_ratio": 1.25, "n_devices": 7, "devices": "a;b", "p_diff": 0.01}
    rq1 = pd.DataFrame([cell, cell | {"analysis": "secondary", "n": 99}, cell | {"k": 12, "n": 98}])
    return pd.DataFrame(rows), pd.DataFrame(pairs), attacks, rq1


def test_result_by_hand():
    delays, pairs, attacks, rq1 = by_hand()
    cfg = W.test_cfg()
    rho, table = I.result(cfg, delays, pairs, attacks, rq1)
    assert cfg == W.test_cfg()                                                  # the caller's cfg is not changed
    assert rho.attack_id.tolist() == ["x1", "x2", "x3", "x4", "x5"]
    assert rho.status.tolist() == ["matched"] * 3 + ["unmatched_zero_alarms", "matched"]
    assert table.selector.tolist() == [I.SOURCE, I.SELECTOR] and table.k.tolist() == [6, 6]
    assert not [c for c in table.columns if c.startswith("p_")]
    primary, new = table.to_dict("records")
    assert {c: primary[c] for c in I.CELL_COLUMNS} == {c: rq1.iloc[0][c] for c in I.CELL_COLUMNS}
    assert (new["n_admitted"], new["n_censored_both"], new["n"], new["ratio_median"]) == (4, 1, 3, 2.0)
    assert new["hl_ratio"] == pytest.approx(2 ** 1.25)
    assert (new["n_devices"], new["devices"]) == (3, "dx1;dx2;dx3")


@pytest.mark.parametrize("change", [lambda t: t[t.analysis != "primary"], lambda t: pd.concat([t, t.iloc[:1]])])
def test_the_primary_row_must_be_exactly_one(change):
    delays, pairs, attacks, rq1 = by_hand()
    with pytest.raises(SystemExit, match="not exactly one primary row"):
        I.result(W.test_cfg(), delays, pairs, attacks, change(rq1))


def test_the_selector_index_shares_no_draws():
    assert I.SELECTOR_INDEX == 26                                               # A10 part o
    assert I.SELECTOR_INDEX not in range(len(P.require(P.load(), "selection.selectors")))
    assert I.SELECTOR_INDEX not in D.REFERENCE_INDEX.values()


# --- the synthetic repository -------------------------------------------------------------------

ROW = ("| 2027-01-02 | 2 | IAT check code, src/iomt/experiments/iat_check.py (A10 part o). SHA-256 {}. "
       "| y | {} | none |\n")
STATS_ROW = "| 2027-01-02 | 2 | Statistics code, src/iomt/analysis/stats.py. SHA-256 {}. | y | {} | none |\n"
PRIMARY_ROW = "| 2027-01-02 | 2 | Primary test code, src/iomt/analysis/primary_test.py. SHA-256 {}. | y | {} | none |\n"
HEAD = "| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n"
RQ1_TAGS = {"protocol_sha256": P.sha256(), "plan_sha256": W.PLAN, "a10_sha256": W.A10}
STATS = "src/iomt/analysis/stats.py"
PRIMARY = "src/iomt/analysis/primary_test.py"


def put(root, path, text):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8")


def commit(root):
    W.git(root, "add", "-A", "protocol", "src", "results/handoff", "results/stage1", "results/aggregated")
    W.git(root, "commit", "-q", "--allow-empty", "-m", "x")


def edit_csv(root, path, change, committed=True):
    change(pd.read_csv(root / path, dtype=str)).to_csv(root / path, index=False)
    if committed:
        commit(root)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """delay_world with its delays, then what this command also needs: capture ids, the statistics row, the code row."""
    root = W.build(tmp_path_factory.mktemp("built"))
    # 20.1 has no exact binary form: both arms must read it back as the same value
    edit_csv(root, D.ATTACKS_CSV, lambda t: t.assign(attacker_active_s="20.1"), committed=False)
    W.commit(root)
    with pytest.MonkeyPatch.context() as mp:
        W.patch(mp, root)
        D.run(W.test_cfg(), jobs=1)
    edit_csv(root, D.ATTACKS_CSV, lambda t: t.assign(capture_id="cap_" + t.attack_id), committed=False)
    put(root, STATS, "# stats.py of the world\n")     # in the commit that makes stats_rq1.csv
    put(root, PRIMARY, "# primary_test.py of the world\n")
    W.git(root, "add", "src")
    W.commit(root)
    cell = {"detector": "conformal_e", "selector": "mi", "family": "recon", "k": 6, "analysis": "primary",
            "n_admitted": 9, "n_censored_both": 1, "n_censored_num_only": 2, "n_censored_den_only": 3, "n": 8,
            "ratio_median": 1.2345678901234567, "hl_ratio": 1.25, "n_devices": 7, "devices": "a;b",
            "git_sha": W.git(root, "rev-parse", "HEAD")} | RQ1_TAGS
    pd.DataFrame([cell, cell | {"analysis": "secondary", "n": 99}]).to_csv(root / I.RQ1_CSV, index=False)
    code = I.__loader__.get_data(I.__file__).decode("utf-8")
    put(root, I.MODULE, code)
    changelog(root)
    return root


def benign(root):
    """load.benign_segments() of the world: the reserve is cut from each Benign_train."""
    out = {}
    for dev in ("a", "b"):
        p, train = (pd.read_parquet(root / "data" / "processed" / "streams" / f"benign__{dev}__{n}.parquet")
                    for n in ("p", "train"))
        out[dev] = [p, train.iloc[:6000]]
    return out


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    W.patch(monkeypatch, root)
    ranking = json.loads((root / "results" / "rankings" / "mi__holdout-recon.json").read_text())["ranking"]
    for module, name, value in (
            (K, "CHANGELOG", root / "protocol" / "CHANGELOG.md"), (I, "SOURCE", "mi"), (I, "DROPPED", ranking[0]),
            (I, "RAW", root / "results" / "raw" / "iat_check"), (load, "benign_segments", lambda: benign(root)),
            (RL, "chosen_calibration", lambda cfg: W.CALIB), (K, "device_roles", lambda: {})):
        monkeypatch.setattr(module, name, value)
    with mock.patch.dict(os.environ):       # a pooled run leaves its thread variables set
        yield root


# --- 5: the guards ------------------------------------------------------------------------------

def changelog(root, row=None, approved="A, B", primary="A, B", statistics="A, B"):
    """The three code rows; row="", statistics=None or primary=None leaves one out."""
    text = ROW.format(P.sha256(root / I.MODULE), approved) if row is None else row
    if statistics:
        text += STATS_ROW.format(P.sha256(root / STATS), statistics)
    if primary:
        text += PRIMARY_ROW.format(P.sha256(root / PRIMARY), primary)
    put(root, "protocol/CHANGELOG.md", HEAD + text)
    commit(root)


def module_changed(root, path=I.MODULE):
    with open(root / path, "a", encoding="utf-8") as f:
        f.write("# later edit\n")
    commit(root)


def new_statistics_code(root):
    """stats.py changes after stats_rq1.csv, and its row gets the new hash."""
    module_changed(root, STATS)
    changelog(root)


def new_primary_code(root):
    """primary_test.py changes after stats_rq1.csv, and its row gets the new hash."""
    module_changed(root, PRIMARY)
    changelog(root)


def never_committed(path):
    def change(root):
        W.git(root, "rm", "-q", "--cached", path)
        W.git(root, "commit", "-q", "-m", "y")
    return change


def uncommitted(path):
    def change(root):
        with open(root / path, "a", encoding="utf-8") as f:
            f.write("\n")
    return change


def column(path, name, value, rows=slice(None), where=lambda t: t.index):
    def change(root):
        def edit(t):
            t.loc[where(t)[rows], name] = value
            return t
        edit_csv(root, path, edit)
    return change


def out_on_disk(root):
    put(root, I.OUT, "x\n")


def only_at_head(path):
    def change(root):
        put(root, path, "x\n")
        commit(root)
        (root / path).unlink()
    return change


FULL = lambda t: t.index[t.k == "39"]
GUARDS = {
    "no code row": (lambda r: changelog(r, row=""), "exactly one IAT check code row"),
    "unsigned code row": (lambda r: changelog(r, approved="A"), "not approved by A and B"),
    "module changed after the row": (module_changed, "exactly one hash"),
    "module not committed": (never_committed(I.MODULE), "iat_check.py is not committed"),
    "stats.py not committed": (never_committed(STATS), "stats.py is not committed at HEAD"),
    "no Statistics code row": (lambda r: changelog(r, statistics=None), "exactly one Statistics code row"),
    "unsigned Statistics code row": (lambda r: changelog(r, statistics="A"), "the Statistics code row is not approved"),
    "stats.py changed after its row": (lambda r: module_changed(r, STATS),
                                       "the Statistics code row must hold exactly one hash"),
    "primary_test.py not committed": (never_committed(PRIMARY), "primary_test.py is not committed at HEAD"),
    "no primary test row": (lambda r: changelog(r, primary=None), "exactly one Primary test code row"),
    "unsigned primary test row": (lambda r: changelog(r, primary="A"), "the Primary test code row is not approved"),
    "primary_test.py changed after its row": (lambda r: module_changed(r, PRIMARY),
                                              "the Primary test code row must hold exactly one hash"),
    "statistics row not at HEAD": (never_committed(I.RQ1_CSV), "stats_rq1.csv is not committed"),
    "no statistics row committed": (uncommitted(I.RQ1_CSV), "stats_rq1.csv is not committed"),
    "delays not committed": (uncommitted(I.DELAY_CSV), "delay.csv is not committed"),
    "statistics of an older A10": (column("results/aggregated/stats_rq1.csv", "a10_sha256", "0" * 64),
                                   "stats_rq1.csv: a10_sha256 is not the current"),
    "delays of an older A10": (column("results/aggregated/delay.csv", "a10_sha256", "0" * 64),
                               "delay.csv: a10_sha256 is not the current"),
    **{f"{path.split('/')[-1]} with another {name}": (column(path, name, "0" * 64, where=rows),
                                                     f"{path.split('/')[-1]}: {name} is not the current")
       for path, rows in (("results/aggregated/stats_rq1.csv", lambda t: t.index),
                          ("results/aggregated/delay.csv", lambda t: t.index), (D.AUDIT_CSV, FULL))
       for name in ("protocol_sha256", "plan_sha256")},
    "statistics of two commits": (column("results/aggregated/stats_rq1.csv", "git_sha", "h" * 40, slice(1)),
                                  "stats_rq1.csv: not exactly one git_sha"),
    "delays of two commits": (column("results/aggregated/delay.csv", "git_sha", "h" * 40, slice(1)),
                              "delay.csv: not exactly one git_sha"),
    "statistics with a blank commit": (column(I.RQ1_CSV, "git_sha", None, slice(1, 2)),
                                       "stats_rq1.csv: not exactly one git_sha"),
    "delays with a blank commit": (column(I.DELAY_CSV, "git_sha", None, slice(1, 2)),
                                   "delay.csv: not exactly one git_sha"),
    "k = 39 rows with a blank commit": (column(D.AUDIT_CSV, "git_sha", None, slice(1, 2), FULL),
                                        "run_length_k.csv: not exactly one git_sha"),
    "delays of older per-k tables": (column(D.AUDIT_CSV, "alarms", "7", slice(1), lambda t: t.index[t.k == "6"]),
                                     "delay.csv was not made from run_length_k.csv at HEAD: do not repeat a run, see RUNBOOK.md"),
    "statistics of an older delay.csv": (column("results/aggregated/delay.csv", "delay_s", "1.5", slice(1)),
                                         "stats_rq1.csv was not made from delay.csv at HEAD"),
    "statistics of an older attacks.csv": (column(D.ATTACKS_CSV, "capture_id", "other", slice(1)),
                                           "stats_rq1.csv was not made from attacks.csv at HEAD"),
    "statistics of an older stats.py": (new_statistics_code,
                                        "stats_rq1.csv was not made from stats.py at HEAD"),
    "statistics of an older primary_test.py": (new_primary_code,
                                               "stats_rq1.csv was not made from primary_test.py at HEAD"),
    "statistics of an unknown commit": (column("results/aggregated/stats_rq1.csv", "git_sha", "h" * 40),
                                        "stats_rq1.csv: git_sha h{40} is not a commit in the history of HEAD"),
    "statistics of a commit without its SHA": (column("results/aggregated/stats_rq1.csv", "git_sha", "HEAD"),
                                               "stats_rq1.csv: git_sha HEAD is not a commit"),
    "no primary row": (column("results/aggregated/stats_rq1.csv", "analysis", "secondary"),
                       "stats_rq1.csv: not exactly one primary row for mi, recon, k = 6"),
    "two primary rows": (column("results/aggregated/stats_rq1.csv", "analysis", "primary"),
                         "stats_rq1.csv: not exactly one primary row for mi, recon, k = 6"),
    "k = 39 rows of two commits": (column(D.AUDIT_CSV, "git_sha", "h" * 40, slice(1), FULL),
                                   "run_length_k.csv: not exactly one git_sha"),
    "output on disk": (out_on_disk, "needs a new dated amendment"),
    "output at HEAD": (only_at_head(I.OUT), "needs a new dated amendment"),
    "rho table at HEAD": (only_at_head(I.RHO_OUT), "needs a new dated amendment"),
    "the guard of the delays": (uncommitted(D.RQ6), "rq6_self_audit.csv is not committed"),
}


@pytest.fixture
def reads(monkeypatch):
    """Which of these ran."""
    calls = set()
    for module, name in ((pd, "read_parquet"), (load, "benign_segments"), (D, "stream_index"), (K, "audit_pass"),
                         (D, "run_unit")):
        real = getattr(module, name)
        monkeypatch.setattr(module, name, lambda *a, _real=real, _name=name, **kw: calls.add(_name) or _real(*a, **kw))
    return calls


@pytest.mark.parametrize("case", GUARDS)
def test_a_guard_stops_before_any_stream_is_read(world, reads, case):
    change, message = GUARDS[case]
    change(world)
    before = sorted(p for p in (world / "results").rglob("*iat_check*"))
    with pytest.raises(SystemExit, match=message):
        I.run(W.test_cfg(), jobs=1)
    assert reads == set()
    assert sorted(p for p in (world / "results").rglob("*iat_check*")) == before


def test_the_untouched_world_passes_the_guard(world):
    assert I.guard() == D.guard()


# --- 6 and 7: end to end ------------------------------------------------------------------------

def spy(monkeypatch, module, name):
    calls, real = [], getattr(module, name)
    monkeypatch.setattr(module, name, lambda *a, **kw: calls.append(a) or real(*a, **kw))
    return calls


def output(root, name):
    return pd.read_csv(root / name)


def seed_mean(rows, attack_ids):
    """Mean over the seeds for each attack; a miss counts as its censoring value."""
    t = pd.DataFrame(rows)
    mean = t.assign(v=t.delay_s.astype(float).fillna(t.censoring_value_s)).groupby("attack_id").v.mean()
    return mean.loc[attack_ids].tolist()


def checkpoint_delays(attack_ids):
    """From the checkpoints that the command wrote for its new passes."""
    rows = [r for path in sorted(I.RAW.glob("*.json")) for r in json.loads(path.read_bytes().split(b"\n", 1)[1])["rows"]
            if r["detector"] == I.DETECTOR]
    assert len(rows) == 2 * len(attack_ids)                             # two seeds
    return seed_mean(rows, attack_ids)


def committed_k6_delays(root, attack_ids):
    t = output(root, I.DELAY_CSV)
    return seed_mean(t[(t.k == 6) & (t.family == "recon") & (t.detector == I.DETECTOR)], attack_ids)


def replaced_set(root):
    """The six features of the world by hand: the recon ranking without its first feature, in protocol order."""
    ranking = json.loads((root / "results" / "rankings" / "mi__holdout-recon.json").read_text())["ranking"]
    return [f for f in features_for(P.load()) if f in ranking[1:7]]


def test_the_delays_are_those_of_the_reference_with_selector_index_26(world, monkeypatch):
    keys = spy(monkeypatch, D, "delay_rng")
    I.run(W.test_cfg(), jobs=1)
    ids = sorted(W.ORIGINS)                                             # all four counted attacks
    recon = [a for a in ids if a.startswith("recon")]
    assert sorted(set(keys)) == sorted((s, ids.index(a), 26, 2, 6) for s in (0, 1) for a in recon)

    cfg, feats, checked = W.test_cfg(), replaced_set(world), 0
    for seed in (0, 1):
        run_pass = K.read_pass(I.SELECTOR, "recon", 6, seed, I.RAW)
        assert run_pass["features"] == feats
        body = (I.RAW / f"{I.SELECTOR}__recon__k6__s{seed}.json").read_bytes().split(b"\n", 1)[1]
        got = {r["attack_id"]: r for r in json.loads(body)["rows"] if r["detector"] == "conformal_e"}
        assert sorted(got) == recon
        for attack in recon:
            dev = attack[-1]
            streams = world / "data" / "processed" / "streams"
            fitted = D.fit_score(benign(world)[dev], run_pass, dev, cfg)
            capture = pd.read_parquet(streams / f"attack__{attack}.parquet")
            blocks = D.join_blocks(fitted, pd.read_parquet(streams / f"benign__{dev}__train.parquet"), capture, cfg)
            rng = np.random.default_rng(np.random.SeedSequence([20260101, 3, seed, ids.index(attack), 26, 2, 6]))
            saved = run_pass["devices"][dev]
            want = reference_delay("conformal_e", P.require(cfg, "detectors"), list(np.concatenate(saved["ref"])),
                                   saved["detectors"]["conformal_e"]["h"], list(blocks[:359]), list(blocks[359:]),
                                   W.ORIGINS[attack], W.N_CAPTURE, list(rng.random(len(blocks))))
            row = got[attack]
            assert (None if row["censored"] else row["delay_s"], row["censoring_value_s"]) == (
                want["delay_s"], want["censoring_value_s"]), (attack, seed)
            checked += 1
    assert checked == 4


def test_the_k39_arm_is_the_committed_one_and_no_table_changes(world, monkeypatch):
    computed = spy(monkeypatch, K, "audit_pass")
    saved = {p: p.read_bytes() for p in K.RAW.iterdir()}                # the k = 39 passes and the rest
    before = (world / I.DELAY_CSV).read_bytes()
    committed = D.committed_csv(W.git(world, "rev-parse", "HEAD"), D.PAIRS_CSV)
    head = D.guard()["git_sha"]
    I.run(W.test_cfg(), jobs=1)
    assert [len(c[2]) for c in computed] == [6, 6]                      # no k = 39 pass is computed again
    assert {p: p.read_bytes() for p in K.RAW.iterdir()} == saved
    assert (world / I.DELAY_CSV).read_bytes() == before
    assert not list((world / "results").rglob("delay_reference*"))

    rho = output(world, I.RHO_OUT)
    assert rho.attack_id.tolist() == ["recon__c__a", "recon__c__b"] and set(rho.selector) == {I.SELECTOR}
    want = committed[(committed.detector == "conformal_e") & (committed.held_out_family == "recon")]
    assert rho.alarms_39.tolist() == want.set_index("device_id").alarms_39.loc[rho.device_id].tolist()
    full = output(world, I.DELAY_CSV)
    full = full[(full.k == 39) & (full.detector == "conformal_e") & (full.family == "recon")]
    mean = full.assign(v=full.delay_s.fillna(full.censoring_value_s)).groupby("attack_id").v.mean()
    assert rho.delay_39_s.tolist() == mean.loc[rho.attack_id].tolist()
    new, committed_6 = checkpoint_delays(rho.attack_id), committed_k6_delays(world, rho.attack_id)
    assert rho.delay_k_s.tolist() == new != committed_6                 # the new arm has the new delays

    table = output(world, I.OUT)
    assert table.selector.tolist() == ["mi", I.SELECTOR]
    ranking = json.loads((world / "results" / "rankings" / "mi__holdout-recon.json").read_text())["ranking"]
    primary_set = [f for f in features_for(P.load()) if f in ranking[:6]]
    assert table.features.tolist() == [";".join(primary_set), ";".join(replaced_set(world))]
    stats = output(world, I.RQ1_CSV).iloc[0]
    assert {c: table.iloc[0][c] for c in I.CELL_COLUMNS} == {c: stats[c] for c in I.CELL_COLUMNS}
    assert not [c for c in table.columns if c.startswith("p_")]
    for t in (rho, table):
        assert set(t.git_sha) == {head} and set(t.protocol_sha256) == {P.sha256()}
        assert set(t.plan_sha256) == {W.PLAN} and set(t.a10_sha256) == {W.A10}
    assert set(table.passes_39_git_sha) == {W.PASS_REV}
    assert set(table.delay_git_sha) == set(output(world, I.DELAY_CSV).git_sha) != {head}


def test_a_missing_k39_pass_stops_before_any_pass(world, monkeypatch):
    computed = spy(monkeypatch, K, "audit_pass")
    (K.RAW / "none__none__k39__s0.npz").unlink()
    with pytest.raises(SystemExit, match="none__none__k39__s0.npz is missing"):
        I.run(W.test_cfg(), jobs=1)
    assert not computed and not (world / I.OUT).exists()


def test_a_device_with_too_few_expected_alarms_is_not_confirmed(world):
    """The minimum comes from the protocol: one above every E of the world marks each row."""
    audit = pd.read_csv(world / D.AUDIT_CSV)
    cfg = W.test_cfg()
    cfg["validity"]["min_alarms_for_audit"] = int(audit.expected_alarms.max()) + 1
    I.run(cfg, jobs=1)
    assert output(world, I.RHO_OUT).not_confirmed.tolist() == [True, True]


# --- 8: a k = 39 seed that did not reach its calibration ----------------------------------------

def test_a_false_in_the_committed_k39_rows_stays_false(world):
    stem = K.RAW / "none__none__k39__s0.npz"
    with np.load(stem) as z:
        arrays = dict(z)
    meta = json.loads(arrays["meta"].item())
    meta["devices"]["a"]["detectors"]["conformal_e"]["reached"] = False
    arrays["meta"] = np.array(json.dumps(meta))
    with open(stem, "wb") as f:
        np.savez(f, **arrays)
    column(D.AUDIT_CSV, "calibration_reached", "False", where=lambda t: t.index[
        (t.k == "39") & (t.seed == "0") & (t.device_id == "a") & (t.detector == "conformal_e")
        & (t.threshold_mode == "calibrated")])(world)
    D.run(W.test_cfg(), jobs=1)        # the delays follow the passes
    commit(world)
    column(I.RQ1_CSV, "git_sha", W.git(world, "rev-parse", "HEAD"))(world)
    I.run(W.test_cfg(), jobs=1)
    rho = output(world, I.RHO_OUT).set_index("attack_id")
    assert rho.status["recon__c__a"] == "unmatched_calibration"
    assert rho.status["recon__c__b"] != "unmatched_calibration"
    assert output(world, I.OUT).n_admitted.iloc[1] == rho.matched.sum()


# --- 9: stop and resume -------------------------------------------------------------------------

def test_a_stopped_run_resumes_to_the_same_bytes(world, monkeypatch):
    def tables():
        return [(world / p).read_bytes() for p in (I.RHO_OUT, I.OUT)]

    def dies_at_the_second(module, name):
        calls, real = [], getattr(module, name)

        def stop(*a, **kw):
            calls.append(a)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return real(*a, **kw)

        monkeypatch.setattr(module, name, stop)
        with pytest.raises(KeyboardInterrupt):
            I.run(W.test_cfg(), jobs=1)
        monkeypatch.setattr(module, name, real)
        assert not (world / I.OUT).exists()

    I.run(W.test_cfg(), jobs=1)
    unbroken = tables()
    for path in (I.RHO_OUT, I.OUT):
        (world / path).unlink()
    shutil.rmtree(I.RAW)

    dies_at_the_second(K, "audit_pass")
    assert len(list(I.RAW.glob("*.npz"))) == 1 and not list(I.RAW.glob("*.json"))
    dies_at_the_second(D, "run_unit")
    assert len(list(I.RAW.glob("*.npz"))) == 2 and len(list(I.RAW.glob("*.json"))) == 1
    passes, units = spy(monkeypatch, K, "audit_pass"), spy(monkeypatch, D, "run_unit")
    I.run(W.test_cfg(), jobs=1)
    assert not passes and len(units) == 1 and tables() == unbroken


def test_a_run_stopped_between_its_two_tables_resumes(world, monkeypatch):
    """The rho table is in place and iat_check.csv is not: the next run may continue, and gives the same bytes."""
    I.run(W.test_cfg(), jobs=1)
    unbroken = [(world / p).read_bytes() for p in (I.RHO_OUT, I.OUT)]
    for path in (I.RHO_OUT, I.OUT):
        (world / path).unlink()
    real = os.replace

    def stop(src, dst):
        if os.path.basename(dst) == "iat_check.csv":
            raise KeyboardInterrupt
        real(src, dst)

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", stop)
        with pytest.raises(KeyboardInterrupt):
            I.run(W.test_cfg(), jobs=1)
    assert (world / I.RHO_OUT).exists() and not (world / I.OUT).exists()
    I.run(W.test_cfg(), jobs=1)
    assert [(world / p).read_bytes() for p in (I.RHO_OUT, I.OUT)] == unbroken


def test_a_checkpoint_of_other_inputs_is_computed_again(world, monkeypatch):
    I.run(W.test_cfg(), jobs=1)
    for path in (I.RHO_OUT, I.OUT):
        (world / path).unlink()
    monkeypatch.setattr(I, "SELECTOR_INDEX", 27)                        # same commit and passes, other random draws
    units = spy(monkeypatch, D, "run_unit")
    I.run(W.test_cfg(), jobs=1)
    assert [u[0]["selector_index"] for u in units] == [27, 27]


def test_a_missing_checkpoint_stops_the_delay_rows(tmp_path):
    spec = {"key": (I.SELECTOR, "recon", 6, 0), "tags": {}, "checkpoint": str(tmp_path / "none.json")}
    with pytest.raises(SystemExit, match="missing or damaged"):
        I.delay_rows([spec], [])


def test_two_jobs_give_the_same_tables_as_one(world):
    I.run(W.test_cfg(), jobs=1)
    one = [(world / p).read_bytes() for p in (I.RHO_OUT, I.OUT)]
    for path in (I.RHO_OUT, I.OUT):
        (world / path).unlink()
    for path in I.RAW.glob("*.json"):
        path.unlink()
    I.run(W.test_cfg(), jobs=2)
    assert [(world / p).read_bytes() for p in (I.RHO_OUT, I.OUT)] == one


def test_the_command_runs_with_four_jobs_by_default(monkeypatch):
    seen = []
    monkeypatch.setattr(I, "run", lambda cfg, jobs: seen.append(jobs))
    I.main(["run"])
    I.main(["run", "--jobs", "2"])
    assert seen == [4, 2]
