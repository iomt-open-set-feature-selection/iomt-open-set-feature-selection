"""The IAT check of A10 part o. Synthetic data only; tests 1 and 2 read the committed rankings."""
import json
import os
from unittest import mock

import numpy as np
import pandas as pd
import pytest

import delay_world as W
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

ROW = "| 2027-01-02 | 2 | IAT check code, src/iomt/experiments/iat_check.py (A10 part o). SHA-256 {}. | y | {} | none |\n"
HEAD = "| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n"
RQ1_TAGS = {"protocol_sha256": P.sha256(), "plan_sha256": W.PLAN, "a10_sha256": W.A10, "git_sha": "t" * 40}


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
    with pytest.MonkeyPatch.context() as mp:
        W.patch(mp, root)
        D.run(W.test_cfg(), jobs=1)
    edit_csv(root, D.ATTACKS_CSV, lambda t: t.assign(capture_id="cap_" + t.attack_id), committed=False)
    cell = {"detector": "conformal_e", "selector": "mi", "family": "recon", "k": 6, "analysis": "primary",
            "n_admitted": 9, "n_censored_both": 1, "n_censored_num_only": 2, "n_censored_den_only": 3, "n": 8,
            "ratio_median": 1.2345678901234567, "hl_ratio": 1.25, "n_devices": 7, "devices": "a;b"} | RQ1_TAGS
    pd.DataFrame([cell, cell | {"analysis": "secondary", "n": 99}]).to_csv(root / I.RQ1_CSV, index=False)
    code = I.__loader__.get_data(I.__file__).decode("utf-8")
    put(root, I.MODULE, code)
    put(root, "protocol/CHANGELOG.md", HEAD + ROW.format(P.sha256(root / I.MODULE), "A, B"))
    commit(root)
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

def changelog(root, row=None, approved="A, B"):
    text = ROW.format(P.sha256(root / I.MODULE), approved) if row is None else row
    put(root, "protocol/CHANGELOG.md", HEAD + text)
    commit(root)


def module_changed(root):
    with open(root / I.MODULE, "a", encoding="utf-8") as f:
        f.write("# later edit\n")
    commit(root)


def module_not_committed(root):
    W.git(root, "rm", "-q", "--cached", I.MODULE)
    W.git(root, "commit", "-q", "-m", "y")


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


def out_only_at_head(root):
    out_on_disk(root)
    commit(root)
    (root / I.OUT).unlink()


FULL = lambda t: t.index[t.k == "39"]
GUARDS = {
    "no code row": (lambda r: changelog(r, row=""), "exactly one IAT check code row"),
    "unsigned code row": (lambda r: changelog(r, approved="A"), "not approved by A and B"),
    "module changed after the row": (module_changed, "exactly one hash"),
    "module not committed": (module_not_committed, "iat_check.py is not committed"),
    "no statistics row committed": (uncommitted(I.RQ1_CSV), "stats_rq1.csv is not committed"),
    "delays not committed": (uncommitted(I.DELAY_CSV), "delay.csv is not committed"),
    "statistics of an older A10": (column("results/aggregated/stats_rq1.csv", "a10_sha256", "0" * 64),
                                   "stats_rq1.csv: a10_sha256 is not the current"),
    "delays of an older A10": (column("results/aggregated/delay.csv", "a10_sha256", "0" * 64),
                               "delay.csv: a10_sha256 is not the current"),
    "statistics of two commits": (column("results/aggregated/stats_rq1.csv", "git_sha", "h" * 40, slice(1)),
                                  "stats_rq1.csv: not exactly one git_sha"),
    "delays of two commits": (column("results/aggregated/delay.csv", "git_sha", "h" * 40, slice(1)),
                              "delay.csv: not exactly one git_sha"),
    "k = 39 rows of two commits": (column(D.AUDIT_CSV, "git_sha", "h" * 40, slice(1), FULL),
                                   "run_length_k.csv: not exactly one git_sha"),
    "output on disk": (out_on_disk, "needs a new dated amendment"),
    "output at HEAD": (out_only_at_head, "needs a new dated amendment"),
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
