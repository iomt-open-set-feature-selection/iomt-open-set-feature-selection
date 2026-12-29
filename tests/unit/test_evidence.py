"""iomt.analysis.evidence: the measure, the controls, the flip test, the claims, and main on a synthetic repository.

evidence_studies.npz holds 50 synthetic studies (10 settings x 5 studies, exploratory seed 990001) of the reference
generator, and the claims of the reference procedure on each: all attacks, and two leave-one-capture-out sets."""
import copy
import hashlib
import itertools
import json
import os
import re
import shutil
from pathlib import Path
from unittest import mock

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt.analysis import evidence as E
from iomt.detectors.conformal_e import ConformalE
from iomt.experiments import delay as D
from iomt.validity import run_length_k as K

ROOT = Path(__file__).resolve().parents[2]


# --- the measure ------------------------------------------------------------------------------

def test_hand_case():
    got = E.evidence([0.1, 0.5])
    assert round(got["X"], 4) == 0.9957
    assert got["Z"] == pytest.approx(1.2815515655446004)                # quantiles of 0.9 and 0.5
    want = np.mean([(t * 0.1 ** (t - 1)) * (t * 0.5 ** (t - 1)) for t in (0.15, 0.3, 0.5, 0.75, 1.0)])
    assert got["W"] == pytest.approx(np.log(want))


def test_w_is_the_detector_bet_and_needs_only_n_and_the_sum_of_ln_p():
    det = ConformalE().fit_reference(np.arange(50.0))
    scores = np.random.default_rng(3).normal(25, 10, 12)
    F = det.prepare(scores, np.random.default_rng(4))
    p = det.pvalues(scores, np.random.default_rng(4))
    W_det = np.log(F.prod(0).mean())
    assert E.evidence(p, det.thetas)["W"] == pytest.approx(W_det)
    s = -np.log(p).sum()
    assert np.log(np.mean(det.thetas ** 12 * np.exp((1 - det.thetas) * s))) == pytest.approx(W_det)


# --- the controls -----------------------------------------------------------------------------

# capture, device, first block, last block, number of controls, of them not yet attacked (31 counted recon attacks)
LAYOUT = """
OS_Scan_test Singcall 17 20 0 0
OS_Scan_test broker 0 16 1 1
OS_Scan_train Blink_Camera 49 62 6 3
OS_Scan_train Ecobee_Camera 39 49 5 3
OS_Scan_train M1T_Camera 63 72 6 2
OS_Scan_train Multifunctional_Pager 13 19 6 6
OS_Scan_train Owltron_Camera 73 84 6 1
OS_Scan_train SenseU 0 13 6 6
OS_Scan_train Singcall 26 38 7 5
OS_Scan_train broker 85 85 6 0
Ping_Sweep_train Singcall 1 8 0 0
Port_Scan_test SenseU 2 14 0 0
Port_Scan_test Singcall 8 10 1 0
Port_Scan_test broker 0 2 1 1
Port_Scan_train Blink_Camera 221 228 6 3
Port_Scan_train Ecobee_Camera 144 156 7 6
Port_Scan_train M1T_Camera 229 240 5 1
Port_Scan_train Multifunctional_Pager 192 205 6 4
Port_Scan_train Owltron_Camera 240 253 5 0
Port_Scan_train SenseU 1 11 7 7
Port_Scan_train Singcall 205 221 5 3
Port_Scan_train broker 253 260 6 0
VulScan_test Multifunctional_Pager 19 37 2 0
VulScan_test Owltron_Camera 0 9 1 1
VulScan_test broker 9 9 1 1
VulScan_train Blink_Camera 24 24 1 0
VulScan_train Ecobee_Camera 23 23 4 3
VulScan_train M1T_Camera 24 24 1 0
VulScan_train Multifunctional_Pager 4 23 3 3
VulScan_train Owltron_Camera 24 31 1 0
VulScan_train SenseU 0 4 4 4
"""


def test_the_control_list_is_the_layout_of_the_31_recon_attacks():
    """From the committed metadata only. Capture length from attacks.csv; it never cuts a last block here."""
    a = pd.read_csv(ROOT / "results" / "stage1" / "attacks.csv")
    a = a[(a.family == "recon") & a.counts]
    index = pd.read_csv(ROOT / "results" / "handoff" / "feature_tables_index.csv").set_index("attack_id")
    index = index.loc[a.attack_id]
    a = a.assign(first=index.delay_origin_t.to_numpy().astype(int) // 10,
                 last=np.minimum(index.last_attacker_t.to_numpy().astype(int) // 10,
                                 (np.floor(a.capture_seconds).astype(int) + 1) // 10 - 1))
    found, later = E.controls(a), E.controls(a, not_yet=True)
    got = sorted((r.capture_id.split("/Recon-")[1], r.device_id, r.first, r.last, len(c), len(n))
                 for r, c, n in zip(a.itertuples(), found, later))
    want = sorted((c, d, *map(int, numbers)) for c, d, *numbers in map(str.split, LAYOUT.split("\n")[1:-1]))
    assert got == want and sum(map(bool, found)) == 28 and sum(map(bool, later)) == 20


def test_a_control_is_on_another_device_and_its_blocks_keep_the_rule():
    a = pd.DataFrame({"capture_id": list("ccccce"), "device_id": list("aabcdb"),
                      "first": [5, 20, 9, 10, 11, 30], "last": [8, 22, 9, 10, 12, 31]})
    # for row 0 (blocks 5..8): row 1 is the same device, row 5 another capture; blocks after 8 need no gap
    assert E.controls(a)[0] == [2, 3, 4]
    # blocks before need one free block: for a first block of 10, a last block of 8 has it and 9 has not
    b = pd.DataFrame({"capture_id": list("ccc"), "device_id": list("abc"), "first": [10, 8, 9], "last": [12, 8, 9]})
    assert E.controls(b)[0] == [1]


# --- the flip test ----------------------------------------------------------------------------

def slow_max_t(values, code, one_sided):
    """Every one of the 2^G patterns, step by step."""
    G = np.stack([values[code == g].sum(0) for g in np.unique(code)])
    patterns = np.array(list(itertools.product([1, -1], repeat=len(G))))
    f = (lambda x: -x) if one_sided else np.abs
    scale = np.sqrt((G ** 2).sum(0))
    u, obs = f(patterns @ G / scale), f(G.sum(0) / scale)
    order, p, run = np.argsort(-obs), np.empty(len(obs)), 0.0
    for j, column in enumerate(order):
        run = max(run, np.mean(u[:, order[j:]].max(1) >= obs[column] - 1e-10))
        p[column] = run
    return p


@pytest.mark.parametrize("one_sided", [False, True])
def test_flip_max_t_equals_the_full_enumeration_for_6_groups(one_sided):
    rng = np.random.default_rng(5)
    for _ in range(20):
        code = np.r_[np.arange(6), rng.integers(0, 6, 14)]
        values = rng.normal(size=(20, 4)) - 0.5
        np.testing.assert_allclose(E.flip_max_t(values, code, one_sided), slow_max_t(values, code, one_sided))


def test_columns_flip_together():
    """A copy of a column adds no pattern. With separate flips, two copies would raise p."""
    code, x = np.arange(8), np.random.default_rng(1).normal(0.8, 1, (8, 1))
    p = E.flip_max_t(x, code)
    assert 0 < p[0] < 0.5
    np.testing.assert_array_equal(E.flip_max_t(np.c_[x, x, -x], code), np.r_[p, p, p])


def test_a_column_of_zeros_has_p_1_and_the_floors_are_those_of_the_rules():
    assert E.flip_max_t(np.zeros((6, 1)), np.arange(6))[0] == 1
    assert [E.flip_max_t(np.ones((g, 1)), np.arange(g))[0] for g in (5, 6)] == [2 / 32, 2 / 64]
    assert E.flip_max_t(-np.ones((5, 1)), np.arange(5), True)[0] == 1 / 32


# --- the claims -------------------------------------------------------------------------------

def frames(own, control, device, capture, selector, k):
    """own, control: attacks x 31 arms, arm 0 = 39 features."""
    index = pd.MultiIndex.from_arrays([np.arange(len(own)), device, capture],
                                      names=["attack_id", "device_id", "capture_id"])
    columns = pd.MultiIndex.from_tuples([("none", 39)] + [(f"s{s}", int(v)) for s, v in zip(selector, k)],
                                        names=["selector", "k"])
    return (pd.DataFrame(np.asarray(v, float), index, columns) for v in (own, control))


def test_claims_equal_the_reference_procedure_on_50_studies():
    z = np.load(Path(__file__).with_name("evidence_studies.npz"))
    assert len(z["own"]) == 50
    for i in range(50):
        own, control = frames(z["own"][i], z["ctl"][i], z["device"], z["capture"], z["selector"], z["k"])
        for m, keep in enumerate(z["keep"]):
            got = E.claims(own, control, keep)
            for key in ("trend", "sel", "cell", "silent", "lost20", "kept80"):
                np.testing.assert_array_equal(got[key], z[key][i, m], f"study {i}, keep {m}, {key}")
            t = got["table"]
            for level, key in (("trend", "trend"), ("selector", "sel"), ("cell", "cell")):
                assert t[t.level == level].claimed.tolist() == list(np.atleast_1d(got[key]) != 0)
            assert t[t.level == "retained"].claimed.tolist() == got["kept80"].tolist()
            assert t[t.level == "loss"].claimed.tolist() == [got["lost20"]]


def strong(lose: bool):
    """31 attacks of the real design with no noise between devices: own evidence 20 at 39 features, 1 to 2 at the
    cells (lose) or 20 (not), flat controls."""
    z = np.load(Path(__file__).with_name("evidence_studies.npz"))
    rng = np.random.default_rng(2)
    own = 20 + rng.normal(0, 0.1, (31, 31))
    if lose:
        own[:, 1:] = 1 + np.log(z["k"] / 6) + rng.normal(0, 0.1, (31, 30))
    control = rng.normal(0, 0.01, (31, 31))
    control[np.isnan(z["ctl"][0, :, 0])] = np.nan
    frame = frames(own, control, z["device"], z["capture"], z["selector"], z["k"])
    return (*frame, z["device"], z["capture"])


@pytest.mark.parametrize("by", ["capture", "device"])
def test_5_captures_or_devices_give_no_claim(by):
    for lose in (True, False):
        own, control, device, capture = strong(lose)
        code, other = (capture, device) if by == "capture" else (device, capture)
        codes = np.unique(code)[::1 if by == "capture" else -1]     # the last 5 devices still cover all captures
        assert len(set(other[np.isin(code, codes[:5])])) >= 6
        all_in = E.claims(own, control, np.ones(31, bool))
        six, five = (E.claims(own, control, np.isin(code, codes[:n])) for n in (6, 5))
        assert (all_in["trend"], all_in["lost20"], all_in["kept80"].all()) == ((-1, True, False) if lose
                                                                              else (0, False, True))
        if by == "capture":
            assert six["table"].claimed.any()
        assert not five["table"].claimed.any()
        assert (five["trend"], five["lost20"]) == (0, False) and not five["kept80"].any()
        assert not five["sel"].any() and not five["cell"].any()


def test_the_control_adjusted_values_can_refuse_what_the_own_values_claim():
    own, control, _, _ = strong(True)
    keep = np.ones(31, bool)
    other = control.copy()
    for selector, shift in (("s0", -40), ("s1", 40)):       # they cancel in the trend of DC: the controls stay silent
        other.loc[:, other.columns.get_level_values(0) == selector] += shift
    got = E.claims(own, other, keep)
    assert got["silent"] and got["trend"] == -1 and got["sel"].tolist() == [0, -1, -1, -1, -1]
    s0 = got["table"].query("level == 'selector' and selector == 's0'").iloc[0]
    assert max(s0.p_device, s0.p_capture) <= 1 / 32 and s0.p_adjusted <= 0.05 and not s0.signs_agree
    # one level in every arm of the controls: no trend of DC, but against them the loss is not above 20%
    got = E.claims(own, control - 100, keep)
    assert got["silent"] and got["trend"] == -1 and not got["lost20"]


def test_table_of_the_claims():
    own, control, _, _ = strong(True)
    t = E.claims(own, control, np.ones(31, bool))["table"]
    assert t.level.value_counts().to_dict() == {"cell": 30, "retained": 6, "selector": 5, "trend": 1, "loss": 1,
                                                "control": 1}
    assert t[t.level == "retained"].k.tolist() == [30, 24, 18, 12, 9, 6]
    assert t[t.level == "control"].n_attacks.item() == 28 and set(t[t.level != "control"].n_attacks) == {31}
    cell = t[(t.level == "cell") & (t.selector == "s0") & (t.k == 30)].iloc[0]
    want = (own["s0", 30] - own["none", 39]).mean()
    assert cell.mean_nats == pytest.approx(want)
    assert cell.percent_x39 == pytest.approx(100 * want / own["none", 39].mean())
    flat = own - 20                                 # nothing at 39 features
    t = E.claims(flat, control, np.ones(31, bool))["table"]
    assert set(t.percent_x39) == {"no measurable evidence at 39 features"}


def test_the_percent_of_x39_needs_the_two_sided_tests():
    own, control, _, capture = strong(False)                # every attack above 0 at 39 features
    five = E.claims(own, control, np.isin(capture, np.unique(capture)[:5]))["table"]
    assert set(five.percent_x39) == {"no measurable evidence at 39 features"}       # two-sided floor 2/32
    six = E.claims(own, control, np.isin(capture, np.unique(capture)[:6]))["table"]
    assert six.percent_x39.map(lambda v: isinstance(v, float)).all()


# --- M9 and the sensitivity rows --------------------------------------------------------------

def rows(table, analysis, level):
    return table[(table.analysis == analysis) & (table.level == level)]


def test_after_one_rejection_a_claim_must_be_in_both_runs():
    own, control, _, capture = strong(True)
    one = E.tests_table(own, control, [])
    assert set(one.analysis) == {"all"} and (one.holds == one.claimed).all() and one.claimed.sum() == 37
    two = E.tests_table(own, control, [1])
    first, second = (two[two.analysis == name].reset_index(drop=True) for name in ("all", "without rejected capture"))
    assert first.n_attacks.max() == 31 and second.n_attacks.max() == (capture != 1).sum()
    assert (first.holds == second.holds).all() and (first.holds == (first.claimed & second.claimed)).all()


def test_holds_needs_the_same_direction_and_the_step_before():
    own, control, _, _ = strong(True)
    table = E.claims(own, control, np.ones(31, bool))["table"]
    assert (E.holds([table]) == table.claimed).all()
    n = len(table)
    for level, lost in (("trend", {"trend", "selector", "cell"}), ("selector", {"selector", "cell"}), ("cell", {"cell"}),
                        ("loss", set()), ("retained", set())):
        second = table.copy()
        second.loc[second.level == level, "mean_nats"] *= -1        # claimed in both, but the other way
        held = E.holds([table, second])
        assert set(table.level[table.claimed & ~held]) == lost, level
    kept = E.claims(*strong(False)[:2], np.ones(31, bool))["table"]        # no loss: the retained rows are claimed
    for one, level, lost in ((table, "trend", {"trend", "selector", "cell"}), (table, "loss", {"loss"}),
                             (kept, "retained", {"retained"})):
        second = one.copy()
        second.loc[second.level == level, "claimed"] = False                # claimed in "all" only
        assert set(one.level[one.claimed & ~E.holds([one, second])]) == lost, level
    second = table.copy()
    second.loc[(second.level == "selector") & (second.selector == "s2"), "claimed"] = False
    held = E.holds([table, second])
    assert set(table.selector[table.claimed & ~held]) == {"s2"} and (~held).sum() == n - 37 + 7     # s2 and its 6 cells


def test_after_two_rejections_nothing_holds():
    for lose in (True, False):
        own, control, _, capture = strong(lose)
        t = E.tests_table(own, control, list(np.unique(capture)[:2]))
        assert t[t.analysis == "all"].claimed.any() and not t.holds.any()


def test_without_an_attack_no_row_is_claimed_or_holds():
    for lose in (True, False):
        own, control, _, capture = strong(lose)
        t = E.tests_table(own, control, list(np.unique(capture)))       # M9 rejects every capture
        none = t[t.analysis == "without rejected capture"]
        assert len(none) == 44 and (none.n_attacks == 0).all()
        assert not none.claimed.any(), f"{none.claimed.sum()} rows claimed with no attack"
        assert not t.holds.any()


def test_sensitivity_rows():
    own, control, device, capture = strong(True)
    values = {name: own for name in ("X", "Z", "W", "E")} | {f"C{name}": control for name in ("X", "Z", "W", "E")}
    before = control.copy()
    before.iloc[::2] = np.nan
    values["CX_before"] = before
    cells = own.columns[1:]
    matched = pd.DataFrame([(d, s, k) for s, k in cells for d in np.unique(device)[: 8 if s == "s0" else 3]],
                           columns=["device_id", "selector", "k"])
    t = E.sensitivity(values, matched)
    assert "claimed" not in t and "holds" not in t
    assert t.level.value_counts().to_dict() == {"cell": 30, "trend": 11, "loss": 8}
    assert set(t.analysis) == {"W", "E", "Z", "controls not yet attacked", "matched pairs"} | {
        f"without {c}" for c in np.unique(capture)}
    assert t[t.analysis.isin(["W", "E", "Z"])].percent_x39.isna().all()
    assert t[t.analysis.isin(["W", "E", "Z"])].level.tolist() == ["trend"] * 3
    pairs = t[t.analysis == "matched pairs"]
    assert pairs[["p_device", "p_capture", "p_adjusted", "p_control_trend"]].isna().all(axis=None)
    for row in pairs.itertuples():
        keep = np.isin(device, np.unique(device)[: 8 if row.selector == "s0" else 3])
        assert row.n_attacks == keep.sum()
        assert row.mean_nats == pytest.approx((own[row.selector, row.k] - own["none", 39])[keep].mean())
    none = E.sensitivity(values, matched[matched.selector == "s0"])         # no matched device for the other selectors
    none = none[(none.analysis == "matched pairs") & (none.selector == "s1")]
    assert (none.n_attacks == 0).all() and none.percent_x39.isna().all()
    less = rows(t, f"without {capture[0]}", "trend")
    assert less.n_attacks.item() == (capture != capture[0]).sum()
    assert rows(t, "controls not yet attacked", "trend").n_attacks.item() == 31


# --- main on a synthetic repository -----------------------------------------------------------

RULES = b"rules of the evidence analysis\n"
SPLICE_RULE = b"groups:\n  recon: [a, b]\n"
STATS = b"# stand-in for the statistics code\n"
STATS_PATH = "src/iomt/analysis/stats.py"
OUTPUTS = ("evidence_attacks.csv", "evidence_tests.csv", "evidence_sensitivity.csv")
COLUMNS = ["attack_id", "device_id", "capture_id", "selector", "k", "seed", "first", "last", "n_blocks", "X", "Z", "W",
           "n_controls", "CX", "pass_sha256", "stream_sha256", "a10_sha256", "evidence_sha256", "git_sha",
           "E", "CZ", "CW", "CE", "CX_before"]
TEST_COLUMNS = ["level", "selector", "k", "n_attacks", "n_devices", "n_captures", "mean_nats", "percent_x39", "p_device",
                "p_capture", "p_adjusted", "p_control_trend", "signs_agree", "claimed", "analysis", "holds"]
TAGS = ["protocol_sha256", "plan_sha256", "a10_sha256", "git_sha", "evidence_sha256"]


def changelog(*rows):
    head = "| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n"
    return head + "".join(f"| 2026-12-27 | 2 | {change} | x | {who} | none |\n" for change, who in rows)


def signed(sha=hashlib.sha256(RULES).hexdigest(), who="A, B (B: 27 Dec)", splice=SPLICE_RULE, stats=STATS,
           stats_who="A, B (B: 27 Dec)"):
    rows = [(f"{E.ROW}, {sha}", who)]
    if splice is not None:
        rows.append((f"{E.SPLICE_ROW}, {hashlib.sha256(splice).hexdigest()}", "A, B (B: 27 Dec)"))
    if stats is not None:
        rows.append((f"Statistics code, {hashlib.sha256(stats).hexdigest()}", stats_who))
    return changelog(*rows)


def splice_check(status="at_chance", **tags):
    want = {"protocol_sha256": E.P.sha256(), "rule_sha256": hashlib.sha256(SPLICE_RULE).hexdigest()}
    return {"tags": want | tags, "groups": {"recon": {"status": status}}}


def write_protocol(root, rules=RULES, log=None, check=None, splice_rule=SPLICE_RULE, stats=STATS):
    """The signed files the run reads, committed. check: the splice output as a dict; False: none."""
    check = splice_check() if check is None else check
    for name, data in (("protocol/evidence_rules.md", rules), ("protocol/CHANGELOG.md", (log or signed()).encode()),
                       ("protocol/splice_classifier_rule.yaml", splice_rule),
                       ("results/audit/splice_classifier.json", json.dumps(check).encode() if check else None),
                       (STATS_PATH, stats)):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        if data is not None:
            path.write_bytes(data)
    (root / "results" / "audit" / "keep").write_bytes(b"")      # so that results/audit can always be added
    W.git(root, "add", "-A", "protocol", "results/audit", "src")
    W.commit(root)


def edit_stream(root, attack_id, change):
    """Rewrite an attack stream and put its new hash in the index; commit."""
    path = root / "data" / "processed" / "streams" / f"attack__{attack_id}.parquet"
    change(pd.read_parquet(path)).to_parquet(path, index=False)
    index = pd.read_csv(root / D.FEATURE_INDEX)
    index.loc[index.stream_id == f"attack__{attack_id}", "sha256"] = D._file_sha(path)
    index.to_csv(root / D.FEATURE_INDEX, index=False)
    W.commit(root)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """The delay world plus what this module reads: capture_id, t_abs, the signed rules; and one recon attack moved
    to blocks 13..15, so that each of the two is the control of the other."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setitem(W.ORIGINS, "recon__c__b", 134)
        root = W.build(tmp_path_factory.mktemp("built"))
        table = pd.read_csv(root / D.ATTACKS_CSV)
        table.assign(capture_id=table.family).to_csv(root / D.ATTACKS_CSV, index=False)
        for attack_id in W.ORIGINS:
            edit_stream(root, attack_id, lambda d: d.assign(t_abs=1.7e9 + d.t_start))
    write_protocol(root)
    W.git(root, "branch", W.PASS_REV)       # the made-up commit of the saved passes: it holds the signed rows
    return root


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    W.patch(monkeypatch, root)
    monkeypatch.setattr(K, "CHANGELOG", root / "protocol" / "CHANGELOG.md")
    with mock.patch.dict(os.environ):       # a pooled run leaves its thread variables set
        yield root


def outputs(root):
    return [(root / "results" / "aggregated" / name).read_bytes() for name in OUTPUTS]


def spy(monkeypatch, owner, name, keep):
    real = getattr(owner, name)

    def wrapper(*a):
        out = real(*a)
        keep.append(out if out is not None else a)
        return out

    monkeypatch.setattr(owner, name, wrapper)


def test_main_from_passes_to_tables(world, monkeypatch, capsys):
    cfg = W.test_cfg()
    theirs, mine = [], []
    with monkeypatch.context() as mp:
        spy(mp, ConformalE, "pvalues", theirs)
        D.run(cfg, jobs=1)
    spy(monkeypatch, ConformalE, "pvalues", mine)
    monkeypatch.setattr(E.P, "load", lambda *a: copy.deepcopy(cfg))
    E.main(["--jobs", "1"])
    # the p-values are those of the delay run, so the rng keys are too (the index runs over all counted attacks)
    assert len(mine) == 2 * 2 * 2 and {p.tobytes() for p in mine} <= {p.tobytes() for p in theirs}
    assert "did not reach calibration" in capsys.readouterr().out

    t = pd.read_csv(world / "results" / "aggregated" / "evidence_attacks.csv")
    assert list(t.columns) == COLUMNS and len(t) == 2 * 2 * 2          # recon attacks x (39, one cell) x seeds
    assert set(zip(t.selector, t.k)) == {("none", 39), ("mi", 6)} and set(t.seed) == {0, 1}
    a, b = (t[t.attack_id == x] for x in ("recon__c__a", "recon__c__b"))
    assert set(zip(a["first"], a["last"], a.n_blocks)) == {(3, 5, 3)}
    assert set(zip(b["first"], b["last"], b.n_blocks)) == {(13, 15, 3)}
    assert (t.n_controls == 1).all() and (t.capture_id == "recon").all()
    assert set(t.evidence_sha256) == {hashlib.sha256(RULES).hexdigest()} and set(t.git_sha) == {D.guard()["git_sha"]}
    for row in t.itertuples():
        stem = f"none__none__k39__s{row.seed}" if row.k == 39 else f"mi__recon__k6__s{row.seed}"
        assert row.pass_sha256 == D._file_sha(K.RAW / f"{stem}.npz")
    # by hand: own evidence on own blocks; CX is the other stream's p-values at this attack's block numbers
    def X(p, first, last):
        return float((-np.log(p[D.LEAD_IN_BLOCKS + first:D.LEAD_IN_BLOCKS + last + 1]) - 1).sum())

    own_blocks = [X(p, 3, 5) for p in mine]
    for row in a.itertuples():
        [at] = [i for i, v in enumerate(own_blocks) if v == pytest.approx(row.X)]
        other = b[(b.k == row.k) & (b.seed == row.seed)].iloc[0]
        [there] = [i for i, p in enumerate(mine) if X(p, 13, 15) == pytest.approx(other.X)]
        assert other.CX == pytest.approx(X(mine[at], 13, 15)) and row.CX == pytest.approx(X(mine[there], 3, 5))

    tests = pd.read_csv(world / "results" / "aggregated" / "evidence_tests.csv")
    assert tests.level.tolist() == ["trend", "selector", "cell", "loss", "retained", "control"]
    assert (tests.analysis == "all").all() and not tests.claimed.any()                  # two devices: estimates only
    assert list(tests.columns) == TEST_COLUMNS + TAGS and (tests.holds == tests.claimed).all()
    run_tags = E.guard()
    more = pd.read_csv(world / "results" / "aggregated" / "evidence_sensitivity.csv")
    assert list(more.columns) == [c for c in TEST_COLUMNS if c not in ("claimed", "holds")] + TAGS
    for table in (tests, more):
        assert all((table[c] == run_tags[c]).all() for c in TAGS)
    # b is attacked after a, so only a has a control that is not yet attacked
    assert np.allclose(a.CX_before, a.CX) and b.CX_before.isna().all()
    # E = W / ln h, with h of the device whose p-values give W
    h = {(seed, k): {dev: d["detectors"]["conformal_e"]["h"] for dev, d in
                     K.read_pass("none" if k == 39 else "mi", "none" if k == 39 else "recon", k, seed, K.RAW)["devices"].items()}
         for seed in (0, 1) for k in (39, 6)}
    for row in t.itertuples():
        other = t[(t.k == row.k) & (t.seed == row.seed) & (t.attack_id != row.attack_id)].iloc[0]
        assert row.E == pytest.approx(row.W / np.log(h[row.seed, row.k][row.device_id]))
        assert (row.CZ, row.CW, row.CE) != (row.Z, row.W, row.E) and np.isfinite([row.CZ, row.CW, row.CE]).all()
        at = D.LEAD_IN_BLOCKS + row.first
        [p] = [p for p in mine if E.evidence(p[at:at + 3])["X"] == pytest.approx(row.CX)]
        assert row.CW == pytest.approx(E.evidence(p[at:at + 3])["W"])
        assert row.CE == pytest.approx(row.CW / np.log(h[row.seed, row.k][other.device_id]))
    assert more.level.value_counts().to_dict() == {"trend": 5, "loss": 2, "cell": 1}    # one capture to leave out
    pair = more[more.analysis == "matched pairs"]
    assert pair.n_attacks.item() == 1 and pair.n_devices.item() == 1                    # conformal_e matches device a
    mean = t.groupby(["attack_id", "k"]).X.mean().unstack()
    assert tests[tests.level == "cell"].mean_nats.item() == pytest.approx((mean[6] - mean[39]).mean())


@pytest.mark.parametrize("rules, log, message", [
    (None, None, "evidence_rules.md missing at HEAD"),
    (RULES, changelog(("A10, " + hashlib.sha256(RULES).hexdigest(), "A, B")), "exactly one A10 evidence rules row"),
    (RULES, signed(sha="0" * 64), "must hold exactly one hash"),
    (RULES + b"edited\n", None, "must hold exactly one hash"),
    (RULES, signed(who="A, B (B: pending)"), "not approved by A and B"),
    (RULES, signed(who="A"), "not approved by A and B")])
def test_without_the_signed_rules_nothing_runs(world, monkeypatch, rules, log, message):
    done = []
    spy(monkeypatch, D, "fit_score", done)
    spy(monkeypatch, E, "run_unit", done)
    write_protocol(world, rules, log)
    with pytest.raises(SystemExit, match=message):
        E.run(W.test_cfg(), jobs=1)
    assert done == [] and not any((world / "results" / "aggregated" / name).exists() for name in OUTPUTS)


@pytest.mark.parametrize("kw, message", [
    ({"log": signed(stats=None)}, "exactly one Statistics code row"),
    ({"log": signed(stats_who="A")}, "the Statistics code row is not approved by A and B"),
    ({"log": signed(stats=b"older code\n")}, "Statistics code row must hold exactly one hash"),
    ({"stats": None}, "stats.py missing at HEAD")])
def test_without_the_signed_statistics_code_nothing_runs(world, monkeypatch, kw, message):
    done = []
    spy(monkeypatch, D, "fit_score", done)
    spy(monkeypatch, E, "run_unit", done)
    write_protocol(world, **kw)
    with pytest.raises(SystemExit, match=message):
        E.run(W.test_cfg(), jobs=1)
    assert done == [] and not (world / "results" / "raw" / "evidence").exists()


def test_an_evidence_table_at_head_stops_a_repeat_and_one_on_disk_does_not(world, monkeypatch):
    table = world / "results" / "aggregated" / "evidence_tests.csv"
    table.write_bytes(b"cut")
    E.run(W.test_cfg(), jobs=1)                                             # only on disk: the rerun repairs it
    assert table.read_bytes() != b"cut"
    shutil.rmtree(world / "results" / "raw" / "evidence")
    done = []
    spy(monkeypatch, D, "fit_score", done)
    spy(monkeypatch, E, "run_unit", done)
    for name in OUTPUTS:                                                    # only this table is at HEAD
        W.git(world, "add", f"results/aggregated/{name}")
        W.git(world, "commit", "-q", "-m", "x")
        with pytest.raises(SystemExit, match=f"{re.escape(name)} is at HEAD: a repeat needs a new dated amendment"):
            E.run(W.test_cfg(), jobs=1)
        W.git(world, "reset", "-q", "HEAD~1")
    assert done == [] and not (world / "results" / "raw" / "evidence").exists()


@pytest.mark.parametrize("log, message", [
    (None, "CHANGELOG.md missing"),                                         # the rules were not there yet
    (changelog(), "exactly one A10 evidence rules row"),                    # not signed yet
    (signed(sha=hashlib.sha256(b"older rules\n").hexdigest()), "must hold exactly one hash")])     # changed since
def test_rules_signed_after_the_passes_are_refused(world, monkeypatch, log, message):
    if log is None:
        at_passes = W.git(world, "rev-list", "--max-parents=0", "HEAD")
    else:
        write_protocol(world, log=log)
        at_passes = W.git(world, "rev-parse", "HEAD")
        write_protocol(world)                                               # signed now, at HEAD
    W.git(world, "branch", "-f", W.PASS_REV, at_passes)
    done = []
    spy(monkeypatch, D, "fit_score", done)
    spy(monkeypatch, E, "run_unit", done)
    with pytest.raises(SystemExit, match=f"(?s){message}.*the commit of the saved passes"):
        E.run(W.test_cfg(), jobs=1)
    assert done == [] and not (world / "results" / "raw" / "evidence").exists()
    assert not any((world / "results" / "aggregated" / name).exists() for name in OUTPUTS)


@pytest.mark.parametrize("kw, message", [
    ({"check": False}, "M9 splice check is not committed"),
    ({"splice_rule": None}, "M9 splice check is not committed"),
    ({"log": signed(splice=None)}, "exactly one A10 splice rule row"),
    ({"log": signed(splice=b"another rule")}, "must hold exactly one hash"),
    ({"check": splice_check(rule_sha256="0" * 64)}, "signed splice rule"),
    ({"check": splice_check(protocol_sha256="0" * 64)}, "signed splice rule"),
    ({"check": splice_check("rejected")}, "unknown status"),
    ({"check": splice_check() | {"groups": {"other": {"status": "at_chance"}}}}, "not exactly the groups"),
    ({"check": splice_check("not_at_chance") | {"groups": {"mqtt": {"status": "not_at_chance"}}},
      "splice_rule": b"groups:\n  mqtt: [a]\n", "log": signed(splice=b"groups:\n  mqtt: [a]\n")},
     "signed splice rule")])
def test_a_splice_check_that_does_not_fit_stops_before_any_fit(world, monkeypatch, kw, message):
    done = []
    spy(monkeypatch, D, "fit_score", done)
    write_protocol(world, **kw)
    with pytest.raises(SystemExit, match=message):
        E.run(W.test_cfg(), jobs=1)
    assert done == [] and not (world / "results" / "raw" / "evidence").exists()


def test_a_rejected_capture_without_a_recon_attack_stops(world):
    rule = b"groups:\n  mqtt: [a]\n"
    check = splice_check(rule_sha256=hashlib.sha256(rule).hexdigest()) | {"groups": {"mqtt": {"status": "not_at_chance"}}}
    write_protocol(world, log=signed(splice=rule), check=check, splice_rule=rule)
    with pytest.raises(SystemExit, match="without a counted recon attack"):
        E.run(W.test_cfg(), jobs=1)


def test_a_rejected_capture_gives_a_second_analysis(world):
    write_protocol(world, check=splice_check("not_at_chance"))
    E.run(W.test_cfg(), jobs=1)
    tests = pd.read_csv(world / "results" / "aggregated" / "evidence_tests.csv")
    assert tests.analysis.value_counts().to_dict() == {"all": 6, "without rejected capture": 6}
    assert (tests[tests.analysis != "all"].n_attacks == 0).all() and not tests.holds.any()


def test_the_a10_signature_of_the_delay_guard_is_needed_too(world, monkeypatch):
    def no(rev):
        raise SystemExit("A10 is not signed")

    monkeypatch.setattr(K, "require_signed", no)
    with pytest.raises(SystemExit, match="A10 is not signed"):
        E.run(W.test_cfg(), jobs=1)


def test_a_stopped_run_and_two_jobs_give_the_same_bytes(world, monkeypatch):
    E.run(W.test_cfg(), jobs=2)
    pooled = outputs(world)
    shutil.rmtree(world / "results" / "raw" / "evidence")
    for name in OUTPUTS:
        (world / "results" / "aggregated" / name).unlink()

    calls, real = [], E.run_unit

    def dies_at_the_third(spec):
        if len(calls) == 2:
            raise KeyboardInterrupt
        calls.append(spec["key"])
        real(spec)

    monkeypatch.setattr(E, "run_unit", dies_at_the_third)
    with pytest.raises(KeyboardInterrupt):
        E.run(W.test_cfg(), jobs=1)
    assert not any((world / "results" / "aggregated" / name).exists() for name in OUTPUTS)
    done = []
    monkeypatch.setattr(E, "run_unit", lambda spec: done.append(spec["key"]) or real(spec))
    E.run(W.test_cfg(), jobs=1)
    assert len(done) == 2 and outputs(world) == pooled

    checkpoint = world / "results" / "raw" / "evidence" / "mi__recon__k6__s1.json"
    checkpoint.write_bytes(checkpoint.read_bytes()[:-5])                    # damaged: recomputed, same bytes
    done.clear()
    E.run(W.test_cfg(), jobs=1)
    assert done == [("mi", "recon", 6, 1)] and outputs(world) == pooled

    for name in OUTPUTS:                            # the new commit has no evidence table: one at HEAD stops the run
        (world / "results" / "aggregated" / name).unlink()
    W.commit(world)
    done.clear()
    E.run(W.test_cfg(), jobs=1)                                             # other tags: every pass again
    assert len(done) == 4 and outputs(world) != pooled


@pytest.mark.parametrize("path, message", [
    ("results/raw/run_length_k/mi__recon__k6__s1.npz", "mi__recon__k6__s1.npz is missing"),
    ("data/processed/streams/attack__recon__c__b.parquet", "missing, or its SHA-256"),
    ("data/processed/streams/benign__a__train.parquet", "missing, or its SHA-256")])
def test_a_missing_pass_or_stream_is_refused(world, path, message):
    (world / path).unlink()
    with pytest.raises(SystemExit, match=message):
        E.run(W.test_cfg(), jobs=1)


@pytest.mark.parametrize("change", [lambda d: d.assign(t_abs=d.t_abs + 1), lambda d: d.iloc[:-10]])
def test_two_streams_of_one_capture_with_another_start_or_length_are_refused(world, change):
    edit_stream(world, "recon__c__b", change)
    with pytest.raises(SystemExit, match="differ in start or number of windows"):
        E.run(W.test_cfg(), jobs=1)
    assert not (world / "results" / "raw" / "evidence").exists()


def test_it_does_not_import_stats():
    source = Path(E.__file__).read_text(encoding="utf-8")
    assert "stats" not in "".join(line for line in source.splitlines() if line.startswith(("from ", "import ")))
