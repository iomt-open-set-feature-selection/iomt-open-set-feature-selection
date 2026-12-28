"""Known answers for scripts/primary_test_comparison.py: the classes, the claim table, the random cells, the resume.

Most tests use hand-made tables. The tests with the fixture `vers` load the committed versions from git."""
import io
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from scipy.stats import wilcoxon

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

import primary_test_comparison as C  # noqa: E402

OLD, NEW = ("A_before", "B"), ("A_after", "B")
INDEX = pd.MultiIndex.from_tuples([("mi", k) for k in range(30)], names=["selector", "k"])


@pytest.fixture(scope="module")
def vers():
    for sha, path in ((C.A_BEFORE, C.A_PATH), (C.A_AFTER, C.A_PATH), (C.B_SHA, C.B_PATH)):
        if C.K._head(sha, path) is None:
            pytest.skip(f"commit {sha[:7]} is not in this clone")
    return C.versions()


def table(rule):
    """19 strong cells, one weak (not testable), one at the edge, 9 untested. Holm values worked by hand.

    rule "old": the real p enters Holm; "new": p = 1 for a cell that is not testable; "B": new, and 1 if untested."""
    nan = np.full(9, np.nan)
    p = np.r_[np.full(19, 2 / 2 ** 31), 2 / 2 ** 10, 20 / 4096, nan]
    min_p = np.r_[np.full(19, 2 / 2 ** 31), 2 / 2 ** 10, 2 / 2 ** 12, nan]
    weak, edge = (11 * 2 / 2 ** 10, 10 * 20 / 4096) if rule == "old" else (1.0, 11 * 20 / 4096)
    holm = np.r_[np.full(19, 30 * 2 / 2 ** 31), weak, edge, np.ones(9) if rule == "B" else nan]
    testable = min_p <= 0.05 / 30
    out = pd.DataFrame({"n": [31] * 19 + [10, 12] + [4] * 9, "hl_rho": 1.5, "ci_low": np.nan, "ci_high": np.nan,
                        "p_diff": p, "min_p_diff": min_p, "testable_diff": testable, "p_diff_holm": holm,
                        "testable_equiv": False, "reject_equiv": False}, index=INDEX)
    out["reject_diff"] = testable & (out.p_diff_holm <= 0.05)
    out["claim"] = [C.a_claim(row) for row in out.itertuples()]
    if rule != "B":
        out["n_devices"] = 8
    return out


def classes(x, y, pair):
    """{(quantity, k): class} of the differences."""
    return {(d["quantity"], d["cell"][1]): d["class"] for d in C.compare(x, y, pair)}


def change(t, column, k, value):
    t = t.copy()
    t.loc[("mi", k), column] = value
    return t


def test_equal_tables_give_no_row_and_a_changed_raw_p_is_unexplained():
    a, b = table("new"), table("new")
    assert C.compare(a, b, NEW) == []
    assert classes(a, change(b, "p_diff", 0, 0.5), NEW) == {("p_diff", 0): "unexplained"}


def test_floats_have_a_relative_tolerance_and_counts_are_exact():
    a = table("new")
    assert C.compare(a, change(a, "hl_rho", 0, 1.5 * (1 + 1e-12)), NEW) == []
    assert classes(a, change(a, "hl_rho", 0, 1.5 * (1 + 1e-6)), NEW) == {("hl_rho", 0): "unexplained"}
    assert classes(a, change(a, "n", 0, 30), NEW) == {("n", 0): "unexplained"}
    assert classes(a, change(a, "hl_rho", 0, np.nan), NEW) == {("hl_rho", 0): "unexplained"}


def test_the_holm_and_untested_classes():
    got = classes(table("old"), table("B"), OLD)
    want = {("p_diff_holm", 19): C.HOLM, ("p_diff_holm", 20): C.HOLM, ("reject_diff", 20): C.HOLM,
            ("claim", 20): C.HOLM}
    assert got == want | {("p_diff_holm", k): C.UNTESTED for k in range(21, 30)}
    assert classes(table("new"), table("B"), NEW) == {("p_diff_holm", k): C.UNTESTED for k in range(21, 30)}


def test_the_new_versions_of_a_never_get_the_holm_class():
    got = classes(table("old"), table("B"), NEW)
    assert {got[q, 20] for q in ("p_diff_holm", "reject_diff", "claim")} == {C.UNEXPLAINED}


def test_a_holm_difference_where_every_tested_cell_is_testable_is_unexplained():
    x, y = table("old"), table("B")
    x.loc[("mi", 19), ["min_p_diff", "testable_diff"]] = y.loc[("mi", 19), ["min_p_diff", "testable_diff"]] = 2e-4, True
    got = classes(x, y, OLD)
    assert {got[q, 20] for q in ("p_diff_holm", "reject_diff", "claim")} == {C.UNEXPLAINED}


def test_the_holm_class_needs_the_two_adjusted_values_that_holm_gives():
    for side, value in ((0, 0.04), (1, 0.06)):
        x, y = table("old"), table("B")
        x, y = (change(x, "p_diff_holm", 20, value), y) if side == 0 else (x, change(y, "p_diff_holm", 20, value))
        got = classes(x, y, OLD)
        assert {got["p_diff_holm", 20], got["claim", 20]} == {C.UNEXPLAINED}


def test_the_holm_class_needs_equal_attainable_p_and_flags():
    x = change(table("old"), "min_p_diff", 20, 2 / 2 ** 11)
    got = classes(x, table("B"), OLD)
    assert got["p_diff_holm", 20] == C.UNEXPLAINED


def test_a_wrong_claim_of_b_is_not_covered_by_the_holm_class():
    y = change(table("B"), "claim", 20, "inside the margin")
    got = classes(table("old"), y, OLD)
    assert got["reject_diff", 20] == C.HOLM and got["claim", 20] == C.UNEXPLAINED


def test_a_blank_against_a_number_other_than_1_is_unexplained():
    assert classes(table("new"), change(table("B"), "p_diff_holm", 25, 0.5), NEW)["p_diff_holm", 25] == C.UNEXPLAINED
    a = table("new")                       # a tested cell with a blank Holm value is not an untested cell
    assert classes(change(a, "p_diff_holm", 0, np.nan), change(table("B"), "p_diff_holm", 0, 1.0),
                   NEW)["p_diff_holm", 0] == C.UNEXPLAINED


def test_the_interval_classes():
    a, b = table("new"), table("new")
    short = change(change(b, "ci_low", 25, 0.9), "ci_high", 25, 1.1)
    assert set(classes(a, short, NEW).values()) == {C.UNEXPLAINED}              # no expected interval
    own = a.assign(short_ci_low=np.nan, short_ci_high=np.nan)
    own.loc[("mi", 25), ["short_ci_low", "short_ci_high"]] = 0.9, 1.1
    assert classes(own, short, NEW) == {("ci_low", 25): C.SHORT, ("ci_high", 25): C.SHORT}
    assert classes(own, change(short, "ci_high", 25, 1.2), NEW) == {
        ("ci_low", 25): C.SHORT, ("ci_high", 25): C.UNEXPLAINED}
    long = change(change(b, "ci_low", 0, 0.9), "ci_high", 0, 1.1)
    assert set(classes(a, long, NEW).values()) == {C.UNEXPLAINED}
    zero = change(change(change(a, "ci_low", 0, 1.5), "ci_high", 0, 1.5), "n_devices", 0, 1)
    b = b.drop(columns="n_devices")                 # B has no such column
    assert classes(zero, b, NEW) == {("ci_low", 0): C.ONE_DEVICE, ("ci_high", 0): C.ONE_DEVICE}
    assert set(classes(change(zero, "n_devices", 0, 2), b, NEW).values()) == {C.UNEXPLAINED}
    assert classes(change(zero, "ci_high", 0, 1.6), b, NEW)[("ci_high", 0)] == C.UNEXPLAINED
    assert set(classes(zero, b, ("A_before", "A_after")).values()) == {C.UNEXPLAINED}


def test_a_column_on_one_side_only_must_be_known():
    a = table("new")
    assert C.compare(a.assign(p_device=0.5), a, NEW) == []
    with pytest.raises(ValueError, match="extra"):
        C.compare(a.assign(extra=1), a, NEW)


def test_tables_with_other_rows_are_unexplained():
    a = table("new")
    assert classes(a, a.iloc[:29], NEW) == {("rows", 29): C.UNEXPLAINED}


def test_corner_datasets_reach_every_shape_and_censoring_type(cfg):
    seen = set()
    for i in range(200):
        rho = C.random_rho(np.random.default_rng(np.random.SeedSequence([C.SEED, 0, i])), "corner", cfg)
        assert len(rho) == 30 * 31 and not rho.duplicated(["selector", "k", "attack_id"]).any()
        seen |= set(C.seen_in(rho))
    assert seen >= set(C.REQUIRED) - set(C.CEILINGS) and len(C.REQUIRED) == len(C.SHAPES) + 6


def test_the_corner_shapes_are_what_they_say(cfg):
    rho = pd.concat(C.random_rho(np.random.default_rng(i), "corner", cfg).assign(dataset=i) for i in range(40))
    for (shape, *_), cell in rho.groupby(["shape", "dataset", "selector", "k"]):
        used = cell[cell.matched]
        if shape == "n1_4":
            assert 1 <= len(used) <= 4
        if shape == "n5_13":
            assert 5 <= len(used) <= 13
        if shape == "one_device":
            assert used.device_id.nunique() == 1 and len(used) >= 5
        if shape == "matched":
            assert len(used) == 31
        if shape == "rho1":
            assert (cell.rho == 1).all()
        if shape == "three_rho":
            assert set(cell.rho) <= {0.8, 1.0, 1.25}
        if shape == "grid10":
            assert len(set(np.round(cell.rho, 12))) < 25


def test_the_shared_settings_centre_on_their_inflation(cfg):
    for setting, centre in (("null", 0.0), ("margin", np.log(1.25)), ("effect", np.log(1.5))):
        rho = C.random_rho(np.random.default_rng(1), setting, cfg)
        assert rho.matched.all() and not (rho.censored_k | rho.censored_39).any()
        assert abs(np.log(rho.rho).mean() - centre) < 0.05
        for shift in (0, C.MARGIN, -C.MARGIN):          # no zero and no tie, so every cell is testable
            size = np.abs(np.round(np.log(rho.rho) + shift, 12))
            assert (size > 0).all() and not pd.concat([rho.selector, rho.k, size], axis=1).duplicated().any()


@pytest.mark.parametrize("estimate, claim", [
    (1.25, "small difference, not attributed to the features"),
    (0.8, "small difference, not attributed to the features"),
    (1.2500001, "later"), (0.7999999, "earlier")])
def test_the_claim_at_the_edge_of_the_margin(estimate, claim):
    row = pd.Series(dict(testable_diff=True, testable_equiv=True, reject_diff=True, reject_equiv=False,
                         hl_rho=estimate))
    assert C.a_claim(row) == claim


def test_the_other_claims():
    claim = lambda td, te, rd, re: C.a_claim(pd.Series(dict(testable_diff=td, testable_equiv=te, reject_diff=rd,
                                                            reject_equiv=re, hl_rho=1.0)))
    assert claim(False, False, False, False) == "descriptive only: not testable at this n"
    assert claim(False, True, False, True) == "inside the margin"
    assert claim(True, False, False, False) == "not shown"
    assert claim(True, True, True, True) == "small difference, not attributed to the features; inside the margin"


def test_b_gets_its_own_column_names():
    rho = pd.DataFrame({"device_id": ["d", "e"], "censored_k": [True, True], "censored_39": [True, False]})
    out = C.b_pairs(rho)
    assert list(out.device) == ["d", "e"] and list(out.cens_k) == [True, True]
    assert list(out.both_censored) == [True, False]


def test_a_stopped_run_keeps_each_finished_unit(tmp_path):
    done = []

    def unit(i, stop=None):
        def compute():
            if i == stop:
                raise KeyboardInterrupt
            done.append(i)
            return {"i": i}
        return compute

    with pytest.raises(KeyboardInterrupt):
        for i in range(3):
            C.saved(tmp_path / f"{i}.json", "t1", unit(i, stop=1))
    assert done == [0] and [p.name for p in tmp_path.iterdir()] == ["0.json"]
    assert [C.saved(tmp_path / f"{i}.json", "t1", unit(i)) for i in range(3)] == [{"i": i} for i in range(3)]
    assert done == [0, 1, 2]                                    # unit 0 was not computed again
    C.saved(tmp_path / "0.json", "t2", unit(0))                 # another tag
    (tmp_path / "1.json").write_text("half a fi", encoding="utf-8")
    C.saved(tmp_path / "1.json", "t1", unit(1))
    assert done == [0, 1, 2, 0, 1]


def test_each_reason_to_fail():
    ok = {"counts": {"A_after|B|p_diff_holm|" + C.UNTESTED: [3, 0.0, ""]}, "seen": dict.fromkeys(C.REQUIRED, 1)}
    hand = [{"case": "c", "version": "B", "quantity": "n", "ok": True}]
    late = {"quantity": "d_k", "class": C.UNEXPLAINED, "x": 1, "y": 2}
    holm = late | {"class": C.HOLM}
    good = [("no fault", {"B": "accepted"}, {"A_after/B": [holm]}), ("late", {}, {"A_after/B": [late]})]
    assert C.failures(ok, hand, True, good) == []
    assert "without a fault" in C.failures(ok, hand, True, [("no fault", {}, {"A_after/B": [late]})])[0]
    assert "without a fault" in C.failures(ok, hand, True, [("no fault", {"B": "refused"}, {})])[0]
    assert C.failures(ok, [dict(hand[0], ok=False, known=True)], True, good) == []
    bad = dict(ok, counts={"A_after|B|p_diff|unexplained": [1, 0.1, "corner 0"]})
    assert "unexplained" in C.failures(bad, hand, True, good)[0]
    assert "hand case" in C.failures(ok, [dict(hand[0], ok=False)], True, good)[0]
    assert "never occurred" in C.failures(dict(ok, seen={}), hand, True, good)[0]
    assert "twice" in C.failures(ok, hand, False, good)[0]


def test_the_full_run_stops_without_the_holm_commit(monkeypatch):
    monkeypatch.setattr(C, "A_AFTER", None)
    with pytest.raises(SystemExit, match="A_AFTER is not set"):
        C.main([])


def two_datasets():
    total = C.empty()
    a = table("new")
    for dataset, value in ((3, 1.6), (4, 1.9)):
        C.tally(total, "corner", dataset, NEW, a, change(change(a, "hl_rho", 0, value), "claim", 1, "not shown"))
    return total


def test_the_counts_keep_the_first_example_and_the_largest_difference():
    total = two_datasets()
    n, largest, first = total["counts"]["A_after/B|corner|hl_rho|unexplained"]
    assert (n, largest) == (2, pytest.approx(0.4)) and first.startswith("corner dataset 3, cell mi/0")
    assert total["compared"]["A_after/B|corner|hl_rho"] == 60
    assert [(d[2], d[3], d[4], d[5]) for d in total["decisions"]] == [(3, "mi", 1, "claim"), (4, "mi", 1, "claim")]


def test_the_report_lists_each_difference_and_both_files(monkeypatch):
    monkeypatch.setattr(C, "A_AFTER", "f" * 40)
    monkeypatch.setattr(C.K, "_git", lambda *a: "blob")
    total = two_datasets()
    C.merge(total, C.empty() | {"shares": {f"{s}|B": [4, 1, 2, 3.0] for s in ("null", "margin", "effect")}})
    counts_csv, decisions_csv = C.csv_bytes(total)
    rows = pd.read_csv(io.BytesIO(counts_csv))
    hl = rows[(rows.quantity == "hl_rho")].iloc[0]
    assert (hl.n_compared, hl.n_different, hl["class"]) == (60, 2, C.UNEXPLAINED)
    assert rows[rows.quantity == "p_diff"].n_different.tolist() == [0]
    assert len(decisions_csv.decode().splitlines()) == 3
    hand = [{"case": "c", "version": "B", "cell": 0, "quantity": "n", "expected": 1, "got": 2, "ok": False},
            {"case": "13 ceiling", "version": "arithmetic", "cell": 0, "quantity": "primary", "expected": 1, "got": 1,
             "ok": True},
            {"case": "13 ceiling", "version": "A_before", "cell": 0, "quantity": "activity censoring", "expected": 5,
             "got": 1, "ok": False, "known": True}]
    found = [{"quantity": "d_k", "class": C.UNEXPLAINED, "x": 1, "y": 2},
             {"quantity": "p", "class": C.HOLM, "x": 3, "y": 4}]
    bad = [("missing seed", {"B": "refused"}, {}), ("late delay", {"B": "accepted"}, {"A_after/B": found})]
    text = C.report(total, hand, bad, ["x failed"], counts_csv, decisions_csv)
    for part in ("Result: x failed.", "hl_rho", "| c | B | NO |", "| c | B | 0 | n | 1 | 2 |",
                 "| arithmetic | primary | 1 | 1 |", "| 0.2500 | 0.2165 |", "| 0.5000 | 0.2500 |", "| 0.7500 | - |",
                 "| missing seed | refused | - |",
                 "| late delay | accepted | A_after/B: d_k (1 against 2), p, holm_p1 (3 against 4) |",
                 "| 13 ceiling | A_before | NO, known defect |", "| hand case 13 ceiling: 1 against 5 |",
                 "known defect of A_before", "hold by construction", "no evidence for a choice",
                 "does not separate the versions", "copies `matched` from the input", "min_p_device", "n_unmatched",
                 "src/iomt/experiments/delay.py", C.hashlib.sha256(counts_csv).hexdigest(),
                 C.hashlib.sha256(decisions_csv).hexdigest()):
        assert part in text, part


def test_the_holm_class_needs_a_tested_cell_that_is_not_testable():
    """Both values pass the tolerance of the exact Holm value, and yet differ from each other."""
    x, y = table("new"), table("new")
    for t in (x, y):
        t.loc[("mi", 19), ["min_p_diff", "testable_diff"]] = 2e-4, True
        t["p_diff_holm"] = C.holm_ref(t.p_diff.tolist())
    v = x.p_diff_holm.iloc[20]
    got = classes(change(x, "p_diff_holm", 20, v * (1 - 8e-10)), change(y, "p_diff_holm", 20, v * (1 + 8e-10)), OLD)
    assert got == {("p_diff_holm", 20): C.UNEXPLAINED}


def test_corner_cells_have_each_censoring_type_alone(cfg):
    rho = pd.concat(C.random_rho(np.random.default_rng(i), "corner", cfg).assign(dataset=i) for i in range(10))
    cells = rho.groupby(["dataset", "selector", "k"])[["censored_k", "censored_39"]].agg(list)
    kinds = pd.Series([(any(k), any(f), k == f) for k, f in zip(cells.censored_k, cells.censored_39)])
    share = kinds.value_counts(normalize=True)
    for kind in ((True, False, False), (False, True, False), (True, True, True), (False, False, True)):
        assert share.get(kind, 0) > 0.12, kind              # one of five draws each


def test_equal_series_go_to_scipy_once(vers, monkeypatch):
    C._wilcoxon.cache_clear()
    calls = []
    monkeypatch.setattr(C, "wilcoxon", lambda d, **kw: calls.append(len(d)) or wilcoxon(d, **kw))
    d = np.array([0.1, -0.2, 0.3, 0.4, 0.5, 0.6])
    for name, V in vers.items():
        test = V._signed_rank if name == "B" else V.signed_rank
        for alternative in ("two-sided", "greater", "less"):
            got = test(d, alternative)
            assert (got[0] if name == "B" else got) == wilcoxon(d, method="exact", alternative=alternative).pvalue
    assert calls == [6, 6, 6]


def test_a_missing_cell_is_in_the_counts_file():
    total, a = C.empty(), table("new")
    C.tally(total, "corner", 7, NEW, a, a.iloc[:29])
    C.tally(total, "corner", 8, NEW, a, a)
    rows = pd.read_csv(io.BytesIO(C.csv_bytes(total)[0])).set_index("quantity")
    assert rows.loc["rows", ["n_compared", "n_different", "class"]].tolist() == [60, 1, C.UNEXPLAINED]
    assert rows.loc["p_diff", "n_compared"] == 30               # dataset 7 stops at its rows


def test_the_devices_have_the_recon_attacks_of_attacks_csv():
    a = pd.read_csv(C.STAGE1 / "attacks.csv")
    a = a[(a.family == "recon") & a["counts"]]
    assert sorted(a.groupby("device_id").size(), reverse=True) == list(C.SIZES)


@pytest.mark.parametrize("folder", ["src", "scripts", "protocol", "tests"])
def test_the_full_run_needs_clean_folders(monkeypatch, folder):
    def git(*args):
        return f" M {folder}/x" if args[0] == "status" and folder in args else ""

    monkeypatch.setattr(C.K, "_git", git)
    monkeypatch.setattr(C, "versions", lambda: pytest.fail("the run started"))
    with pytest.raises(SystemExit, match="commit"):
        C.main([])


def test_the_tag_holds_the_python_version(monkeypatch):
    tag = C.run_tag()
    assert C.run_tag() == tag
    monkeypatch.setattr(C.platform, "python_version", lambda: "9.9.9")
    assert C.run_tag() != tag


@pytest.fixture(scope="module")
def hand(vers, cfg):
    """The hand cases on the committed versions: (rows, counts)."""
    part = C.empty()
    return C.run_hand(vers, cfg, part), part


def test_the_examples_name_the_hand_case(hand):
    assert hand[1]["counts"][f"A_before/B|hand|reject_diff|{C.HOLM}"][2].startswith(
        "hand case 11 Holm, diff, weak cell of 10, cell benign_variance/18")
    assert {d[2] for d in hand[1]["decisions"]} >= {"11 Holm, diff, weak cell of 10"}


def test_the_versions_give_the_answers_of_the_hand_cases(hand):
    assert {r["version"] for r in hand[0]} == {"A_before", "A_after", "B", "arithmetic"}
    assert [r for r in hand[0] if not r["ok"] and not r.get("known")] == []
    assert not [key for key in hand[1]["counts"] if key.endswith(C.UNEXPLAINED)]


def test_a_wrong_hand_case_value_is_reported(vers, cfg, monkeypatch):
    first = C.hand_cases()[:1]
    first[0][3]["all"][0]["p_diff"] = 0.5
    monkeypatch.setattr(C, "hand_cases", lambda: first)
    rows = C.run_hand(vers, cfg, C.empty())
    wrong = [(r["version"], r["quantity"]) for r in rows if not r["ok"] and not r.get("known")]
    assert wrong == [(v, "p_diff") for v in ("A_before", "A_after", "B")]


def test_check_sources_stops_on_another_changed_file(monkeypatch):
    monkeypatch.setattr(C.K, "_git", lambda *a: C.A_PATH)
    C.check_sources()
    monkeypatch.setattr(C.K, "_git", lambda *a: f"{C.A_PATH}\nsrc/iomt/protocol.py")
    with pytest.raises(SystemExit, match="src/iomt/protocol.py"):
        C.check_sources()


def test_the_interval_of_b_below_five_attacks_is_the_one_a_would_give(vers, cfg):
    cells = [dict(ratios=[1.1, 1.3, 0.8, 1.7]), dict(ratios=[1.2, 1.5])]
    out = C.tables(vers, C.cells_to_rho(cells, cfg), cfg, 200)
    a, b = out["A_after"], out["B"]
    of_ci = lambda y: {key: c for key, c in classes(a, y, NEW).items() if key[0].startswith("ci_")}
    assert of_ci(b) == {(q, k): C.SHORT for q in ("ci_low", "ci_high") for k in (30, 24)}
    wrong = change(b, "ci_high", 30, b.ci_high.iloc[0] * 1.001)                 # the planted interval
    assert of_ci(wrong)["ci_high", 30] == C.UNEXPLAINED


@pytest.fixture(scope="module")
def corner(vers, cfg):
    rho = C.random_rho(np.random.default_rng(3), "corner", cfg)
    return C.tables(vers, rho, cfg, 0)


def test_the_reruns_have_testability_decisions_and_claims(vers, cfg, corner):
    own = {f"rr_{arm}_{c}" for arm in ("num", "den") for c in (
        "min_p_diff", "min_p_equiv", "testable_diff", "testable_equiv", "reject_diff", "reject_equiv",
        "hl_rho", "claim")}
    assert own <= set(corner["A_after"]) and own <= set(corner["B"]) and not own & set(corner["A_before"])
    assert C.UNEXPLAINED not in classes(corner["A_after"], corner["B"], NEW).values()
    assert corner["B"][["rr_num_reject_diff", "rr_den_reject_diff"]].any().all()
    # without the pairs with only k censored, the ratios 2.3 to 3.3 stay: 11 pairs, p = 2 / 2 ** 11
    rho = C.cells_to_rho([dict(ratios=list(2.0 + 0.1 * np.arange(14)), num=(0, 1, 2))], cfg)
    for name in ("A_after", "B"):
        row = C.tables(vers, rho, cfg, 0)[name].iloc[0]
        assert (row.rr_num_testable_diff, row.rr_num_reject_diff, row.rr_num_claim) == (True, True, "later")
        assert row.rr_num_hl_rho == pytest.approx(C.math.exp(vers["B"]._hodges_lehmann(np.log(rho.rho[3:].to_numpy()))))


def test_a_rerun_decision_error_is_unexplained(corner):
    a, b = corner["A_after"], corner["B"]
    k = b.index[b.rr_num_reject_diff][0]
    for column, value in (("rr_num_reject_diff", False), ("rr_num_testable_diff", False),
                          ("rr_num_claim", "not shown")):
        y = b.copy()
        y.loc[k, column] = value
        found = [d for d in C.compare(a, y, NEW) if d["quantity"] == column]
        assert [(d["cell"], d["class"]) for d in found] == [(k, C.UNEXPLAINED)]
    total = C.empty()
    C.tally(total, "corner", 0, NEW, a, y)
    assert [d[5] for d in total["decisions"]] == ["rr_num_claim"]


def test_the_columns_that_no_pair_compares(vers, cfg, corner):
    rho = C.random_rho(np.random.default_rng(3), "corner", cfg)
    compared = set()
    for x, y in C.PAIRS:
        compared |= set(corner[x]) & set(corner[y])
    read = {"detector", "family", "selector", "k", "diff_result", "tost_result", "tost_zeros_low", "tost_zeros_high",
            "tost_ties_low", "tost_ties_high", "hl_ci_low", "hl_ci_high"}     # keys, or read for another column
    a = {C.A_NAMES.get(c, C.a_name(c)) for c in set(vers["A_after"].primary(rho, cfg, 0)) - read}
    b = set(vers["B"].primary(C.b_pairs(rho), cfg)) - read - {"ci_low", "ci_high"}
    assert (a - compared, b - compared) == (set(C.NOT_COMPARED["A_after"]), set(C.NOT_COMPARED["B"]))


def test_the_seeds_setting_reaches_the_floor_and_the_limit_of_the_ceiling(vers, cfg):
    rows, seen = [], C.empty()
    for i in range(3):
        rho, tables = C.seeds_dataset(vers, cfg, i)
        rows.append(rho["B"])
        assert C.compare(tables["A_after"], tables["B"], NEW) == []
        C.merge(seen, C.empty() | {"seen": C.ceilings_in(rho["B"])})
    t = pd.concat(rows)
    exact, low = t.ceiling == 1.25, t.ceiling < 1.25
    by_floor = low & (t.observable_s / t.d_39 >= 1.25)
    assert not t.low_ceiling[exact].any() and t.low_ceiling[low].all()
    assert exact.any() and by_floor.any() and (low & ~by_floor).any() and not low.all()
    assert seen["seen"] == dict(zip(C.CEILINGS, (exact.sum(), low.sum(), by_floor.sum())))
    assert set(seen["seen"]) <= set(C.REQUIRED)


def test_only_the_known_defect_of_a_before_does_not_hold(hand):
    ceiling = {(r["version"], r["quantity"]): (r["expected"], r["got"], r["ok"], r.get("known", False))
               for r in hand[0] if r["case"] == "13 ceiling"}
    assert ceiling["A_before", "activity censoring"] == (5, 1, False, True)
    assert ceiling["A_after", "activity censoring"] == (5, 5, True, False)
    assert [r["version"] for r in hand[0] if r.get("known")] == ["A_before"]


def test_the_report_does_not_call_equal_rates_a_construction_if_they_differ(monkeypatch):
    monkeypatch.setattr(C.K, "_git", lambda *a: "blob")
    total = C.empty()
    C.merge(total, C.empty() | {"shares": {f"{s}|{v}": [4, n, n, 4.0] for s in ("null", "margin", "effect")
                                           for v, n in (("A_after", 1), ("B", 2))}})
    assert "hold by construction" not in C.report(total, [], [("no fault", {"B": "accepted"}, {})], [], b"", b"")


@pytest.fixture(scope="module")
def bad(vers, cfg):
    return {fault: (words, results) for fault, words, results in C.bad_inputs(vers, cfg)}


def test_the_versions_refuse_or_accept_each_fault(bad):
    accepted = {fault: [v for v, word in words.items() if word == "accepted"] for fault, (words, _) in bad.items()}
    every, a = ["A_before", "A_after", "B"], ["A_before", "A_after"]
    assert accepted == {
        "no fault": every, "missing seed": [], "duplicate row": [], "no k = 39 arm": [],
        "one arm missing at one k": ["B"], "two censoring values": [], "delay later than the censoring value": every,
        "duplicate attack in a cell": a, "grid that is not 30 cells": a}


def test_an_accepted_fault_shows_the_quantities_that_differ(bad):
    shown = {fault: {pair: C.result_words(found) for pair, found in results.items()}
             for fault, (_, results) in bad.items()}
    plain = shown["no fault"]
    assert plain["A_before/B"] == plain["A_after/B"] == "equal"
    assert plain["A_before/A_after"].startswith("p_device_holm, holm_p1 (")
    assert plain["A_before/A_after"].count("(") == 1
    late = shown["delay later than the censoring value"]
    assert late["A_before/A_after"].count("(") == 1
    for pair in ("A_before/B", "A_after/B"):
        assert "d_k (696.0 against 736.0)" in late[pair] and "cens_k (True against False)" in late[pair]
    assert not any(d["class"] for d in bad["grid that is not 30 cells"][1]["A_before/A_after"])
    assert bad["missing seed"][1] == bad["one arm missing at one k"][1] == {}
    assert list(bad["duplicate attack in a cell"][1]) == ["A_before/A_after"]


def test_the_report_names_the_holm_differences_of_the_shared_settings(monkeypatch):
    monkeypatch.setattr(C.K, "_git", lambda *a: "blob")
    total = C.empty()
    C.merge(total, C.empty() | {
        "counts": {f"A_before/A_after|{s}|p_device_holm|{C.HOLM}": [3, 0.7, "x"] for s in ("null", "effect")}
        | {f"A_before/B|corner|p_diff_holm|{C.HOLM}": [1, 0.1, "x"]},
        "shares": {f"{s}|{v}": [4, 1, 1, 4.0] for s in ("null", "margin", "effect") for v in ("A_after", "B")}})
    text = " ".join(C.report(total, [], [("no fault", {"B": "accepted"}, {})], [], b"", b"").split())
    assert "Holm rules cannot differ" not in text
    assert "The Holm rules differ there only in these quantities: p_device_holm." in text
    assert "hold by construction" in text
    total["counts"][f"A_before/B|null|p_diff_holm|{C.HOLM}"] = [1, 0.1, "x"]        # the tests themselves differ
    assert "hold by construction" not in C.report(total, [], [("no fault", {"B": "accepted"}, {})], [], b"", b"")
