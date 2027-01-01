"""The deployment Pareto table of A10 section f. Synthetic data only."""
import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import delay as D
from iomt.experiments import deployment_pareto as DP
from iomt.experiments import stats_inputs as SI
from iomt.paths import REPO_ROOT
from iomt.validity import run_length_k as K

CPU = "Intel(R) Core(TM) i7-14650HX"      # the machine of A10 section f
HEAD = "| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n"


# --- the three measures and the front, by hand --------------------------------------------------

def test_the_false_alarm_rate_is_the_sum_of_alarms_over_the_sum_of_hours():
    pooled = pd.DataFrame({"device_id": ["a", "b", "c"], "alarms": [10, 30, 999], "audit_blocks": [3600, 1800, 10]})
    assert DP.false_alarm_rate(pooled, ["a", "b"]) == pytest.approx(40 / 15)      # 10 h and 5 h; not (1 + 6) / 2
    assert DP.false_alarm_rate(pooled, ["a"]) == pytest.approx(1.0)


def cells(*rows):
    return pd.DataFrame(rows, columns=["selector", "k", "median_delay_s", "latency_ms", "false_alarms_per_hour"])


BY_HAND = [("mi", 39, 10, 3, 1), ("mi", 12, 20, 2, 1), ("mi", 6, 20, 1, 1)]


def test_the_front_by_hand():
    assert DP.front(cells(*BY_HAND)).tolist() == [True, False, True]


def test_a_point_of_another_selector_removes_no_k():
    assert DP.front(cells(*BY_HAND, ("lgbm_importance", 39, 1, 1, 0))).tolist() == [True, False, True, True]


def test_a_blank_cell_is_not_compared():
    on = DP.front(cells(*BY_HAND, ("mi", 9, np.nan, 0.5, np.nan)))
    assert on.iloc[:3].tolist() == [True, False, True] and pd.isna(on.iloc[3])


def test_equal_rows_both_stay():
    assert DP.front(cells(("mi", 12, 1, 1, 1), ("mi", 6, 1, 1, 1))).tolist() == [True, True]


def hand_tables(cfg):
    """stats_rho.csv, run_length_k.csv and latency.csv by hand. x1 and x2 are recon attacks, y1 is not.

    mi: x2 is unmatched at k = 6, and both recon attacks are unmatched at k = 9."""
    selectors, ks = P.require(cfg, "selection.selectors"), P.require(cfg, "selection.k_grid")
    attacks = {"x1": ("recon", "a", 100, 10), "x2": ("recon", "b", 200, 20), "y1": ("arp_spoofing", "c", 9000, 9000)}
    rho = pd.DataFrame([{"detector": detector, "attack_id": name, "device_id": device, "family": family,
                         "selector": selector, "k": k, "delay_k_s": float(delay + k + (detector != "conformal_e")),
                         "delay_39_s": float(full), "censored_k": False, "censored_39": False,
                         "matched": not (selector == "mi" and ((k == 6 and name == "x2") or (k == 9 and name != "y1")))}
                        for name, (family, device, delay, full) in attacks.items()
                        for detector in ("conformal_e", "cusum") for selector in selectors for k in ks if k < 39])
    #          device: (alarms, blocks) at k < 39, then at k = 39. At k < 39, each selector and family scales the alarms.
    counts = {"a": ((10, 3600), (20, 3600)), "b": ((30, 1800), (20, 3600)), "c": ((999, 3600), (999, 3600))}
    arms = [("none", "none", 39)] + [(s, f, k) for s in selectors for f in ("recon", "arp_spoofing")
                                     for k in ks if k < 39]
    audit = []
    for device, (low, full) in counts.items():
        for selector, family, k in arms:
            alarms, blocks = full if k == 39 else low
            if k < 39:
                alarms *= (selectors.index(selector) + 1) * (7 if family == "arp_spoofing" else 1)
            for seed in P.require(cfg, "selection.seeds"):
                row = {"device_id": device, "detector": "conformal_e", "selector": selector,
                       "held_out_family": family, "k": k, "seed": seed, "threshold_mode": "calibrated",
                       "status": "ok", "audit_blocks": blocks, "alarms": alarms, "expected_alarms": blocks / 180,
                       "audit_excluded": False, "nominal_arl_blocks": 180.0, "false_alarms_per_hour": 0.0,
                       "calibration_reached": True}
                # only the calibrated conformal_e rows count
                audit += [row, row | {"threshold_mode": "theory", "alarms": 5000},
                          row | {"detector": "cusum", "alarms": 7000}]
    timing = pd.DataFrame({"k": ks[::-1], "latency_ms": [float(k) for k in ks[::-1]], "cpu": "cpu x",
                           "run_date": "2027-01-02"})
    return rho, pd.DataFrame(audit), timing


def test_points_by_hand():
    cfg = P.load()
    ks = P.require(cfg, "selection.k_grid")
    out = DP.points(cfg, *hand_tables(cfg))
    assert len(out) == len(P.require(cfg, "selection.selectors")) * len(ks) == 35
    assert set(out.family) == {"recon"}
    row = out.set_index(["selector", "k"])
    for i, selector in enumerate(P.require(cfg, "selection.selectors"), 1):
        t = row.loc[selector]
        assert t.latency_ms.tolist() == [float(k) for k in t.index]
        # the one k = 39 arm: (20 + 20) alarms in 20 h
        assert (t.median_delay_s[39], t.false_alarms_per_hour[39], t.devices[39]) == (15, pytest.approx(2.0), "a;b")
        if selector == "mi":
            continue
        assert t.median_delay_s[12] == 162 and t.false_alarms_per_hour[12] == pytest.approx(i * 40 / 15)
        assert t.on_front.tolist() == [k in (39, 6) for k in t.index]
    assert row.median_delay_s["mi", 6] == 106 and row.devices["mi", 6] == "a"          # only the matched attack
    i_mi = P.require(cfg, "selection.selectors").index("mi") + 1
    assert row.false_alarms_per_hour["mi", 6] == pytest.approx(i_mi)
    blank = row.loc["mi", 9]
    assert np.isnan(blank.median_delay_s) and np.isnan(blank.false_alarms_per_hour) and pd.isna(blank.on_front)
    assert blank.n_attacks == 0 and blank.latency_ms == 9
    assert (out.cpu == "cpu x").all() and (out.run_date == "2027-01-02").all()


# --- the stops of latency.csv -------------------------------------------------------------------

def put(root, path, text):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8", newline="\n")


def commit(root, *paths):
    W.git(root, "add", "-A", *paths)
    W.git(root, "commit", "-q", "--allow-empty", "-m", "x")


CODE = (DP.LATENCY, "src/iomt/detectors/score.py", "src/iomt/streams/load.py")    # stand-ins for the timed code


def timing_csv(root, ks, latency_ms):
    """latency.csv of the present HEAD."""
    table = pd.DataFrame({"k": ks, "reps": 200, "latency_ms": latency_ms, "cpu": CPU, "run_date": "2027-01-02",
                          "git_sha": W.git(root, "rev-parse", "HEAD"), "protocol_sha256": P.sha256()})
    put(root, DP.LATENCY_CSV, table.to_csv(index=False))


@pytest.fixture
def tiny(tmp_path, monkeypatch):
    W.git(tmp_path, "init", "-q")
    W.git(tmp_path, "config", "core.autocrlf", "true")
    for path in CODE:
        put(tmp_path, path, "x = 1\n")
    commit(tmp_path)
    ks = P.require(P.load(), "selection.k_grid")
    timing_csv(tmp_path, ks, [1.0] * len(ks))
    commit(tmp_path)
    monkeypatch.setattr(K, "REPO_ROOT", tmp_path)
    return tmp_path


def latency_table(root):
    tags = {"git_sha": W.git(root, "rev-parse", "HEAD"), "protocol_sha256": P.sha256()}
    return DP.latency_table(tags, P.load())


def edit(change):
    def apply(root):
        table = change(pd.read_csv(root / DP.LATENCY_CSV, dtype=str))
        put(root, DP.LATENCY_CSV, table.to_csv(index=False))
        commit(root)
    return apply


def value(column, new, rows=slice(1, 2)):
    """By default only the second row changes: a check of the first row alone does not see it."""
    def change(t):
        t.loc[t.index[rows], column] = new
        return t
    return edit(change)


def not_committed(root):
    with open(root / DP.LATENCY_CSV, "a", encoding="utf-8") as f:
        f.write("\n")


def never_committed(root):
    W.git(root, "rm", "-q", "--cached", DP.LATENCY_CSV)
    W.git(root, "commit", "-q", "-m", "y")


def new_code(path):
    def change(root):
        put(root, path, "x = 2\n")
        commit(root, "src")
    return change


def new_detector_file(root):
    put(root, "src/iomt/detectors/new.py", "x = 1\n")
    commit(root, "src")


ROWS = "latency.csv: not exactly one row for each k"
STOPS = {
    "not committed": (not_committed, "latency.csv is not committed at HEAD and unchanged"),
    "never committed": (never_committed, "latency.csv is not committed at HEAD and unchanged"),
    "one k is missing": (edit(lambda t: t.iloc[:-1]), ROWS),
    "one k twice": (edit(lambda t: pd.concat([t, t.iloc[:1]])), ROWS),
    "another k": (value("k", "7"), ROWS),
    "two CPUs": (value("cpu", "cpu y"), "latency.csv: not exactly one CPU"),
    "a blank CPU": (value("cpu", None), "latency.csv: not exactly one CPU"),
    "another protocol": (value("protocol_sha256", "0" * 64), "latency.csv: protocol_sha256 is not the current one"),
    "no protocol column": (edit(lambda t: t.drop(columns="protocol_sha256")),
                           "latency.csv: protocol_sha256 is not the current one"),
    "two commits": (value("git_sha", "h" * 40), "latency.csv: not exactly one git_sha"),
    "a blank git_sha": (value("git_sha", None), "latency.csv: not exactly one git_sha"),
    "no git_sha column": (edit(lambda t: t.drop(columns="git_sha")), "latency.csv: not exactly one git_sha"),
    "unknown commit": (value("git_sha", "h" * 40, slice(None)), "git_sha h{40} is not a commit in the history"),
    "a name, not a SHA": (value("git_sha", "HEAD", slice(None)), "git_sha HEAD is not a commit in the history"),
    **{f"{path} changed": (new_code(path), f"{path.removesuffix('/score.py')} changed since the commit of latency.csv")
       for path in CODE},
    "a new detector file": (new_detector_file, "src/iomt/detectors changed since the commit of latency.csv"),
    "another machine": (value("cpu", "Intel(R) Core(TM) i5-1240P", slice(None)), "latency.csv: not the machine of A10"),
    **{f"latency_ms {bad}": (value("latency_ms", bad), "latency.csv: latency_ms must be a positive number")
       for bad in (None, "inf", "0", "-1.5")},
    "other reps": (value("reps", "199"), "latency.csv: reps is not 200"),
    "blank reps": (value("reps", None), "latency.csv: reps is not 200"),
}


@pytest.mark.parametrize("case", STOPS)
def test_latency_csv_stops(tiny, case):
    change, message = STOPS[case]
    change(tiny)
    with pytest.raises(SystemExit, match=message):
        latency_table(tiny)


def test_a_valid_latency_csv_passes(tiny):
    assert latency_table(tiny).k.tolist() == P.require(P.load(), "selection.k_grid")


# --- the command on the synthetic repository ----------------------------------------------------

WORLD_PATHS = ("src", "protocol", "results/handoff", "results/stage1", "results/aggregated")


def edit_csv(root, path, **columns):
    pd.read_csv(root / path, dtype=str).assign(**columns).to_csv(root / path, index=False)


def changelog(root, *names):
    files = {"Deployment Pareto code": DP.MODULE, "Statistics code": SI.STATS, "Primary test code": SI.PRIMARY}
    rows = [f"| 2027-01-02 | 2 | {n}, {files[n]}. SHA-256 {P.sha256(root / files[n])}. | y | A, B | none |\n"
            for n in names]
    put(root, "protocol/CHANGELOG.md", HEAD + "".join(rows))
    commit(root, *WORLD_PATHS)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """delay_world with its delays, then stats_rho.csv, latency.csv and the three signed code rows."""
    root = W.build(tmp_path_factory.mktemp("built"))
    # the statistics need capture ids, and a pair status that agrees with its alarm counts
    edit_csv(root, D.ATTACKS_CSV, capture_id=list(W.ORIGINS))
    edit_csv(root, D.PAIRS_CSV, status="matched", alarms="10", alarms_39="10", ratio="1.0", ratio_39="1.0")
    W.commit(root)
    with pytest.MonkeyPatch.context() as mp:
        W.patch(mp, root)
        D.run(W.test_cfg(), jobs=1)
    W.commit(root)
    for path in (DP.MODULE, DP.LATENCY, SI.STATS, SI.PRIMARY):
        put(root, path, (REPO_ROOT / path).read_text(encoding="utf-8"))
    for path in CODE[1:]:
        put(root, path, "x = 1\n")
    commit(root, "src")
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": W.PLAN, "a10_sha256": W.A10,
            "git_sha": W.git(root, "rev-parse", "HEAD")}
    delays, pairs, attacks = (pd.read_csv(root / path, dtype=dict.fromkeys(K.TEXT_TAGS, str)) for path in S.INPUTS)
    # no censored k = 39 delay: the written table then has both flag values, and only k = 6 has a True one
    S.attack_rho(delays, pairs, attacks, W.test_cfg()).assign(censored_39=False, **tags).to_csv(root / SI.RHO_CSV,
                                                                                               index=False)
    timing_csv(root, [39, 6], [3.5, 1.25])
    changelog(root, "Deployment Pareto code", "Statistics code", "Primary test code")
    return root


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    cfg = W.test_cfg()
    W.patch(monkeypatch, root)
    monkeypatch.setattr(K, "CHANGELOG", root / "protocol" / "CHANGELOG.md")
    monkeypatch.setattr(P, "load", lambda *a: cfg)
    return root


def test_the_command_writes_the_table_once(world):
    DP.main(["run"])
    out = pd.read_csv(world / DP.OUT, dtype=dict.fromkeys(K.TEXT_TAGS, str))
    assert out.columns.tolist() == [
        "selector", "family", "k", "median_delay_s", "median_at_least", "n_attacks", "n_censored", "n_censored_both",
        "median_delay_39_same_attacks_s", "median_39_at_least", "devices", "false_alarms_per_hour", "latency_ms", "cpu",
        "run_date", "on_front", "protocol_sha256", "plan_sha256", "a10_sha256", "git_sha"]
    assert out[["selector", "family", "k"]].values.tolist() == [["mi", "recon", 39], ["mi", "recon", 6]]
    assert out.latency_ms.tolist() == [3.5, 1.25] and set(out.devices) == {"a;b"}
    assert out.median_at_least.tolist() == [False, True] and out.median_39_at_least.tolist() == [False, False]

    delays = pd.read_csv(world / D.table_paths(False)[0].relative_to(world))
    delays = delays[(delays.detector == "conformal_e") & (delays.family == "recon")]
    seconds = delays.delay_s.fillna(delays.censoring_value_s)
    median = seconds.groupby([delays.k, delays.attack_id]).mean().groupby("k").median()
    audit = pd.read_csv(world / D.AUDIT_CSV)
    audit = audit[(audit.detector == "conformal_e") & (audit.threshold_mode == "calibrated")
                  & audit.held_out_family.isin(["none", "recon"])]
    sums = audit.groupby("k")[["alarms", "audit_blocks"]].sum()
    for r in out.itertuples():
        assert r.median_delay_s == pytest.approx(median[r.k])
        assert r.false_alarms_per_hour == pytest.approx(sums.alarms[r.k] / (sums.audit_blocks[r.k] * 10 / 3600))
    assert out.on_front.notna().all() and out.on_front.any()
    assert (out.git_sha == W.git(world, "rev-parse", "HEAD")).all() and (out.a10_sha256 == W.A10).all()
    assert (out.protocol_sha256 == P.sha256()).all() and (out.plan_sha256 == W.PLAN).all()
    assert not list((world / "results" / "aggregated").glob("*.tmp"))

    with pytest.raises(SystemExit, match="deployment_pareto.csv exists"):
        DP.main(["run"])


@pytest.mark.parametrize("change, message", [
    (lambda r: changelog(r, "Statistics code"), "exactly one Deployment Pareto code row"),
    (new_code(DP.LATENCY), "latency.py changed since the commit of latency.csv"),
])
def test_the_command_stops_and_writes_no_table(world, change, message):
    change(world)
    with pytest.raises(SystemExit, match=message):
        DP.main(["run"])
    assert not (world / DP.OUT).exists()
