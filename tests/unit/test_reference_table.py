"""The table of the reference subsets (A10 part m). Synthetic data only."""
import json
import os
import subprocess
import sys
from itertools import product
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt import protocol as P
from iomt.experiments import delay as D
from iomt.experiments import reference_table as RT
from iomt.experiments import stats_inputs as SI
from iomt.validity import run_length_k as K

INDEX = {"draw_01": 5, "number_only": 25}
ROW_NAMES = {RT.MODULE: "Reference table code", SI.STATS: "Statistics code", SI.PRIMARY: "Primary test code"}
CELL = ["n_admitted", "n_censored_both", "n", "ratio_median"]
COUNTS = ["n_draws_smaller", "n_draws_equal", "n_draws_with_value"]
TAGS = ["protocol_sha256", "plan_sha256", "a10_sha256", "git_sha"]


# --- by hand ------------------------------------------------------------------------------------

#: delay at k and at 39; None is a censored delay. x4 has no alarm at k, x5 is censored in both arms.
DELAYS = {"x1": (10.0, 10.0), "x2": (20.0, 10.0), "x3": (80.0, 10.0), "x4": (1000.0, 10.0), "x5": (None, None)}


def delay_row(attack, selector, k, delay, seed=0, detector="conformal_e", family="recon"):
    return {"attack_id": attack, "device_id": f"d{attack}", "family": family,
            "held_out_family": "none" if k == 39 else family, "detector": detector, "selector": selector, "k": k,
            "seed": seed, "delay_s": np.nan if delay is None else delay, "detected_within_horizon": delay is not None,
            "censoring_value_s": 1800.0, "delay_origin_t": 0.0, "attacker_active_s": 1800.0, "observable_s": 3600.0}


def attack_table(names):
    return pd.DataFrame([{"attack_id": a, "device_id": f"d{a}", "family": family, "counts": True, "capture_id": a,
                          "first_attacker_packet_after_capture_start_s": 0.5} for a, family in names])


def factor(cfg, selector, k):
    """Each unit has its own delays at k: those of DELAYS times this. At most 22, so no matched delay is censored."""
    if selector == "number_only":
        return 0.5
    j = cfg["selection"]["k_grid"].index(k)                              # 39 is first, so 30 has j = 1
    if selector.startswith("draw_"):
        return int(selector[5:]) + 0.25 * (j - 1)
    return 1 + 3 * cfg["selection"]["selectors"].index(selector) + 0.5 * (j - 1)


def by_hand(cfg):
    """(delays, reference, pairs, attacks) for every unit of the table."""
    ks = [k for k in cfg["selection"]["k_grid"] if k < 39]
    selectors = cfg["selection"]["selectors"]
    draws = [(s, k) for s in D.REFERENCE_INDEX if s != "number_only" for k in ks] + [("number_only", 1)]
    mine = list(product(selectors, ks))
    full = [delay_row(a, "none", 39, d) for a, (_, d) in DELAYS.items()]
    low = lambda s, k: [delay_row(a, s, k, d and d * factor(cfg, s, k)) for a, (d, _) in DELAYS.items()]
    delays = full + [row for s, k in mine for row in low(s, k)]
    # rows that must not enter: another seed, another detector, another family
    delays += [delay_row(a, s, k, 7.0, seed=1) for s, k in [*mine, ("none", 39)] for a in DELAYS]
    delays += [delay_row(a, s, k, 7.0, detector="cusum") for s, k in [*mine, ("none", 39)] for a in DELAYS]
    delays += [delay_row("y1", s, k, 7.0, family="arp_spoofing") for s, k in [*mine, ("none", 39)]]
    reference = full + [row for s, k in draws for row in low(s, k)]
    reference.append(delay_row("y1", "none", 39, 7.0, family="arp_spoofing"))
    pairs = []
    for (selector, k), attack in product(mine + draws, DELAYS):
        zero = attack == "x4"
        pairs.append({"device_id": f"d{attack}", "detector": "conformal_e", "selector": selector,
                      "held_out_family": "recon", "k": k, "status": "unmatched_zero_alarms" if zero else "matched",
                      "alarms": 0 if zero else 10, "alarms_39": 10, "ratio": np.inf if zero else 1.0, "ratio_39": 1.0,
                      "false_alarms_per_hour": 1.0, "false_alarms_per_hour_39": 1.0, "not_confirmed": False})
    attacks = attack_table([(a, "recon") for a in DELAYS] + [("y1", "arp_spoofing")])
    return pd.DataFrame(delays), pd.DataFrame(reference), pd.DataFrame(pairs), attacks


def test_the_151_rows_by_hand(cfg):
    out = RT.result(cfg, *by_hand(cfg))
    assert cfg == P.load()                                              # the caller's cfg is not changed
    assert out.columns.tolist() == ["selector", "k", *CELL, *COUNTS]
    assert len(out) == 151 == 30 + 120 + 1
    ks = [30, 24, 18, 12, 9, 6]
    draws = [f"draw_{d:02d}" for d in range(1, 21)]
    assert list(zip(out.selector, out.k)) == [*product(cfg["selection"]["selectors"], ks), *product(draws, ks),
                                              ("number_only", 1)]
    # ratios 1, 2 and 8 times the factor of the unit; x4 is unmatched; x5 is censored in both arms and dropped
    assert (out[CELL[:3]] == [4, 1, 3]).all().all()
    assert out.ratio_median.tolist() == [2 * factor(cfg, s, k) for s, k in zip(out.selector, out.k)]
    mine = out.selector.isin(cfg["selection"]["selectors"])
    assert (out[mine].n_draws_with_value == 20).all()
    # the third selector has median 14 at k = 30; the draws have 2, 4, ..., 40, so six are smaller and one is equal
    third = out[(out.selector == cfg["selection"]["selectors"][2]) & (out.k == 30)]
    assert third[["ratio_median", "n_draws_smaller", "n_draws_equal"]].values.tolist() == [[14.0, 6, 1]]
    assert out[~mine][COUNTS].isna().all().all()


def test_smaller_is_strict_after_rounding_and_needs_a_pair():
    given = [("mi", 6, 0.1 + 0.2), ("lgbm_importance", 6, np.nan), ("mi", 12, 9.0),
             ("draw_01", 6, 0.3), ("draw_02", 6, 0.2), ("draw_03", 6, np.nan), ("draw_04", 6, 0.4),
             ("draw_01", 12, 1.0), ("draw_02", 12, 2.0), ("draw_03", 12, 3.0), ("draw_04", 12, 9.5),
             ("number_only", 1, 0.1)]
    assert 0.3 < 0.1 + 0.2                                              # without rounding, draw_01 is smaller
    out = RT.count_draws(pd.DataFrame(given, columns=["selector", "k", "ratio_median"]),
                         ["mi", "lgbm_importance"], [f"draw_0{d}" for d in range(1, 5)])
    got = {(r.selector, r.k): (r.n_draws_smaller, r.n_draws_equal, r.n_draws_with_value) for r in out.itertuples()}
    assert got["mi", 6] == (1, 1, 3) and got["mi", 12] == (3, 0, 4)        # at k = 6, draw_01 is equal after rounding
    assert got["lgbm_importance", 6][0] is pd.NA and got["lgbm_importance", 6][1] is pd.NA
    assert got["lgbm_importance", 6][2] == 3                                            # no median: no count
    assert all(pd.isna(v) for key, v2 in got.items() if key[0].startswith(("draw_", "number")) for v in v2)


def test_seed_0_alone_decides_a_pair(cfg):
    def rows(selector, k, alarms):
        """alarms of the seeds 0 to 4."""
        held_out = "none" if k == 39 else "recon"
        return pd.DataFrame([{"device_id": "a", "detector": "conformal_e", "selector": selector,
                              "held_out_family": held_out, "k": k, "seed": seed, "threshold_mode": "calibrated",
                              "status": "ok", "expected_alarms": 100.0, "audit_blocks": 1000, "alarms": n,
                              "audit_excluded": False, "nominal_arl_blocks": 100.0, "false_alarms_per_hour": 1.0,
                              "calibration_reached": True} for seed, n in enumerate(alarms)])

    audit = pd.concat([rows("none", 39, [10] * 5), rows("mi", 6, [20, 10, 10, 10, 10])])
    reference = rows("draw_01", 6, [10, 20, 20, 20, 20])
    pooled = K.pairs(K.pool_seeds(pd.concat([audit, reference]), range(5), 30), K.band_from(cfg))
    assert dict(zip(pooled.selector, pooled.status)) == {"mi": "matched", "draw_01": "unmatched_band"}
    got = RT.seed_0_pairs(audit, [reference], cfg)
    assert dict(zip(got.selector, got.status)) == {"mi": "unmatched_band", "draw_01": "matched"}


def test_the_k39_arms_must_be_equal():
    table = pd.DataFrame([delay_row(a, "none", 39, d) for a, (_, d) in DELAYS.items()])
    other = [delay_row("x1", "none", 39, 7.0, seed=1), delay_row("x1", "mi", 6, 7.0)]      # only seed 0 at k = 39
    RT.check_k39(table, pd.concat([table.iloc[::-1], pd.DataFrame(other)]))     # x5 is censored (NaN) in both
    for column, value in (("delay_s", 11.0), ("detected_within_horizon", False), ("censoring_value_s", 1700.0),
                          ("delay_origin_t", 1.0), ("attacker_active_s", 1.0), ("observable_s", 1.0)):
        changed = table.copy()
        changed.loc[0, column] = value
        with pytest.raises(SystemExit, match="k = 39 delays of delay_reference.csv differ from those of delay.csv"):
            RT.check_k39(table, changed)
    with pytest.raises(SystemExit, match="k = 39 delays"):
        RT.check_k39(table, table.iloc[1:])


# --- the synthetic repository -------------------------------------------------------------------

def put(root, path, text):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8", newline="\n")


def commit(root):
    paths = ("protocol", "src", "results/handoff", "results/stage1", "results/aggregated")
    W.git(root, "add", "-A", *[p for p in paths if (root / p).exists()])
    W.git(root, "commit", "-q", "--allow-empty", "-m", "x")


def edit_csv(root, path, change):
    change(pd.read_csv(root / path, dtype=str)).to_csv(root / path, index=False)
    commit(root)


def changelog(root, approved="A, B"):
    rows = [f"| 2027-01-02 | 2 | {name}, {path}. SHA-256 {P.sha256(root / path)}. | y | "
            f"{approved if path == RT.MODULE else 'A, B'} | none |\n" for path, name in ROW_NAMES.items()]
    put(root, "protocol/CHANGELOG.md",
        "| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n" + "".join(rows))
    commit(root)


def stats_rho(root):
    """A table with the current tags; only its tags and its commit matter here."""
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": W.PLAN, "a10_sha256": W.A10,
            "git_sha": W.git(root, "rev-parse", "HEAD")}
    put(root, SI.RHO_CSV, pd.DataFrame([tags]).to_csv(index=False))
    commit(root)


def passes_of_head(root):
    """Give the reference passes the present commit as git_sha; delay_world names a commit that does not exist."""
    rev = W.git(root, "rev-parse", "HEAD")
    for stem in (root / D.REFERENCE_RAW).glob("*.npz"):
        saved = K._load_npz(stem)[0]
        rows = pd.read_csv(stem.with_suffix(".csv"), dtype=str).assign(git_sha=rev)
        kept = {dev: d | {"rng_state": json.dumps(d["rng_state"])} for dev, d in saved["devices"].items()}
        K.write_pass(rows, kept, saved["tags"] | {"git_sha": rev}, saved["features"], stem.parent)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """delay_world with both delay runs, then stats.py, this module, their signed rows and stats_rho.csv."""
    root = W.build(tmp_path_factory.mktemp("built"))
    edit_csv(root, D.ATTACKS_CSV, lambda t: t.assign(capture_id=t.attack_id))
    with pytest.MonkeyPatch.context() as mp:
        W.patch(mp, root)
        D.run(W.test_cfg(), jobs=1)
        commit(root)
        passes_of_head(root)
        commit(root)                    # as in a real run, the delays are of a later commit than the passes
        D.run(W.test_cfg(), jobs=1, folder=root / D.REFERENCE_RAW, selector_index=INDEX)
    commit(root)
    put(root, SI.STATS, "# stats.py of the world\n")
    put(root, SI.PRIMARY, "# primary_test.py of the world\n")
    put(root, RT.MODULE, Path(RT.__file__).read_text(encoding="utf-8"))
    changelog(root)
    stats_rho(root)
    return root


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    W.patch(monkeypatch, root)
    monkeypatch.setattr(K, "CHANGELOG", root / "protocol" / "CHANGELOG.md")
    monkeypatch.setattr(D, "REFERENCE_INDEX", INDEX)
    return root


def expected(root, selector, k):
    """[n_admitted, n_censored_both, n, ratio_median] from the CSV files, without the code under test."""
    reference = [pd.read_csv(p) for p in (root / D.REFERENCE_RAW).glob("*.csv")]
    t = pd.concat([pd.read_csv(root / D.AUDIT_CSV), *reference])
    t = t[(t.seed == 0) & (t.detector == "conformal_e") & (t.threshold_mode == "calibrated") & (t.status == "ok")]
    full = t[t.k == 39].set_index("device_id")
    low = t[(t.selector == selector) & (t.k == k) & (t.held_out_family == "recon")].set_index("device_id")
    matched = [d for d in low.index if low.calibration_reached[d] and full.calibration_reached[d]
               and low.alarms[d] and full.alarms[d] and 0.8 <= low.alarms[d] / full.alarms[d] <= 1.25]
    delays = pd.read_csv(root / (SI.DELAY_CSV if selector == "mi" else RT.REFERENCE_CSV))
    delays = delays[(delays.seed == 0) & (delays.detector == "conformal_e") & (delays.family == "recon")]
    arm = lambda s, k_: delays[(delays.selector == s) & (delays.k == k_) & delays.device_id.isin(matched)] \
        .set_index("attack_id").sort_index()
    a, b = arm(selector, k), arm("none", 39)
    assert a.index.equals(b.index)
    both = ~a.detected_within_horizon & ~b.detected_within_horizon
    ratio = a.delay_s.fillna(a.censoring_value_s) / b.delay_s.fillna(b.censoring_value_s)
    return [len(a), int(both.sum()), int((~both).sum()), ratio[~both].median()]


def test_delay_run_then_the_command(world):
    head = D.guard()["git_sha"]
    RT.run(W.test_cfg())
    out = pd.read_csv(world / RT.OUT)
    assert out.columns.tolist() == ["selector", "k", *CELL, *COUNTS, *TAGS]
    assert list(zip(out.selector, out.k)) == [("mi", 6), ("draw_01", 6), ("number_only", 1)]
    for row in out.itertuples():
        want = expected(world, row.selector, row.k)
        assert [row.n_admitted, row.n_censored_both, row.n] == want[:3]
        np.testing.assert_allclose(row.ratio_median, want[3])
    assert out.n.sum() > 0                                              # the world gives a value to compare
    mine, draw = out.ratio_median.iloc[0], out.ratio_median.iloc[1]
    assert out.n_draws_with_value.iloc[0] == int(not np.isnan(draw))
    if not np.isnan(mine):
        assert out.n_draws_smaller.iloc[0] == int(round(draw, 12) < round(mine, 12))
        assert out.n_draws_equal.iloc[0] == int(round(draw, 12) == round(mine, 12))
    assert set(out.git_sha) == {head} and set(out.protocol_sha256) == {P.sha256()}
    assert set(out.plan_sha256) == {W.PLAN} and set(out.a10_sha256) == {W.A10}
    with pytest.raises(SystemExit, match="reference_subsets.csv exists"):
        RT.run(W.test_cfg())


def older_tables(path):
    """delay.csv and stats_rho.csv are of the new table at path; delay_reference.csv is of the old one."""
    def change(root):
        edit_csv(root, path, lambda t: t.assign(note="new"))
        edit_csv(root, SI.DELAY_CSV, lambda t: t.assign(git_sha=W.git(root, "rev-parse", "HEAD")))
        stats_rho(root)
    return change


def changed_raw_csv(root):
    """h and reached stay, so only the hash in the npz shows the change."""
    path = root / D.REFERENCE_RAW / "draw_01__recon__k6__s0.csv"
    t = pd.read_csv(path, dtype=str)
    t.loc[t.alarms.notna(), "alarms"] = "3"
    t.to_csv(path, index=False)


def unequal_arms(root):
    def change(t):
        t.loc[t.index[t.k == "39"][-1], "delay_s"] = "1.5"
        return t
    edit_csv(root, RT.REFERENCE_CSV, change)


def not_committed(root):
    with open(root / RT.REFERENCE_CSV, "a", encoding="utf-8") as f:
        f.write("\n")


STOPS = {
    "delays of an older run_length_k.csv":
        (older_tables(D.AUDIT_CSV), "delay_reference.csv was not made from run_length_k.csv at HEAD"),
    "delays of older pairs":
        (older_tables(D.PAIRS_CSV), "delay_reference.csv was not made from run_length_k_pairs.csv at HEAD"),
    "delays of an older attacks.csv":
        (older_tables(D.ATTACKS_CSV), "delay_reference.csv was not made from attacks.csv at HEAD"),
    "passes of a later commit than the delays":
        (passes_of_head, "draw_01__recon__k6__s0: the pass is not in the history of delay_reference.csv"),
    "unsigned own row": (lambda r: changelog(r, "A"), "the Reference table code row is not approved"),
    "delay_reference.csv not committed": (not_committed, "delay_reference.csv is not committed at HEAD"),
    "output on disk": (lambda r: put(r, RT.OUT, "x\n"), "reference_subsets.csv exists"),
    "unequal k = 39 arms": (unequal_arms, "k = 39 delays of delay_reference.csv differ"),
    "changed raw CSV": (changed_raw_csv, "draw_01__recon__k6__s0: the saved pass is not usable"),
    "missing npz": (lambda r: (r / D.REFERENCE_RAW / "number_only__recon__k1__s0.npz").unlink(),
                    r"number_only__recon__k1__s0\.npz is missing"),
    "missing CSV": (lambda r: (r / D.REFERENCE_RAW / "draw_01__recon__k6__s0.csv").unlink(),
                    r"draw_01__recon__k6__s0\.csv is missing"),
}


@pytest.mark.parametrize("case", STOPS)
def test_the_command_stops(world, case):
    change, message = STOPS[case]
    change(world)
    before = (world / RT.OUT).read_bytes() if (world / RT.OUT).exists() else None
    with pytest.raises(SystemExit, match=message):
        RT.run(W.test_cfg())
    assert ((world / RT.OUT).read_bytes() if (world / RT.OUT).exists() else None) == before


#: a new process has no patches, so it sets them again, then runs the module as "python -m" does
COMMAND = """
import runpy, sys
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
import pytest
import delay_world as W
from iomt import protocol as P
from iomt.experiments import delay as D
from iomt.validity import run_length_k as K
root, cfg = Path(sys.argv[3]), W.test_cfg()
W.patch(pytest.MonkeyPatch(), root)
K.CHANGELOG, P.load = root / "protocol" / "CHANGELOG.md", lambda *a: cfg
D.REFERENCE_INDEX = {"draw_01": 5, "number_only": 25}
sys.argv = ["reference_table", "run"]
runpy.run_module("iomt.experiments.reference_table", run_name="__main__", alter_sys=True)
"""


def test_the_command_line(world):
    tests = Path(__file__).parent
    done = subprocess.run([sys.executable, "-c", COMMAND, str(tests.parents[1] / "src"), str(tests), str(world)],
                          capture_output=True, text=True, env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"})
    assert done.returncode == 0, done.stderr
    assert len(pd.read_csv(world / RT.OUT)) == 3
