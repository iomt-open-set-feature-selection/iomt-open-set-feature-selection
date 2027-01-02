"""The shared guard and medians of the A10 analyses (parts a, f and m). Synthetic data only."""
import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import delay as D
from iomt.experiments import stats_inputs as SI
from iomt.validity import run_length_k as K

MODULE = "src/iomt/experiments/closed_set_accuracy.py"
OWN, STATISTICS = "Closed-set accuracy code", "Statistics code"
PRIMARY_TEST = "Primary test code"
FILES = {OWN: MODULE, STATISTICS: SI.STATS, PRIMARY_TEST: SI.PRIMARY}
EXTRA = "results/aggregated/delay_reference.csv"
TABLES = (SI.DELAY_CSV, SI.RHO_CSV, EXTRA)
OUTPUTS = ("results/aggregated/closed_set_accuracy.csv", "results/aggregated/closed_set_accuracy_correlation.csv")
TAG_COLUMNS = ("protocol_sha256", "plan_sha256", "a10_sha256")
HEAD = "| Date | Version | Change | Why | Approved by | Invalidates |\n|---|---|---|---|---|---|\n"


def put(root, path, text):
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_text(text, encoding="utf-8", newline="\n")


def commit(root):
    W.git(root, "add", "-A")
    W.git(root, "commit", "-q", "--allow-empty", "-m", "x")


def table(root, path):
    """A result table with the current tags; its git_sha is the present HEAD."""
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": W.PLAN, "a10_sha256": W.A10,
            "git_sha": W.git(root, "rev-parse", "HEAD")}
    put(root, path, pd.DataFrame([tags | {"delay_s": v} for v in (10.0, 20.0)]).to_csv(index=False))


def row(root, name, approved="A, B"):
    sha = P.sha256(root / FILES[name])
    return f"| 2027-01-02 | 2 | {name}, {FILES[name]}. SHA-256 {sha}. | y | {approved} | none |\n"


def changelog(root, *rows):
    put(root, "protocol/CHANGELOG.md", HEAD + "".join(rows))
    commit(root)


@pytest.fixture
def world(tmp_path, monkeypatch):
    """The smallest repository that passes.

    As in a real run: the per-k tables and the signed code first, then delay.csv, then stats_rho.csv."""
    for path in (D.RQ6, D.AUDIT_CSV, D.PAIRS_CSV, D.FEATURE_INDEX, D.BENIGN_INDEX, D.ATTACKS_CSV):
        put(tmp_path, path, "x\n1\n")
    W.git(tmp_path, "init", "-q")
    W.git(tmp_path, "config", "core.autocrlf", "true")
    put(tmp_path, MODULE, "x = 1\n")
    put(tmp_path, SI.STATS, "x = 2\n")
    put(tmp_path, SI.PRIMARY, "x = 4\n")
    changelog(tmp_path, row(tmp_path, OWN), row(tmp_path, STATISTICS), row(tmp_path, PRIMARY_TEST))
    table(tmp_path, SI.DELAY_CSV)
    commit(tmp_path)
    table(tmp_path, SI.RHO_CSV)
    table(tmp_path, EXTRA)
    commit(tmp_path)
    W.patch(monkeypatch, tmp_path)
    monkeypatch.setattr(K, "CHANGELOG", tmp_path / "protocol" / "CHANGELOG.md")
    return tmp_path


@pytest.fixture(autouse=True)
def no_stream_is_read(monkeypatch):
    def forbidden(*a, **kw):
        raise AssertionError("a stream was read")
    for module, name in ((pd, "read_parquet"), (D, "read_stream"), (D, "stream_index")):
        monkeypatch.setattr(module, name, forbidden)


def guard():
    return SI.guard(MODULE, OWN, OUTPUTS, inputs=(EXTRA,))


def uncommitted(path):
    def change(root):
        with open(root / path, "a", encoding="utf-8") as f:
            f.write("\n")
    return change


def changed(path):
    def change(root):
        uncommitted(path)(root)
        commit(root)
    return change


def never_committed(path):
    def change(root):
        W.git(root, "rm", "-q", "--cached", path)
        W.git(root, "commit", "-q", "-m", "y")
    return change


def edit(path, frame):
    def change(root):
        put(root, path, frame(pd.read_csv(root / path, dtype=str)).to_csv(index=False))
        commit(root)
    return change


def cells(path, column, value, rows=slice(1, None)):
    """By default only the second row changes: a check of the first row alone does not see it."""
    def frame(t):
        t.loc[t.index[rows], column] = value
        return t
    return edit(path, frame)


def only_at_head(path):
    def change(root):
        put(root, path, "x\n")
        commit(root)
        (root / path).unlink()
    return change


def new_statistics_code(root):
    """stats.py changes after stats_rho.csv, and its row gets the new hash."""
    put(root, SI.STATS, "x = 3\n")
    changelog(root, row(root, OWN), row(root, STATISTICS), row(root, PRIMARY_TEST))


def new_primary_code(root):
    """primary_test.py changes after stats_rho.csv, and its row gets the new hash."""
    put(root, SI.PRIMARY, "x = 5\n")
    changelog(root, row(root, OWN), row(root, STATISTICS), row(root, PRIMARY_TEST))


def name(path):
    return path.split("/")[-1]


GUARDS = {
    "the guard of the delays": (uncommitted(D.RQ6), "rq6_self_audit.csv is not committed"),
    "module not committed": (never_committed(MODULE), r"closed_set_accuracy\.py is not committed at HEAD$"),
    "no own row": (lambda r: changelog(r, row(r, STATISTICS)), f"exactly one {OWN} row"),
    "own row not signed": (lambda r: changelog(r, row(r, OWN, "A"), row(r, STATISTICS)),
                           f"the {OWN} row is not approved"),
    "module changed after its row": (changed(MODULE), f"the {OWN} row must hold exactly one hash"),
    "stats.py not committed": (never_committed(SI.STATS), r"stats\.py is not committed at HEAD$"),
    "no statistics row": (lambda r: changelog(r, row(r, OWN)), f"exactly one {STATISTICS} row"),
    "statistics row not signed": (lambda r: changelog(r, row(r, OWN), row(r, STATISTICS, "A")),
                                  f"the {STATISTICS} row is not approved"),
    "stats.py changed after its row": (changed(SI.STATS), f"the {STATISTICS} row must hold exactly one hash"),
    "primary_test.py not committed": (never_committed(SI.PRIMARY), r"primary_test\.py is not committed at HEAD$"),
    "no primary test row": (lambda r: changelog(r, row(r, OWN), row(r, STATISTICS)),
                            f"exactly one {PRIMARY_TEST} row"),
    "primary test row not signed": (
        lambda r: changelog(r, row(r, OWN), row(r, STATISTICS), row(r, PRIMARY_TEST, "A")),
        f"the {PRIMARY_TEST} row is not approved"),
    "primary_test.py changed after its row": (changed(SI.PRIMARY),
                                              f"the {PRIMARY_TEST} row must hold exactly one hash"),
    **{f"{name(p)} uncommitted": (uncommitted(p), f"{name(p)} is not committed at HEAD and unchanged") for p in TABLES},
    "stats_rho.csv missing": (never_committed(SI.RHO_CSV), "stats_rho.csv is not committed at HEAD and unchanged"),
    **{f"{name(p)} with another {c}": (cells(p, c, "0" * 64), f"{name(p)}: {c} is not the current one")
       for p in TABLES for c in TAG_COLUMNS},
    "input without a tag column": (edit(EXTRA, lambda t: t.drop(columns="a10_sha256")),
                                   "delay_reference.csv: a10_sha256 is not the current one"),
    **{f"{name(p)} of two commits": (cells(p, "git_sha", "h" * 40), f"{name(p)}: not exactly one git_sha")
       for p in TABLES},
    "input with a blank git_sha": (cells(EXTRA, "git_sha", None), "delay_reference.csv: not exactly one git_sha"),
    "input without git_sha": (edit(EXTRA, lambda t: t.drop(columns="git_sha")),
                              "delay_reference.csv: not exactly one git_sha"),
    "delays of older per-k tables": (changed(D.AUDIT_CSV), "delay.csv was not made from run_length_k.csv at HEAD"),
    "statistics of a commit without its SHA": (cells(SI.RHO_CSV, "git_sha", "HEAD", slice(None)),
                                               "stats_rho.csv: git_sha HEAD is not a commit in the history"),
    "statistics of an older delay.csv": (cells(SI.DELAY_CSV, "delay_s", "1.5"),
                                         "stats_rho.csv was not made from delay.csv at HEAD"),
    "statistics of an older attacks.csv": (changed(D.ATTACKS_CSV),
                                           "stats_rho.csv was not made from attacks.csv at HEAD"),
    "statistics of an older stats.py": (new_statistics_code, "stats_rho.csv was not made from stats.py at HEAD"),
    "statistics of an older primary_test.py": (new_primary_code,
                                               "stats_rho.csv was not made from primary_test.py at HEAD"),
    "input of an unknown commit": (cells(EXTRA, "git_sha", "h" * 40, slice(None)),
                                   "delay_reference.csv: git_sha h{40} is not a commit in the history"),
    "last output on disk": (lambda r: put(r, OUTPUTS[-1], "x\n"),
                            f"{name(OUTPUTS[-1])} exists: a repeat needs a new dated amendment"),
    **{f"{name(p)} at HEAD": (only_at_head(p), f"{name(p)} is at HEAD: a repeat needs a new dated amendment")
       for p in OUTPUTS},
}


@pytest.mark.parametrize("case", GUARDS)
def test_the_guard_stops(world, case):
    change, message = GUARDS[case]
    change(world)
    with pytest.raises(SystemExit, match=message):
        guard()


def test_a_valid_world_passes_the_guard(world):
    assert guard() == D.guard()


def test_an_earlier_output_on_disk_does_not_stop(world):
    put(world, OUTPUTS[0], "x\n")                                                # an interrupted run resumes
    assert guard() == D.guard()


# --- medians ------------------------------------------------------------------------------------

def rho_by_hand(tmp_path):
    """stats_rho.csv as the statistics make it, read back from disk. None is a censored delay (1,800 s).

    x4 is the only unmatched attack. cusum has other delays, so it must not enter."""
    cfg = W.test_cfg()
    cfg["selection"] |= {"selectors": ["mi", "lgbm_importance"], "k_grid": [39, 6]}
    cfg["detectors"]["names"] = ["conformal_e", "cusum"]
    #        family, device, delay with mi at 6, with lgbm_importance at 6, at 39
    given = {"x1": ("recon", "b", 10, 10, 100), "x2": ("recon", "a", 20, None, None),
             "x3": ("recon", "b", None, 30, 50), "x4": ("recon", "c", 5, 5, 400),
             "y1": ("arp_spoofing", "d", 7, 8, 9)}
    attacks = pd.DataFrame([{"attack_id": a, "device_id": d, "family": f, "counts": True, "capture_id": a,
                             "first_attacker_packet_after_capture_start_s": 0.5} for a, (f, d, *_) in given.items()])
    delays, pairs = [], {}
    for a, (family, device, mi, lgbm, full) in given.items():
        for detector in cfg["detectors"]["names"]:
            for selector, k, delay in (("mi", 6, mi), ("lgbm_importance", 6, lgbm), ("none", 39, full)):
                if delay is not None and detector == "cusum":
                    delay += 1000
                delays += [{"attack_id": a, "device_id": device, "family": family,
                            "held_out_family": family if k == 6 else "none", "detector": detector,
                            "selector": selector, "k": k, "seed": seed,
                            "delay_s": np.nan if delay is None else float(delay),
                            "detected_within_horizon": delay is not None, "censoring_value_s": 1800.0,
                            "delay_origin_t": 0.0, "attacker_active_s": 1800.0, "observable_s": 3600.0}
                           for seed in (0, 1)]
                if k == 6:
                    zero = a == "x4"
                    pairs[device, detector, selector, family] = {
                        "device_id": device, "detector": detector, "selector": selector, "held_out_family": family,
                        "k": 6, "status": "unmatched_zero_alarms" if zero else "matched", "alarms": 0 if zero else 10,
                        "alarms_39": 10, "ratio": np.inf if zero else 1.0, "ratio_39": 1.0,
                        "false_alarms_per_hour": 1.0, "false_alarms_per_hour_39": 1.0, "not_confirmed": False}
    path = tmp_path / "stats_rho.csv"
    S.attack_rho(pd.DataFrame(delays), pd.DataFrame(pairs.values()), attacks, cfg).to_csv(path, index=False)
    return cfg, pd.read_csv(path, dtype=dict.fromkeys(K.TEXT_TAGS, str))


def test_medians_by_hand(tmp_path):
    cfg, rho = rho_by_hand(tmp_path)
    out = SI.medians(rho, cfg)
    assert out.columns.tolist() == ["selector", "family", "k", "median_delay_s", "median_at_least", "n_attacks",
                                    "n_censored", "n_censored_both", "median_delay_39_same_attacks_s",
                                    "median_39_at_least", "devices"]
    assert len(out) == 2 * 3 * 2                                                # selectors x families x k
    got = {(r.selector, r.family, r.k): (r.median_delay_s, r.n_attacks, r.n_censored, r.n_censored_both,
                                         r.median_delay_39_same_attacks_s, r.devices) for r in out.itertuples()}
    assert got["mi", "recon", 6] == (20, 3, 1, 0, 100, "a;b")                   # 10, 20 and a censored 1,800
    assert got["lgbm_importance", "recon", 6] == (30, 3, 1, 1, 100, "a;b")      # x2 is censored in both arms
    for selector in ("mi", "lgbm_importance"):                                  # all counted attacks, x4 included
        assert got[selector, "recon", 39] == (250, 4, 1, 1, 250, "a;b;c")
    assert got["mi", "arp_spoofing", 6] == (7, 1, 0, 0, 9, "d")


def test_an_empty_cell_keeps_its_row(tmp_path):
    cfg, rho = rho_by_hand(tmp_path)
    out = SI.medians(rho, cfg)
    empty = out[out.family == "malformed_mqtt"]
    assert len(empty) == 4 and (empty.n_attacks == 0).all() and (empty.devices == "").all()
    assert empty.median_delay_s.isna().all() and empty.median_delay_39_same_attacks_s.isna().all()
    assert empty.median_at_least.isna().all() and empty.median_39_at_least.isna().all()


#        delays of one cell, which of them are censored, can the true median be higher,
#        delays of the other arm that give the opposite answer with the same censoring
AT_LEAST = {
    "odd n, the middle one censored": ([10, 20, 30], [0, 1, 0], True, [1, 3, 2]),
    "censored above the middle": ([10, 20, 30], [0, 0, 1], False, [20, 30, 10]),
    "censored below the middle": ([10, 20, 30], [1, 0, 0], True, [30, 10, 20]),
    "even n, one of the two middle ones censored": ([10, 20, 30, 40], [0, 1, 0, 0], True, [10, 40, 20, 30]),
    "a tie keeps the median": ([10, 20, 20], [1, 0, 0], False, [10, 20, 30]),
    "rounding noise is a tie": ([0.3, 0.3, 0.1 + 0.2], [1, 0, 0], False, [10, 20, 30]),
}


@pytest.mark.parametrize("case", AT_LEAST)
@pytest.mark.parametrize("arm", ["k", "39"])
def test_at_least_by_hand(case, arm):
    delays, censored, want, other = AT_LEAST[case]
    cfg = W.test_cfg()
    cfg["selection"] |= {"selectors": ["mi"], "k_grid": [39, 6]}
    rho = pd.DataFrame({"attack_id": [f"x{i}" for i in range(len(delays))], "device_id": "a", "family": "recon",
                        "detector": "conformal_e", "selector": "mi", "k": 6, "matched": True,
                        "delay_k_s": delays, "delay_39_s": delays, "censored_k": False, "censored_39": False})
    rho[f"censored_{arm}"] = np.array(censored, dtype=bool)                     # only one arm is censored
    rho["delay_39_s" if arm == "k" else "delay_k_s"] = other
    out = SI.medians(rho, cfg).set_index(["family", "k"])
    assert out.median_at_least.dtype == "boolean" and out.median_39_at_least.dtype == "boolean"
    flags = ["median_at_least", "median_39_at_least"]
    assert out.loc[("recon", 6), flags].tolist() == ([want, False] if arm == "k" else [False, want])
    # the k = 39 row takes the k = 39 arm for both medians
    assert out.loc[("recon", 39), flags].tolist() == ([want, want] if arm == "39" else [False, False])
    assert out.loc[("malformed_mqtt", 6), flags].isna().all()                   # no attack: blank
