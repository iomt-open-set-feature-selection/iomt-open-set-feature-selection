"""Closed-set accuracy beside the audited delay (A10 section a). Synthetic data only."""
import copy
import json
import os

import numpy as np
import pandas as pd
import pytest
import sklearn
from sklearn.ensemble import RandomForestClassifier

import delay_world as W
from iomt import protocol as P
from iomt.contracts import features_for
from iomt.experiments import closed_set_accuracy as C
from iomt.experiments import delay as D
from iomt.experiments import stats_inputs as SI
from iomt.handoff import FEATURE_TABLES_COLUMNS
from iomt.selection import rank
from iomt.streams.pcap_parse import out_path
from iomt.validity import run_length_k as K
from test_feature_tables import ATT, ATT_IP, packets
from test_stats_inputs import OWN, PRIMARY_TEST, STATISTICS, changelog, commit, put, row, table

HOSTS = {"a": ("00:00:00:00:00:0a", 10), "b": ("00:00:00:00:00:0b", 11), "c": ("00:00:00:00:00:0c", 12)}
INV = {"hosts": [{"device_id": d, "mac": mac, "main_ip": f"192.168.137.{n}", "usable": True}
                 for d, (mac, n) in HOSTS.items()], "attackers": [ATT], "cap_ip_mac": {}}
ATTACKER_WINDOWS = {"recon": 25, "arp_spoofing": 8, "malformed_mqtt": 20}     # for each of the devices a and b
MARKS = {"recon": slice(0, 3), "arp_spoofing": slice(3, 6), "malformed_mqtt": slice(6, 9)}
KS = [30, 24, 18, 12, 9, 6]
FITS = 3 + 15 * 6 - 6           # k = 39 once for each family; mi and binary_mi are equal for recon


def small_cfg():
    cfg = copy.deepcopy(P.load())
    cfg["gate6"]["classifier"]["n_estimators"] = 10
    return cfg


def write_rankings(folder):
    cfg = P.load()
    folder.mkdir(parents=True, exist_ok=True)
    for i, selector in enumerate(cfg["selection"]["selectors"]):
        for j, family in enumerate(K.families(cfg)):
            seed = 0 if (selector, family) == ("binary_mi", "recon") else i      # equal to mi
            ranking = np.random.default_rng([seed, j]).permutation(features_for(cfg)).tolist()
            if selector == "random":                    # load_rankings recomputes this one
                ranking = K.random_ranking(cfg, family)
            put(folder, f"{selector}__holdout-{family}.json", json.dumps(
                {"protocol_sha256": K.PROTOCOL_SHA, "selector": selector, "held_out_family": family,
                 "ranking": ranking, "trained_on_families": []}))


def rows_in_memory():
    """Train and test rows with the columns of rank.load_training."""
    cfg, rng = P.load(), np.random.default_rng(5)
    feats = features_for(cfg)

    def part(split):
        out = []
        for label, n in (("benign", 60), ("recon", 30), ("arp_spoofing", 10), ("malformed_mqtt", 30)):
            t = pd.DataFrame(rng.normal(size=(n, len(feats))), columns=feats)
            if label != "benign":
                t.iloc[:, MARKS[label]] += 1.5
            out.append(t.assign(label=label, device="a", capture=f"{split}/{label}"))
        return pd.concat(out, ignore_index=True)

    return part("train"), part("test")


# --- the synthetic repository -------------------------------------------------------------------

def build(root):
    """Three devices (c has no attack), three families, a train and a test capture of each, and what the guard needs."""
    cfg, rng = P.load(), np.random.default_rng(3)
    feats, index = features_for(cfg), []

    def noise(n):
        return pd.DataFrame(rng.lognormal(size=(n, len(feats))), columns=feats).assign(n_pkts=1)

    def add(stream_id, df, **meta):
        path = root / "data" / "processed" / "streams" / f"{stream_id}.parquet"
        path.parent.mkdir(parents=True, exist_ok=True)
        df.to_parquet(path, index=False)
        index.append(meta | {"stream_id": stream_id, "file": f"streams/{stream_id}.parquet",
                             "sha256": D._file_sha(path), "protocol_sha256": P.sha256()})

    for dev in HOSTS:
        for capture, split in ((rank.BENIGN_TRAIN, "train"), ("profiling/p", "profiling"),
                               ("attacks/test/Benign_test", "test")):
            df = noise(50)
            df.loc[::5, "n_pkts"] = 0
            add(f"benign__{dev}__{split}", df, kind="benign", device_id=dev, family="benign", capture_id=capture,
                cic_split=split, row_start=0, row_end=40)
    ip = {d: 0xC0A88900 + n for d, (_, n) in HOSTS.items()}
    for family, n in ATTACKER_WINDOWS.items():
        for split in ("train", "test"):
            capture = f"attacks/{split}/{family}_{split}"
            sent = [(0.0, HOSTS["c"][0], ip["c"], 1), (45.0, HOSTS["c"][0], ip["c"], 1)]
            for first, dev in ((3, "a"), (5, "b")):
                windows = list(range(first, first + n))
                sent += [(w + 0.5, ATT, ATT_IP, ip[dev]) for w in windows]
                df = noise(40)
                df.loc[windows, feats[MARKS[family]]] *= 4.0
                add(f"attack__{family}__{split}__{dev}", df, kind="attack", device_id=dev, family=family,
                    capture_id=capture, cic_split=split, row_start=first, row_end=first + n, n_attacker_packets=n)
            path = out_path(root / "data" / "interim", capture)
            path.parent.mkdir(parents=True, exist_ok=True)
            np.savez(path, pkts=packets(sorted(sent)), meta=np.array("{}"))

    for path in (D.RQ6, D.AUDIT_CSV, D.PAIRS_CSV, D.BENIGN_INDEX, D.ATTACKS_CSV):
        put(root, path, "x\n1\n")
    put(root, D.FEATURE_INDEX, pd.DataFrame(index, columns=FEATURE_TABLES_COLUMNS).to_csv(index=False))
    write_rankings(root / "results" / "rankings")
    W.git(root, "init", "-q")
    W.git(root, "config", "core.autocrlf", "true")
    put(root, C.MODULE, "x = 1\n")
    put(root, SI.STATS, "x = 2\n")
    put(root, SI.PRIMARY, "x = 4\n")
    changelog(root, row(root, OWN), row(root, STATISTICS), row(root, PRIMARY_TEST))
    table(root, SI.DELAY_CSV)
    commit(root)
    tags = {"protocol_sha256": P.sha256(), "plan_sha256": W.PLAN, "a10_sha256": W.A10,
            "git_sha": W.git(root, "rev-parse", "HEAD")}
    put(root, SI.RHO_CSV, rho_frame(cfg).assign(**tags).to_csv(index=False))
    commit(root)
    return root


CENSORED = {("a", 30), ("b", 24)}        # of mi and recon; a is matched at all k, b is not


def rho_frame(cfg):
    """The columns of stats_rho.csv that the medians read: two attacks of each family."""
    rows = []
    for selector in cfg["selection"]["selectors"]:
        for family in K.families(cfg):
            for i, k in enumerate(KS):
                for dev, base in (("a", 20), ("b", 70)):
                    rows.append({"attack_id": f"{family}__{dev}", "device_id": dev, "family": family,
                                 "selector": selector, "detector": "conformal_e", "k": k,
                                 "matched": not (dev == "b" and k == 6), "delay_k_s": base + 10.0 * i,
                                 "delay_39_s": base / 2,
                                 "censored_k": (selector, family) == ("mi", "recon") and (dev, k) in CENSORED,
                                 "censored_39": False})
    return pd.DataFrame(rows)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    return build(tmp_path_factory.mktemp("built"))


@pytest.fixture
def world(built, tmp_path, monkeypatch):
    root = W.copy_world(built, tmp_path)
    W.patch(monkeypatch, root)
    for module, name, value in ((K, "CHANGELOG", root / "protocol" / "CHANGELOG.md"),
                                (rank, "HANDOFF", root / "results" / "handoff"),
                                (rank, "PROCESSED", root / "data" / "processed"),
                                (rank, "INTERIM", root / "data" / "interim"),
                                (rank, "load_inventory", lambda: INV)):
        monkeypatch.setattr(module, name, value)
    return root


def outputs(root):
    return [(root / p).read_bytes() for p in (C.OUT, C.CORRELATION)]


def remove_outputs(root):
    for path in (C.OUT, C.CORRELATION):
        (root / path).unlink()


def checkpoints(root):
    return sorted((root / "results" / "raw" / "closed_set_accuracy").glob("*.json"))


def spy_score(monkeypatch, stop_at=None):
    calls, real = [], C.score

    def spy(train, test, feats, forest):
        calls.append((train, test, feats, forest))
        if len(calls) == stop_at:
            raise KeyboardInterrupt
        return real(train, test, feats, forest)

    monkeypatch.setattr(C, "score", spy)
    return calls


# --- the classifier -----------------------------------------------------------------------------

def test_the_forest_is_the_gate_6_classifier():
    assert C.forest_settings(P.load()) == {"n_estimators": 200, "class_weight": "balanced", "random_state": 0}


def test_the_fit_uses_all_cores_and_the_prediction_one(monkeypatch):
    seen = []

    class Forest(RandomForestClassifier):
        def fit(self, X, y):
            seen.append(("fit", self.n_jobs))
            return super().fit(X, y)

        def predict(self, X):
            seen.append(("predict", self.n_jobs))
            return super().predict(X)

    monkeypatch.setattr(C, "RandomForestClassifier", Forest)
    train, test = rows_in_memory()
    C.score(train, test, features_for(P.load()), C.forest_settings(small_cfg()))
    assert seen == [("fit", -1), ("predict", 1)]


def test_the_score_by_hand():
    """Recalls 1, 1/2 and 0 give a balanced accuracy of 0.5, and 0.25 with the chance of 1/3 removed."""
    train = pd.DataFrame({"f": [0.0] * 20 + [10.0] * 20 + [20.0] * 20,
                          "label": ["benign"] * 20 + ["recon"] * 20 + ["arp_spoofing"] * 20})
    test = pd.DataFrame({"f": [0.0, 0.0, 10.0, 0.0, 0.0, 0.0],
                         "label": ["benign"] * 2 + ["recon"] * 2 + ["arp_spoofing"] * 2})
    assert C.score(train, test, ["f"], C.forest_settings(small_cfg())) == pytest.approx(0.25)


def test_the_real_rankings_give_105_rows_and_80_fits():
    cells = C.cells(P.load())
    assert len(cells) == 105 and len({(family, feats) for _, family, _, feats in cells}) == 80


def test_rows_of_the_held_out_family_change_no_score(tmp_path, monkeypatch):
    write_rankings(tmp_path / "rankings")
    monkeypatch.setattr(K, "RANKINGS", tmp_path / "rankings")
    cfg, (train, test) = small_cfg(), rows_in_memory()
    cfg["selection"]["k_grid"] = [39, 6]
    feats = features_for(cfg)
    before = C.accuracies(cfg, train, test, {}, tmp_path / "before")
    assert before[C.SCORE].nunique() > 1
    for held in K.families(cfg):
        changed = []
        for t in (train, test):
            t = t.copy()
            t.loc[t.label == held, feats] = 1e6
            changed.append(t)
        after = C.accuracies(cfg, *changed, {}, tmp_path / held)
        pd.testing.assert_frame_equal(after[after.family == held], before[before.family == held])


def test_a_class_without_a_test_window_stops_before_any_fit(tmp_path, monkeypatch):
    write_rankings(tmp_path / "rankings")
    monkeypatch.setattr(K, "RANKINGS", tmp_path / "rankings")
    calls = spy_score(monkeypatch)
    train, test = rows_in_memory()
    with pytest.raises(SystemExit, match="do not have the same labels"):
        C.accuracies(small_cfg(), train, test[test.label != "arp_spoofing"], {}, tmp_path / "raw")
    assert not calls


# --- the test rows ------------------------------------------------------------------------------

def test_load_test_with_the_split_labels_turned_over_equals_load_training(world):
    cfg = P.load()
    train = rank.load_training(cfg)
    index = pd.read_csv(world / D.FEATURE_INDEX)
    index["cic_split"] = np.where(index.cic_split == "test", "train", "test")
    index.to_csv(world / D.FEATURE_INDEX, index=False)
    pd.testing.assert_frame_equal(C.load_test(cfg), train)


def test_the_test_rows_are_the_attacker_windows_and_the_non_empty_benign_windows(world):
    got = C.load_test(P.load())
    assert got.groupby("label").size().to_dict() == {"benign": 3 * 32, "recon": 50, "arp_spoofing": 16,
                                                     "malformed_mqtt": 40}
    assert set(got.capture) == {"attacks/test/Benign_test", *(f"attacks/test/{f}_test" for f in ATTACKER_WINDOWS)}


def index_cell(column, step):
    def change(root):
        index = pd.read_csv(root / D.FEATURE_INDEX)
        i = index.index[(index.kind == "attack") & (index.cic_split == "test")][0]
        index.loc[i, column] += step
        index.to_csv(root / D.FEATURE_INDEX, index=False)
    return change


def empty_attacker_window(root):
    index = pd.read_csv(root / D.FEATURE_INDEX)
    i = index.index[(index.kind == "attack") & (index.cic_split == "test")][0]
    path = root / "data" / "processed" / index.file[i]
    df = pd.read_parquet(path)
    df.loc[int(index.row_start[i]) + 1, "n_pkts"] = 0
    df.to_parquet(path, index=False)
    index.loc[i, "sha256"] = D._file_sha(path)
    index.to_csv(root / D.FEATURE_INDEX, index=False)


@pytest.mark.parametrize("change, message", [
    (index_cell("n_attacker_packets", 1), "attacker frames do not match the index"),
    (index_cell("row_start", 1), "attacker frames do not match the index"),
    (index_cell("row_end", 1), "attacker frames do not match the index"),
    (empty_attacker_window, "an attacker window is empty")], ids=["count", "first", "last", "empty"])
def test_a_test_stream_that_differs_from_the_index_stops(world, change, message):
    change(world)
    with pytest.raises(SystemExit, match=message):
        C.load_test(P.load())


# --- the two Spearman values --------------------------------------------------------------------

def by_hand(delays, falling=(0.9, 0.8, 0.7, 0.6, 0.5, 0.4), extra=(), censored=()):
    """Return the correlation row of mi and recon. delays: attack -> delay at each k of KS; None is not matched.

    Those rows are of mi and conformal_e. extra: (attack, selector, detector, delays) rows of others.
    censored: (attack, k) of each censored delay."""
    cfg = P.load()
    given = [(a, "mi", "conformal_e", values) for a, values in delays.items()] + list(extra)
    rho = pd.DataFrame([{"attack_id": a, "device_id": a, "family": "recon", "selector": selector,
                         "detector": detector, "k": k, "matched": d is not None, "delay_k_s": d or 1.0,
                         "delay_39_s": 5.0, "censored_k": (a, k) in censored, "censored_39": False}
                        for a, selector, detector, values in given for k, d in zip(KS, values, strict=True)])
    accuracy = pd.DataFrame([{"selector": s, "family": f, "k": k, C.SCORE: value}
                             for s in cfg["selection"]["selectors"] for f in K.families(cfg)
                             for k, value in zip(KS, falling, strict=True)])
    out = C.correlations(accuracy.merge(SI.medians(rho, cfg), on=["selector", "family", "k"]), rho, cfg)
    assert len(out) == 15 and out.columns.tolist() == ["selector", "family", "spearman", "n_k", "n_k_at_least",
                                                       "spearman_same_attacks", "n_same_attacks",
                                                       "n_k_same_attacks_at_least"]
    assert out.n_k_at_least.dtype == "int64" and out.n_k_same_attacks_at_least.dtype == "int64"
    return out[(out.selector == "mi") & (out.family == "recon")].iloc[0]


RISING = [10, 20, 30, 40, 60, 50]


def test_spearman_by_hand():
    got = by_hand({"x1": RISING})
    assert got.spearman == pytest.approx(-0.942857, abs=1e-6) and got.n_k == 6
    assert got.spearman_same_attacks == got.spearman and got.n_same_attacks == 1


def test_an_attack_matched_at_five_of_the_six_k_is_not_in_the_second_value():
    got = by_hand({"x1": RISING, "x2": [1000, 1000, 1000, 1000, 1000, None]})
    assert got.spearman_same_attacks == pytest.approx(-0.942857, abs=1e-6) and got.n_same_attacks == 1
    assert got.spearman != pytest.approx(-0.942857, abs=1e-6)


def test_another_detector_or_selector_does_not_make_an_attack_matched_at_all_k():
    """x2 has its missing k under cusum, and x3 has all six k under another selector."""
    five, six = [1000] * 5 + [None], [1000] * 6
    got = by_hand({"x1": RISING, "x2": five, "x3": five},
                  extra=[("x2", "mi", "cusum", six), ("x3", "lgbm_importance", "conformal_e", six)])
    assert got.spearman_same_attacks == pytest.approx(-0.942857, abs=1e-6) and got.n_same_attacks == 1


def flagged(got):
    return got.n_k_at_least, got.n_k_same_attacks_at_least


def test_a_flag_that_only_the_first_value_has():
    """x2 misses one k. At a k that it shares with x1, its censored delay can move the median of the two."""
    got = by_hand({"x1": RISING, "x2": [1000] * 5 + [None]}, censored=[("x2", KS[0])])
    assert flagged(got) == (1, 0)


def test_a_flag_that_only_the_second_value_has():
    """x1 has the highest of three delays at its censored k, so only the median of x1 alone can move."""
    five = [5] * 5 + [None]
    got = by_hand({"x1": RISING, "x2": five, "x3": five}, censored=[("x1", KS[0])])
    assert flagged(got) == (0, 1)


@pytest.mark.filterwarnings("error")
def test_one_missing_median_gives_no_value():
    got = by_hand({"x1": [10, 20, 30, None, 60, 50]}, censored=[("x1", KS[0])])
    assert np.isnan(got.spearman) and got.n_k == 5
    assert np.isnan(got.spearman_same_attacks) and got.n_same_attacks == 0
    assert flagged(got) == (1, 0)                                  # a blank flag counts as not flagged


@pytest.mark.filterwarnings("error")
@pytest.mark.parametrize("delays, accuracy", [([30] * 6, (0.9, 0.8, 0.7, 0.6, 0.5, 0.4)), (RISING, (0.5,) * 6)],
                         ids=["delay", "accuracy"])
def test_a_constant_series_gives_no_value(delays, accuracy):
    got = by_hand({"x1": delays}, accuracy)
    assert np.isnan(got.spearman) and np.isnan(got.spearman_same_attacks) and got.n_k == 6


# --- the command --------------------------------------------------------------------------------

def test_the_command_writes_both_tables(world, monkeypatch):
    calls = spy_score(monkeypatch)
    C.run(small_cfg())
    assert len(calls) == len(checkpoints(world)) == FITS
    for train, test, _, _ in calls:
        labels = set(train.label)                               # the held-out family is in neither of them
        assert len(labels) == 3 and "benign" in labels and set(test.label) == labels
        assert not train.capture.str.startswith("attacks/test/").any()
        assert test.capture.str.startswith("attacks/test/").all()
        for t in (train, test):                                 # c has no attack windows, and it stays
            assert set(t.device[t.label == "benign"]) == {"a", "b", "c"}
    accuracy, correlation = (pd.read_csv(world / p) for p in (C.OUT, C.CORRELATION))
    assert len(accuracy) == 105 and len(correlation) == 15
    for t in (accuracy, correlation):
        for column in ("protocol_sha256", "plan_sha256", "a10_sha256", "git_sha"):
            assert t[column].nunique() == 1
    full = accuracy[accuracy.k == 39].drop(columns="selector").drop_duplicates()
    assert len(full) == 3                                       # one row for each family, equal for all selectors
    mi = accuracy[(accuracy.selector == "mi") & (accuracy.family == "recon")].set_index("k")
    assert mi.median_delay_s[30] == 45 and mi.median_delay_s[6] == 70 and mi.n_attacks[6] == 1
    assert mi.n_test_benign[6] == 96 and mi.n_test_recon[6] == 0 and mi.n_test_arp_spoofing[6] == 16
    assert correlation.spearman.notna().any() and (correlation.n_same_attacks == 1).all()
    assert mi.median_at_least.to_dict() == {k: k in (30, 24) for k in (*KS, 39)}
    counts = correlation.set_index(["selector", "family"])[["n_k_at_least", "n_k_same_attacks_at_least"]]
    assert counts.loc[("mi", "recon")].tolist() == [2, 1] and counts.to_numpy().sum() == 3


def test_a_stopped_run_resumes_to_the_same_bytes(world, monkeypatch):
    C.run(small_cfg())
    unbroken = outputs(world)
    remove_outputs(world)
    for path in checkpoints(world):
        path.unlink()
    with monkeypatch.context() as mp:
        spy_score(mp, stop_at=8)
        with pytest.raises(KeyboardInterrupt):
            C.run(small_cfg())
    assert len(checkpoints(world)) == 7 and not (world / C.OUT).exists()
    calls = spy_score(monkeypatch)
    C.run(small_cfg())
    assert len(calls) == FITS - 7 and outputs(world) == unbroken


def test_a_run_stopped_between_its_two_tables_resumes(world, monkeypatch):
    C.run(small_cfg())
    unbroken = outputs(world)
    remove_outputs(world)
    real = os.replace

    def stop(src, dst):
        if os.path.basename(dst) == os.path.basename(C.CORRELATION):
            raise KeyboardInterrupt
        real(src, dst)

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", stop)
        with pytest.raises(KeyboardInterrupt):
            C.run(small_cfg())
    assert (world / C.OUT).exists() and not (world / C.CORRELATION).exists()
    C.run(small_cfg())
    assert outputs(world) == unbroken


def other_rows(world, monkeypatch, cfg):
    real = C.load_test
    monkeypatch.setattr(C, "load_test", lambda cfg: real(cfg).iloc[1:])      # one test row less


def other_sklearn(world, monkeypatch, cfg):
    monkeypatch.setattr(sklearn, "__version__", "0.0")


def other_commit(world, monkeypatch, cfg):
    W.git(world, "commit", "-q", "--allow-empty", "-m", "y")


def other_forest(world, monkeypatch, cfg):
    cfg["gate6"]["classifier"]["n_estimators"] = 11


@pytest.mark.parametrize("change", [other_rows, other_sklearn, other_commit, other_forest])
def test_a_checkpoint_of_another_run_is_computed_again(world, monkeypatch, change):
    cfg = small_cfg()
    C.run(cfg)
    remove_outputs(world)
    change(world, monkeypatch, cfg)
    calls = spy_score(monkeypatch)
    C.run(cfg)
    assert len(calls) == FITS


def test_an_unsigned_code_row_stops_before_any_stream_is_read(world, monkeypatch):
    def forbidden(*a, **kw):
        raise AssertionError("a stream was read")

    monkeypatch.setattr(pd, "read_parquet", forbidden)
    changelog(world, row(world, OWN, "A"), row(world, STATISTICS))
    with pytest.raises(SystemExit, match=f"the {OWN} row is not approved"):
        C.run(small_cfg())


def test_the_command_line_runs_once(world, monkeypatch):
    cfg = small_cfg()
    monkeypatch.setattr(P, "load", lambda path=None: copy.deepcopy(cfg))
    C.main(["run"])
    assert len(pd.read_csv(world / C.OUT)) == 105 and len(pd.read_csv(world / C.CORRELATION)) == 15
    with pytest.raises(SystemExit, match="closed_set_accuracy_correlation.csv exists"):
        C.main(["run"])
