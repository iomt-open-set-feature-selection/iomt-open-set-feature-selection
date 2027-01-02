"""Closed-set accuracy of a random forest beside the audited delay (A10 section a). Descriptive: there is no test.

    python -m iomt.experiments.closed_set_accuracy run   # -> results/aggregated/closed_set_accuracy*.csv

The command stops unless the guard of stats_inputs.py passes with the "Closed-set accuracy code" row. It trains on the
rows of rank.load_training and tests on the test captures of the same classes. Train and test attack rows need the
parsed packets (IOMT_INTERIM).

closed_set_accuracy.csv has one row for each selector, held-out family and k. closed_set_accuracy_correlation.csv has
two Spearman values over the k below 39. spearman uses the medians of A10. spearman_same_attacks uses only the attacks
that have a match at every such k. A value is blank if a median is missing or a series is constant.

median_at_least and median_39_at_least come from stats_inputs.medians. True means that the true median can be higher.
In the paper text, write "at least" before that median. The note below the table says: "Blink_Camera and Singcall have
no benign test windows."

n_k_at_least (for spearman) and n_k_same_attacks_at_least (for spearman_same_attacks) count the k values whose median
has a True flag. A blank flag does not count. A Spearman value with a count above 0 uses medians that can be higher.
Thus its order of the k values can change. The paper then gives this count beside the value.

One checkpoint for each fit goes to results/raw/closed_set_accuracy, so a stopped run resumes at the same commit
with the same scikit-learn.
"""
from __future__ import annotations

import argparse
import hashlib
from itertools import product

import numpy as np
import pandas as pd
import sklearn
from scipy.stats import spearmanr
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import balanced_accuracy_score

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.experiments import stats_inputs as SI
from iomt.selection import rank
from iomt.validity import run_length_k as K

MODULE = "src/iomt/experiments/closed_set_accuracy.py"
ROW = "Closed-set accuracy code"
OUT = "results/aggregated/closed_set_accuracy.csv"
CORRELATION = "results/aggregated/closed_set_accuracy_correlation.csv"
RAW = "results/raw/closed_set_accuracy"
SCORE = "balanced_accuracy_adjusted"     # gate6.score
CELL = ["selector", "family", "k"]       # family is the held-out family


def load_test(cfg) -> pd.DataFrame:
    """The test rows, with the columns and the row rules of rank.load_training.

    Call it after load_training: that function checks the protocol hash of the index."""
    feats, W = features_for(cfg), float(P.require(cfg, "streams.window_seconds"))
    inv = rank.load_inventory()
    hosts = {h["device_id"]: h for h in rank.usable_devices(inv)}
    idx = pd.read_csv(rank.HANDOFF / "feature_tables_index.csv")
    out = []
    for r in idx[idx.cic_split == "test"].itertuples():
        df = D.read_stream(rank.PROCESSED / r.file, r.sha256, ["n_pkts", *feats])
        if r.kind == "attack":
            pk, _ = rank.load_packets(rank.INTERIM, r.capture_id)
            win, n = rank.attacker_windows(pk, inv, hosts[r.device_id], r.capture_id, W)
            if n != r.n_attacker_packets or win[0] != r.row_start or win[-1] != r.row_end - 1:
                raise SystemExit(f"{r.stream_id}: attacker frames do not match the index")
            df = df.iloc[win]
            if (df.n_pkts == 0).any():
                raise SystemExit(f"{r.stream_id}: an attacker window is empty")
        else:
            df = df.iloc[r.row_start:r.row_end]
            df = df[df.n_pkts > 0]
        out.append(df[feats].assign(label=r.family, device=r.device_id, capture=r.capture_id))
    return pd.concat(out, ignore_index=True)


def cells(cfg) -> list[tuple]:
    """(selector, held-out family, k, features in protocol order) of every accuracy row."""
    rankings = {(r["selector"], r["held_out_family"]): r["ranking"] for r in K.load_rankings(cfg)}
    return [(s, f, k, tuple(K.subset(rankings[s, f], k, cfg)))
            for s, f, k in product(P.require(cfg, "selection.selectors"), K.families(cfg),
                                   P.require(cfg, "selection.k_grid"))]


def forest_settings(cfg) -> dict:
    """The gate 6 classifier (A10 section a)."""
    c = P.require(cfg, "gate6.classifier")
    return {name: c[name] for name in ("n_estimators", "class_weight", "random_state")}


def score(train: pd.DataFrame, test: pd.DataFrame, feats: list, forest: dict) -> float:
    """Balanced accuracy, adjusted: 0 is chance and 1 is perfect."""
    clf = RandomForestClassifier(**forest, n_jobs=-1).fit(train[feats].to_numpy(float), train.label.to_numpy(str))
    clf.set_params(n_jobs=1)        # with more threads, the order of the sum could change a tie
    pred = clf.predict(test[feats].to_numpy(float))
    return float(balanced_accuracy_score(test.label.to_numpy(str), pred, adjusted=True))


def accuracies(cfg, train: pd.DataFrame, test: pd.DataFrame, tags: dict, folder) -> pd.DataFrame:
    """One row for each cell. Fit equal feature sets of one held-out family only once."""
    if set(train.label) != set(test.label):     # a missing class would change the chance level of the score
        raise SystemExit(f"train and test rows do not have the same labels: {sorted(set(train.label))} and "
                         f"{sorted(set(test.label))}")
    forest = forest_settings(cfg)
    used = hashlib.sha256(b"".join(pd.util.hash_pandas_object(t, index=False).to_numpy().tobytes()
                                   for t in (train, test))).hexdigest()
    every = cells(cfg)
    fits = list(dict.fromkeys((family, feats) for _, family, _, feats in every))
    done = {}
    for held, feats in fits:
        path = folder / f"holdout-{held}__{hashlib.sha256(';'.join(feats).encode()).hexdigest()[:16]}.json"
        want = tags | {"held_out_family": held, "features": list(feats), "forest": forest, "rows_sha256": used,
                       "sklearn": sklearn.__version__}
        saved = D.read_checkpoint(path, want)
        if saved is None:
            # rule 1 of ranking_rules.md: drop the held-out family first. Keep every device.
            value = score(train[train.label != held], test[test.label != held], list(feats), forest)
            saved = [{SCORE: value}]
            D.write_checkpoint(path, want, saved)
            print(f"fit {len(done) + 1} of {len(fits)}", flush=True)
        done[held, feats] = saved[0][SCORE]
    rows = []
    for selector, held, k, feats in every:
        n = test.label[test.label != held].value_counts()
        rows.append({"selector": selector, "family": held, "k": k, SCORE: done[held, feats]}
                    | {f"n_test_{label}": int(n.get(label, 0)) for label in ("benign", *K.families(cfg))})
    return pd.DataFrame(rows)


def _spearman(x: pd.Series, y: pd.Series) -> float:
    """NaN for a constant series. A missing median also gives NaN, because scipy passes it on."""
    if x.nunique() < 2 or y.nunique() < 2:
        return np.nan
    return float(spearmanr(x, y).statistic)


def correlations(accuracy: pd.DataFrame, rho: pd.DataFrame, cfg) -> pd.DataFrame:
    """One row for each selector and family. accuracy holds the accuracy and the median delay of each cell."""
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL]
    low = rho[rho.matched & (rho.detector == S.PRIMARY_DETECTOR) & rho.k.isin(ks)]
    same = SI.medians(low[low.groupby(["selector", "family", "attack_id"]).k.transform("nunique") == len(ks)], cfg)
    a, b = (t.set_index(CELL) for t in (accuracy, same))
    rows = []
    for selector, family in product(P.require(cfg, "selection.selectors"), K.families(cfg)):
        at = [(selector, family, k) for k in ks]
        mine, fixed = a.loc[at], b.loc[at]
        rows.append({"selector": selector, "family": family,
                     "spearman": _spearman(mine[SCORE], mine.median_delay_s),
                     "n_k": int(mine.median_delay_s.notna().sum()),
                     "n_k_at_least": int(mine.median_at_least.sum()),        # a blank flag adds nothing
                     "spearman_same_attacks": _spearman(mine[SCORE], fixed.median_delay_s),
                     "n_same_attacks": int(fixed.n_attacks.iloc[0]),
                     "n_k_same_attacks_at_least": int(fixed.median_at_least.sum())})
    return pd.DataFrame(rows)


def run(cfg) -> None:
    tags = SI.guard(MODULE, ROW, (OUT, CORRELATION))
    train = rank.load_training(cfg)
    test = load_test(cfg)
    rho = D.committed_csv(tags["git_sha"], SI.RHO_CSV)
    table = accuracies(cfg, train, test, tags, K.REPO_ROOT / RAW)
    table = table.merge(SI.medians(rho, cfg), on=CELL, validate="1:1")
    # CORRELATION is last: the guard stops a second run only on the last table
    D.write_tables({K.REPO_ROOT / OUT: table.assign(**tags),
                    K.REPO_ROOT / CORRELATION: correlations(table, rho, cfg).assign(**tags)})


def main(argv=None):
    ap = argparse.ArgumentParser(description="Closed-set accuracy beside the audited delay (A10 section a)")
    ap.add_argument("cmd", choices=["run"])
    ap.parse_args(argv)
    run(P.load())


if __name__ == "__main__":
    main()
