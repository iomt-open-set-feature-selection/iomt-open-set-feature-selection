"""Write results/rankings/{selector}__holdout-{family}.json (rules: protocol/ranking_rules.md).

    python -m iomt.selection.rank check   # rebuild the attack labels and compare the counts; no scores
    python -m iomt.selection.rank run     # check, then write all 15 rankings
"""
from __future__ import annotations

import argparse
import json
import subprocess

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.paths import HANDOFF, INTERIM, PROCESSED, REPO_ROOT, RESULTS, ensure
from iomt.selection import selectors as S
from iomt.streams.build import _sha256, device_packets
from iomt.streams.device_map import attacker_macs, load_inventory, usable_devices
from iomt.streams.pcap_parse import load_packets
from iomt.validity.run_length_k import PROTOCOL_SHA, families, random_ranking

RANKINGS = RESULTS / "rankings"
BENIGN_TRAIN = "attacks/train/Benign_train"


def attacker_windows(pk, inv, host, capture_id, W) -> tuple[np.ndarray, int]:
    """Windows with at least one attacker frame, and the frame count. Same frames as build.attack_windows (A8)."""
    first, last = float(pk["ts"][0]), float(pk["ts"][-1])
    sub, ob = device_packets(pk, inv, host, capture_id)
    ts = sub["ts"][np.isin(sub["src_mac"], np.asarray(attacker_macs(inv), dtype=np.uint64)) & ~ob]
    ts = ts[(ts >= first) & (ts <= last + 1e-6)]
    return np.unique(np.floor((ts - first) / W).astype(int)), len(ts)


def load_training(cfg) -> pd.DataFrame:
    """Non-empty benign fit windows and attacker windows; no cic_split == test row is read."""
    feats, W = features_for(cfg), float(P.require(cfg, "streams.window_seconds"))
    inv = load_inventory()
    hosts = {h["device_id"]: h for h in usable_devices(inv)}
    idx = pd.read_csv(HANDOFF / "feature_tables_index.csv")
    if set(idx["protocol_sha256"]) != {PROTOCOL_SHA} or P.sha256() != PROTOCOL_SHA:
        raise SystemExit("the feature tables or protocol.yaml are not the frozen protocol")
    out = []
    for r in idx[idx["cic_split"] != "test"].itertuples():
        path = PROCESSED / r.file
        if _sha256(path) != r.sha256:
            raise SystemExit(f"{r.file}: SHA-256 differs from the index")
        df = pd.read_parquet(path, columns=["n_pkts", *feats])
        if r.kind == "attack":
            pk, _ = load_packets(INTERIM, r.capture_id)
            win, n = attacker_windows(pk, inv, hosts[r.device_id], r.capture_id, W)
            if n != r.n_attacker_packets or win[0] != r.row_start or win[-1] != r.row_end - 1:
                raise SystemExit(f"{r.stream_id}: attacker frames do not match the index")
            df = df.iloc[win]
            if (df["n_pkts"] == 0).any():
                raise SystemExit(f"{r.stream_id}: an attacker window is empty")
        else:
            df = df.iloc[r.row_start:r.row_end]
            df = df[df["n_pkts"] > 0]
        out.append(df[feats].assign(label=r.family, device=r.device_id, capture=r.capture_id))
    return pd.concat(out, ignore_index=True)

def training_rows(data, held) -> pd.DataFrame:
    """Rows of the label-based selectors: the held-out family is dropped before anything else, then
    benign rows of devices that have no attack window left."""
    d = data[data["label"] != held]
    dev = set(d.loc[d["label"] != "benign", "device"])
    return d[(d["label"] != "benign") | d["device"].isin(dev)]


def benign_train(data, feats) -> np.ndarray:
    return data.loc[(data["label"] == "benign") & (data["capture"] == BENIGN_TRAIN), feats].to_numpy(float)


def describe(cfg, data) -> None:
    """Counts only: no feature is named and no score is printed."""
    feats = features_for(cfg)
    print(data.groupby(["label", "device"]).size().to_string())
    for held in families(cfg):
        t = training_rows(data, held)
        b = t[t["label"] == "benign"]
        print(f"holdout {held}: benign rows {len(b)}, from profiling captures "
              f"{b['capture'].str.startswith('profiling/').mean():.1%}; devices left out: "
              f"{', '.join(sorted(set(data['device']) - set(t['device']))) or 'none'}")
    X = benign_train(data, feats)
    iqr = np.subtract(*np.percentile(X, [75, 25], axis=0))
    const = X.max(axis=0) == X.min(axis=0)
    print(f"benign_variance: IQR > 0: {(iqr > 0).sum()}, IQR = 0 but not constant: {((iqr == 0) & ~const).sum()}, "
          f"constant: {const.sum()}")


def rank_all(cfg, data) -> list[dict]:
    feats, fams, seeds = features_for(cfg), families(cfg), P.require(cfg, "selection.seeds")
    out = []
    for held in fams:
        t = training_rows(data, held)
        X, y, dev = t[feats].to_numpy(float), t["label"].to_numpy(str), t["device"].to_numpy(str)
        w = S.training_weights(y, dev)
        rankings = {
            "mi": S.to_ranking(S.mi_scores(X, y, w, dev), feats),
            "lgbm_importance": S.to_ranking(S.lgbm_scores(X, y, w, dev, seeds), feats),
            "binary_mi": S.to_ranking(S.mi_scores(X, np.where(y == "benign", "benign", "attack"), w, dev), feats),
            "benign_variance": S.to_ranking(S.benign_variance_scores(benign_train(data, feats)), feats),
            "random": random_ranking(cfg, held)}
        out += [{"selector": s, "held_out_family": held, "trained_on_families": [f for f in fams if f != held],
                 "ranking": rankings[s]} for s in P.require(cfg, "selection.selectors")]
        print(f"holdout {held}: done", flush=True)
    return out


def _git(*a) -> str:
    return subprocess.run(["git", *a], cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.strip()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Feature rankings")
    ap.add_argument("cmd", choices=["check", "run"])
    cmd = ap.parse_args(argv).cmd
    cfg = P.load()
    if cmd == "run" and _git("status", "--porcelain", "--", "src", "protocol", "results/handoff", "results/stage1",
                             "requirements.txt"):
        raise SystemExit("commit src, protocol, results/handoff, results/stage1 and requirements.txt before running")
    data = load_training(cfg)
    describe(cfg, data)
    if cmd == "check":
        return
    sha = _git("rev-parse", "HEAD")
    ensure(RANKINGS)
    for r in rank_all(cfg, data):
        p = RANKINGS / f"{r['selector']}__holdout-{r['held_out_family']}.json"
        p.write_text(json.dumps(r | {"protocol_sha256": PROTOCOL_SHA, "git_sha": sha}, indent=1) + "\n",
                     encoding="utf-8", newline="\n")
        print(p.name)


if __name__ == "__main__":
    main()