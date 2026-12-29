"""A synthetic repository for the delay run: two devices, four attacks, saved passes in the real formats.

The benign split is [0.1, 0.1, 0.1, 0.7], so that a small stream has an audit segment long enough for placebos."""
import copy
import json
import os
import shutil

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

N_TRAIN = 9600              # windows of each synthetic Benign_train; 6000 after the reserve is cut
AUDIT_FROM = 1800           # first audit window of the cut Benign_train (split above)
ORIGINS = {"recon__c__a": 34, "recon__c__b": 34, "arp_spoofing__c__b": 52, "malformed_mqtt__c__a": 13}
FAKE = "recon__c__b"        # benign audit windows served as an attack; the others have a planted shift
N_CAPTURE = 200
PLAN, A10, PASS_REV, REFERENCE_REV = "p" * 64, "s" * 64, "g" * 40, "r" * 40
CALIB = {"method": "mbb", "mbb_len_blocks": 10}


def record_threads(path):
    """Stands in for run_unit in a spawned worker."""
    with open(path, "w", encoding="utf-8") as f:
        f.write(" ".join(os.environ.get(f"{n}_NUM_THREADS", "-") for n in ("OMP", "OPENBLAS", "MKL")))


def test_cfg():
    cfg = copy.deepcopy(P.load())
    cfg["selection"] |= {"seeds": [0, 1], "selectors": ["mi"], "k_grid": [39, 6]}
    cfg["validity"]["benign_split"] = [0.1, 0.1, 0.1, 0.7]
    return cfg


def git(root, *args):
    K_root, K.REPO_ROOT = K.REPO_ROOT, root
    try:
        return K._git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=true", *args)
    finally:
        K.REPO_ROOT = K_root


def commit(root):
    git(root, "add", "-A", "results/handoff", "results/stage1", "results/aggregated")
    git(root, "commit", "-q", "--allow-empty", "-m", "x")


def stream(rng, n, cfg, **meta):
    feats = features_for(cfg)
    df = pd.DataFrame(rng.lognormal(size=(n, len(feats))), columns=feats)
    return df.assign(t_start=np.arange(n) * 1.0, **meta)


def save_stream(root, stream_id, df):
    path = root / "data" / "processed" / "streams" / f"{stream_id}.parquet"
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(path, index=False)
    return {"stream_id": stream_id, "file": f"streams/{stream_id}.parquet", "sha256": D._file_sha(path),
            "n_windows": len(df)}


def save_passes(folder, cfg, segments, passes, conformal_h=None, rev=PASS_REV):
    """passes: (selector, held_out_family, features, seed). Real audit_pass and write_pass; returns the audit rows."""
    frames = []
    for selector, family, features, seed in passes:
        tags = {"protocol_sha256": P.sha256(), "plan_sha256": PLAN, "a10_sha256": A10, "git_sha": rev,
                "selector": selector,
                "held_out_family": family, "k": len(features), "seed": seed}
        kept = {}
        df = K.audit_pass(cfg, segments, features, seed, CALIB, 10, {}, keep=kept).assign(**tags)
        if len(features) < K.K_FULL:
            df = df[df.threshold_mode != "theory"]
        if conformal_h is not None:
            df.loc[(df.detector == "conformal_e") & (df.threshold_mode == "calibrated"), "threshold"] = conformal_h
            for d in kept.values():
                d["detectors"]["conformal_e"]["h"] = conformal_h
        K.write_pass(df, kept, tags, features, folder)
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def build(root, conformal_h=None):
    """Write the world under root and commit it. cusum never reaches calibration."""
    cfg, rng = test_cfg(), np.random.default_rng(11)
    real = RL.calibrate_with
    RL.calibrate_with = lambda det, *a, **kw: real(det, *a, **kw) | ({"reached": False} if det.name == "cusum" else {})
    try:
        segments, benign, attacks, table = {}, [], [], []
        for dev in ("a", "b"):
            first = stream(rng, 1000, cfg, device_id=dev, source_capture="profiling/p")
            train = stream(rng, N_TRAIN, cfg, device_id=dev, source_capture=load.RAMP_BASE_CAPTURE)
            # the reserve rows that lead into a capture repeat audit windows, for the fake attack
            train.loc[6000:9589, features_for(cfg)] = train.loc[AUDIT_FROM:AUDIT_FROM + 3589, features_for(cfg)].to_numpy()
            segments[dev] = [first, train.iloc[:6000]]
            for t_abs, (name, df) in enumerate((("p", first), ("train", train))):
                benign.append(save_stream(root, f"benign__{dev}__{name}", df) | {
                    "device_id": dev, "source_capture": df.source_capture.iloc[0], "t_abs_start": float(t_abs),
                    "usable_windows": len(segments[dev][t_abs])})
        for attack_id, origin in ORIGINS.items():
            family, _, dev = attack_id.split("__")
            meta = {"device_id": dev, "family": family, "attack_id": attack_id, "onset_t": 0.0}
            df = stream(rng, N_CAPTURE, cfg, **meta)
            if attack_id == FAKE:
                start = AUDIT_FROM + 3590
                df[features_for(cfg)] = segments[dev][1][features_for(cfg)].iloc[start:start + N_CAPTURE].to_numpy()
            else:
                df.loc[origin:, features_for(cfg)] *= 1000.0
            row = save_stream(root, f"attack__{attack_id}", df)
            attacks.append(row | {"kind": "attack", "attack_id": attack_id, "device_id": dev, "family": family,
                                  "delay_origin_t": float(origin), "last_attacker_t": float(origin + 20),
                                  "row_end": origin + 21})
            table.append({"attack_id": attack_id, "family": family, "device_id": dev, "counts": True,
                          "first_attacker_packet_after_capture_start_s": origin + 0.5,
                          "attacker_active_s": 20.25, "capture_seconds": N_CAPTURE - 0.25})

        for sub in ("results/handoff", "results/stage1", "results/aggregated", "results/rankings"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        csv = lambda rows, path: pd.DataFrame(rows).to_csv(root / path, index=False)
        csv(attacks + [{**b, "kind": "benign"} for b in benign], D.FEATURE_INDEX)
        csv(benign, D.BENIGN_INDEX)
        csv(table, D.ATTACKS_CSV)
        csv([{"device_id": "a", "a10_sha256": A10, "passes_git_sha": PASS_REV}], D.RQ6)

        rankings = {}
        for i, family in enumerate(K.families(cfg)):
            rankings[family] = np.random.default_rng(i).permutation(features_for(cfg)).tolist()
            (root / "results" / "rankings" / f"mi__holdout-{family}.json").write_text(json.dumps(
                {"protocol_sha256": K.PROTOCOL_SHA, "selector": "mi", "held_out_family": family,
                 "ranking": rankings[family], "trained_on_families": []}), encoding="utf-8")
        passes = [("none", "none", features_for(cfg), s) for s in (0, 1)]
        passes += [("mi", f, K.subset(r, 6, cfg), s) for f, r in rankings.items() for s in (0, 1)]
        rows = save_passes(root / "results" / "raw" / "run_length_k", cfg, segments, passes, conformal_h)
        rows.to_csv(root / D.AUDIT_CSV, index=False)
        pooled = K.pool_seeds(rows, [0, 1], 30)
        pairs = K.pairs(pooled, K.band_from(cfg)).assign(protocol_sha256=P.sha256(), plan_sha256=PLAN, a10_sha256=A10,
                                                        git_sha=PASS_REV)
        # fixed, for placebo rho: conformal_e matches device a only, every other detector device b only
        matched = (pairs.device_id == "a") == (pairs.detector == "conformal_e")
        pairs["status"] = np.where(matched, "matched", "unmatched_band")
        pairs.to_csv(root / D.PAIRS_CSV, index=False)

        ranking = np.random.default_rng(np.random.SeedSequence([20260101, 2, 1])).permutation(features_for(cfg))
        save_passes(root / D.REFERENCE_RAW, cfg, segments,
                    [("draw_01", "recon", K.subset(ranking.tolist(), 6, cfg), 0),
                     ("number_only", "recon", ["Number"], 0)], rev=REFERENCE_REV)
    finally:
        RL.calibrate_with = real
    git(root, "init", "-q")
    git(root, "config", "core.autocrlf", "true")
    commit(root)
    return root


def copy_world(src, dst):
    return shutil.copytree(src, dst / "world")


def patch(monkeypatch, root):
    """Point every module path at the synthetic repository; A9, readiness and the A10 signature are module 1's tests."""
    monkeypatch.setattr(K, "REPO_ROOT", root)
    monkeypatch.setattr(K, "RAW", root / "results" / "raw" / "run_length_k")
    monkeypatch.setattr(K, "AGG", root / "results" / "aggregated")
    monkeypatch.setattr(K, "RANKINGS", root / "results" / "rankings")
    monkeypatch.setattr(K, "plan_sha", lambda rev: PLAN)
    monkeypatch.setattr(K, "check_ready", lambda rev, need_rankings=False: None)
    monkeypatch.setattr(K, "require_signed", lambda rev: A10)
    monkeypatch.setattr(RL, "block_size", lambda: 10)
    monkeypatch.setattr(load, "PROCESSED", root / "data" / "processed")
