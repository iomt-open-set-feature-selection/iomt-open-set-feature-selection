"""RQ2: the 30 KL predictions of delay inflation (amendment A12).

    python -m iomt.info.predict

It stops unless A12 is signed and everything is committed. It reads no delay and no per-k table.
"""
import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.info.kl import SECOND_CUT, Device, cell, inflation, kl_left_out, kl_s, kl_s_soft, kl_score
from iomt.paths import AGG, HANDOFF, PROCESSED, REPO_ROOT, ensure
from iomt.streams.build import _sha256
from iomt.validity import run_length_k as K

A12 = REPO_ROOT / "protocol" / "analysis_plan_amendment_a12.md"
FAMILY, N_ATTACKS = "recon", 31
OUT = {name: AGG / f"kl_{name}.csv" for name in ("prediction", "attacks", "left_out")}


def guard():
    """Commit and A12 hash; stop unless A12 is signed, all is committed and no output exists."""
    rev = K._git("rev-parse", "HEAD")
    text = K._head(rev, A12.relative_to(REPO_ROOT).as_posix())
    if text is None or b"DRAFT" in text:
        raise SystemExit("A12 is missing or still a draft")
    sha = K._signed_sha(rev, text, "A12")
    K.check_ready(rev, need_rankings=True)
    K.require_committed(rev, HANDOFF / "feature_tables_index.csv")
    if any(path.exists() for path in OUT.values()):
        raise SystemExit("an output exists already: A12 allows one run")
    return rev, sha


def read(row, features):
    """The rows of one stream that the index names, and the start time of the stream."""
    path = PROCESSED / row.file
    if _sha256(path) != row.sha256:
        raise SystemExit(f"{row.file}: SHA-256 differs from the index")
    table = pd.read_parquet(path, columns=["t_abs", *features])
    return table["t_abs"].iloc[0], table[features].iloc[row.row_start:row.row_end].to_numpy(float)


def load_data(index, features):
    """{device: normal traffic} and {attack_id: (device, attack windows)} for the counted recon attacks."""
    rows = index[(index.kind == "attack") & (index.family == FAMILY)]
    attacks = {r.attack_id: (r.device_id, read(r, features)[1]) for r in rows.itertuples()}
    devices = {}
    for name in sorted(set(rows.device_id)):
        benign = index[(index.kind == "benign") & (index.device_id == name)]
        parts = sorted((read(r, features) for r in benign.itertuples()), key=lambda part: part[0])
        devices[name] = Device(np.vstack([x for _, x in parts]), features)     # in time order, as the detector
    return devices, attacks


def attack_table(devices, attacks, sets, seeds):
    """One row per attack and arm. sets: {(selector, k): features}, with ("none", 39) for all features."""
    out = []
    for subset in sorted(set(map(tuple, sets.values()))):       # equal feature sets are computed once
        arms = [arm for arm, s in sets.items() if tuple(s) == subset]
        for attack_id, (name, x) in sorted(attacks.items(), key=lambda a: (a[1][0], a[0])):
            dev = devices[name]
            main = kl_s(dev, x, subset)
            values = {"kl_s": main, "kl_score": kl_score(dev, x, subset, seeds),
                      "kl_s_with_left_out": main + kl_left_out(dev, x, subset),
                      "kl_s_lambda_0.001": kl_s(dev, x, subset, 0.001), "kl_s_lambda_0.1": kl_s(dev, x, subset, 0.1),
                      "kl_s_cut_25": kl_s(dev, x, subset, cut=SECOND_CUT), "kl_s_soft_25": kl_s_soft(dev, x, subset)}
            out += [{"attack_id": attack_id, "device_id": name, "n_windows": len(x), "selector": s, "k": k, **values}
                    for s, k in arms]
    return pd.DataFrame(out).sort_values(["selector", "k", "attack_id"], ignore_index=True)


def prediction_table(table):
    """One row per cell: the median of KL_39 / KL_k over the attacks."""
    full = table[table.k == 39].set_index("attack_id")
    measures = [c for c in table if c.startswith("kl_")]
    out = []
    for (selector, k), arm in table[table.k < 39].groupby(["selector", "k"]):
        row = {"selector": selector, "k": k}
        for m in measures:
            ratios = [inflation(full.loc[a, m], v) for a, v in zip(arm.attack_id, arm[m])]
            row[f"predicted_{m}"], row[f"n_{m}"] = cell(ratios, arm.n_windows)
            if m in ("kl_s", "kl_score"):                       # check D: all attacks
                row[f"predicted_{m}_all_attacks"], row[f"n_{m}_all_attacks"] = cell(ratios, arm.n_windows, 1)
        out.append(row)
    return pd.DataFrame(out).sort_values(["selector", "k"], ascending=[True, False], ignore_index=True)


def main():
    rev, a12 = guard()
    cfg = P.load()
    features = features_for(cfg)
    devices, attacks = load_data(pd.read_csv(HANDOFF / "feature_tables_index.csv"), features)
    if len(attacks) != N_ATTACKS:
        raise SystemExit(f"{len(attacks)} attacks, expected {N_ATTACKS}")
    sets = {("none", 39): features}
    for r in K.load_rankings(cfg):
        if r["held_out_family"] == FAMILY:
            sets |= {(r["selector"], k): K.subset(r["ranking"], k, cfg) for k in (30, 24, 18, 12, 9, 6)}
    table = attack_table(devices, attacks, sets, range(5))
    left_out = pd.DataFrame([{"device_id": d, "n_left_out": int((~dev.varies).sum()),
                              "n_constant": int((dev.share == 0).sum()),
                              "n_left_out_cut_25": int((dev.share < SECOND_CUT).sum()),
                              "features": ";".join(f for f, v in zip(features, dev.varies) if not v)}
                             for d, dev in devices.items()])
    ensure(AGG)
    for name, t in (("prediction", prediction_table(table)), ("attacks", table), ("left_out", left_out)):
        t.assign(protocol_sha256=P.sha256(), a12_sha256=a12, git_sha=rev).to_csv(OUT[name], index=False)
    print("wrote", ", ".join(path.name for path in OUT.values()))


if __name__ == "__main__":
    main()