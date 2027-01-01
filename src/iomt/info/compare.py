"""RQ2: the KL predictions beside the measured delays (amendment A12, sections 7 and 8).

    python -m iomt.info.compare

It stops unless this file is signed, and unless both tables are committed and were made under the signed plans.
It is descriptive: it gives no p-value.
"""
import hashlib
import io

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.info.predict import A12
from iomt.paths import AGG, REPO_ROOT
from iomt.validity import run_length_k as K

CODE = "src/iomt/info/compare.py"
PREDICTION, MEASURED = AGG / "kl_prediction.csv", AGG / "stats_rq1.csv"
# SHA-256 of the prediction of 1 January 2027 (commit 3f51fdb), with LF line ends: it was made before any delay
PREDICTION_SHA = "5cbd8f27c7dc7c79cbe64aeb4bcc4e2a1f9439c110ffecc3852d3381827b768c"
OUT = {name: AGG / f"kl_{name}.csv" for name in ("comparison", "spearman")}
CELL = ["selector", "k"]
N_CELLS = 30
MAIN = ("kl_s", "kl_score")


def spearman(x, y):
    """(Spearman correlation, cells used). A cell with a missing value is left out. Infinity takes the highest rank.

    Values that are equal to 12 decimals share their mean rank. A constant column has no correlation (NaN)."""
    t = pd.DataFrame({"x": np.round(np.asarray(x, float), 12), "y": np.round(np.asarray(y, float), 12)})
    t = t[t.notna().all(axis=1)]
    ranks = t.rank(method="average")
    if (ranks.nunique() < 2).any():
        return np.nan, len(t)
    return float(np.corrcoef(ranks.x, ranks.y)[0, 1]), len(t)


def compare(prediction, rq1):
    """(one row per cell, one row per correlation).

    prediction: kl_prediction.csv. rq1: stats_rq1.csv; its primary rows hold the median of rho over the pairs of the
    A9 section 7 test (ratio_median) and the number of these pairs (n)."""
    measured = rq1[rq1.analysis == "primary"]
    if (set(measured.detector), set(measured.family)) != ({"conformal_e"}, {"recon"}):
        raise ValueError("the primary rows are not those of conformal_e and recon")
    for name, t in (("prediction", prediction), ("measured", measured)):
        if len(t) != N_CELLS or t.duplicated(CELL).any():
            raise ValueError(f"{name}: not one row for each of the {N_CELLS} cells")
    measured = measured[CELL + ["ratio_median", "n"]].rename(columns={"ratio_median": "measured_median",
                                                                   "n": "n_measured"})
    if (measured.measured_median.isna() != (measured.n_measured == 0)).any():
        raise ValueError("a measured median and its number of pairs disagree")
    t = prediction.merge(measured, on=CELL, validate="one_to_one")
    if len(t) != N_CELLS:
        raise ValueError("the two tables have different cells")
    t = t.sort_values(CELL, ascending=[True, False], ignore_index=True)

    pairs = [(f"predicted_{m}", "measured_median") for m in MAIN]                      # section 7
    pairs += [(c, "predicted_kl_s") for c in prediction                                # section 8: the checks
              if c.startswith("predicted_kl_s_")]
    rows = []
    for a, b in pairs:
        r, n = spearman(t[a], t[b])
        rows.append({"first": a, "second": b, "spearman": r, "n_cells": n})
    keep = [c for m in MAIN for c in (f"predicted_{m}", f"n_{m}")]
    return t[CELL + ["measured_median", "n_measured"] + keep], pd.DataFrame(rows)


def read(rev, path, tags):
    """The table at commit rev. Stop unless it is committed, unchanged and made under these plans."""
    K.require_committed(rev, path)
    t = pd.read_csv(io.BytesIO(K._head(rev, path.relative_to(REPO_ROOT).as_posix())))
    for column, value in tags.items():
        if column not in t or set(t[column]) != {value}:
            raise SystemExit(f"{path.name}: {column} is not the current one")
    return t


def main():
    rev = K._git("rev-parse", "HEAD")
    K.check_ready(rev, need_rankings=True)
    code = K._head(rev, CODE)
    if code is None:
        raise SystemExit(f"{CODE} is not committed")
    code_sha = K._signed_sha(rev, code, "A12 comparison code")
    a12 = K._signed_sha(rev, K._head(rev, A12.relative_to(REPO_ROOT).as_posix()), "A12")
    protocol = {"protocol_sha256": P.sha256()}
    if any(path.exists() for path in OUT.values()):
        raise SystemExit("an output exists already: the comparison runs once")
    prediction = read(rev, PREDICTION, protocol | {"a12_sha256": a12})
    data = K._head(rev, PREDICTION.relative_to(REPO_ROOT).as_posix()).replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != PREDICTION_SHA:
        raise SystemExit("kl_prediction.csv is not the prediction that was made before the delays")
    rq1 = read(rev, MEASURED, protocol | {"plan_sha256": K.plan_sha(rev), "a10_sha256": K.require_signed(rev)})
    for name, t in zip(OUT, compare(prediction, rq1)):
        t.assign(**protocol, a12_sha256=a12, code_sha256=code_sha, git_sha=rev).to_csv(OUT[name], index=False)
    print("wrote", ", ".join(path.name for path in OUT.values()))


if __name__ == "__main__":
    main()
