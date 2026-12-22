"""Feature scores for the selectors (rules: protocol/ranking_rules.md). Higher score = better rank."""
from __future__ import annotations

import numpy as np

BINS, HEAVY = 10, 0.10
LGBM = dict(n_estimators=200, learning_rate=0.05, num_leaves=31, min_child_samples=20, subsample=0.8,
            subsample_freq=1, colsample_bytree=0.8, importance_type="gain", deterministic=True,
            force_row_wise=True, n_jobs=1, verbose=-1)


def training_weights(y, dev) -> np.ndarray:
    """Benign weighs 1/2 in total and the attack families share the other 1/2 equally.

    Within benign, each device gets the share of weight it has among the attack windows, so
    "which device is this" says nothing about "is this an attack"."""
    y, dev = np.asarray(y), np.asarray(dev)
    w, ben = np.zeros(len(y)), y == "benign"
    fams = sorted(set(y[~ben]))
    for f in fams:
        w[y == f] = 0.5 / len(fams) / (y == f).sum()
    for d in sorted(set(dev[~ben])):
        m = ben & (dev == d)
        if not m.any():
            raise ValueError(f"{d}: attack windows but no benign windows")
        w[m] = w[~ben & (dev == d)].sum() / m.sum()
    return w


def _bin(x, w) -> np.ndarray:
    """Weighted-quantile bins; a bin edge that alone holds >= HEAVY of the weight (e.g. 0 or 1) gets its own bin."""
    o = np.argsort(x, kind="stable")
    c = np.cumsum(w[o]) / w.sum()
    u = np.unique(x[o][np.searchsorted(c, np.arange(1, BINS) / BINS)])
    i = np.searchsorted(u, x, side="left")
    heavy = np.array([w[x == e].sum() >= HEAVY * w.sum() for e in u] + [False])
    return 2 * i + (heavy[i] & (x == np.append(u, np.nan)[i]))


def mi_scores(X, y, w) -> np.ndarray:
    """Weighted plug-in mutual information (nats) between each binned feature and the label. No randomness."""
    lab = np.unique(y, return_inverse=True)[1]
    out = []
    for j in range(X.shape[1]):
        p = np.zeros((2 * BINS, lab.max() + 1))
        np.add.at(p, (_bin(X[:, j], w), lab), w)
        p /= p.sum()
        q = p.sum(1, keepdims=True) * p.sum(0, keepdims=True)
        out.append((p[p > 0] * np.log(p[p > 0] / q[p > 0])).sum())
    return np.array(out)


def lgbm_scores(X, y, w, seeds) -> np.ndarray:
    """LightGBM total gain, scaled to sum to 1 for each seed, then averaged over the seeds."""
    from lightgbm import LGBMClassifier
    g = [LGBMClassifier(random_state=s, **LGBM).fit(X, y, sample_weight=w * len(w) / w.sum()).feature_importances_
         for s in seeds]
    return np.mean([v / v.sum() for v in g], axis=0)


def benign_variance_scores(X) -> np.ndarray:
    """Variance after dividing by the IQR; as in detectors/score.py, a zero IQR falls back to the SD (variance 1)."""
    q75, q25 = np.percentile(X, [75, 25], axis=0)
    iqr, var = q75 - q25, X.var(axis=0)
    const = X.max(axis=0) == X.min(axis=0)
    return np.where(const, 0.0, np.where(iqr > 0, var / np.where(iqr > 0, iqr, 1.0) ** 2, 1.0))


def to_ranking(scores, feats) -> list[str]:
    """Best first; scores equal to 12 decimals are tied and keep protocol order."""
    s = np.round(np.asarray(scores, float), 12)
    if len(s) != len(feats) or not np.isfinite(s).all():
        raise ValueError("need one finite score per feature")
    return [feats[i] for i in np.argsort(-s, kind="stable")]