"""RQ2: KL prediction of delay inflation (amendment A12). Core maths, no file access."""
from functools import lru_cache

import numpy as np

from iomt.detectors.score import BenignScore

LAMBDA = 0.01                                   # ridge, A12 section 3
MIN_SHARE = 1 / 256                             # one isolation-forest tree samples 256 windows
MIN_WINDOWS = 10                                # shorter attacks are not in the main prediction
COPIES = {"Rate": "Number", "AVG": "Tot size"}  # equal features (A10 part o)


def transform(X):
    """Signed log1p, as in the detector."""
    return np.sign(X) * np.log1p(np.abs(X))


def usual_value(x):
    """Most common value, and the share of windows that differ from it."""
    values, counts = np.unique(x, return_counts=True)
    return values[counts.argmax()], 1 - counts.max() / len(x)


class Device:
    """Normal traffic of one device: rows are windows, columns are the features in `names`."""

    def __init__(self, benign, names):
        self.raw, self.names = np.asarray(benign, float), list(names)
        B = transform(self.raw)
        self.varies = np.array([usual_value(x)[1] >= MIN_SHARE for x in B.T])
        self.mean, self.sd = B.mean(axis=0), np.where(self.varies, B.std(axis=0), 1.0)
        Z = (B - self.mean) / self.sd
        self.R = Z.T @ Z / len(Z)               # correlation matrix of the varying features

    def columns(self, subset, varying=True):
        """Column numbers of a feature set, copies counted once."""
        once = [f for f in subset if COPIES.get(f) not in subset]
        return [i for i in map(self.names.index, once) if self.varies[i] == varying]


def kl_s(device, attack, subset, lam=LAMBDA):
    """KL_S: half the squared ridge Mahalanobis distance, minus its expected noise."""
    c = device.columns(subset)
    if not c:
        return 0.0
    d = ((transform(attack).mean(axis=0) - device.mean) / device.sd)[c]
    R = device.R[np.ix_(c, c)]
    M = np.linalg.inv(R + lam * np.eye(len(c)))
    noise = np.trace(M @ R) / len(attack)
    return max(0.0, 0.5 * (d @ M @ d - noise))


def kl_left_out(device, attack, subset):
    """Check B: Bernoulli KL of the features left out of KL_S, with Laplace (add-one) smoothing."""
    total = 0.0
    for i in device.columns(subset, varying=False):
        value, share = usual_value(device.raw[:, i])
        n = len(device.raw)
        q = (share * n + 1) / (n + 2)
        p = np.mean(attack[:, i] != value)
        total += sum(a * np.log(a / b) for a, b in ((p, q), (1 - p, 1 - q)) if a > 0)
    return total


@lru_cache(maxsize=5)
def _score(device, subset, seed):
    """The detector's score on these features, with the mean and SD of its benign values."""
    c = [device.names.index(f) for f in subset]
    model = BenignScore(seed=seed).fit(device.raw[:, c])
    normal = model.window_scores(device.raw[:, c])
    return model, c, normal.mean(), normal.std()


def kl_score(device, attack, subset, seeds=range(5)):
    """KL_score: the same KL on the detector's score. 0 if the attack does not raise the score."""
    values = []
    for seed in seeds:
        model, c, mean, sd = _score(device, tuple(subset), seed)
        d = (model.window_scores(attack[:, c]).mean() - mean) / sd
        values.append(max(0.0, 0.5 * (d * d - 1 / len(attack))) if d > 0 else 0.0)
    return float(np.mean(values))


def inflation(kl_full, kl_subset):
    """KL_39 / KL_k. Infinite if only KL_k is 0, NaN if both are 0."""
    if kl_subset > 0:
        return kl_full / kl_subset
    return np.inf if kl_full > 0 else np.nan


def cell(ratios, n_windows, minimum=MIN_WINDOWS):
    """Median inflation of one cell, and the number of attacks in it."""
    ratios, n_windows = np.asarray(ratios, float), np.asarray(n_windows)
    used = np.sort(ratios[(n_windows >= minimum) & ~np.isnan(ratios)])
    if not len(used):
        return np.nan, 0
    return float((used[(len(used) - 1) // 2] + used[len(used) // 2]) / 2), len(used)