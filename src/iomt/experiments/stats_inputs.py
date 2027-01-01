"""What the descriptive analyses of A10 parts a, f and m share: the guard of a real run, and the median delays."""
from __future__ import annotations

from itertools import product

import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import delay as D
from iomt.validity import run_length_k as K

DELAY_CSV = "results/aggregated/delay.csv"
RHO_CSV = "results/aggregated/stats_rho.csv"
STATS = "src/iomt/analysis/stats.py"
PRIMARY = "src/iomt/analysis/primary_test.py"


def guard(module: str, row: str, outputs, inputs=()) -> dict:
    """Stop unless a real run is allowed; return the tags of this run.

    module and row: the file of the command and the name of its CHANGELOG row.
    outputs: its tables. The command must write the last one last. That file on disk stops a second run.
    inputs: its other committed tables. Each one needs all four tags: protocol_sha256, plan_sha256, a10_sha256
    and git_sha.
    All paths are relative to the repository root."""
    tags = D.guard()
    rev = tags["git_sha"]
    for path, name in ((module, row), (STATS, "Statistics code"), (PRIMARY, "Primary test code")):
        code = K._head(rev, path)
        if code is None:
            raise SystemExit(f"{path} is not committed at HEAD")
        K._signed_sha(rev, code, name)
    made = {}
    for path in (DELAY_CSV, RHO_CSV, *inputs):
        K.require_committed(rev, K.REPO_ROOT / path)
        table = D.committed_csv(rev, path)
        for column in ("protocol_sha256", "plan_sha256", "a10_sha256"):
            if column not in table or set(table[column]) != {tags[column]}:
                raise SystemExit(f"{path}: {column} is not the current one")
        # nunique leaves out a blank
        if "git_sha" not in table or table.git_sha.isna().any() or table.git_sha.nunique() != 1:
            raise SystemExit(f"{path}: not exactly one git_sha")
        made[path] = table.git_sha.iloc[0]
    S.check_delays(rev, made[DELAY_CSV])
    history = K._git("rev-list", rev).split()
    for path in (RHO_CSV, *inputs):
        if made[path] not in history:
            raise SystemExit(f"{path}: git_sha {made[path]} is not a commit in the history of HEAD")
    other = [path.split("/")[-1] for path in (*S.INPUTS, STATS, PRIMARY)
             if K._head(made[RHO_CSV], path) != K._head(rev, path)]
    if other:
        raise SystemExit(f"{RHO_CSV} was not made from {' and '.join(other)} at HEAD: "
                         "do not repeat a run, see RUNBOOK.md")
    for path in outputs:
        if K._head(rev, path) is not None:
            raise SystemExit(f"{path} is at HEAD: a repeat needs a new dated amendment")
    # only the last one: an earlier output alone is an interrupted run, which may resume
    if (K.REPO_ROOT / outputs[-1]).exists():
        raise SystemExit(f"{outputs[-1]} exists: a repeat needs a new dated amendment")
    return tags


def _at_least(delay: pd.Series, censored: pd.Series):
    """True if the median changes when each censored delay becomes infinity. Blank without a delay.

    Both medians are rounded to 12 decimals, as other ties are."""
    if delay.empty:
        return pd.NA
    return bool(round(delay.mask(censored, float("inf")).median(), 12) != round(delay.median(), 12))


def medians(rho: pd.DataFrame, cfg) -> pd.DataFrame:
    """One conformal_e row for each selector, family and k, from the rows of stats_rho.csv.

    k < 39: the matched attacks. k = 39: all counted attacks of the family, with the same values for each selector.
    The one k = 39 arm is censored in "both" arms when it is censored. A cell without an attack has blank medians.

    median_at_least and median_39_at_least: True means that the true median can be higher, because a censored delay is
    only a lower bound. Then the paper writes "at least" before the value. Rule: replace each censored delay by
    infinity. The flag is True if the median changes. A cell without an attack has blank flags."""
    low = rho[rho.detector == S.PRIMARY_DETECTOR]
    # the k = 39 delay of an attack repeats over selectors and k
    full = low.drop_duplicates("attack_id")
    full = full.assign(delay_k_s=full.delay_39_s, censored_k=full.censored_39)
    rows = []
    for selector, family, k in product(P.require(cfg, "selection.selectors"), K.families(cfg),
                                       P.require(cfg, "selection.k_grid")):
        if k == K.K_FULL:
            t = full[full.family == family]
        else:
            t = low[low.matched & (low.selector == selector) & (low.family == family) & (low.k == k)]
        rows.append({"selector": selector, "family": family, "k": k,
                     "median_delay_s": t.delay_k_s.median(),
                     "median_at_least": _at_least(t.delay_k_s, t.censored_k), "n_attacks": len(t),
                     "n_censored": int(t.censored_k.sum()),
                     "n_censored_both": int((t.censored_k & t.censored_39).sum()),
                     "median_delay_39_same_attacks_s": t.delay_39_s.median(),
                     "median_39_at_least": _at_least(t.delay_39_s, t.censored_39),
                     "devices": ";".join(sorted(set(t.device_id)))})
    return pd.DataFrame(rows).astype({"median_at_least": "boolean", "median_39_at_least": "boolean"})
