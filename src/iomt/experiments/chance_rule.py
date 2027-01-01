"""Is detection with 39 features better than chance? The one secondary test of A13, and its table (section 6).

    python -m iomt.experiments.chance_rule run   # -> results/aggregated/chance_part_l.csv, chance_rule*.csv
    python -m iomt.experiments.chance_rule run --file-lost   # only if the seed-mean file is lost for good

The command stops unless the guard of stats_inputs.py passes with the "Chance rule code" row. The A13 row must have
both signatures. delay.csv, delay_placebo.csv, delay_placebo_rho.csv and the hash record of the seed-mean file must
be committed. The delay tables and the seed-mean file must come from one commit. The hash record must have the same
bytes as in the commit that last changed delay.csv. A record of a later commit does not count.

chance_part_l.csv has one row for k = 39 and one row for each primary cell. It is descriptive and uses no seed-mean
file. A k < 39 row uses the matched attacks of the cell. real_found uses all attacks of the row. placebo_found and
the shares at or below real use the attacks with a placebo onset. chance_rule_attacks.csv gives r, u and d of each
counted recon attack, so that a reader can calculate p again. chance_rule.csv has the result in one row.

If the seed-mean file is missing or has another SHA-256 than the record, the command stops. Restore the file.
If the file is lost for good, --file-lost writes the three tables and makes no chance claim (A13 section 3).
That result is final.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import re
from itertools import product

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.analysis import stats as S
from iomt.experiments import delay as D
from iomt.experiments import stats_inputs as SI
from iomt.validity import run_length_k as K

MODULE = "src/iomt/experiments/chance_rule.py"
ROW = "Chance rule code"
A13 = "protocol/analysis_plan_amendment_a13.md"
PLACEBO_CSV = "results/aggregated/delay_placebo.csv"
PLACEBO_RHO_CSV = "results/aggregated/delay_placebo_rho.csv"
SEED_MEAN = "results/raw/delay/placebo_onsets_seed_mean.csv"
RECORD = "results/aggregated/placebo_onsets_seed_mean.sha256"
PART_L = "results/aggregated/chance_part_l.csv"
ATTACKS = "results/aggregated/chance_rule_attacks.csv"
OUT = "results/aggregated/chance_rule.csv"
TIE_S = 1e-9            # A13 section 4: two delays are equal within this time
TIE_SUM = 1e-10         # two sums are equal within this value, as in the synthetic check
MIN_DEVICES = 6
ALPHA = 0.05
COLUMNS = ["detector", "family", "k", "n_counted", "n_no_onset", "n_attacks", "n_devices", "n_captures", "sum_d", "p",
           "claim", "result"]


def attack_r(rho: pd.DataFrame) -> pd.DataFrame:
    """r of each counted recon attack, from the rows of S.attack_rho."""
    low = rho[(rho.detector == S.PRIMARY_DETECTOR) & (rho.family == S.PRIMARY_FAMILY)]
    if (low.groupby("attack_id").delay_39_s.nunique(dropna=False) != 1).any():      # it repeats over selectors and k
        raise SystemExit("more than one k = 39 delay for one attack")
    return (low.drop_duplicates("attack_id")[["attack_id", "device_id", "capture_id", "delay_39_s"]]
            .rename(columns={"delay_39_s": "r"}).reset_index(drop=True))


def attack_values(r: pd.DataFrame, onsets: pd.DataFrame) -> pd.DataFrame:
    """n_onsets, r, u and d of each attack of r. onsets: the rows of the seed-mean file, one for each (segment, t).

    u is the share of onsets with a placebo delay below r, plus half the share equal to r. d = 0.5 - u. u and d are
    blank for an attack without an onset."""
    full = onsets[onsets.k == K.K_FULL]
    if full.delay_mean_s.isna().any():      # a blank is never below r, so d would be too high
        raise SystemExit(f"{SEED_MEAN}: a placebo delay is blank")
    q = {attack: g.delay_mean_s.to_numpy(float) for attack, g in full.groupby("attack_id")}
    u = np.array([np.mean((q[a] < x - TIE_S) + .5 * (np.abs(q[a] - x) <= TIE_S)) if a in q else np.nan
                  for a, x in zip(r.attack_id, r.r)])
    out = r.assign(n_onsets=[len(q.get(a, ())) for a in r.attack_id], u=u, d=np.round(.5 - u, 12))
    return out[["attack_id", "device_id", "capture_id", "n_onsets", "r", "u", "d"]]


def check_counts(values: pd.DataFrame, placebo: pd.DataFrame) -> None:
    """Stop unless each seed of delay_placebo.csv has the number of onsets that the seed-mean file has."""
    table = placebo[(placebo.detector == S.PRIMARY_DETECTOR) & (placebo.k == K.K_FULL)]
    both = values[["attack_id", "n_onsets"]].merge(table, on="attack_id", how="left", suffixes=("", "_table"))
    bad = sorted(set(both.attack_id[both.n_onsets != both.n_onsets_table]))
    if bad:
        raise SystemExit(f"{SEED_MEAN} and {PLACEBO_CSV} do not have the same number of onsets: {', '.join(bad)}")


def decide(values: pd.DataFrame) -> dict:
    """The rule of A13 section 4: change the sign of whole devices in all possible ways. One-sided."""
    used = values[values.n_onsets > 0]
    sums = used.groupby("device_id").d.sum().to_numpy()
    p, result = np.nan, f"no claim: fewer than {MIN_DEVICES} devices"
    if len(sums) >= MIN_DEVICES:
        signs = np.array(list(product((1, -1), repeat=len(sums))))
        p, result = float(np.mean(signs @ sums >= sums.sum() - TIE_SUM)), "tested"
    return {"n_counted": len(values), "n_no_onset": len(values) - len(used), "n_attacks": len(used),
            "n_devices": len(sums), "n_captures": used.capture_id.nunique(), "sum_d": float(sums.sum()), "p": p,
            "claim": bool(p <= ALPHA), "result": result}


def part_l(delays, placebo, placebo_rho, rho, cfg) -> pd.DataFrame:
    """The table of A13 section 6: k = 39, then each primary cell. A10 part l defines the values.

    A found share is a mean over the seeds, then over the attacks. Both rho medians leave out the attacks censored in
    both arms. The placebo median also leaves out the attacks without a kept onset."""
    unit = ["attack_id", "selector", "k"]
    low = [t[(t.detector == S.PRIMARY_DETECTOR) & (t.family == S.PRIMARY_FAMILY)] for t in (delays, placebo)]
    keys = [*unit, "seed"]      # a mean would leave out a missing seed or a blank share without a message
    if low[1].duplicated(keys).any() or len(low[0][keys].merge(low[1][keys], on=keys)) != len(low[0]):
        raise SystemExit(f"{PLACEBO_CSV} does not have one row for each attack, arm and seed of {SI.DELAY_CSV}")
    if low[1][low[1].n_onsets > 0][["alarm_share", "share_le_real"]].isna().any(axis=None):
        raise SystemExit(f"{PLACEBO_CSV}: a placebo share is blank")
    found = low[0].groupby(unit).detected_within_horizon.mean()
    seeds = low[1].groupby(unit)[["n_onsets", "alarm_share", "share_le_real"]].mean()
    shares = seeds.join(found).reset_index()
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < K.K_FULL]
    rows = []
    for selector, k in [("none", K.K_FULL), *product(P.require(cfg, "selection.selectors"), ks)]:
        if k == K.K_FULL:
            ids = low[0].attack_id.unique()
        else:
            cell = S.rq1_cell(rho, S.PRIMARY_DETECTOR, selector, S.PRIMARY_FAMILY, k)
            ids = cell.attack_id
        every = shares[(shares.selector == selector) & (shares.k == k) & shares.attack_id.isin(ids)]
        t = every[every.n_onsets > 0]
        q25, median, q75 = t.share_le_real.quantile([.25, .5, .75])
        row = {"selector": selector, "family": S.PRIMARY_FAMILY, "k": k, "n_attacks": len(ids),
               "n_attacks_with_onsets": len(t), "real_found": every.detected_within_horizon.mean(),
               "placebo_found": t.alarm_share.mean(), "share_le_real_q25": q25, "share_le_real_median": median,
               "share_le_real_q75": q75}
        if k < K.K_FULL:
            mine = placebo_rho[(placebo_rho.selector == selector) & (placebo_rho.k == k)
                               & (placebo_rho.held_out_family == S.PRIMARY_FAMILY)]
            mine = mine.set_index("attack_id").loc[ids]
            both = cell[~(cell.cens_num & cell.cens_den)]
            other = mine.placebo_rho.loc[both.attack_id]
            row |= {"n_real_rho": len(both), "real_rho_median": both.ratio.median(), "n_placebo_rho": other.count(),
                    "placebo_rho_median": other.median(), "onsets_kept_min": mine.n_onsets_kept.min(),
                    "onsets_kept_median": mine.n_onsets_kept.median()}
        rows.append(row)
    counts = ["n_real_rho", "n_placebo_rho", "onsets_kept_min"]
    return pd.DataFrame(rows).astype(dict.fromkeys(counts, "Int64"))


def recorded_sha(rev: str) -> str:
    """The SHA-256 of the seed-mean file, from the committed hash record (one line of sha256sum)."""
    K.require_committed(rev, K.REPO_ROOT / RECORD)
    text = K._head(rev, RECORD).decode("utf-8", "replace")
    line = re.fullmatch(rf"([0-9a-f]{{64}}) [ *]{re.escape(SEED_MEAN)}\r?\n?", text)
    if not line:
        raise SystemExit(f"{RECORD} is not the sha256sum line of {SEED_MEAN}")
    made = K._git("log", "-1", "--format=%H", rev, "--", SI.DELAY_CSV)
    if K._head(made, RECORD) != K._head(rev, RECORD):
        raise SystemExit(f"{RECORD} is not the record of commit {made}, the last one that changed {SI.DELAY_CSV}")
    return line[1]


def run(cfg, file_lost: bool = False) -> None:
    tags = SI.guard(MODULE, ROW, (PART_L, ATTACKS, OUT), (PLACEBO_CSV, PLACEBO_RHO_CSV))
    rev = tags["git_sha"]
    a13 = K._signed_sha(rev, K._head(rev, A13) or b"", "A13")
    delays, placebo, placebo_rho, pairs, attacks = (D.committed_csv(rev, path) for path in (
        SI.DELAY_CSV, PLACEBO_CSV, PLACEBO_RHO_CSV, D.PAIRS_CSV, D.ATTACKS_CSV))
    made = {t.git_sha.iloc[0] for t in (delays, placebo, placebo_rho)}
    if len(made) != 1:
        raise SystemExit(f"the delay tables come from more than one commit: {sorted(made)}")
    want = recorded_sha(rev)
    try:
        data = (K.REPO_ROOT / SEED_MEAN).read_bytes()      # read once: hash and parse the same bytes
    except FileNotFoundError:
        data = None
    got = "" if data is None else hashlib.sha256(data).hexdigest()
    why = "is missing" if data is None else "does not have the recorded SHA-256"
    if file_lost and got == want:
        raise SystemExit(f"{SEED_MEAN} has the recorded SHA-256: run the command without --file-lost")
    if not file_lost and got != want:
        raise SystemExit(f"{SEED_MEAN} {why}: restore the file. Use --file-lost only if the file is lost for good")

    rho = S.attack_rho(delays, pairs, attacks, cfg)
    r = attack_r(rho)
    if not file_lost:
        onsets = pd.read_csv(io.BytesIO(data), dtype=dict.fromkeys(K.TEXT_TAGS, str))
        for column in ("protocol_sha256", "plan_sha256", "a10_sha256", "git_sha"):
            if set(onsets[column]) != set(delays[column]):
                raise SystemExit(f"{SEED_MEAN}: {column} is not the one of delay.csv")
        values = attack_values(r, onsets)
        check_counts(values, placebo)
        result = decide(values)
    else:
        values = r.assign(n_onsets=np.nan, u=np.nan, d=np.nan)[
            ["attack_id", "device_id", "capture_id", "n_onsets", "r", "u", "d"]]
        result = {"n_counted": len(r), "claim": False,
                  "result": f"no chance claim (A13 section 3): {SEED_MEAN} {why}"}
    result = pd.DataFrame([{"detector": S.PRIMARY_DETECTOR, "family": S.PRIMARY_FAMILY, "k": K.K_FULL} | result],
                          columns=COLUMNS)

    extra = tags | {"a13_sha256": a13, "placebo_onsets_sha256": got}
    tables = ((PART_L, part_l(delays, placebo, placebo_rho, rho, cfg)), (ATTACKS, values), (OUT, result))
    D.write_tables({K.REPO_ROOT / path: table.assign(**extra) for path, table in tables})     # OUT is last
    print(f"claim: {result.claim.iloc[0]}. {result.result.iloc[0]}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Is detection with 39 features better than chance? (A13)",
                                 allow_abbrev=False)
    ap.add_argument("cmd", choices=["run"])
    ap.add_argument("--file-lost", action="store_true", help="the seed-mean file is lost: write no chance claim")
    run(P.load(), ap.parse_args(argv).file_lost)


if __name__ == "__main__":
    main()
