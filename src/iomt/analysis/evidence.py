"""Evidence analysis (secondary): own evidence against same-time controls, without a threshold h.

    python -m iomt.analysis.evidence [--jobs N]    # results/raw/run_length_k -> results/aggregated/evidence_*.csv

The rules are protocol/evidence_rules.md. It stops unless the guard of delay.run passes, the rules file is hashed and
approved in the CHANGELOG row "A10 evidence rules,", and the committed M9 splice check was made under the signed splice
rule. One checkpoint per pass under results/raw/evidence, so a stopped run resumes; do not commit while it runs.
The p-values are those of the delay run.
It also stops if the "Statistics code" row does not sign stats.py at HEAD, or if HEAD holds an evidence table.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import numpy as np
import pandas as pd
import yaml
from scipy.special import logsumexp, ndtri

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.detectors import make
from iomt.experiments import delay as D
from iomt.streams import load
from iomt.validity import run_length_k as K
from iomt.validity.run_length_k import K_FULL

RULES = "protocol/evidence_rules.md"
ROW = "A10 evidence rules"
SPLICE = "results/audit/splice_classifier.json"         # M9
SPLICE_RULE = "protocol/splice_classifier_rule.yaml"
SPLICE_ROW = "A10 splice rule"
SPLICE_STATUS = {"at_chance", "not_assessable", "not_at_chance"}
STATS = "src/iomt/analysis/stats.py"     # the rules: no run on real data before both authors sign its row
FAMILY, DETECTOR = "recon", "conformal_e"
ALPHA = 0.05
FLIP_LEVEL = 1 / 32 + 1e-9      # both flips of the own contrast
KEEP_SHARE = 0.8                # loss above 20%, retained above 80%
MIN_GROUPS = 6                  # fewer devices or captures: estimates only (rules, special cases)


def evidence(p, thetas=(0.15, 0.30, 0.50, 0.75, 1.0)) -> dict:
    """X, Z and W of the p-values of the active blocks."""
    p, thetas = np.asarray(p, float), np.asarray(thetas, float)
    n, s = len(p), -np.log(p).sum()
    return {"X": float(s - n), "Z": float(-ndtri(np.clip(p, 1e-9, 1 - 1e-7)).sum()),
            "W": float(logsumexp(n * np.log(thetas) + (1 - thetas) * s) - np.log(len(thetas)))}


def controls(attacks: pd.DataFrame, not_yet: bool = False) -> list[list[int]]:
    """Row positions of the controls of each attack: same capture, another device, and either over one free block or more
    before its active blocks first..last, or after them. not_yet: only those after them, not yet attacked."""
    rows = list(attacks[["capture_id", "device_id", "first", "last"]].itertuples(index=False))
    return [[j for j, b in enumerate(rows) if b.capture_id == a.capture_id and b.device_id != a.device_id
             and (b.first > a.last or (not not_yet and b.last + 1 < a.first))] for a in rows]


def flip_max_t(values, groups, one_sided: bool = False) -> np.ndarray:
    """Step-down max-T p of every column of values (attacks x columns). Whole groups flip sign in all columns
    together, over all patterns. one_sided: the alternative is a mean below 0."""
    names, code = np.unique(np.asarray(groups), return_inverse=True)
    G = np.eye(len(names))[code].T @ np.asarray(values, float)             # groups x columns
    # half of the patterns; the other half has the negated sums. Row 0 flips nothing.
    F = 1.0 - 2 * ((np.arange(1 << max(len(names) - 1, 0))[:, None] >> np.arange(len(names))) & 1)
    u = F @ G / np.sqrt((G ** 2).sum(0) + 1e-300)
    obs = u[0]
    u, obs = (np.r_[-u, u], -obs) if one_sided else (np.abs(u), np.abs(obs))
    order = np.argsort(-obs)
    largest = np.maximum.accumulate(u[:, order[::-1]], axis=1)[:, ::-1]    # over the columns not yet stepped past
    p = np.empty(len(order))
    p[order] = np.maximum.accumulate((largest >= obs[order] - 1e-10).mean(0))
    return p


def claims(own: pd.DataFrame, control: pd.DataFrame, keep) -> dict:
    """The claims and the test table. own and control: X and CX (attacks x arms), index levels device_id and
    capture_id, columns (selector, k) with ("none", 39) for the full arm; control is NaN without a control.
    keep: the attacks that enter."""
    keep = np.asarray(keep, bool)
    cells = own.columns[own.columns.get_level_values("k") != K_FULL]
    sel = cells.get_level_values("selector").to_numpy()
    k = cells.get_level_values("k").to_numpy(int)
    selectors, ks = list(dict.fromkeys(sel)), sorted(set(k), reverse=True)
    E39, Q39 = own["none", K_FULL].to_numpy(float), control["none", K_FULL].to_numpy(float)
    E, Q = own[cells].to_numpy(float), control[cells].to_numpy(float)
    dev = own.index.get_level_values("device_id").to_numpy()
    cap = own.index.get_level_values("capture_id").to_numpy()
    kc = keep & ~np.isnan(Q39)                                  # kept attacks with a control
    enough = min(len(set(dev[keep])), len(set(cap[keep]))) >= MIN_GROUPS

    diff, diff_control = E - E39[:, None], Q - Q39[:, None]
    adjusted = diff - diff_control
    x = np.log(K_FULL / k)
    all_slope = (x / (x ** 2).sum())[:, None]
    sel_slope = np.stack([np.where(sel == s, x, 0) / (x[sel == s] ** 2).sum() for s in selectors], 1)
    loss_weight = (x / x.sum())[:, None]
    k_mean = np.stack([(k == q) / (k == q).sum() for q in ks], 1)
    # the loss and retained rows report this margin: their mean_nats and percent_x39 are the distance from the 80%
    # line, not the loss (percent_x39 -10: the loss is 30%; 5: the cells keep 85%)
    margin = E - KEEP_SHARE * E39[:, None]                      # above 0: more than 80% kept
    margin_adjusted = (E - Q) - KEEP_SHARE * (E39 - Q39)[:, None]

    dc_trend = diff_control @ all_slope
    p_control = flip_max_t(dc_trend[kc], dev[kc])[0]
    silent = bool(p_control > ALPHA)

    def tests(d, r, one=False):
        return (flip_max_t(d[keep], dev[keep], one), flip_max_t(d[keep], cap[keep], one),
                flip_max_t(r[kc], dev[kc], one))

    def passed(p_dev, p_cap, p_adj):
        return (np.maximum(p_dev, p_cap) <= FLIP_LEVEL) & (p_adj <= ALPHA)

    # percent of X(39): a mean above 0 and two-sided p <= 0.05 in both flips
    measurable = E39[keep].mean() > 0 and max(flip_max_t(E39[keep, None], g[keep])[0] for g in (dev, cap)) <= ALPHA
    table = []

    def report(level, names, levels_k, d, r, p, claimed, mask=keep):
        for i, (name, q) in enumerate(zip(names, levels_k)):
            mean = d[mask, i].mean()
            table.append({
                "level": level, "selector": name, "k": q, "n_attacks": int(mask.sum()),
                "n_devices": len(set(dev[mask])), "n_captures": len(set(cap[mask])), "mean_nats": mean,
                "percent_x39": np.nan if not mask.any() else 100 * mean / E39[keep].mean() if measurable
                else "no measurable evidence at 39 features",
                "p_device": p[0][i], "p_capture": p[1][i], "p_adjusted": p[2][i], "p_control_trend": p_control,
                "signs_agree": bool(np.sign(mean) == np.sign(r[kc, i].mean())), "claimed": bool(claimed[i])})

    def family(level, names, levels_k, d, r, opened):
        """Two-sided family; -1, 0 or 1 per column. opened: the columns that the step before allows."""
        p = tests(d, r)
        sign = np.sign(d[keep].mean(0))
        # not a product with sign: without an attack sign is NaN, and False * NaN != 0
        hit = np.where(passed(*p) & (np.sign(r[kc].mean(0)) == sign) & silent & enough & opened, sign, 0)
        report(level, names, levels_k, d, r, p, hit != 0)
        return hit

    one = ["all"]
    trend = family("trend", one, [None], diff @ all_slope, adjusted @ all_slope, True)[0]
    sel_hit = family("selector", selectors, [None] * len(selectors), diff @ sel_slope, adjusted @ sel_slope, trend != 0)
    cell_hit = family("cell", sel, k, diff, adjusted, np.array([sel_hit[selectors.index(s)] != 0 for s in sel]))

    loss, loss_adjusted = margin @ loss_weight, margin_adjusted @ loss_weight
    p = tests(loss, loss_adjusted, one=True)
    lost20 = bool(trend < 0 and passed(*p)[0])
    report("loss", one, [None], loss, loss_adjusted, p, [lost20])

    kept = []
    for i, q in enumerate(ks):                                  # each k on its own; stop at the first that fails
        d, r = margin @ k_mean[:, [i]], margin_adjusted @ k_mean[:, [i]]
        p = tests(-d, -r, one=True)
        kept.append(bool(silent and enough and passed(*p)[0] and (not kept or kept[-1])))
        report("retained", one, [q], d, r, p, [kept[-1]])

    p = (flip_max_t(dc_trend[kc], dev[kc]), flip_max_t(dc_trend[kc], cap[kc]), [np.nan])
    report("control", one, [None], dc_trend, dc_trend, p, [False], mask=kc)

    table = pd.DataFrame(table)
    table["k"] = table["k"].astype("Int64")
    return {"trend": trend, "sel": sel_hit, "cell": cell_hit, "silent": silent, "lost20": lost20,
            "kept80": np.array(kept), "table": table}


def holds(tables: list) -> np.ndarray:
    """Per row of the claims tables (all attacks, then without the rejected captures): claimed in each of them; trend,
    selector and cell in the same direction, and only if the step before holds."""
    first = tables[0]
    level, selector = first.level.to_numpy(), first.selector.to_numpy()
    ok = np.logical_and.reduce([t.claimed.to_numpy(bool) for t in tables])
    ordered = np.isin(level, ["trend", "selector", "cell"])
    for t in tables[1:]:
        ok &= ~ordered | (np.sign(t.mean_nats.to_numpy(float)) == np.sign(first.mean_nats.to_numpy(float)))
    ok &= (level != "selector") | ok[level == "trend"].any()
    ok &= (level != "cell") | np.isin(selector, selector[(level == "selector") & ok])
    return ok


def tests_table(own: pd.DataFrame, control: pd.DataFrame, rejected: list) -> pd.DataFrame:
    """claims() on all attacks and, after an M9 rejection, without every rejected capture; both with `holds`."""
    keeps = {"all": np.ones(len(own), bool)}
    if rejected:
        keeps["without rejected capture"] = ~own.index.get_level_values("capture_id").isin(rejected)
    tables = [claims(own, control, keep)["table"].assign(analysis=name) for name, keep in keeps.items()]
    held = holds(tables)
    return pd.concat([t.assign(holds=held) for t in tables], ignore_index=True)


def sensitivity(values: dict, matched: pd.DataFrame) -> pd.DataFrame:
    """The descriptive rows (rules, section 7). values: attacks x arms, by column name of the attacks table. matched: the
    (device_id, selector, k) that A9 section 5 matches."""
    own, control = values["X"], values["CX"]
    device = own.index.get_level_values("device_id")
    capture = own.index.get_level_values("capture_id")
    everyone = np.ones(len(own), bool)
    variants = [(m, values[m], values[f"C{m}"], everyone, ["trend"]) for m in ("W", "E", "Z")]   # no loss test for these
    variants.append(("controls not yet attacked", own, values["CX_before"], everyone, ["trend", "loss"]))
    variants += [(f"without {c}", own, control, capture != c, ["trend", "loss"]) for c in sorted(set(capture))]
    rows = []
    for name, o, c, keep, levels in variants:
        t = claims(o, c, keep)["table"]
        t = t[t.level.isin(levels)].assign(analysis=name)
        if name in ("W", "E", "Z"):
            t = t.assign(percent_x39=np.nan)                    # not a measure in the units of X
        rows.append(t)
    no_p = dict.fromkeys(("p_device", "p_capture", "p_adjusted", "p_control_trend"), np.nan)
    for selector, k in own.columns[own.columns.get_level_values("k") != K_FULL]:
        devices = matched.device_id[(matched.selector == selector) & (matched.k == k)]
        t = claims(own, control, device.isin(devices))["table"]                 # the attack set differs by cell
        rows.append(t[(t.level == "cell") & (t.selector == selector) & (t.k == k)].assign(analysis="matched pairs", **no_p))
    return pd.concat(rows, ignore_index=True).drop(columns="claimed")


# --- the run ----------------------------------------------------------------------------------

def guard() -> dict:
    """The guard of delay.run, the signed evidence rules, the signed statistics code and no evidence table at HEAD;
    returns that run's tags."""
    tags = D.guard()
    rules = K._head(tags["git_sha"], RULES)
    if rules is None:
        raise SystemExit(f"{RULES} missing at HEAD: the evidence rules are not committed and hashed yet")
    tags |= {"evidence_sha256": K._signed_sha(tags["git_sha"], rules, ROW)}
    stats = K._head(tags["git_sha"], STATS)
    if stats is None:
        raise SystemExit(f"{STATS} missing at HEAD: the statistics code is not committed")
    K._signed_sha(tags["git_sha"], stats, "Statistics code")
    # a table only on disk does not stop: a rerun repairs it
    for path in K._git("ls-tree", "--name-only", tags["git_sha"], "results/aggregated/").split():
        if path.startswith("results/aggregated/evidence_") and path.endswith(".csv"):
            raise SystemExit(f"{path.split('/')[-1]} is at HEAD: a repeat needs a new dated amendment")
    return tags


def require_signed_before_passes(rev: str) -> None:
    """Stop unless the commit of the saved passes already holds the signed row of the rules at rev. Rules signed later
    could be chosen after a look at the per-k tables."""
    passes_rev = D.committed_csv(rev, D.AUDIT_CSV).git_sha.iloc[0]      # check_passes: one git_sha for all passes
    try:
        K._signed_sha(passes_rev, K._head(rev, RULES), ROW)
    except SystemExit as stop:
        raise SystemExit(f"{stop}\nchecked at {passes_rev}, the commit of the saved passes: it must already hold the "
                         f"signed {ROW} row") from None


def rejected_captures(rev: str) -> list[str]:
    """The captures that M9 rejects, from the committed splice check under its signed rule (the checks of stats.py)."""
    data, rule = K._head(rev, SPLICE), K._head(rev, SPLICE_RULE)
    if data is None or rule is None:
        raise SystemExit(f"{SPLICE} or {SPLICE_RULE} missing at HEAD: the M9 splice check is not committed")
    out = json.loads(data)
    want = {"protocol_sha256": P.sha256(), "rule_sha256": K._signed_sha(rev, rule, SPLICE_ROW)}
    if any(out["tags"][name] != value for name, value in want.items()):
        raise SystemExit(f"{SPLICE} was not made under this protocol and the signed splice rule")
    status = {capture: group["status"] for capture, group in out["groups"].items()}
    if set(status) != set(yaml.safe_load(rule.decode("utf-8-sig"))["groups"]) or set(status.values()) - SPLICE_STATUS:
        raise SystemExit(f"{SPLICE}: not exactly the groups of the signed rule, or an unknown status")
    rejected = sorted(c for c, s in status.items() if s == "not_at_chance")
    attacks = D.committed_csv(rev, D.ATTACKS_CSV)
    unknown = set(rejected) - set(attacks.capture_id[attacks.counts & (attacks.family == FAMILY)])
    if unknown:                         # a name that matches nothing would drop nothing, silently
        raise SystemExit(f"{SPLICE} rejects captures without a counted {FAMILY} attack: {sorted(unknown)}")
    return rejected


def attack_blocks(rev: str, attacks: list) -> list[dict]:
    """The recon attacks of check_streams with their rng index, capture, active blocks and controls."""
    ids = sorted(a["attack_id"] for a in attacks)               # every counted attack: the index of delay's rng keys
    capture_of = D.committed_csv(rev, D.ATTACKS_CSV).set_index("attack_id").capture_id
    out = []
    for a in (a for a in attacks if a["family"] == FAMILY):
        t_abs = D.read_stream(a["file"], a["sha256"], ["t_abs"]).t_abs
        first = a["origin"] // D.BLOCK
        last = min(int(a["last_attacker_t"]) // D.BLOCK, len(t_abs) // D.BLOCK - 1)
        if last < first:
            raise SystemExit(f"{a['attack_id']}: no full block from the origin to the last attacker packet")
        out.append(a | {"index": ids.index(a["attack_id"]), "capture_id": capture_of[a["attack_id"]],
                        "start": float(t_abs.iloc[0]), "windows": len(t_abs), "first": first, "last": last})
    table = pd.DataFrame(out)
    differ = table.groupby("capture_id")[["start", "windows"]].nunique().gt(1).any(axis=1)
    if differ.any():
        raise SystemExit(f"streams of one capture differ in start or number of windows: {list(differ[differ].index)}")
    for a, found, later in zip(out, controls(table), controls(table, not_yet=True), strict=True):
        a["controls"] = [out[j]["attack_id"] for j in found]
        a["not_yet"] = [out[j]["attack_id"] for j in later]
    return out


def run_unit(spec: dict) -> None:
    """One pass: the p-values of every recon attack, own and control evidence, one checkpoint."""
    cfg = spec["cfg"]
    feats = features_for(cfg)
    path = spec["folder"] / f"{K._stem(*spec['key'])}.npz"
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != spec["npz_sha256"]:
        raise SystemExit(f"{path}: SHA-256 differs from the one checked at the start")
    run_pass = K._load_npz(io.BytesIO(data))[0]
    tags = run_pass["tags"]
    pvalues, calibrated, det = {}, {}, None
    for dev, files in spec["devices"].items():
        segments = [D._cached(path, sha, [*feats, "device_id", "source_capture"]).iloc[:n]
                    for path, sha, n in files["segments"]]
        train = D._cached(*files["lead"], [*feats, "device_id", "source_capture"])
        if not ((train["device_id"] == dev) & (train["source_capture"] == load.RAMP_BASE_CAPTURE)).all():
            raise SystemExit(f"{dev}: the lead-in must be the Benign_train stream of this device")
        fitted = D.fit_score(segments, run_pass, dev, cfg)
        saved = run_pass["devices"][dev]
        det = make(DETECTOR, cfg).fit_reference(np.concatenate(saved["ref"]))
        for a in (a for a in spec["attacks"] if a["device_id"] == dev):
            capture = D.read_stream(a["file"], a["sha256"], feats)
            rng = D.delay_rng(tags["seed"], a["index"], *D.pass_indexes(tags, cfg), tags["k"])
            p = det.pvalues(D.join_blocks(fitted, train, capture, cfg), rng)
            pvalues[a["attack_id"]] = p[D.LEAD_IN_BLOCKS:]          # by block number of the capture
            calibrated[a["attack_id"]] = saved["detectors"][DETECTOR]

    def measures(attack_id, active) -> dict:
        m = evidence(pvalues[attack_id][active], det.thetas)
        return m | {"E": m["W"] / float(np.log(calibrated[attack_id]["h"]))}     # h of the stream's own device

    rows = []
    for a in spec["attacks"]:
        active = slice(a["first"], a["last"] + 1)
        other = {j: measures(j, active) for j in a["controls"]}
        mean = lambda names, m: float(np.mean([other[j][m] for j in names])) if names else np.nan
        rows.append({"attack_id": a["attack_id"], **measures(a["attack_id"], active), "n_controls": len(other),
                     **{f"C{m}": mean(a["controls"], m) for m in ("X", "Z", "W", "E")},
                     "CX_before": mean(a["not_yet"], "X"), "reached": calibrated[a["attack_id"]]["reached"]})
    D.write_checkpoint(Path(spec["checkpoint"]), spec["tags"], rows)


def _compute(specs: list, jobs: int) -> None:
    if jobs == 1:
        for spec in specs:
            run_unit(spec)
        D._CACHE.clear()
        return
    # the spawned workers inherit these before they import numpy
    os.environ.update(dict.fromkeys(("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"), "1"))
    os.environ["LOKY_MAX_CPU_COUNT"] = os.environ.get("LOKY_MAX_CPU_COUNT") or str(max(1, os.cpu_count() // jobs))
    with ProcessPoolExecutor(jobs) as pool:
        try:
            for done in as_completed([pool.submit(run_unit, spec) for spec in specs]):
                done.result()
        except BaseException:                       # a refusal in a worker: drop the queued passes
            pool.shutdown(cancel_futures=True)
            raise


def aggregate(specs: list, attacks: list, rejected: list, tags: dict, cfg) -> None:
    """The three tables; the rows of the passes come from the checkpoint files only."""
    by_id = {a["attack_id"]: a for a in attacks}
    rows, missed = [], 0
    for spec in specs:
        selector, _, k, seed = spec["key"]
        saved = D.read_checkpoint(Path(spec["checkpoint"]), spec["tags"])
        if saved is None:
            raise SystemExit(f"{spec['checkpoint']}: missing or damaged after the run")
        for r in saved:
            a = by_id[r["attack_id"]]
            missed += not r["reached"]
            rows.append({
                "attack_id": a["attack_id"], "device_id": a["device_id"], "capture_id": a["capture_id"],
                "selector": selector, "k": k, "seed": seed, "first": a["first"], "last": a["last"],
                "n_blocks": a["last"] - a["first"] + 1, **{c: r[c] for c in ("X", "Z", "W", "n_controls", "CX")},
                "pass_sha256": spec["npz_sha256"], "stream_sha256": a["sha256"],
                **{c: tags[c] for c in ("a10_sha256", "evidence_sha256", "git_sha")},
                **{c: r[c] for c in ("E", "CZ", "CW", "CE", "CX_before")}})
    long = pd.DataFrame(rows)
    columns = ["X", "CX", "Z", "CZ", "W", "CW", "E", "CE", "CX_before"]
    mean = long.groupby(["attack_id", "device_id", "capture_id", "selector", "k"])[columns].mean()        # over seeds
    arms = [("none", K_FULL)] + [(s, k) for s in P.require(cfg, "selection.selectors")
                                 for k in sorted(P.require(cfg, "selection.k_grid"), reverse=True) if k < K_FULL]
    arms = pd.MultiIndex.from_tuples(arms, names=["selector", "k"])
    values = {c: mean[c].unstack(["selector", "k"])[arms] for c in columns}
    pairs = D.committed_csv(tags["git_sha"], D.PAIRS_CSV)
    matched = pairs[(pairs.detector == DETECTOR) & (pairs.held_out_family == FAMILY) & (pairs.status == "matched")]
    tables = {"tests": tests_table(values["X"], values["CX"], rejected), "sensitivity": sensitivity(values, matched)}
    print(f"{DETECTOR} did not reach calibration in {missed} of {len(long)} rows (no effect on X)", flush=True)
    print(f"M9 rejects: {', '.join(rejected) or 'no capture'}", flush=True)
    D.write_tables({K.AGG / "evidence_attacks.csv": long}
                   | {K.AGG / f"evidence_{name}.csv": t.assign(**tags) for name, t in tables.items()})


def run(cfg, jobs: int = 4) -> None:
    tags = guard()
    rev = tags["git_sha"]
    rejected = rejected_captures(rev)                           # before anything is computed
    attack_rows, benign_rows = D.stream_index(rev)
    expected = {key: f for key, f in D.expected_passes(cfg).items() if key[1] in ("none", FAMILY)}
    devices_of = {FAMILY: set(attack_rows[attack_rows.family == FAMILY].device_id)}
    npz = D.check_passes(cfg, rev, K.RAW, expected, devices_of, tags, False)
    require_signed_before_passes(rev)
    counted, devices = D.check_streams(cfg, rev, attack_rows, benign_rows)
    attacks = attack_blocks(rev, counted)
    used = {d: devices[d] for d in sorted(devices_of[FAMILY])}
    out = K.REPO_ROOT / "results" / "raw" / "evidence"
    specs = []
    for key in sorted(expected):
        inputs = json.dumps([npz[key], attacks, used], sort_keys=True).encode()
        specs.append({"key": key, "cfg": cfg, "folder": K.RAW, "npz_sha256": npz[key], "attacks": attacks,
                      "devices": used, "tags": tags | {"inputs": hashlib.sha256(inputs).hexdigest()},
                      "checkpoint": str(out / f"{K._stem(*key)}.json")})
    todo = [s for s in specs if D.read_checkpoint(Path(s["checkpoint"]), s["tags"]) is None]
    print(f"{len(specs)} passes, {len(specs) - len(todo)} already saved", flush=True)
    try:
        _compute(todo, jobs)
    except SystemExit as stop:
        raise SystemExit(f"{stop}\nstopped while computing evidence: no output table was written") from None
    aggregate(specs, attacks, rejected, tags, cfg)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evidence analysis (secondary)")
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args(argv)
    if a.jobs < 1:
        ap.error("--jobs must be 1 or more")
    run(P.load(), a.jobs)


if __name__ == "__main__":
    main()
