"""Go / no-go of the M9 splice check (audit/splice_classifier) on synthetic data only. No real feature value is read.

Data: 39 independent features per device, simulated as 10 s units. The module's own split, split_auc, group_test and shift_power
do the rest; values are passed through the inverse of its signed log1p, so the module sees exactly the simulated units. The real
unit counts come from the delay origins in the feature-table index, the autocorrelations from results/audit/block_size.json.
Per simulation: the 19 placebos from one long series, and a real split whose two sides are each drawn independently of it and of
each other. For the first 300 simulations a mean shift is also added to the attack side of that real split.

    python scripts/m9_synthetic_check.py --time     # 24 simulations, print the runtime estimate
    python scripts/m9_synthetic_check.py            # full run, resumable; needs a clean tree
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import numpy as np
import sklearn
import yaml
from scipy.optimize import least_squares
from scipy.signal import lfilter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from iomt import protocol as P  # noqa: E402
from iomt.audit import splice_classifier as S  # noqa: E402

SEED = 20261222
CAL = 10 ** 6                    # calibration datasets use seed index CAL + k, apart from every test simulation
N_CAL, D_MAX, BISECTIONS = 40, 10.0, 16
FEATURES = 39
UNIT_S = 10                      # windows (seconds) per unit
GROUPS = ("Recon-Port_Scan_train", "Recon-OS_Scan_train", "Recon-VulScan_train")
# (name, kind, value, sparse): kind "rho" one AR(1) for every device, "acf" the Stage 1 lag-1 ACF of each device,
# "drift" a slow AR(1) plus a fast one, fitted per device to the Stage 1 ACF at 10, 30 and 60 s
SETTINGS = (("rho 0", "rho", 0.0, False), ("rho 0.5", "rho", 0.5, False), ("rho 0.9", "rho", 0.9, False),
            ("Stage 1 ACF", "acf", None, False), ("drift 0.98", "drift", 0.98, False), ("drift 0.995", "drift", 0.995, False),
            ("drift 0.98 sparse", "drift", 0.98, True))
GATED_POWER = ("Stage 1 ACF", "drift 0.98", "drift 0.995")        # Port_Scan power must reach min_power here
SHIFTS = ("one", "all")          # shift on one feature, on all features
MIN_UNITS = 10
OUT = ROOT / "results" / "synthetic" / "m9_synthetic_check.md"
RAW = ROOT / "results" / "raw" / "splice"


def unit_counts():
    """group -> {device: attack-side units}, for the devices with at least MIN_UNITS before the delay origin."""
    with open(S.INDEX, encoding="utf-8", newline="") as f:
        table = list(csv.DictReader(f))
    out = {}
    for g in GROUPS:
        n = {r["device_id"]: min(int(float(r["delay_origin_t"]) // UNIT_S), 199)
             for r in table if r["kind"] == "attack" and r["capture_id"] == f"attacks/train/{g}"}
        out[g] = {d: v for d, v in sorted(n.items()) if v >= MIN_UNITS}
    return out


def sim_rule(counts):
    """The signed design at unit scale: 1990 windows -> 199 units, 3600 reserved -> 360, one unit per window."""
    rule = {"test": S.TEST, "groups": {g: list(n) for g, n in counts.items()}, "n_placebos": 19, "unit_windows": 1,
            "side_windows": 199, "min_units": MIN_UNITS, "reserved_windows": 360,
            "session_capture": "profiling/Active/Active", "sessions": [1]}       # required keys; no simulation reads them
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "rule.yaml"
        p.write_text(yaml.safe_dump(rule), encoding="utf-8")
        return S.load_rule(p, P.load())


def _block_acf(r, b):
    """(lag-1 autocovariance, variance) of means of b units of a unit-variance AR(1) with parameter r."""
    def w(s):
        return sum((b - abs(k)) * r ** abs(k + s) for k in range(-b + 1, b)) / b ** 2
    return w(b), w(0)


def fit_drift(target, slow):
    """(share v of the slow part, fast parameter) so that the ACF at 1, 3 and 6 units matches target."""
    def residual(p):
        v, fast = p
        out = []
        for b, x in zip((1, 3, 6), target):
            a, c = _block_acf(slow, b)
            d, e = _block_acf(fast, b)
            out.append((v * a + (1 - v) * d) / (v * c + (1 - v) * e) - x)
        return out
    return least_squares(residual, (0.3, 0.2), bounds=((0, 0), (0.95, 0.9))).x


def models(counts):
    """setting index -> device -> (v, slow, fast)."""
    acf = json.loads((ROOT / "results" / "audit" / "block_size.json").read_text(encoding="utf-8"))["per_device"]
    devices = sorted({d for n in counts.values() for d in n})
    lags = {d: [acf[d]["mean_abs_acf_lag1"][k] for k in ("10", "30", "60")] for d in devices}
    out = []
    for _, kind, value, _ in SETTINGS:
        if kind == "rho":
            out.append({d: (0.0, 0.0, value) for d in devices})
        elif kind == "acf":
            out.append({d: (0.0, 0.0, lags[d][0]) for d in devices})
        else:
            fits = {d: fit_drift(lags[d], value) for d in devices}
            out.append({d: (float(fits[d][0]), value, float(fits[d][1])) for d in devices})
    return out


def series(rng, n, model):
    """(n, FEATURES) stationary units: sqrt(v) AR(slow) + sqrt(1 - v) AR(fast)."""
    v, slow, fast = model
    out = 0.0
    for share, r in ((v, slow), (1 - v, fast)):
        if share > 0:
            e = rng.standard_normal((n, FEATURES))
            e[1:] *= math.sqrt(1 - r * r)
            out = out + math.sqrt(share) * lfilter([1.0], [1.0, -r], e, axis=0)
    return out


def encode(x, sparse):
    """Simulated units -> raw values that the module's signed log1p maps back to them."""
    if sparse:
        x = np.maximum(0.0, x - 1)
    return np.sign(x) * np.expm1(np.abs(x))


def shifted(a, kind, d):
    a = a.copy()
    a[:, slice(0, 1) if kind == "one" else slice(None)] += d
    return a


def real_T(data, sparse, rule, kind=None, d=0.0):
    """Group statistic of the real split: data = [(benign, attack)] per device, before encoding."""
    return float(np.mean([S.split_auc(*S.split(encode(b, sparse), encode(a if kind is None else shifted(a, kind, d), sparse), rule))
                          for b, a in data]))


def draw_real(rng, n, model):
    return series(rng, 200, model), series(rng, n, model)      # benign side plus the seam unit, attack side: independent draws


def simulate(a):
    s, g, i, counts, model, rule, shifts = a
    t0 = time.perf_counter()
    sparse = SETTINGS[s][3]
    rng = np.random.default_rng(np.random.SeedSequence([SEED, s, g, i]))
    q, data = np.zeros(rule["n_placebos"]), []
    for device, n in counts.items():
        long = encode(series(rng, 38 * 200 + 360, model[device]), sparse)
        pair = draw_real(rng, n, model[device])
        for j in range(len(q)):
            q[j] += S.split_auc(*S.split(long, encode(pair[1], sparse), rule, j)) / len(counts)
        data.append(pair)
    res = {"key": [s, g, i], "T": real_T(data, sparse, rule), "q": q.tolist()}
    for kind, d in (shifts or {}).items():
        res[kind] = real_T(data, sparse, rule, kind, d)
    res["sec"] = round(time.perf_counter() - t0, 2)
    return res


def calibrate(a):
    """Shift d for which the mean real-split T is effect above its mean without a shift, on N_CAL datasets of their own seeds."""
    s, g, kind, counts, model, rule = a
    t0 = time.perf_counter()
    sparse = SETTINGS[s][3]
    sets = []
    for k in range(N_CAL):
        rng = np.random.default_rng(np.random.SeedSequence([SEED, s, g, CAL + k]))
        sets.append([draw_real(rng, n, model[device]) for device, n in counts.items()])

    def mean_T(d):
        return float(np.mean([real_T(x, sparse, rule, kind, d) for x in sets]))

    null = mean_T(0.0)
    target = null + rule["effect"]
    lo, hi, reached = 0.0, D_MAX, target <= 1 and mean_T(D_MAX) >= target
    if reached:
        for _ in range(BISECTIONS):
            mid = (lo + hi) / 2
            lo, hi = (lo, mid) if mean_T(mid) >= target else (mid, hi)
    return {"key": [s, g, "cal", kind], "d": hi, "reached": bool(reached), "cal_null": null, "sec": round(time.perf_counter() - t0, 2)}


def read_lines(path):
    """key -> line. A broken line (killed run) is dropped and the file is rewritten without it."""
    done = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(line)
                done[tuple(r["key"])] = r
            except (ValueError, KeyError, TypeError):
                pass
        tmp = path.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(r) + "\n" for r in done.values()), encoding="utf-8")
        os.replace(tmp, path)
    return done


def pooled(ex, fn, tasks, path, done, label):
    start = time.time()
    with open(path, "a", encoding="utf-8") as f:
        for k, fu in enumerate(as_completed([ex.submit(fn, a) for a in tasks]), 1):
            r = fu.result()
            f.write(json.dumps(r) + "\n")
            f.flush()
            done[tuple(r["key"])] = r
            if k % 500 == 0 or k == len(tasks):
                print(f"{label} {k}/{len(tasks)} after {(time.time() - start) / 60:.1f} min", flush=True)


def tables(done, counts, rule, n_sims, n_power):
    """(size rows, power rows, go)."""
    size, power = [], []
    for s, (name, *_) in enumerate(SETTINGS):
        for g, group in enumerate(GROUPS):
            res = [done[s, g, i] for i in range(n_sims[group])]
            n = len(res)
            sp = [S.shift_power(r["q"], rule["effect"]) for r in res]
            rate = float(np.mean([S.group_test(r["T"], r["q"], rule["alpha"])["reject"] for r in res]))
            bound = rule["alpha"] + 3 * math.sqrt(rule["alpha"] * (1 - rule["alpha"]) / n)
            null_T = float(np.mean([r["T"] for r in res]))
            size.append({"setting": name, "group": group, "n": n, "reject": rate, "bound": bound, "ok": rate <= bound,
                         "T": null_T, "q": float(np.mean([np.mean(r["q"]) for r in res])), "shift_power": float(np.mean(sp)),
                         "assessable": float(np.mean([v >= rule["min_power"] for v in sp]))})
            for kind in SHIFTS:
                cal = done[s, g, "cal", kind]
                sub = [done[s, g, i] for i in range(n_power)]
                hit = float(np.mean([S.group_test(r[kind], r["q"], rule["alpha"])["reject"] for r in sub]))
                gated = group == GROUPS[0] and name in GATED_POWER
                power.append({"setting": name, "group": group, "shift": kind, "n": len(sub), "d": cal["d"], "reached": cal["reached"],
                              "excess": float(np.mean([r[kind] for r in sub])) - null_T, "power": hit, "gated": gated,
                              "ok": not gated or cal["reached"] and hit >= rule["min_power"]})
    return size, power, all(r["ok"] for r in size) and all(r["ok"] for r in power)


def report(path, sha, done, counts, rule, model, n_sims, n_power, minutes):
    size, power, go = tables(done, counts, rule, n_sims, n_power)
    md = ["# M9 splice check: synthetic go / no-go", "", f"**{'GO' if go else 'NO-GO'}**", "",
          "Synthetic data only. Written by `scripts/m9_synthetic_check.py`; do not edit.", "",
          f"- Commit: `{sha}`", f"- protocol.yaml SHA-256: `{P.sha256()}`",
          f"- Seeds: `SeedSequence([{SEED}, setting, group, i])`; setting and group are the row order below (from 0); "
          f"calibration uses i = {CAL} + 0..{N_CAL - 1}.",
          f"- scikit-learn {sklearn.__version__}, numpy {np.__version__}; runtime of this invocation {minutes:.0f} min.",
          "- Attack-side units: " + "; ".join(f"{g}: " + ", ".join(f"{d} {n}" for d, n in c.items()) for g, c in counts.items()) + ".",
          "- Design: 19 placebos (segment j against segment j + 19), sides of up to 199 units, logistic regression, "
          f"reject if p <= {rule['alpha']}. The forest never rejects for the group, so it is not simulated.", "",
          "## Bounds", "",
          f"- Size: share of rejections without a shift <= {rule['alpha']} + 3 SE, every setting and group.",
          f"- Power: {GROUPS[0]} share of rejections >= {rule['min_power']} for both shifts at {', '.join(GATED_POWER)}. "
          "Other power rows are reported only.", "",
          "## Size (no shift; both sides of the real split drawn independently of the placebo series)", "",
          "| Setting | Group | Sims | Rejected | Bound | Pass | Mean T | Mean placebo | Mean placebo+0.1 share | Sims with share >= "
          f"{rule['min_power']} |", "|---|---|---|---|---|---|---|---|---|---|"]
    md += [f"| {r['setting']} | {r['group']} | {r['n']} | {r['reject']:.3f} | {r['bound']:.3f} | {'yes' if r['ok'] else 'NO'} | "
           f"{r['T']:.3f} | {r['q']:.3f} | {r['shift_power']:.3f} | {r['assessable']:.3f} |" for r in size]
    md += ["", "`Mean placebo+0.1 share` is the power figure that a real run computes (`shift_power`); "
           "`Sims with share >= 0.8` is how often a group without a rejection could be called at chance.", "",
           "## Power (shift on the attack side of the real split)", "",
           f"The shift d (in SD units of a feature) is set on {N_CAL} separate datasets so that the mean T rises by "
           f"{rule['effect']}. `not reached` means no d up to {D_MAX} does that.", "",
           "| Setting | Group | Shift on | d | Rise of mean T | Sims | Rejected | Required | Pass |",
           "|---|---|---|---|---|---|---|---|---|"]
    md += [f"| {r['setting']} | {r['group']} | {r['shift']} | {r['d']:.3f}{'' if r['reached'] else ' (not reached)'} | "
           f"{r['excess']:+.3f} | {r['n']} | {r['power']:.3f} | {'>= ' + str(rule['min_power']) if r['gated'] else '-'} | "
           f"{('yes' if r['ok'] else 'NO') if r['gated'] else '-'} |" for r in power]
    md += ["", "## Drift fit (share of the slow part, fast AR parameter), from `results/audit/block_size.json`", "",
           "| Device | " + " | ".join(n for n, k, *_ in SETTINGS[:6] if k == "drift") + " |", "|---|---|---|"]
    md += [f"| {d} | " + " | ".join(f"{model[s][d][0]:.2f}, {model[s][d][2]:.2f}" for s in (4, 5)) + " |" for d in sorted(model[4])]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(md) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(md))
    return go


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--time", action="store_true", help="time 24 simulations and print the estimate")
    ap.add_argument("--n-port", type=int, default=1000)
    ap.add_argument("--n-other", type=int, default=600)
    ap.add_argument("--n-power", type=int, default=300)
    a = ap.parse_args(argv)
    t0 = time.time()
    counts = unit_counts()
    rule, model = sim_rule(counts), models(counts)
    n_sims = {g: a.n_port if g == GROUPS[0] else a.n_other for g in GROUPS}
    assert a.n_power <= min(n_sims.values())
    workers = min(os.cpu_count(), 20)
    S._limit_threads()
    cells = [(s, g) for s in range(len(SETTINGS)) for g in range(len(GROUPS))]

    def task(s, g, i, shifts=None):
        return s, g, i, counts[GROUPS[g]], model[s], rule, shifts

    if a.time:
        with ProcessPoolExecutor(workers) as ex:
            res = list(ex.map(simulate, [task(*cells[k % len(cells)], k) for k in range(24)]))
        sec = {g: np.mean([r["sec"] for r in res if r["key"][1] == g]) for g in range(len(GROUPS))}
        sims = sum(len(SETTINGS) * n_sims[GROUPS[g]] * sec[g] for g in sec)
        # a shifted real split is about 1/20 of a simulation; a calibration is N_CAL real splits per bisection step
        extra = sum(len(SETTINGS) * 2 * (a.n_power + N_CAL * (BISECTIONS + 2)) * sec[g] / 20 for g in sec)
        print("seconds per simulation:", {GROUPS[g]: round(float(v), 2) for g, v in sec.items()})
        print(f"estimated total: {(sims + extra) / workers / 60:.0f} min on {workers} workers")
        return

    if S._git("status", "--porcelain", "--", "src", "protocol", "scripts", "results/audit", "results/handoff"):
        sys.exit("dirty tree: commit first, so the report names the code that made it")
    sha = S._git("rev-parse", "HEAD")
    RAW.mkdir(parents=True, exist_ok=True)
    path = RAW / f"m9_synthetic_check_{sha}.jsonl"
    done = read_lines(path)
    with ProcessPoolExecutor(workers) as ex:
        cal = [(s, g, kind, counts[GROUPS[g]], model[s], rule) for s, g in cells for kind in SHIFTS
               if (s, g, "cal", kind) not in done]
        pooled(ex, calibrate, cal, path, done, "calibrations")
        sims = [task(s, g, i, {k: done[s, g, "cal", k]["d"] for k in SHIFTS} if i < a.n_power else None)
                for i in range(max(n_sims.values())) for s, g in cells
                if i < n_sims[GROUPS[g]] and ((s, g, i) not in done or i < a.n_power and "one" not in done[s, g, i])]
        pooled(ex, simulate, sims, path, done, "simulations")
    go = report(OUT, sha, done, counts, rule, model, n_sims, a.n_power, (time.time() - t0) / 60)
    print("GO" if go else "NO-GO")


if __name__ == "__main__":
    main()
