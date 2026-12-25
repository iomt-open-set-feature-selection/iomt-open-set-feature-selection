"""Synthetic check of the RQ6 histogram self-audit martingale: size, power under drift, and bin count B."""
import sys, time, math, numpy as np
GRID = np.array([0.25, 0.5, 0.75, 1.0]); THR = 1 / 0.05; I5 = 1  # GRID[I5] == 0.5
print(sys.executable); t0 = time.time(); rng = np.random.default_rng(0)

def run(p, B):
    """p: (R, n) p-values. Returns first-reject times (1-based, 0 = none) for the mixture and for fixed lambda=0.5."""
    R, n = p.shape
    bins = np.minimum((p * B).astype(int), B - 1); rows = np.arange(R)
    cnt = np.zeros((R, B)); W = np.ones((R, len(GRID)))
    tm = np.zeros(R, int); tf = np.zeros(R, int)
    for t in range(n):  # t = number of past p-values
        b = bins[:, t]
        f = B * (cnt[rows, b] + 1) / (t + B)  # = B*(count+1)/(t_1based - 1 + B)
        W *= 1 - GRID + GRID * f[:, None]
        cnt[rows, b] += 1
        tm[(tm == 0) & (W.mean(1) >= THR)] = t + 1
        tf[(tf == 0) & (W[:, I5] >= THR)] = t + 1
    return tm, tf

def stats(tm, tf):
    out = []
    for x in (tm, tf):
        r = x > 0
        out += [r.mean(), np.median(x[r]) if r.any() else float("nan")]
    return out  # rate_mix, med_mix, rate_fix, med_fix

Bs = (5, 10, 20); L = ["# RQ6 synthetic check (numpy only, seed 0, no real data)\n"]
L += ["## 1. Size: p ~ Uniform(0,1), 2000 replicates, reject threshold 20\n",
      "| n | B | rate mixture | rate fixed 0.5 | limit (0.05 + 3 MC SE) |", "|---|---|---|---|---|"]
R = 2000; lim = 0.05 + 3 * np.sqrt(0.05 * 0.95 / R)
for n in (200, 1000, 5000):
    for B in Bs:
        rm, _, rf, _ = stats(*run(1 - rng.random((R, n)), B))
        assert rm <= lim and rf <= lim, (n, B, rm, rf, lim)
        L.append(f"| {n} | {B} | {rm:.4f} | {rf:.4f} | {lim:.4f} |")
R = 1000
L += ["\n## 2. Power, p ~ Beta(a,1) (too many small p-values), n = 1000, 1000 replicates\n",
      "Median time = median first-reject step among rejected streams (nan = no rejects).\n",
      "| a | B | rate mixture | median time mixture | rate fixed 0.5 | median time fixed 0.5 |", "|---|---|---|---|---|---|"]
for a in (0.9, 0.8, 0.7, 0.5):
    for B in Bs:
        s = stats(*run(np.clip(rng.beta(a, 1, (R, 1000)), 1e-300, 1), B))
        L.append(f"| {a} | {B} | {s[0]:.3f} | {s[1]:.0f} | {s[2]:.3f} | {s[3]:.0f} |")
L += ["\n## 3. Power, p ~ Beta(1, 0.7) (too few small p-values), n = 1000, B = 10, mixture only, 1000 replicates\n",
      "| rate mixture | median time mixture |", "|---|---|"]
s = stats(*run(np.clip(rng.beta(1, 0.7, (R, 1000)), 1e-300, 1), 10))
L.append(f"| {s[0]:.3f} | {s[1]:.0f} |")
erf = np.frompyfunc(math.erf, 1, 1)
def ar1_unif(R, n, phi):
    """Uniform(0,1) marginals with Gaussian AR(1) dependence: p_t = Phi(z_t)."""
    z = np.empty((R, n)); z[:, 0] = rng.standard_normal(R); e = rng.standard_normal((R, n)) * np.sqrt(1 - phi**2)
    for t in range(1, n): z[:, t] = phi * z[:, t - 1] + e[:, t]
    return np.clip(0.5 * (1 + erf(z / np.sqrt(2)).astype(float)), 1e-300, 1)
R = 1000; rate = lambda tm: (tm > 0).mean()
L += ["\n## 4. Size under dependence: p_t = Phi(AR(1) z), uniform marginals, 1000 replicates (no assert)\n",
      "| phi | n | B | rate mixture | rate fixed 0.5 |", "|---|---|---|---|---|"]
dep = {}
for phi in (0.3, 0.6, 0.9):
    for n in (1000, 5000):
        p = ar1_unif(R, n, phi)
        if (phi, n) == (0.9, 5000): p9 = p
        for B in (5, 10):
            tm, tf = run(p, B); dep[phi, n, B] = (rate(tm), rate(tf))
            L.append(f"| {phi} | {n} | {B} | {dep[phi, n, B][0]:.3f} | {dep[phi, n, B][1]:.3f} |")
L += ["\n## 5. Thinning: phi = 0.9, n = 5000 (same streams), keep every m-th p-value, B = 10, mixture\n",
      "| m | p-values per stream | rate mixture |", "|---|---|---|"]
thin = {}
for m in (1, 10, 30):
    thin[m] = rate(run(p9[:, ::m], 10)[0]); L.append(f"| {m} | {len(range(0, 5000, m))} | {thin[m]:.3f} |")
L += ["\n## 6. Localised drift: fraction pi of p ~ U(0, 0.05), rest U(0, 1); n = 1000, mixture, 1000 replicates\n",
      "| pi | B | rate mixture | median time mixture |", "|---|---|---|---|"]
loc = {}
for pi in (0.02, 0.05, 0.1):
    for B in Bs:
        u = rng.random((R, 1000)); p = np.clip(np.where(rng.random((R, 1000)) < pi, u * 0.05, u), 1e-300, 1)
        loc[pi, B] = stats(*run(p, B))[:2]; L.append(f"| {pi} | {B} | {loc[pi, B][0]:.3f} | {loc[pi, B][1]:.0f} |")
def mixrun(bins, B, c):
    """bins: (M,n) ints, c: (M,) thresholds. Returns max mixture wealth and first step with wealth >= c (0 = none)."""
    M, n = bins.shape; rows = np.arange(M); cnt = np.zeros((M, B)); W = np.ones((M, len(GRID)))
    mx = np.ones(M); tc = np.zeros(M, int)
    for t in range(n):
        b = bins[:, t]
        W *= 1 - GRID + GRID * (B * (cnt[rows, b] + 1) / (t + B))[:, None]
        cnt[rows, b] += 1; m = W.mean(1); mx = np.maximum(mx, m); tc[(tc == 0) & (m >= c)] = t + 1
    return mx, tc
def calib(cb, B, Lb, n, Rb, chunk=25):
    """Circular moving-block bootstrap (block Lb, Rb resamples of length n) per row of cb; returns 95th pct of max wealth."""
    K, ncal = cb.shape; nb = -(-n // Lb); out = []
    for i in range(0, K, chunk):
        c = cb[i:i + chunk]; k = len(c)
        idx = ((rng.integers(0, ncal, (k, Rb, nb, 1)) + np.arange(Lb)) % ncal).reshape(k, Rb, nb * Lb)[:, :, :n]
        bs = np.take_along_axis(c[:, None, :], idx, axis=2).reshape(k * Rb, n)
        out.append(np.percentile(mixrun(bs, B, np.full(k * Rb, np.inf))[0].reshape(k, Rb), 95, axis=1))
    return np.concatenate(out)
ncal, nt, Rb, K = 2000, 1000, 200, 300; bn = lambda q: np.minimum((q * 10).astype(int), 9)
L += [f"\n## 7. Block-bootstrap calibrated threshold (B = 10, mixture), AR(1) phi, {K} replicates, {Rb} resamples, n_cal = {ncal}, n_test = {nt}\n",
      "Same streams are used for every L and for size and power (common random numbers). Power uses p^(1/a) on the test part only. Median time is among rejects.\n",
      "| phi | L | median c | size rate | power a=0.8 rate | power a=0.8 median time | power a=0.7 rate | power a=0.7 median time |", "|---|---|---|---|---|---|---|---|"]
cal = {}
for phi in (0.3, 0.6, 0.9):
    p = ar1_unif(K, ncal + nt, phi); cb, pt = bn(p[:, :ncal]), p[:, ncal:]
    for Lb in (10, 30, 90, 100):
        st = rng.bit_generator.state; c = calib(cb, 10, Lb, nt, Rb); row = [np.median(c)]
        if Lb == 90: rng.bit_generator.state = st  # L = 90 added later: restore RNG so other rows stay identical
        for a in (None, 0.8, 0.7):
            tc = mixrun(bn(pt if a is None else pt ** (1 / a)), 10, c)[1]; r = tc > 0
            row += [r.mean()] if a is None else [r.mean(), np.median(tc[r]) if r.any() else float("nan")]
        cal[phi, Lb] = row; L.append(f"| {phi} | {Lb} | {row[0]:.3g} | {row[1]:.3f} | {row[2]:.3f} | {row[3]:.0f} | {row[4]:.3f} | {row[5]:.0f} |")
L.append(f"\nRun time: {time.time() - t0:.1f} s")
# Summary text is built from the numbers above, so a rerun keeps it consistent.
d = max(dep, key=lambda k: max(dep[k])); nover = sum(v > 0.05 for k in dep.values() for v in k)
S = ["\n## Summary (experiments 4-6)\n",
     f"1. Dependence: {nover} of {2 * len(dep)} size rates exceed 0.05. The largest rate is {max(dep[d]):.3f} (phi = {d[0]}, n = {d[1]}, B = {d[2]}). "
     f"At phi = 0.3 the largest rate is {max(max(v) for k, v in dep.items() if k[0] == 0.3):.3f}; at phi = 0.6 it is {max(max(v) for k, v in dep.items() if k[0] == 0.6):.3f}; at phi = 0.9 it is {max(max(v) for k, v in dep.items() if k[0] == 0.9):.3f}.",
     f"2. Thinning (phi = 0.9, n = 5000, B = 10, mixture): rate {thin[1]:.3f} at m = 1, {thin[10]:.3f} at m = 10, {thin[30]:.3f} at m = 30. "
     + (f"m = 10 is {'at or below' if thin[10] <= 0.05 else 'above'} 0.05; m = 30 is {'at or below' if thin[30] <= 0.05 else 'above'} 0.05, with only {len(range(0, 5000, 30))} p-values per stream.") + " Rates have a Monte Carlo SE near 0.007 at 0.05 (1000 replicates).",
     "3. Localised drift, best B by mixture reject rate (ties on rate: lower median time): " + "; ".join(
         f"pi = {pi}: B = {min(Bs, key=lambda B: (-loc[pi, B][0], loc[pi, B][1]))} (rates " + ", ".join(f"B={B}: {loc[pi, B][0]:.3f}" for B in Bs) + ")" for pi in (0.02, 0.05, 0.1)) + ".",
     "4. At pi = 0.02 all three rates are close to the null size level (about 0.04 to 0.07), so no B shows clear power there. One seed (0), smooth Gaussian AR(1) dependence only, one localised shape (U(0, 0.05)). These numbers do not cover other dependence types or other drift shapes."]
S += [f"\n## Summary (experiment 7)\n",
      "1. Calibrated size (rate) by L: " + "; ".join(f"L = {Lb}: " + ", ".join(f"phi={f}: {cal[f, Lb][1]:.3f}" for f in (0.3, 0.6, 0.9)) for Lb in (10, 30, 100)) + f". Ville threshold is 20; the median c ranges from {min(v[0] for v in cal.values()):.3g} to {max(v[0] for v in cal.values()):.3g}. MC SE near 0.05 with {K} replicates is about {np.sqrt(0.0475 / K):.3f}.",
      "2. Power at L = 30 (rate, median time): " + "; ".join(f"phi={f}: a=0.8 {cal[f, 30][2]:.3f} ({cal[f, 30][3]:.0f}), a=0.7 {cal[f, 30][4]:.3f} ({cal[f, 30][5]:.0f})" for f in (0.3, 0.6, 0.9)) + ".",
      "3. L sensitivity (size at L = 10 / 30 / 100): " + "; ".join(f"phi={f}: {cal[f, 10][1]:.3f} / {cal[f, 30][1]:.3f} / {cal[f, 100][1]:.3f}" for f in (0.3, 0.6, 0.9)) + ".",
      "4. One seed (0), Gaussian AR(1) only, n_cal = 2000, B = 10; the calibration and test parts come from the same stream, so the same dependence holds in both."]
L += S
L += ["\n" + '## Summary (experiments 1-3)\n\n1. Size holds in these runs: all 18 reject rates (mixture and fixed 0.5) are between 0.0175 and 0.0445, below 0.05 and below the 0.0646 limit. The test is conservative here. This covers Uniform i.i.d. p-values and three stream lengths only.\n2. The mixture has a lower size than fixed 0.5 in every row (for example 0.0355 against 0.0425 at n = 5000, B = 10). It also rejects less often under drift (for example 0.973 against 0.981 at a = 0.8, B = 10).\n3. Under Beta(a,1) drift, all B reject every stream for a = 0.7 and a = 0.5 (median time 32 to 34 steps at a = 0.5). At a = 0.8 the mixture rate is 0.976, 0.973 and 0.926 for B = 5, 10 and 20. At a = 0.9 it is 0.214, 0.170 and 0.107, so weak drift is mostly missed in 1000 steps.\n4. B = 10 is reasonable: it matches B = 5 within 0.003 at a = 0.8 and beats B = 20 at a = 0.8 and 0.9. These runs do not show B = 10 is best: B = 5 had equal or higher mixture power in every drift row and was faster at a = 0.8 (351 against 399 steps). Only smooth drift was tested, so the runs say nothing about drift in a narrow part of [0, 1].\n5. Beta(1, 0.7) (too few small p-values) is rejected in 100% of streams at B = 10, median time 135. All results use one seed (0), so the run-to-run spread is not measured. Median times at a = 0.9 are over a small, selected set of rejects and compare poorly across rows.']
OUT = __import__("pathlib").Path(__file__).resolve().parents[1] / "results" / "synthetic" / "rq6_synthetic_check.md"
OUT.write_text("\n".join(L) + "\n", encoding="utf-8"); print("\n".join(L))
