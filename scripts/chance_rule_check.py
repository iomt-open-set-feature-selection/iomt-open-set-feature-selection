"""Synthetic check of amendment A13: is detection better than chance? 18 versions of the rule.

Synthetic data only. The layout of the 31 counted recon attacks comes from results/stage1/attacks.csv.
No real score, threshold, delay or audit value is read.

    python scripts/chance_rule_check.py --jobs 6            # both seeds, 2,000 studies for each setting; resumable
    python scripts/chance_rule_check.py --jobs 6 --check    # first 10 studies for each setting against the committed file

A run with another --studies writes to results/raw, not over the committed results.
"""
from __future__ import annotations

import os

os.environ.update(dict.fromkeys(("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"), "1"))

import argparse
import csv
import hashlib
import itertools
import math
import sys
import time
import zlib
from concurrent.futures import ProcessPoolExecutor, as_completed
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
from scipy.special import ndtr
from scipy.stats import poisson, wilcoxon

ROOT = Path(__file__).resolve().parents[1]
LAYOUT = ROOT / "results" / "stage1" / "attacks.csv"
OUT = ROOT / "results" / "synthetic"
RAW = ROOT / "results" / "raw" / "chance_rule_check"
MD, RATES, FIRST = "chance_rule_check.md", "chance_rule_check_rates.csv", "chance_rule_check_first_50.csv"

SEEDS = (990013, 990014)            # first run, second run
STUDIES, CHUNK = 2000, 50

# --- detector and calibration -------------------------------------------------------------------

TH = np.array([.15, .3, .5, .75, 1.], np.float32)       # the five betting powers of conformal_e
NREF = 4000                                             # reference scores behind one p-value
LEAD, AUDIT, STEP = 359, 5800, 10                       # lead-in blocks, audit blocks, blocks between placebo onsets
T12 = np.array([10, 20, 30, 60, 90, 120, 180, 300, 600, 900, 1200, 1800])
# From the calibration run of the synthetic block generator (29 December 2026).
# H0: threshold with a mean run of 180 blocks between false alarms.
# USUAL: signal size with a usual (median) delay of that many seconds, when the signal never stops.
H0 = 133.1223215339233
USUAL = {30: 2.1, 60: 1.2000000000000002, 120: 0.7000000000000001, 300: 0.30000000000000004}


# --- layout --------------------------------------------------------------------------------------

def load_layout(path=LAYOUT):
    """The 31 counted recon attacks in blocks of 10 s, sorted by attack_id."""
    a = pd.read_csv(path)
    a = a[(a.family == "recon") & a.counts].sort_values("attack_id").reset_index(drop=True)
    first = a.first_attacker_packet_after_capture_start_s.to_numpy()
    origin = np.floor(first).astype(int)
    seconds = np.floor(a.capture_seconds.to_numpy()).astype(int) + 1
    g = SimpleNamespace(n=len(a))
    g.CENS = np.minimum(1800, seconds - origin).astype(float)              # censoring value of the delay, s
    g.OFF, g.B0 = origin % 10, origin // 10                                # origin inside its block; origin block
    active = a.attacker_active_s.to_numpy()
    g.CUT = np.minimum(g.CENS, first + active - origin + 10)               # the attacker stops, plus one block
    g.B1 = np.minimum(np.floor(first + active).astype(int) // 10, seconds // 10 - 1)      # last active block
    g.BLOCKS = g.B1 - g.B0 + 1
    g.TM = int((seconds // 10).max())
    g.DEV = np.unique(a.device_id, return_inverse=True)[1]
    g.CAP = np.unique(a.capture_id, return_inverse=True)[1]
    g.ND, g.NC = int(g.DEV.max()) + 1, int(g.CAP.max()) + 1
    # controls of attack i: other attacks of its capture whose active blocks do not overlap
    g.CTRL = [[j for j in range(g.n) if j != i and g.CAP[j] == g.CAP[i] and (g.B1[j] < g.B0[i] - 1 or g.B0[j] > g.B1[i])]
              for i in range(g.n)]
    count = np.bincount(g.DEV)
    # the sets of whole devices that hold exactly 23 or 11 attacks
    g.SUB = {n: [c for r in range(1, g.ND + 1) for c in itertools.combinations(range(g.ND), r)
                 if count[list(c)].sum() == n] for n in (23, 11)}
    assert g.n == 31 and (g.CENS <= 150).sum() == 12 and g.SUB[23] and g.SUB[11]
    return g


G = load_layout()
SIZES = (31, 23, 11)


# --- settings ------------------------------------------------------------------------------------

def _settings():
    short = [700, 1800, 1800] + [AUDIT] * (G.ND - 3)          # audit blocks of each device in A5
    p60 = USUAL[60]
    s = {"A0": {}, "A1": dict(phi=.5), "A2": dict(factor=.6), "A3": dict(phi=.5, factor=.6), "A4": dict(factor=1.6),
         "A5": dict(audit=short)}
    s |= {f"S{v}": dict(shift=v / 10) for v in (1, 2, 3, 4)}
    s |= {f"D{v}": dict(shift=v / 10, lead_shift=v / 10) for v in (1, 2)}
    s |= {f"C{v}": dict(cap=v / 10) for v in (2, 4)}
    s |= {f"P{sec}": dict(signal=USUAL[sec]) for sec in (30, 60, 120, 300)}
    s |= {"P60r": dict(signal=p60, phi=.5), "P60b": dict(signal=p60, burst=1), "P60c": dict(signal=p60, cont=1)}
    s |= {f"M{v}": dict(signal=p60, share=v / 100) for v in (25, 50, 75)}
    s |= {"A5P": dict(audit=short, signal=p60), "G60": dict(signal=p60, shift=.2)}
    return s


SETTINGS = _settings()
TEXT = {
    "A0": "no signal, no shift", "A1": "no signal, scores AR(1) 0.5", "A2": "no signal, threshold x 0.6",
    "A3": "no signal, AR(1) 0.5 and threshold x 0.6", "A4": "no signal, threshold x 1.6",
    "A5": "no signal, short audit part (700 blocks for one device, 1,800 for two)",
    "S1": "attack captures shifted by 0.1", "S2": "attack captures shifted by 0.2",
    "S3": "attack captures shifted by 0.3", "S4": "attack captures shifted by 0.4",
    "D1": "lead-in and attack captures shifted by 0.1", "D2": "lead-in and attack captures shifted by 0.2",
    "C2": "random shift for each capture, SD 0.2", "C4": "random shift for each capture, SD 0.4",
    "P30": "signal, usual delay 30 s", "P60": "signal, usual delay 60 s", "P120": "signal, usual delay 120 s",
    "P300": "signal, usual delay 300 s", "P60r": "signal 60 s, scores AR(1) 0.5",
    "P60b": "signal 60 s in a random third of the active blocks, 2.2 times as large",
    "P60c": "signal 60 s that continues to the capture end",
    "M25": "signal 60 s in 25% of the attacks", "M50": "signal 60 s in 50% of the attacks",
    "M75": "signal 60 s in 75% of the attacks", "A5P": "signal 60 s, short audit part as A5",
    "G60": "signal 60 s and attack captures shifted by 0.2"}
NULL = ("A0", "A1", "A2", "A3", "A4")
SHIFT = ("S2", "S3", "S4", "D2")                       # shift settings with a limit
SHIFTS = ("S1", "S2", "S3", "S4", "D1", "D2", "C2", "C4")          # all settings with a shift and no signal
# The second run used only the settings of the versions that passed the first run.
SECOND = ("A0", "A1", "A2", "A3", "A4", "A5", "S2", "S3", "S4", "D2", "P60", "P120", "M25", "M50", "M75", "A5P")
RUNS = {SEEDS[0]: tuple(SETTINGS), SEEDS[1]: SECOND}


# --- one study -----------------------------------------------------------------------------------

def pval(z, u):
    """Conformal p-value of a score z against NREF standard normal references."""
    return (np.floor(NREF * ndtr(-z)) + u) / NREF


def noise(rng, streams, blocks, phi):
    """(streams, 5 seeds, blocks): unit variance, 0.7 of it shared by the seeds, AR(1) with phi."""
    x = np.sqrt(.7) * rng.standard_normal((streams, 1, blocks)) + np.sqrt(.3) * rng.standard_normal((streams, 5, blocks))
    for t in range(1, blocks) if phi else ():
        x[..., t] = phi * x[..., t - 1] + np.sqrt(1 - phi ** 2) * x[..., t]
    return x


def bets(z, rng):
    """(..., 5 bets): the betting factors of conformal_e for each block score."""
    p = np.minimum(pval(z, rng.random(z.shape)), 1)
    return (TH * np.maximum(p, 1e-12)[..., None] ** (TH - 1)).astype(np.float32)


def detect(E, starts, blocks, h, i):
    """The detector of attack i. E: (5 bets, rows, blocks). Each start runs `blocks` blocks from an empty state.

    The block LEAD + B0[i] of a run holds the origin. Returns, for rows x starts: delay in s (a miss = CENS),
    detected, alarms in the capture before the origin block."""
    origin, rows, m = LEAD + G.B0[i], E.shape[1], len(starts)
    E = np.ascontiguousarray(E)
    h = np.repeat(h, m)
    A, t = np.zeros((5, rows * m), np.float32), np.zeros(rows * m)
    out, det, pre = np.full(rows * m, G.CENS[i]), np.zeros(rows * m, bool), np.zeros(rows * m, np.int16)
    for b in range(blocks):
        A += 1
        A *= E.take(starts + b, axis=2).reshape(5, -1)
        t += 1
        s = A[0] + A[1]
        s += A[2]
        s += A[3]
        s += A[4]
        s /= 5
        al = .5 * t + .5 * s >= h
        if al.any():
            if b >= origin:
                d = 10 * (b - origin) + 10 - G.OFF[i]
                if d <= G.CENS[i]:
                    new = al & ~det
                    out[new] = d
                    det |= new
            elif b >= LEAD:
                pre += al
            keep = ~al                                  # restart after an alarm
            A *= keep
            t *= keep
    return out, det, pre


def audit_alarms(E, lengths, h):
    """Alarms of each device in its first lengths[dev] audit blocks, over its 5 seeds. E: (5 bets, ND*5, blocks)."""
    A, t, count = np.zeros((5, G.ND * 5), np.float32), np.zeros(G.ND * 5), np.zeros(G.ND * 5, int)
    h, end = np.repeat(h, 5), np.repeat(lengths, 5)
    for b in range(E.shape[2]):
        A += 1
        A *= E[:, :, b]
        t += 1
        al = .5 * t + .5 * A.mean(0) >= h
        count += al & (b < end)
        A *= ~al
        t *= ~al
    return count.reshape(G.ND, 5).sum(1)


def simulate(setting, seed, s):
    """One study: real and placebo delays of the 31 attacks, and what the versions of the rule read.

    The order and the shapes of the random draws fix the result. Do not change them."""
    sc = SETTINGS[setting]
    key = [seed, 1, zlib.crc32(setting.encode()), s]
    rng, more = np.random.default_rng(key), np.random.default_rng([*key, 1])
    signal, phi, n = float(sc.get("signal", 0)), sc.get("phi", 0), G.n
    h = H0 * sc.get("factor", 1) * np.exp(rng.normal(0, .12, G.ND))       # threshold of each device
    audit = bets(noise(rng, G.ND, AUDIT, phi), rng)                            # (device, seed, block, bet)
    lead = noise(rng, G.ND, LEAD, phi) + sc.get("lead_shift", 0)
    severity = np.exp(rng.normal(0, .25, G.ND)[G.DEV] + rng.normal(0, .35, n))
    z = noise(rng, n, G.TM + 1, phi) + sc.get("shift", 0)                      # (attack, seed, capture block)
    if "cap" in sc:
        z += (more.normal(0, 1, G.NC) * sc["cap"])[G.CAP][:, None, None]
    hit = np.full(n, signal != 0)
    if "share" in sc:
        hit[:] = False
        hit[more.choice(n, round(sc["share"] * n), replace=False)] = True
    for i in np.flatnonzero(hit):
        end = G.TM + 1 if sc.get("cont") else G.B1[i] + 1
        add = signal * severity[i]
        if sc.get("burst"):
            add = add * (more.random(end - G.B0[i]) < 1 / 3) * 2.2
        z[i, :, G.B0[i]:end] += add
    x = -np.log(np.maximum(np.minimum(pval(z, rng.random(z.shape)), 1), 1e-12)) - 1        # evidence per block
    lengths = np.array(sc.get("audit", [AUDIT] * G.ND))
    aud = [np.ascontiguousarray(audit[d].transpose(2, 0, 1)) for d in range(G.ND)]        # (bet, seed, block)

    five = lambda: np.full((n, 5), np.nan)
    a = SimpleNamespace(dev=G.DEV, cap=G.CAP, B0=G.B0, blocks=G.BLOCKS, C=G.CENS, cut=G.CUT, m=np.zeros(n, int),
                        real=np.zeros((n, 5)), det=np.zeros((n, 5), bool), pre=np.zeros((n, 5), int), q=[],
                        alarm=five(), active=five(), le=five(), lt=five(), le_cut=five(), lt_cut=five(),
                        agree=np.full(n, np.nan), real_curve=np.zeros((n, 12)), placebo_curve=np.full((n, 12), np.nan),
                        Xw=np.full((n, G.TM), np.nan, np.float32))
    X, CX = np.zeros((n, 5), np.float32), np.full((n, 5), np.nan, np.float32)
    for i in range(n):
        dev, origin = G.DEV[i], LEAD + G.B0[i]
        after = int((G.OFF[i] + G.CENS[i]) // 10)
        f = bets(np.concatenate([lead[dev], z[i][:, :G.B0[i] + after]], -1), rng)
        hr = np.full(5, h[dev])
        real, det, pre = detect(f.transpose(2, 0, 1), np.array([0]), origin + after, hr, i)
        a.real[i], a.det[i], a.pre[i] = real, det, pre
        a.real_curve[i] = (det[:, None] & (real[:, None] <= T12)).sum(0) / 5
        window = slice(G.B0[i], G.B1[i] + 1)
        X[i] = x[i][:, window].sum(-1)
        if G.CTRL[i]:
            CX[i] = x[G.CTRL[i]][:, :, window].sum(-1).mean(0)
        size = G.BLOCKS[i]
        if G.B0[i] >= size:                                 # the sum of each earlier window of the same length
            cum = np.cumsum(np.concatenate([np.zeros((5, 1)), x[i][:, :G.B0[i]]], 1), 1)
            win = (cum[:, size:] - cum[:, :-size]).mean(0)
            a.Xw[i, :len(win)] = win
        onsets = np.arange(origin, lengths[dev] - after + 1, STEP)         # placebo origins in the audit part
        m = a.m[i] = len(onsets)
        if not m:
            a.q.append(np.empty(0))
            continue
        pl, pdet = (v.reshape(5, m) for v in detect(aud[dev], onsets - origin, origin + after, hr, i)[:2])
        a.q.append(pl.sum(0) / 5)
        plc, rc = np.minimum(pl, G.CUT[i]), np.minimum(real, G.CUT[i])[:, None]
        for name, found in (("alarm", pdet), ("active", pdet & (pl <= G.CUT[i])), ("le", pl <= real[:, None]),
                            ("lt", pl < real[:, None]), ("le_cut", plc <= rc), ("lt_cut", plc < rc)):
            getattr(a, name)[i] = found.sum(-1) / m
        a.agree[i] = agreement(np.where(pdet, pl, np.inf).T).sum() / m
        a.placebo_curve[i] = np.searchsorted(np.sort(np.where(pdet, pl, np.inf), axis=None), T12, "right") / (5 * m)
    a.X, a.CX = X.mean(1), CX.mean(1)
    rate = audit_alarms(np.concatenate(aud, 1), lengths, h) / (5 * lengths * 10 / 3600)
    a.rate = rate[G.DEV]                                   # audit false alarms per hour, device of the attack
    a.sub = {23: int(rng.integers(len(G.SUB[23]))), 11: int(more.integers(len(G.SUB[11])))}   # the last two draws
    a.value = np.where(a.det, a.real, a.C[:, None])        # a miss counts as the censoring value
    a.r = a.value.mean(1)
    a.u = np.array([rank_share(q, r) for q, r in zip(a.q, a.r)])
    a.hours = np.repeat((G.B0 * 10 / 3600.0)[:, None], 5, 1)
    return a


def agreement(times):
    """Rows of 5 alarm times (inf = no alarm): True if 4 or more seeds alarm within 30 s of each other."""
    ts = np.sort(times, axis=1)
    with np.errstate(invalid="ignore"):                    # inf - inf: not within 30 s
        return (ts[:, 3] - ts[:, 0] <= 30) | (ts[:, 4] - ts[:, 1] <= 30)


# --- the statistics ------------------------------------------------------------------------------

def rank_share(placebo, real):
    """u of the A13 rule: share of placebo delays below the real delay, plus half the share equal to it."""
    if not len(placebo):
        return np.nan
    return np.mean((placebo < real - 1e-9) + .5 * (np.abs(placebo - real) <= 1e-9))


def flips(x, groups):
    """Exact one-sided p of the sum under sign changes of whole groups. A small p means that x is above 0."""
    s = np.array([x[groups == v].sum() for v in np.unique(groups)])
    signs = np.array(list(itertools.product((1, -1), repeat=len(s))))
    return float(np.mean(signs @ s >= s.sum() - 1e-10))


def fd(x, dev, groups=None):
    """flips over devices (or `groups`). With fewer than 6 devices there is no test, so p = 1 (no claim)."""
    if len(np.unique(dev)) < 6:
        return 1.0
    return flips(x, dev if groups is None else groups)


def signed_rank(d, alternative):
    """Wilcoxon signed-rank, as iomt.analysis.stats.signed_rank (not on main yet): Pratt zeros, no correction."""
    d = np.asarray(d, float)
    if not d.any():
        return 1.0
    exact = len(d) <= 50 and d.all() and len(np.unique(np.abs(d))) == len(d)
    return float(wilcoxon(d, zero_method="pratt", correction=False, alternative=alternative,
                          method="exact" if exact else "approx").pvalue)


def flip_max_t(values, groups):
    """Step-down max-T p of every column (attacks x columns): is its mean below 0? Whole groups change sign together.

    As iomt.analysis.evidence.flip_max_t with one_sided=True (not on main yet)."""
    names, code = np.unique(np.asarray(groups), return_inverse=True)
    sums = np.eye(len(names))[code].T @ np.asarray(values, float)              # groups x columns
    half = 1.0 - 2 * ((np.arange(1 << max(len(names) - 1, 0))[:, None] >> np.arange(len(names))) & 1)
    u = half @ sums / np.sqrt((sums ** 2).sum(0) + 1e-300)                     # the other half has the negated sums
    obs = u[0]
    u, obs = np.r_[-u, u], -obs
    order = np.argsort(-obs)
    largest = np.maximum.accumulate(u[:, order[::-1]], axis=1)[:, ::-1]
    p = np.empty(len(order))
    p[order] = np.maximum.accumulate((largest >= obs[order] - 1e-10).mean(0))
    return p


# --- the 18 versions of the rule -----------------------------------------------------------------

def first_time(a, keep):
    """Version 25: the first of the 12 times at which detection is above the placebo curve, else 0."""
    k = keep & (a.m > 0)
    if len(np.unique(a.dev[k])) < 6:
        return 0
    hit = np.flatnonzero(flip_max_t((a.placebo_curve - a.real_curve)[k], a.dev[k]) <= .05)
    return int(T12[hit[0]]) if len(hit) else 0


def set33(a, keep):
    """The attacks that enter version 33: an onset, and an origin block of at least the active blocks + 3."""
    return keep & (a.m > 0) & (a.B0 >= a.blocks + 3)


def chance(a, rule, keep):
    """True if version `rule` claims "better than chance" on the kept attacks of study a.

    Every version leaves out an attack without a placebo onset."""
    k = keep & (a.m > (9 if rule == 35 else 0))
    if not k.any():
        return False
    dv = a.dev[k]
    less = lambda u: fd(np.round(.5 - u, 12), dv) <= .05                  # u below 0.5: the real alarm came early
    if rule == 1:
        return signed_rank(np.round(.5 - a.le[k].mean(1), 12), "greater") <= .05
    if rule in (2, 3, 4, 5):
        miss = a.value >= a.C[:, None]                                    # a miss counts half of the placebo misses
        d = np.round(.5 - (a.le - .5 * miss * (1 - a.alarm))[k].mean(1), 12)
        if rule == 2:
            return signed_rank(d, "greater") <= .05
        if rule == 3:
            pos, m = int((d > 0).sum()), int((d != 0).sum())
            return sum(math.comb(m, j) for j in range(pos, m + 1)) / 2 ** m <= .05
        dev = fd(d, dv) <= .05
        return dev if rule == 4 else dev and fd(d, dv, a.cap[k]) <= .05
    if rule == 6:
        ratio = a.value[k].mean(1) / np.array([a.q[i].mean() for i in np.flatnonzero(k)])
        return signed_rank(np.round(-np.log(ratio), 12), "greater") <= .05
    if rule == 7:
        hit, share = a.det[k].mean(1), a.alarm[k].mean(1)
        return (hit - share).sum() / max(np.sqrt((share * (1 - share)).sum()), 1e-9) >= 1.645
    if rule in (21, 35):
        return less(a.u[k])
    if rule == 22:
        return less(((a.lt + a.le) / 2)[k].mean(1))
    if rule == 23:
        caught = (a.det & (a.value <= a.cut[:, None]))[k].mean(1)
        return fd(np.round(caught - a.active[k].mean(1), 12), dv) <= .05
    if rule == 24:
        return less(((a.lt_cut + a.le_cut) / 2)[k].mean(1))
    if rule == 25:
        return first_time(a, keep) > 0
    if rule == 29:
        caught = agreement(np.where(a.det, a.value, np.inf)[k])
        return fd(np.round(caught - a.agree[k], 12), dv) <= .05
    if rule == 30:
        return chance(a, 21, keep) and all(chance(a, 21, keep & (a.cap != q)) for q in np.unique(a.cap[keep]))
    if rule == 31:                                        # no claim if the controls react, or without that test
        ok = k & np.isfinite(a.CX)
        return chance(a, 21, keep) and len(np.unique(a.dev[ok])) >= 6 and flips(a.CX[ok], a.dev[ok]) > .05
    if rule == 32:
        sel = k & (a.B0 >= 3)
        seen, expected = a.pre[sel].sum(), (a.hours * a.rate[:, None])[sel].sum()
        return chance(a, 21, keep) and poisson.sf(seen - 1, expected) > .10
    if rule == 33:
        sel = set33(a, keep)
        share = np.array([np.mean(a.Xw[i, :a.B0[i] - a.blocks[i] + 1] >= a.X[i]) for i in np.flatnonzero(sel)])
        return bool(sel.any()) and fd(np.round(.5 - share, 12), a.dev[sel]) <= .05
    raise ValueError(rule)


NAMES = {
    1: "signed-rank of the placebo share, ties in full",
    2: "signed-rank, a miss counts half",
    3: "sign test, a miss counts half",
    4: "device flips, a miss counts half (the backup rule)",
    5: "version 4, and also capture flips",
    6: "signed-rank of the log delay ratio",
    7: "detections against placebo alarm shares",
    21: "device flips of the rank against chance, half ties (the A13 rule)",
    22: "version 21 with a rank for each seed",
    23: "alarms before the attacker stops",
    24: "version 22 with delays cut at the attacker stop",
    25: "first time above the placebo curve",
    29: "agreement of the seeds",
    30: "version 21 that also holds without each capture",
    31: "version 21, blocked if the controls react",
    32: "version 21, blocked by alarms before the attack",
    33: "earlier windows of the same capture",
    35: "version 21, attacks with 10 or more onsets"}
RULES = tuple(NAMES)
JUDGED = (4, 21, 22, 23, 24, 25, 29, 30, 31, 32, 33, 35)          # the 12 versions with a pass limit
MEASURED = tuple(r for r in RULES if r not in JUDGED)

DEFINITIONS = {
    1: "Each seed: share of placebo delays <= the real delay. Mean over seeds. Signed-rank test on 0.5 - share.",
    2: "As 1. A real miss counts only half of the placebo misses. Signed-rank test.",
    3: "The values of 2. One-sided sign test over the attacks with a value other than 0.",
    4: "The values of 2. Device flips.",
    5: "Claims if 4 claims and the same flips over whole captures give p <= 0.05.",
    6: "Value -ln(mean real delay / mean placebo delay) of each attack. Signed-rank test.",
    7: "z = sum(share of seeds that detect - placebo alarm share) / sqrt(sum p(1 - p)). Claims if z >= 1.645.",
    21: "u = share of onsets with a seed-mean placebo delay below the real one, plus half the equal share. "
        "Device flips of 0.5 - u.",
    22: "u of each seed from its own delays (half ties), then the mean over seeds. Device flips of 0.5 - u.",
    23: "Share of seeds that alarm before the attacker stops, minus the same share at the onsets. Device flips.",
    24: "As 22. It first cuts each delay at the time when the attacker stops.",
    25: "Detection curve minus placebo curve at 12 times (10 to 1,800 s). Step-down max-T device flips. "
        "Claims if any time has p <= 0.05.",
    29: "An attack is caught if 4 of 5 seeds alarm within 30 s of each other. Caught minus the share at the onsets. "
        "Device flips.",
    30: "21 claims, and it also claims without the attacks of each capture in turn.",
    31: "21 claims. Evidence of other devices in the same seconds does not show a rise (device flips, p > 0.05).",
    32: "21 claims. Alarms before the origin are not above the audit false-alarm rate (Poisson p > 0.10).",
    33: "Evidence of the attack window against all earlier windows of the same length. Only attacks with enough "
        "earlier blocks. Device flips of 0.5 - share of windows at or above it.",
    35: "As 21. It leaves out an attack with fewer than 10 placebo onsets."}


def decide(a):
    """All decisions of one study: r<version>_<n>, t25_<n> (first time, s) and few33_<n> (under 6 devices)."""
    out = {}
    for n in SIZES:
        keep = np.ones(len(a.dev), bool) if n == 31 else np.isin(a.dev, G.SUB[n][a.sub[n]])
        out |= {f"r{r}_{n}": bool(chance(a, r, keep)) for r in RULES}
        out[f"t25_{n}"] = first_time(a, keep)
        out[f"few33_{n}"] = len(np.unique(a.dev[set33(a, keep)])) < 6
    return out


def one_study(task):
    seed, setting, s = task
    return decide(simulate(setting, seed, s))


# --- checkpoints ---------------------------------------------------------------------------------

def tag(seed, setting, lo, hi):
    """A checkpoint holds only for this script, this layout and this range of studies."""
    code = Path(__file__).read_bytes() + LAYOUT.read_bytes()
    return hashlib.sha256(code + f"{seed} {setting} {lo} {hi}".encode()).hexdigest()


def tag_in(path):
    try:
        with np.load(path) as z:
            return str(z["tag"])
    except Exception:                # a missing or cut file: make it again
        return None


def chunk(task):
    seed, setting, lo, hi, path = task
    rows = [one_study((seed, setting, s)) for s in range(lo, hi)]
    tmp = path.with_suffix(".tmp.npz")
    np.savez_compressed(tmp, tag=tag(seed, setting, lo, hi), **{k: np.array([r[k] for r in rows]) for k in rows[0]})
    os.replace(tmp, path)


def run(studies, jobs, raw=RAW):
    """Make the missing checkpoints and return {(seed, setting): {key: one value for each study}}."""
    raw.mkdir(parents=True, exist_ok=True)
    files, todo = {}, []
    for seed, settings in RUNS.items():
        for setting in settings:
            for lo in range(0, studies, CHUNK):
                hi = min(lo + CHUNK, studies)
                path = raw / f"{seed}_{setting}_{lo:04d}.npz"
                files.setdefault((seed, setting), []).append(path)
                if tag_in(path) != tag(seed, setting, lo, hi):
                    todo.append((seed, setting, lo, hi, path))
    print(f"{len(todo)} files to make", flush=True)
    start = time.time()
    if jobs == 1:
        for task in todo:
            chunk(task)
    else:
        with ProcessPoolExecutor(jobs) as ex:
            for i, done in enumerate(as_completed([ex.submit(chunk, t) for t in todo]), 1):
                done.result()
                if i % 20 == 0 or i == len(todo):
                    print(f"{i}/{len(todo)} after {(time.time() - start) / 60:.1f} min", flush=True)
    out = {}
    for key, paths in files.items():
        parts = []
        for path in paths:
            with np.load(path) as z:
                parts.append({k: z[k] for k in z.files if k != "tag"})
        out[key] = {k: np.concatenate([p[k] for p in parts]) for k in parts[0]}
    return out


# --- report --------------------------------------------------------------------------------------

def count(D):
    """{(seed, setting, version, n): (claims, studies)} from the decisions."""
    return {(seed, setting, r, n): (int(d[f"r{r}_{n}"].sum()), len(d[f"r{r}_{n}"]))
            for (seed, setting), d in D.items() for r in RULES for n in SIZES}


def rates_rows(c):
    yield "seed", "setting", "rule", "n", "studies", "claims", "rate"
    for (seed, setting, r, n), (claims, studies) in c.items():
        yield seed, setting, r, n, studies, claims, f"{claims / studies:.4f}"


def read_rates(path=OUT / RATES):
    with open(path, encoding="utf-8", newline="") as f:
        return {(int(r["seed"]), r["setting"], int(r["rule"]), int(r["n"])): (int(r["claims"]), int(r["studies"]))
                for r in csv.DictReader(f)}


def first_rows(D, studies=50):
    """The decisions of the first studies of each setting, first seed. One row for each study and n."""
    yield ["setting", "study", "n"] + [f"r{r}" for r in RULES] + ["t25", "few33"]
    for setting in RUNS[SEEDS[0]]:
        d = D[SEEDS[0], setting]
        for s in range(min(studies, len(d["r21_31"]))):
            for n in SIZES:
                yield [setting, s, n] + [int(d[f"r{r}_{n}"][s]) for r in RULES] + [int(d[f"t25_{n}"][s]),
                                                                                   int(d[f"few33_{n}"][s])]


def half_up(claims, studies, digits=2):
    return str((Decimal(claims) / Decimal(studies)).quantize(Decimal(1).scaleb(-digits), ROUND_HALF_UP))


def limit(studies):
    return .05 + 2 * math.sqrt(.0475 / studies)


def judge(c, seed, rule):
    """[(condition, value, "<=" or ">=", limit)] of a version with a limit."""
    rate = lambda setting, r=rule, n=31: c[seed, setting, r, n][0] / c[seed, setting, r, n][1]
    sets = ("A5",) if rule == 35 else NULL + SHIFT if rule in (31, 32, 33) else NULL
    # on a tie the first setting in order is named
    worst, where, n = max(((rate(s, n=n), s, n) for s in sets for n in (31, 23)), key=lambda x: x[0])
    out = [(f"false claims, largest ({where}, n={n})", worst, "<=", limit(c[seed, sets[0], rule, 31][1]))]
    if rule in (31, 32):                      # these versions claim only if 21 claims
        base = rate("P60", 21)
        out.append(("share of the claims of 21 kept at P60", rate("P60") / base if base else 0.0, ">=", .8))
    else:
        power = "A5P" if rule == 35 else "P60"
        out.append((f"power at {power}", rate(power), ">=", .8))
    if rule == 22:
        out.append(("power at P120 above version 21", rate("P120") - rate("P120", 21), ">=", .05))
    if rule in (23, 24):
        out.append(("power at P120", rate("P120"), ">=", .5))
    return out


def passes(conditions):
    return all(v <= lim + 1e-12 if op == "<=" else v >= lim - 1e-12 for _, v, op, lim in conditions)


def table(head, rows):
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(map(str, r)) + " |" for r in rows]


def markdown(c):
    first, second = SEEDS
    studies = c[first, "A0", 21, 31][1]
    pair = lambda seed, setting, r: " / ".join(half_up(*c[seed, setting, r, n]) for n in (31, 23))
    both = {seed: {r: judge(c, seed, r) for r in JUDGED} for seed in SEEDS}
    failed = [r for r in JUDGED if not passes(both[first][r])]
    md = ["# A13 synthetic check: is detection better than chance?", "",
          "Synthetic data only. `scripts/chance_rule_check.py` wrote this file; do not edit it.", "",
          "## What the check does", "",
          f"- Layout: the {G.n} counted recon attacks of `results/stage1/attacks.csv`, {G.ND} devices, {G.NC} captures.",
          "- One arm (39 features), 5 seeds. The block scores are simulated. The detector is the conformal_e recursion.",
          f"- Placebo onsets: every {STEP}th block of {AUDIT:,} benign audit blocks of the same device.",
          f"- {studies:,} studies for each setting. Seed {first} is the first run, seed {second} the second run.",
          "- n = 31 is all attacks. n = 23 and n = 11 are sets of whole devices, drawn in each study.",
          f"- A set of 23 attacks always has {' or '.join(map(str, sorted({len(s) for s in G.SUB[23]})))} devices.",
          "- A claim means: the version says that detection is better than chance. The tables give the share of studies "
          "with a claim.", "",
          "## Fixed before the run", "",
          "- We wrote the versions, the limits and the choice before the first full run.",
          "- The choice: version 21 first, then version 4. A version must pass twice. We did not choose by power.",
          "- Before the choice, we had seen only trials of up to 32 studies and the tests of the program.",
          "- After the choice and before the full run, we ran one check with 400 studies of A0, P60 and P120. It covered "
          "versions 21 and 4.",
          "- That check compared placebo onsets every 10 blocks with every 40 blocks. Both versions stayed inside the "
          "limits. It changed nothing.",
          "- The first version failed in a trial of 2 studies. Ties counted in full, so the mean share without a signal "
          "was 0.88, not 0.5.", "",
          "## The 18 versions", "",
          f"18 versions exist. {len(JUDGED)} had a pass limit. {len(MEASURED)} had none in the run.",
          "The run only measured those 6, in the settings with a shift (the last table of this file).",
          "An earlier design listed limits for versions 1, 2, 3, 5, 6 and 7. The full run did not apply them.", "",
          "Device flips: add the values of each device, then change the sign of whole devices in all possible ways. "
          "p is the share of ways with a sum at or above the observed sum. A claim needs p <= 0.05.",
          "With fewer than 6 devices there is no claim. Signed-rank and sign tests are one-sided at 0.05.",
          "Each version leaves out an attack without a placebo onset.", ""]
    md += table(["Version", "Name", "Definition", "Pass limit"],
                [(r, NAMES[r], DEFINITIONS[r].replace("|", "/"), "yes" if r in JUDGED else "no") for r in RULES])
    md += ["", "## The settings", "",
           "Shifts are in standard deviations of the simulated block score. The audit part never has a shift.", ""]
    md += table(["Setting", "Content", "In the second run"],
                [(s, TEXT[s], "yes" if s in SECOND else "no") for s in SETTINGS])
    md += ["", "## Limits", "",
           f"- False claims: the largest rate over the named settings, n = 31 and 23, at most 0.05 + 2 SE "
           f"= {limit(studies):.4f}.",
           "- Named settings: A0 to A4. Versions 31, 32 and 33: A0 to A4, S2, S3, S4 and D2. Version 35: A5.",
           "- Power (n = 31): 0.80 or more at P60. Version 35: at A5P.",
           "- Versions 31 and 32, instead of power: they keep 0.80 or more of the claims of version 21 at P60.",
           "- Version 22: power at P120 at least 0.05 above version 21. Versions 23 and 24: power 0.50 or more at P120.",
           "", "## Result of the 12 versions with a limit", ""]
    rows = []
    for r in JUDGED:
        cells = []
        for seed in SEEDS:
            values = "; ".join(f"{name} {v:.4f}" for name, v, _, _ in both[seed][r])
            if seed == second and r in failed:
                verdict = "not judged (failed the first run); these values " + ("pass" if passes(both[seed][r]) else "fail")
            else:
                verdict = "PASS" if passes(both[seed][r]) else "FAIL"
            cells += [values, verdict]
        rows.append((r, NAMES[r], *cells))
    md += table(["Version", "Name", "First run: values", "First run", "Second run: values", "Second run"], rows)
    md += ["", f"First run: {len(JUDGED) - len(failed)} of {len(JUDGED)} pass. Second run: "
           f"{sum(passes(both[second][r]) for r in JUDGED if r not in failed)} of "
           f"{len(JUDGED) - len(failed)} pass again."
           + ("" if not failed else " Failed in the first run: version " + ", ".join(map(str, failed)) + "."), ""]
    if 22 in failed:
        md += [f"Version 22 failed: its power at P120 was only {both[first][22][-1][1]:.4f} above version 21 "
               "(limit 0.05).", ""]
    md += [f"{sum(passes(both[second][r]) for r in JUDGED if r not in failed)} versions passed twice.", "",
           "## Power, first run (n = 31 / n = 23)", ""]
    power = ("P30", "P60", "P120", "P300", "P60r", "P60b", "P60c", "M75", "M50", "M25", "A5P", "G60")
    md += table(["Setting"] + [str(r) for r in JUDGED],
                [[s] + [pair(first, s, r) for r in JUDGED] for s in power])
    md += ["", "## The A13 rule (version 21) in the settings with a shift and no signal", "",
           "These are claims without an attack signal. We do not know the size of the shift in the real captures.", ""]
    md += table(["Setting", "Content", "First run 31", "First run 23", "Second run 31", "Second run 23"],
                [[s, TEXT[s]] + [half_up(*c[seed, s, 21, n]) if (seed, s, 21, n) in c else "not run"
                                 for seed in SEEDS for n in (31, 23)] for s in SHIFTS])
    md += ["", "## The 6 versions without a limit, settings with a shift, first run (n = 31 / n = 23)", ""]
    md += table(["Setting"] + [str(r) for r in MEASURED], [[s] + [pair(first, s, r) for r in MEASURED] for s in SHIFTS])
    md += ["", "## Files and history", "",
           f"- `{RATES}`: claims and rate of all 18 versions, every setting, n = 31, 23 and 11, both seeds.",
           f"- `{FIRST}`: every decision in the first 50 studies of each setting, first seed. "
           "t25 is the first time (s) of version 25, or 0. few33 = 1: fewer than 6 devices qualify for version 33.",
           "- The full run ran on 29 and 30 December 2026 with a longer development version of this script.",
          "- The committed tables of 1 January 2027 come from the stored decisions of that run, not from a full "
          "run of this script.",
           "- This script gives the same decisions as that run in the first 50 studies of each setting for the first "
           "seed. For the second seed we checked the first 10.",
           "- A full new run takes about 4 hours with 6 processes.",
           "- `--check` compares the first 10 studies of each setting with the committed decisions."]
    return "\n".join(md) + "\n"


def write_results(D, out):
    out.mkdir(parents=True, exist_ok=True)
    c = count(D)
    for name, rows in ((RATES, rates_rows(c)), (FIRST, first_rows(D))):
        with open(out / name, "w", encoding="utf-8", newline="") as f:
            csv.writer(f, lineterminator="\n").writerows(rows)
    (out / MD).write_text(markdown(c), encoding="utf-8", newline="\n")


# --- command line ---------------------------------------------------------------------------------

def differences(rows, committed):
    """Rows of the new decisions that are not in the committed file, or differ from it."""
    head = committed[0]
    known = {tuple(r[:3]): r for r in committed[1:]}
    out = []
    for r in rows:
        old = known.get((r[0], str(r[1]), str(r[2])))
        bad = ["no committed row"] if old is None else [h for h, new, o in zip(head, r, old) if str(new) != o]
        if bad:
            out.append((r[0], r[1], r[2], bad))
    return out


def check(studies, jobs):
    seed = SEEDS[0]
    tasks = [(seed, setting, s) for setting in RUNS[seed] for s in range(studies)]
    with ProcessPoolExecutor(jobs) as ex:
        done = dict(zip(tasks, ex.map(one_study, tasks)))
    D = {(seed, setting): {k: np.array([done[seed, setting, s][k] for s in range(studies)])
                           for k in done[seed, setting, 0]} for setting in RUNS[seed]}
    with open(OUT / FIRST, encoding="utf-8", newline="") as f:
        committed = list(csv.reader(f))
    rows = list(first_rows(D, studies))[1:]
    bad = differences(rows, committed)
    for setting, s, n, keys in bad[:20]:
        print(f"DIFFERENT: {setting} study {s} n={n}: {', '.join(keys)}")
    print(f"{len(tasks)} studies, {len(rows)} rows compared, {len(bad)} different")
    return 1 if bad else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--studies", type=int, default=STUDIES)
    ap.add_argument("--check", type=int, nargs="?", const=10, metavar="N", help="compare the first N studies (up to 50)")
    a = ap.parse_args(argv)
    if a.check is not None:
        if not 1 <= a.check <= 50:
            ap.error("--check takes 1 to 50")
        return check(a.check, a.jobs)
    print(sys.executable, flush=True)
    out = OUT if a.studies == STUDIES else RAW / f"studies_{a.studies}"
    write_results(run(a.studies, a.jobs), out)
    print(f"written: {out.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
