"""RQ4, pieces 1 and 2: the delay score and the false alarm rule of a feature set (amendment A14, section 4).

load_practice reads the practice attacks and never a stream of the exam family. measure runs conformal_e for one
feature set and one seed. score compares a feature set with all 39 features. Nothing here chooses a set.

The audit follows one pass of validity.run_length_k: the same split, fit, calibration and order of random numbers, so a
set has the threshold that run_length_k gives it. Only the first half of the audit blocks is used.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from math import inf, log

import numpy as np

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.detectors import make
from iomt.detectors.calibrate import calibrate_with
from iomt.detectors.score import BenignScore
from iomt.experiments import delay as D
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

DETECTOR = "conformal_e"
N_DRAWS = 20
DRAW_KEY = (20260101, 6)                # SeedSequence([*DRAW_KEY, seed, attack, draw])
STEP = 0.05                             # the first two scores are rounded to this step
ONE_DEVICE_BAND = (Fraction(2, 3), Fraction(3, 2))


@dataclass
class Practice:
    """The data of the two practice families. attacks: attack_id -> dict(index, family, device_id, origin, capture)."""
    exam: str
    attacks: dict
    segments: dict                      # every benign device -> its benign frames in time order
    benign_train: dict                  # device with a practice attack -> its full Benign_train stream


@dataclass
class Measure:
    """One feature set. delay: attack_id -> seconds. alarms: device -> false alarms in the first half of the audit."""
    features: tuple
    seeds: tuple
    delay: dict
    alarms: dict
    threshold: dict                     # (device, seed) -> (h, calibration reached)


@dataclass
class Score:
    """first and second are whole steps of 0.05 (lower is better); value and ratio have one entry per family."""
    first: int
    second: int
    value: dict
    ratio: dict
    allowed: bool
    distance: float                     # the largest |log ratio|


# --- the practice data -------------------------------------------------------------------------

def load_practice(rev: str, exam: str, cfg) -> Practice:
    """Read the counted attacks of the two practice families, and the benign streams, by the committed indexes.

    The rows of the exam family are dropped before a path is built, so its streams are never opened."""
    if exam not in K.families(cfg):
        raise SystemExit(f"{exam!r} is not an attack family")
    feats = features_for(cfg)
    table = D.committed_csv(rev, D.ATTACKS_CSV)
    counted = table[table.counts].set_index("attack_id")
    index = D.committed_csv(rev, D.FEATURE_INDEX)
    index = index[index.kind == "attack"]
    if sorted(index.attack_id) != sorted(counted.index):
        raise SystemExit("the attack streams of the index are not the counted attacks of attacks.csv")
    place = {a: i for i, a in enumerate(sorted(counted.index))}         # A10 part M3a
    family = index.attack_id.map(counted.family)
    if (family != index.family).any():
        raise SystemExit("the index and attacks.csv disagree on a family")
    attacks = {}
    for row in index[family != exam].sort_values("attack_id").itertuples():
        capture = D.read_stream(load.PROCESSED / row.file, row.sha256,
                                ["t_start", *feats, "device_id", "family", "attack_id"])
        for column in ("device_id", "family", "attack_id"):
            if set(capture[column]) != {getattr(row, column)}:
                raise SystemExit(f"{row.attack_id}: the stream's {column} is not the one of the index")
        origin = int(row.delay_origin_t)
        if origin != row.delay_origin_t or not 0 <= origin < len(capture) or not _on_grid(capture):
            raise SystemExit(f"{row.attack_id}: the delay origin is not a window of the capture")
        attacks[row.attack_id] = {"index": place[row.attack_id], "family": row.family, "device_id": row.device_id,
                                  "origin": origin, "capture": capture}
    check_practice(attacks, exam, cfg)

    needed = {a["device_id"] for a in attacks.values()}
    segments, benign_train = {}, {}
    benign = D.committed_csv(rev, D.BENIGN_INDEX).sort_values("t_abs_start", kind="stable")
    for row in benign.itertuples():
        frame = D.read_stream(load.PROCESSED / row.file, row.sha256, ["t_start", *feats, "device_id", "source_capture"])
        if set(frame.device_id) != {row.device_id} or len(frame) != row.n_windows or not _on_grid(frame):
            raise SystemExit(f"{row.file}: not the stream of the index")
        if row.usable_windows:
            segments.setdefault(row.device_id, []).append(frame.iloc[:row.usable_windows])
        if row.source_capture == load.RAMP_BASE_CAPTURE and row.device_id in needed:
            if row.device_id in benign_train:
                raise SystemExit(f"{row.device_id}: two Benign_train streams")
            benign_train[row.device_id] = frame
    if needed - set(benign_train) or needed - set(segments):
        raise SystemExit("a device with a practice attack has no benign stream")
    return Practice(exam, attacks, segments, benign_train)


def _on_grid(frame) -> bool:
    return np.array_equal(frame.t_start.to_numpy(), np.arange(len(frame)) * 1.0)


def check_practice(attacks: dict, exam: str, cfg) -> None:
    """Stop if an attack of the exam family is present, or if a practice family has no attack."""
    present = {a["family"] for a in attacks.values()} | {c for a in attacks.values() for c in set(a["capture"].family)}
    if exam in present:
        raise SystemExit(f"an attack of the exam family {exam} is in the practice data")
    if present != set(K.families(cfg)) - {exam}:
        raise SystemExit(f"the practice families are {sorted(present)}")


# --- one feature set ---------------------------------------------------------------------------

def fit_device(segments, features, seed, cfg):
    """run_length.device_block_scores, but it also returns the fitted score: (score, block scores per part) or None."""
    parts = {"fit": [], "ref": [], "tune": [], "audit": []}
    for frame in segments:
        x = frame[features].to_numpy(float)
        for name, cut in zip(parts, RL.split_blocks(len(x), D.BLOCK, P.require(cfg, "validity.benign_split"))):
            if cut.stop - cut.start >= D.BLOCK:
                parts[name].append(x[cut])
    if not all(parts.values()):
        return None
    fitted = BenignScore(P.get(cfg, "score.model", "isolation_forest"), seed=seed).fit(np.vstack(parts.pop("fit")))
    return fitted, {name: [fitted.block_scores(x, D.BLOCK) for x in xs] for name, xs in parts.items()}


def audit_device(blocks: dict, rng, calib, cfg, use_all=False):
    """(detector, h, calibration reached, false alarms) of conformal_e, as run_length.device_audit computes them.

    It counts the alarms in the first half of the audit blocks. The other blocks only use up their random numbers, so
    that the next device starts where it starts in run_length_k. use_all counts all blocks; only a test asks for it."""
    gamma = float(P.require(cfg, "detectors.nominal_arl_windows")) / D.BLOCK
    audit, starts = RL.concat(blocks["audit"])
    for name in P.require(cfg, "detectors.names"):      # the other detectors also draw random numbers
        det = make(name, cfg).fit_reference(np.concatenate(blocks["ref"]))
        cal = calibrate_with(det, blocks["tune"], gamma, rng, **calib)
        if name == DETECTOR:
            n = len(audit) if use_all else len(audit) // 2
            alarms = len(det.alarms(det.prepare(audit[:n], rng), cal["h"], starts[starts < n]))
            rng.random(len(audit) - n)
            out = det, cal["h"], bool(cal["reached"]), alarms
    return out


def attack_delay(fitted, det, h, attack: dict, benign_train, features, seed, cfg) -> float:
    """Mean delay over the 20 draws; a miss takes the censoring value."""
    blocks = D.join_blocks((fitted, features), benign_train, attack["capture"], cfg)
    limit = D.censor_seconds(len(attack["capture"]), attack["origin"], cfg)
    delays = []
    for draw in range(N_DRAWS):
        rng = np.random.default_rng(np.random.SeedSequence([*DRAW_KEY, seed, attack["index"], draw]))
        row = D.first_delay(det, h, blocks, *divmod(attack["origin"], D.BLOCK), limit, rng)
        delays.append(limit if row["censored"] else row["delay_s"])
    return float(np.mean(delays))


def measure(practice: Practice, features, seed: int, cfg, calib) -> Measure:
    """One pass of one feature set: the delay of each practice attack and the false alarms of each of its devices."""
    check_practice(practice.attacks, practice.exam, cfg)
    wanted = set(features)
    ordered = [f for f in features_for(cfg) if f in wanted]             # the forest depends on the column order
    if not ordered or len(ordered) != len(features):
        raise ValueError("a feature is unknown or given twice")
    rng = np.random.default_rng(seed)
    out = Measure(tuple(ordered), (seed,), {}, {}, {})
    for dev, segments in sorted(practice.segments.items()):             # all devices: they share one generator
        fit = fit_device(segments, ordered, seed, cfg)
        if fit is None:
            continue
        fitted, blocks = fit
        det, h, reached, alarms = audit_device(blocks, rng, calib, cfg)
        mine = {a: v for a, v in practice.attacks.items() if v["device_id"] == dev}
        if mine:
            out.alarms[dev], out.threshold[dev, seed] = alarms, (h, reached)
        for name, attack in mine.items():
            out.delay[name] = attack_delay(fitted, det, h, attack, practice.benign_train[dev], ordered, seed, cfg)
    if set(out.delay) != set(practice.attacks):
        raise SystemExit(f"no delay for {sorted(set(practice.attacks) - set(out.delay))}")
    return out


def pool(measures: list) -> Measure:
    """One feature set over several seeds: the mean delay, and the alarms added."""
    first = measures[0]
    seeds = tuple(s for m in measures for s in m.seeds)
    if len({m.features for m in measures}) != 1 or len(set(seeds)) != len(seeds):
        raise ValueError("pool needs one feature set and different seeds")
    return Measure(first.features, seeds, {a: float(np.mean([m.delay[a] for m in measures])) for a in first.delay},
                   {d: sum(m.alarms[d] for m in measures) for d in first.alarms},
                   {key: value for m in measures for key, value in m.threshold.items()})


# --- the score ---------------------------------------------------------------------------------

def steps(x: float) -> int:
    """x in whole steps of 0.05, rounded to the nearest. The inner rounding removes float noise at a half step."""
    return int(np.floor(np.round(x / STEP, 9) + 0.5))


def distance(ratio: dict) -> float:
    """The largest |log ratio|, to 12 decimals: 25 and 64 alarms against 40 are equally far from 1."""
    return max(round(abs(log(r)), 12) if r else inf for r in ratio.values())


def score(one: Measure, full: Measure, practice: Practice, cfg) -> Score:
    """The first two scores and the false alarm rule of a set. full is the measure of all 39 features."""
    if one.seeds != full.seeds or len(full.features) != len(features_for(cfg)):
        raise ValueError("score needs the same seeds and the measure of all features")
    value, ratio, allowed = {}, {}, True
    for family in sorted({a["family"] for a in practice.attacks.values()}):
        names = [n for n, a in practice.attacks.items() if a["family"] == family]
        devices = {practice.attacks[n]["device_id"] for n in names}
        value[family] = float(np.mean([log(one.delay[n] / full.delay[n]) for n in names]))
        ours, base = (sum(m.alarms[d] for d in devices) for m in (one, full))
        if base == 0:
            raise SystemExit(f"{family}: no false alarm with all features, so the rule of A14 section 4 has no base")
        band = ONE_DEVICE_BAND if len(devices) == 1 else K.band_from(cfg)
        ratio[family] = ours / base
        allowed = allowed and K.in_band(ours, base, band)
    return Score(steps(max(value.values())), steps(float(np.mean(list(value.values())))), value, ratio, allowed,
                 distance(ratio))
