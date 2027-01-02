"""RQ4, piece 3: the floating search for a feature set (amendment A14, section 5).

floating_search chooses. It gets two functions: `measure` scores the sets of one step (delay_score.measure and score) and
`kl` gives the third score of one set. So it runs on made-up scores too, and it never reads an attack.
"""
from __future__ import annotations

from dataclasses import dataclass

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.selection import delay_score as S
from iomt.validity import run_length_k as K

SIZES = (6, 9, 12)                                  # the sizes that go to the exam; the last one ends the search
TWINS = {"Rate": "Number", "AVG": "Tot size"}       # equal features: only the second one is a candidate


@dataclass
class Scored:
    """One scored set. step is the step that scored it first. kl stays None if the first two scores never tied."""
    features: tuple
    score: S.Score
    source: str                                     # search or selector
    step: int
    kl: float | None = None


@dataclass
class Result:
    best: dict                                      # size -> the best set of this size (Scored)
    scored: list                                    # every scored set, in the order of scoring
    path: list                                      # one dict per step: step, action, k, features, allowed


def candidates(cfg) -> list[str]:
    """The features that the search can add, in protocol order."""
    return [f for f in features_for(cfg) if f not in TWINS]


def selector_sets(exam: str, cfg) -> dict:
    """size -> the top features of each selector, from the ranking that holds out the exam family."""
    rankings = [r["ranking"] for r in K.load_rankings(cfg) if r["held_out_family"] == exam]
    if len(rankings) != len(P.require(cfg, "selection.selectors")):
        raise SystemExit(f"not one ranking per selector for the exam family {exam}")
    return {k: [tuple(K.subset(r, k, cfg)) for r in rankings] for k in SIZES}


def best_of(sets: list, kl, cfg) -> Scored:
    """The best of some scored sets (A14 section 4).

    An allowed set beats every set that is not allowed. Without an allowed set, the ratios nearest to 1 win. Then the
    first score, the second score, KL_score and the order of the features decide. KL_score is computed only for a tie."""
    place = {f: i for i, f in enumerate(features_for(cfg))}
    sets = list({s.features: s for s in sets}.values())     # a set does not tie with itself

    def key(s):
        return (not s.score.allowed, 0.0 if s.score.allowed else s.score.distance, s.score.first, s.score.second)
    top = min(map(key, sets))
    tied = [s for s in sets if key(s) == top]
    if len(tied) > 1:
        for s in tied:
            if s.kl is None:
                s.kl = float(kl(s.features))
    return min(tied, key=lambda s: (-(s.kl or 0.0), [place[f] for f in s.features]))


def floating_search(measure, kl, selectors: dict, cfg, report=print) -> Result:
    """Sequential forward floating search up to the last size of SIZES.

    measure: list of feature tuples -> list of Score, in the same order. kl: one feature tuple -> KL_score.
    selectors: size -> feature tuples of the selectors, scored when the search first reaches this size."""
    order, pool = features_for(cfg), candidates(cfg)
    known, best, path = {}, {}, []                  # features -> Scored; size -> Scored; the steps

    def ordered(features):
        return tuple(f for f in order if f in features)

    def scored(sets, source):
        """Score the sets that are new, as one batch, and return all of them."""
        sets = list(dict.fromkeys(sets))
        new = [s for s in sets if s not in known]
        if new:
            values = measure(new)
            if len(values) != len(new):
                raise ValueError("measure did not return one score for each set")
            known.update({s: Scored(s, v, source, len(path) + 1) for s, v in zip(new, values)})
        return [known[s] for s in sets]

    def note(action, chosen):
        path.append({"step": len(path) + 1, "action": action, "k": len(chosen.features), "features": chosen.features,
                     "allowed": chosen.score.allowed})
        report(f"step {len(path)}: {action}, k = {len(chosen.features)}, first {chosen.score.first * S.STEP:+.2f}, "
               f"second {chosen.score.second * S.STEP:+.2f}{'' if chosen.score.allowed else ', NOT ALLOWED'}: "
               f"{'; '.join(chosen.features)}")

    now = ()
    while len(now) < SIZES[-1]:
        k = len(now) + 1
        used = {TWINS.get(f, f) for f in now}       # a selector set can hold Rate or AVG: then its twin adds nothing
        added = best_of(scored([ordered({*now, f}) for f in pool if f not in used], "search"), kl, cfg)
        newest = (set(added.features) - set(now)).pop()
        # a set of this size can be known from before a removal; the search goes on from the better one
        chosen = best_of([added, best[k]], kl, cfg) if k in best else added
        action = f"add {newest}" if chosen is added else f"back to the best known set of {k}"
        if k in SIZES and not any(len(p["features"]) == k for p in path):
            ours, chosen = chosen, best_of([chosen, *scored(map(ordered, selectors[k]), "selector")], kl, cfg)
            action = action if chosen is ours else f"{action}, then change to a selector set"
        if chosen is not added:
            newest = None                           # no feature of this set is new, so the drop check tries all
        best[k] = chosen
        note(action, chosen)
        now = chosen.features

        while len(now) > 2:                         # every single feature is scored already, so 2 features need no check
            k = len(now) - 1
            smaller = best_of(scored([ordered(set(now) - {f}) for f in now if f != newest], "search"), kl, cfg)
            if best_of([best[k], smaller], kl, cfg) is best[k]:
                break
            gone = (set(now) - set(smaller.features)).pop()
            best[k] = smaller
            note(f"remove {gone}", smaller)
            now = smaller.features
    return Result(best, list(known.values()), path)
