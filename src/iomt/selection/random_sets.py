"""RQ4, piece 5: random feature sets beside the search (amendment A14, section 8).

Is the floating search better than luck? For recon as exam and k = 6 we score as many random sets as the search scored
up to size 6. Then the random sets go through the final choice like the sets of the search. This is descriptive.
"""
from __future__ import annotations

import numpy as np

from iomt.contracts import features_for
from iomt.selection import final as F
from iomt.selection import search as Q

EXAM, SIZE = "recon", 6
KEY = (20260101, 7)                                 # SeedSequence([*KEY, i]) gives random set i, from i = 1


def random_set(i: int, cfg) -> tuple:
    """Random set i: the first 6 features of a permutation of the 37 candidates, in protocol order."""
    if i < 1:
        raise ValueError("the random sets start at 1")
    drawn = np.random.default_rng(np.random.SeedSequence([*KEY, i])).permutation(Q.candidates(cfg))[:SIZE]
    return tuple(f for f in features_for(cfg) if f in set(drawn))


def trials(scored: list) -> int:
    """How many sets of at most 6 features the search scored, the selector sets included."""
    return sum(len(s.features) <= SIZE for s in scored)


def random_search(exam: str, scored: list, measure, cfg) -> list:
    """Score the random sets with seed 0. scored: Result.scored of the search. measure: as in floating_search.

    Returns Scored rows; step is the number i. A set that is drawn twice is one trial each time and one row."""
    if exam != EXAM:
        raise SystemExit(f"the random sets belong to the exam family {EXAM}, not {exam}")
    sets = {}
    for i in range(1, trials(scored) + 1):
        sets.setdefault(random_set(i, cfg), i)
    values = measure(list(sets))
    if len(values) != len(sets):
        raise ValueError("measure did not return one score for each set")
    return [Q.Scored(s, v, "random", i) for (s, i), v in zip(sets.items(), values)]


def random_choice(rows: list, measure, kl, practice, cfg) -> tuple:
    """(the best random set, every set that was measured again), by the rules of S* (section 6): the 5 best with seed 0
    are measured with all seeds. measure and kl: as in final_choice."""
    everything, full = tuple(sorted(practice.attacks)), tuple(features_for(cfg))
    top = [s.features for s in F.top_sets(rows, SIZE, lambda f: kl(f, everything), cfg)]
    pooled = F.all_seeds([full, *top], measure, cfg)
    finals = [F.settle(s, (), pooled[s], pooled[full], practice, cfg) for s in top]
    return F.choose(finals, kl, cfg), finals
