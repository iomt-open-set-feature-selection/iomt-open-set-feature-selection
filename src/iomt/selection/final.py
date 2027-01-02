"""RQ4, piece 4: the final choice in practice (amendment A14, section 6).

For each size k: S* is the best of the 5 best sets of the search, and B* is the best of the five selectors. Both are
measured with seeds 0 to 4 and compared on their matched attacks. Like search.py, it gets `measure` and `kl` as
functions, and it never reads an attack.
"""
from __future__ import annotations

from dataclasses import dataclass, replace

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.selection import delay_score as S
from iomt.selection import search as Q
from iomt.validity import run_length_k as K

TOP = 5                                             # sets of the search that are measured again


@dataclass
class Final:
    """One set with all seeds. status: attack -> matched, or the reason why not. score is None without a match."""
    features: tuple
    names: tuple                                    # the selectors that give this set; empty for a set of the search
    measure: S.Measure                              # the mean delays and the added alarms
    status: dict
    enough: bool                                    # at least half of the attacks of each practice family are matched
    score: S.Score | None                           # on the matched attacks only
    kl: float | None = None

    @property
    def matched(self) -> tuple:
        return tuple(sorted(a for a, s in self.status.items() if s == "matched"))


@dataclass
class Choice:
    """The result at one size. star is S*, opponent is B*; None if no set of the group has a matched attack."""
    star: Final | None
    opponent: Final | None
    same: bool                                      # S* and B* are the same set: no test at this size
    search: list                                    # every set of the group (Final), the best set of seed 0 first
    selectors: list


def named_sets(exam: str, cfg) -> dict:
    """size -> selector name -> its top features, from the ranking that holds out the exam family."""
    names = [r["selector"] for r in K.load_rankings(cfg) if r["held_out_family"] == exam]
    return {k: dict(zip(names, sets, strict=True)) for k, sets in Q.selector_sets(exam, cfg).items()}


def top_sets(scored: list, k: int, kl, cfg, n: int = TOP) -> list:
    """The n best sets of size k with seed 0, the best one first. The selector sets that the search scored count too."""
    left, top = [s for s in scored if len(s.features) == k], []
    while left and len(top) < n:
        top.append(Q.best_of(left, kl, cfg))
        left = [s for s in left if s is not top[-1]]
    return top


def match_status(one: S.Measure, full: S.Measure, practice: S.Practice, cfg) -> dict:
    """attack -> status of its device against 39 features: A9 section 5 on the first half of the audit blocks.

    Both sides have the same number of audit blocks, so the ratio of the alarms is enough."""
    def side(m, dev):
        return {"calibration_reached": all(m.threshold[dev, seed][1] for seed in m.seeds), "audit_blocks": 1,
                "alarms": m.alarms[dev]}
    band = K.band_from(cfg)
    return {a: K.pair_status(side(one, v["device_id"]), side(full, v["device_id"]), band)
            for a, v in practice.attacks.items()}


def settle(features, names, one: S.Measure, full: S.Measure, practice: S.Practice, cfg) -> Final:
    """Match one set with 39 features, and score it on its matched attacks.

    The false alarm rule of section 4 always holds here: each matched device is inside [0.8, 1.25], so a sum is too."""
    status = match_status(one, full, practice, cfg)
    total, hit = {}, {}
    for a, v in practice.attacks.items():
        total[v["family"]] = total.get(v["family"], 0) + 1
        hit[v["family"]] = hit.get(v["family"], 0) + (status[a] == "matched")
    mine = replace(practice, attacks={a: v for a, v in practice.attacks.items() if status[a] == "matched"})
    return Final(tuple(features), tuple(names), one, status, all(2 * hit[f] >= total[f] for f in total),
                 S.score(one, full, mine, cfg) if mine.attacks else None)


def choose(finals: list, kl, cfg) -> Final | None:
    """The best set of one group.

    Sets with enough matched attacks come first. If there is none, the most matched attacks win, then the most families
    with a match, because a family without a match has no value. Then section 4 decides, on the matched attacks."""
    group = [f for f in finals if f.enough]
    if not group:
        group = [f for f in finals if f.score]
        most = max(((len(f.matched), len(f.score.value)) for f in group), default=None)
        group = [f for f in group if (len(f.matched), len(f.score.value)) == most]
    if not group:
        return None
    by_set = {f.features: f for f in group}
    rows = [Q.Scored(f.features, f.score, "", 0) for f in group]
    best = Q.best_of(rows, lambda features: kl(features, by_set[features].matched), cfg)
    for row in rows:
        by_set[row.features].kl = row.kl
    return by_set[best.features]


def all_seeds(sets: list, measure, cfg) -> dict:
    """features -> its Measure over all seeds. measure: list of (features, seed) -> list of Measure, in that order."""
    seeds = P.require(cfg, "selection.seeds")
    jobs = [(s, seed) for s in sets for seed in seeds]
    done = measure(jobs)
    if [(m.features, m.seeds) for m in done] != [(s, (seed,)) for s, seed in jobs]:
        raise ValueError("measure did not return the sets and seeds that were asked")
    return {s: S.pool(done[i * len(seeds):(i + 1) * len(seeds)]) for i, s in enumerate(sets)}


def final_choice(scored: list, selectors: dict, measure, kl, practice: S.Practice, cfg) -> dict:
    """size -> Choice.

    scored: Result.scored of the search. selectors: named_sets. measure: as in all_seeds.
    kl: (features, names of attacks) -> KL_score with seed 0 on these attacks."""
    everything = tuple(sorted(practice.attacks))
    full = tuple(features_for(cfg))
    top = {k: [s.features for s in top_sets(scored, k, lambda f: kl(f, everything), cfg)] for k in Q.SIZES}
    sets = list(dict.fromkeys([full, *(s for k in Q.SIZES for s in [*top[k], *selectors[k].values()])]))
    pooled = all_seeds(sets, measure, cfg)

    out = {}
    for k in Q.SIZES:
        if not top[k]:
            raise SystemExit(f"the search has no set of {k} features")
        names = {s: [n for n, t in selectors[k].items() if t == s] for s in selectors[k].values()}
        ours = [settle(s, (), pooled[s], pooled[full], practice, cfg) for s in top[k]]
        theirs = [settle(s, n, pooled[s], pooled[full], practice, cfg) for s, n in names.items()]
        star, opponent = choose(ours, kl, cfg), choose(theirs, kl, cfg)
        out[k] = Choice(star, opponent, bool(star and opponent and star.features == opponent.features), ours, theirs)
    return out
