"""RQ4: run the search and the final choice for one exam family (amendment A14).

    python -m iomt.selection.rq4 hash                       # the hash for the CHANGELOG row of this code
    python -m iomt.selection.rq4 run --exam recon --jobs 4  # search, random sets (recon), final choice
    python -m iomt.selection.rq4 repeat --exam recon        # A: repeat the final choice from the saved list, and compare

`run` and `repeat` stop unless A14 and this code are signed in the CHANGELOG and everything is committed. Recon is the
first exam family: the other two wait until its choice is committed. Each measured set is saved under results/raw/rq4,
so a stopped run goes on where it stopped. Do not commit while it runs: the saved sets belong to one commit.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import os
import pickle
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from multiprocessing import get_context

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.selection import delay_score as S
from iomt.selection import final as F
from iomt.selection import random_sets as R
from iomt.selection import search as Q
from iomt.streams import load
from iomt.validity import run_length as RL
from iomt.validity import run_length_k as K

A14 = "protocol/analysis_plan_amendment_a14.md"
CODE = tuple(f"src/iomt/selection/{name}.py" for name in ("delay_score", "search", "final", "random_sets", "rq4")) \
    + ("src/iomt/info/kl.py",)
ROW = "RQ4 search code"                             # the CHANGELOG row that holds code_manifest's hash
FIRST = "recon"                                     # A14 section 3
GATE5 = "results/aggregated/run_length.csv"
TABLES = ("sets", "path", "final", "choice")
S_STAR, RANDOM = 27, 28                             # selector indexes of the exam (A14 sections 7 and 8)


# --- what must be true before a run -------------------------------------------------------------

def code_manifest(rev: str) -> bytes:
    """One line per code file, 'hash  path', at commit rev. Its own SHA-256 is the hash of the CHANGELOG row."""
    lines = []
    for path in CODE:
        data = K._head(rev, path)
        if data is None:
            raise SystemExit(f"{path} is not committed at HEAD")
        sha = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
        lines.append(f"{sha}  {path}\n")
    return "".join(lines).encode()


def table_path(exam: str, name: str):
    return K.REPO_ROOT / "results" / "aggregated" / f"rq4_{name}__exam-{exam}.csv"


def guard(exam: str, repeat: bool, cfg) -> dict:
    """Stop unless this run is allowed, at one resolved HEAD. Returns the tags of the run."""
    if exam not in K.families(cfg):
        raise SystemExit(f"{exam!r} is not an attack family")
    rev = K._git("rev-parse", "HEAD")
    K.check_ready(rev, need_rankings=True)
    plan = K._head(rev, A14)
    if plan is None:
        raise SystemExit(f"{A14} is not committed at HEAD")
    tags = {"protocol_sha256": P.sha256(), "a14_sha256": K._signed_sha(rev, plan, "A14"),
            "code_sha256": K._signed_sha(rev, code_manifest(rev), ROW), "git_sha": rev}
    mine = [table_path(exam, name) for name in TABLES]
    if repeat:
        for path in mine:
            K.require_committed(rev, path)
    # on disk, only the choice counts: it is written last, so a run that stopped between the tables can finish
    elif table_path(exam, "choice").exists() or any(
            K._head(rev, path.relative_to(K.REPO_ROOT).as_posix()) is not None for path in mine):
        raise SystemExit(f"a result for the exam family {exam} exists already: A14 allows one search")
    if exam != FIRST:
        for name in TABLES:
            K.require_committed(rev, table_path(FIRST, name))
    return tags


def check_gate5(full: S.Measure) -> None:
    """The thresholds of 39 features with seed 0 must be those of gate 5: the same test as `run_length_k reproduce`, for
    the devices and the detector of this run."""
    old = D.committed_csv(K.GATE5_COMMIT, GATE5)
    old = old[(old.detector == S.DETECTOR) & (old.threshold_mode == "calibrated")].set_index("device_id").threshold
    for (dev, _), (h, _) in full.threshold.items():
        if dev not in old or not np.isclose(h, old[dev], rtol=1e-9, atol=0):
            raise SystemExit(f"{dev}: the threshold with all features is not that of gate 5 on this computer")


# --- measuring, with saved results and several processes ----------------------------------------

_worker: tuple = ()


def _start(path: str) -> None:
    global _worker
    with open(path, "rb") as f:
        _worker = pickle.load(f)


def _measure(job) -> S.Measure:
    practice, cfg, calib = _worker
    return S.measure(practice, list(job[0]), job[1], cfg, calib)


def _pack(m: S.Measure) -> dict:
    return {"features": list(m.features), "seed": int(m.seeds[0]), "delay": {a: float(d) for a, d in m.delay.items()},
            "alarms": {d: int(n) for d, n in m.alarms.items()},
            "threshold": {d: [float(h), bool(ok)] for (d, _), (h, ok) in m.threshold.items()}}


def _unpack(x: dict) -> S.Measure:
    return S.Measure(tuple(x["features"]), (x["seed"],), x["delay"], x["alarms"],
                     {(d, x["seed"]): tuple(v) for d, v in x["threshold"].items()})


class Measurer:
    """with Measurer(...) as m: m(list of (features, seed)) -> list of Measure, in the same order.

    A set has its own random numbers, so the number of processes changes no result. Every result is saved at once."""

    def __init__(self, practice: S.Practice, cfg, calib, tags: dict, folder, jobs: int = 1):
        self.data, self.tags, self.folder, self.jobs = (practice, cfg, calib), tags, folder, jobs
        self.pool, self.file, self.have = None, None, {}

    def __enter__(self):
        if self.jobs > 1:
            # by file: through the spawn pipe, the parent blocks for ever if a starting worker dies (run_length_k)
            handle, self.file = tempfile.mkstemp(prefix="rq4_", suffix=".pkl")
            with os.fdopen(handle, "wb") as f:
                pickle.dump(self.data, f, protocol=pickle.HIGHEST_PROTOCOL)
            # the workers inherit these before they import numpy
            os.environ.update(dict.fromkeys(("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"), "1"))
            os.environ["LOKY_MAX_CPU_COUNT"] = str(max(1, os.cpu_count() // self.jobs))
            self.pool = ProcessPoolExecutor(self.jobs, mp_context=get_context("spawn"), initializer=_start,
                                            initargs=(self.file,))
        return self

    def __exit__(self, kind, *_):
        if self.pool:
            if kind is not None:                    # an error or Ctrl+C: end the running sets too
                for p in list((self.pool._processes or {}).values()):
                    p.terminate()
            self.pool.shutdown(cancel_futures=True)
        if self.file:
            with contextlib.suppress(OSError):
                os.remove(self.file)

    def path(self, job):
        name = hashlib.sha256(";".join(job[0]).encode()).hexdigest()[:16]
        return self.folder / f"k{len(job[0])}__{name}__s{job[1]}.json"

    def _keep(self, job, m: S.Measure) -> None:
        D.write_checkpoint(self.path(job), self.tags, [_pack(m)])
        self.have[job] = m

    def __call__(self, jobs: list) -> list:
        global _worker
        jobs = [(tuple(s), seed) for s, seed in jobs]
        for job in jobs:
            if job not in self.have and (saved := D.read_checkpoint(self.path(job), self.tags)):
                m = _unpack(saved[0])
                if (m.features, m.seeds) == (job[0], (job[1],)):
                    self.have[job] = m
        todo = [job for job in dict.fromkeys(jobs) if job not in self.have]
        if self.pool:
            try:
                for done in as_completed(asked := {self.pool.submit(_measure, job): job for job in todo}):
                    self._keep(asked[done], done.result())
            except BrokenProcessPool:
                raise SystemExit("a worker process stopped (out of memory?): use a smaller --jobs") from None
        else:
            _worker = self.data
            for job in todo:
                self._keep(job, _measure(job))
        return [self.have[job] for job in jobs]


# --- the third score ----------------------------------------------------------------------------

def load_kl(rev: str, practice: S.Practice, cfg) -> dict:
    """attack -> (its device, its attacker windows), with the windows of A12: the rows that the index names."""
    from iomt.info.kl import Device
    feats = features_for(cfg)
    index = D.committed_csv(rev, D.FEATURE_INDEX)
    devices, out = {}, {}
    for name in sorted({a["device_id"] for a in practice.attacks.values()}):
        parts = []
        for r in index[(index.kind == "benign") & (index.device_id == name)].itertuples():
            frame = D.read_stream(load.PROCESSED / r.file, r.sha256, ["t_abs", *feats])
            parts.append((frame.t_abs.iloc[0], frame[feats].iloc[int(r.row_start):int(r.row_end)].to_numpy(float)))
        devices[name] = Device(np.vstack([x for _, x in sorted(parts, key=lambda part: part[0])]), feats)
    for r in index[(index.kind == "attack") & index.attack_id.isin(list(practice.attacks))].itertuples():
        x = practice.attacks[r.attack_id]["capture"][feats].iloc[int(r.row_start):int(r.row_end)].to_numpy(float)
        out[r.attack_id] = devices[r.device_id], x
    return out


class ThirdScore:
    """kl(features, names of attacks): the mean KL_score over the attacks of a family, for its smallest family."""

    def __init__(self, data: dict, practice: S.Practice, tags: dict, folder):
        self.data, self.tags, self.folder, self.have = data, tags, folder, {}
        self.family = {a: v["family"] for a, v in practice.attacks.items()}
        # by device: kl_score keeps its last fits, so each device is fitted once
        self.order = sorted(data, key=lambda a: (practice.attacks[a]["device_id"], a))

    def values(self, features: tuple) -> dict:
        """attack -> KL_score with seed 0."""
        if features not in self.have:
            name = hashlib.sha256(";".join(features).encode()).hexdigest()[:16]
            path = self.folder / f"kl__k{len(features)}__{name}.json"
            saved = D.read_checkpoint(path, self.tags)
            if not saved or saved[0]["features"] != list(features):
                from iomt.info.kl import kl_score
                found = {a: float(kl_score(*self.data[a], features, (0,))) for a in self.order}
                saved = [{"features": list(features), "kl": found}]
                D.write_checkpoint(path, self.tags, saved)
            self.have[features] = saved[0]["kl"]
        return self.have[features]

    def __call__(self, features: tuple, attacks) -> float:
        values, groups = self.values(tuple(features)), {}
        for a in attacks:
            groups.setdefault(self.family[a], []).append(values[a])
        return min(float(np.mean(v)) for v in groups.values())


# --- the tables ---------------------------------------------------------------------------------

def score_cells(s: S.Score | None, families) -> dict:
    return {"first_score": round(s.first * S.STEP, 2) if s else None,
            "second_score": round(s.second * S.STEP, 2) if s else None, "kl_score": None,
            **{f"false_alarm_ratio_{f}": s.ratio.get(f) if s else None for f in families},
            "allowed": s.allowed if s else None}


def sets_table(exam, scored: list, finals: list, measure, practice, cfg, rev) -> pd.DataFrame:
    """The saved list of A14 section 10: one row for each set and seed. scored: every set of seed 0, in order."""
    families = sorted({a["family"] for a in practice.attacks.values()})
    row = lambda s, seed, score: {"exam_family": exam, "step": s.step, "k": len(s.features),
                                  "features": ";".join(s.features), "source": s.source, "seed": seed,
                                  **score_cells(score, families)}
    rows = [row(s, 0, s.score) | {"kl_score": s.kl} for s in scored]
    first, full = {}, tuple(features_for(cfg))
    for s in scored:
        first.setdefault(s.features, s)
    for features in dict.fromkeys(f.features for f in finals):
        for seed in P.require(cfg, "selection.seeds"):
            if seed == 0:
                continue
            one, base = measure([(features, seed), (full, seed)])
            try:
                score = S.score(one, base, practice, cfg)
            except SystemExit:                      # no false alarm of 39 features with this seed alone: no ratio
                score = None
            rows.append(row(first[features], seed, score))
    return pd.DataFrame(rows).assign(git_sha=rev)


def read_sets(table: pd.DataFrame, families) -> list:
    """The Scored rows of seed 0 from a saved list, in order."""
    out = []
    for r in table[table.seed == 0].to_dict("records"):
        ratio = {f: float(r[f"false_alarm_ratio_{f}"]) for f in families}
        score = S.Score(round(r["first_score"] / S.STEP), round(r["second_score"] / S.STEP), {}, ratio,
                        bool(r["allowed"]), S.distance(ratio))
        out.append(Q.Scored(tuple(r["features"].split(";")), score, r["source"], int(r["step"]),
                            None if pd.isna(r["kl_score"]) else float(r["kl_score"])))
    return out


def final_rows(k, group, finals: list, chosen, families) -> list:
    rows = []
    for f in finals:
        cells = score_cells(f.score, families) | {"kl_score": f.kl}
        del cells["allowed"]                        # it always holds on the matched attacks (final.settle)
        rows.append({"k": k, "group": group, "features": ";".join(f.features), "selectors": ";".join(f.names),
                     "chosen": f is chosen, "enough_matched": f.enough, "n_matched": len(f.matched),
                     "matched": ";".join(f.matched), **cells,
                     **{f"log_ratio_{m}": f.score.value.get(m) if f.score else None for m in families}})
    return rows


def decide(exam, rows: list, random_rows: list, measure, kl, practice, cfg) -> tuple:
    """Section 6, and section 8 for recon: (final table, choice table, every set that was measured again)."""
    families = sorted({a["family"] for a in practice.attacks.values()})
    table, choice, finals = [], [], []
    for k, c in F.final_choice(rows, F.named_sets(exam, cfg), measure, kl, practice, cfg).items():
        table += final_rows(k, "search", c.search, c.star, families)
        table += final_rows(k, "selector", c.selectors, c.opponent, families)
        finals += c.search + c.selectors
        choice.append({"k": k, "s_star": ";".join(c.star.features) if c.star else None,
                       "b_star": ";".join(c.opponent.features) if c.opponent else None,
                       "b_star_selectors": ";".join(c.opponent.names) if c.opponent else None, "same": c.same,
                       "test": bool(c.star and c.opponent and not c.same), "s_star_index": S_STAR, "random": None,
                       "random_index": None})
    if random_rows:
        best, again = R.random_choice(random_rows, measure, kl, practice, cfg)
        table += final_rows(R.SIZE, "random", again, best, families)
        finals += again
        next(c for c in choice if c["k"] == R.SIZE).update(
            random=";".join(best.features) if best else None, random_index=RANDOM)
    return pd.DataFrame(table), pd.DataFrame(choice), finals


def same_table(a: pd.DataFrame, b: pd.DataFrame, columns) -> list[str]:
    """The columns that differ after a CSV round trip; floats with rtol 1e-9."""
    trip = lambda t: pd.read_csv(io.StringIO(t.to_csv(index=False)))
    a, b, bad = trip(a), trip(b), []
    if len(a) != len(b):
        return ["the number of rows"]
    for c in columns:
        if a[c].isna().all() and b[c].isna().all():
            continue
        if pd.api.types.is_float_dtype(a[c]) and pd.api.types.is_float_dtype(b[c]):
            ok = np.isclose(a[c], b[c], rtol=1e-9, atol=1e-12, equal_nan=True)
        else:
            ok = (a[c] == b[c]) | (a[c].isna() & b[c].isna())
        if not ok.all():
            bad.append(c)
    return bad


# --- the two commands ---------------------------------------------------------------------------

def start(exam: str, repeat: bool, jobs: int, cfg) -> tuple:
    """The guard, the data and the two measuring functions: (tags, practice, Measurer, kl)."""
    tags = guard(exam, repeat, cfg)
    if RL.block_size() != D.BLOCK:
        raise SystemExit("the block size is not 10 windows")
    practice = S.load_practice(tags["git_sha"], exam, cfg)
    folder = K.REPO_ROOT / "results" / "raw" / "rq4" / exam
    saved = tags | {"exam": exam}
    print(f"exam family {exam}: {len(practice.attacks)} practice attacks", flush=True)
    return (tags, practice, Measurer(practice, cfg, RL.chosen_calibration(cfg), saved, folder, jobs),
            ThirdScore(load_kl(tags["git_sha"], practice, cfg), practice, saved, folder))


def run(exam: str, jobs: int, cfg) -> None:
    tags, practice, measurer, kl = start(exam, False, jobs, cfg)
    everything, began = tuple(sorted(practice.attacks)), time.monotonic()

    def report(line):
        print(f"[{(time.monotonic() - began) / 60:6.1f} min] {line}", flush=True)
    with measurer as measure:
        full = measure([(tuple(features_for(cfg)), 0)])[0]
        check_gate5(full)
        S.score(full, full, practice, cfg)          # stops here if a family has no false alarm with 39 features
        report("the thresholds with all features are those of gate 5")
        scores = lambda sets: [S.score(m, full, practice, cfg) for m in measure([(s, 0) for s in sets])]
        found = Q.floating_search(scores, lambda s: kl(s, everything), Q.selector_sets(exam, cfg), cfg, report)
        report(f"search finished: {len(found.scored)} sets")
        randoms = R.random_search(exam, found.scored, scores, cfg) if exam == R.EXAM else []
        report(f"{len(randoms)} random sets scored")
        final, choice, finals = decide(exam, found.scored, randoms, measure, kl, practice, cfg)
        sets = sets_table(exam, found.scored + randoms, finals, measure, practice, cfg, tags["git_sha"])
    path = pd.DataFrame([p | {"features": ";".join(p["features"])} for p in found.path])
    tables = {"sets": sets, "path": path.assign(exam_family=exam, **tags),
              "final": final.assign(exam_family=exam, **tags), "choice": choice.assign(exam_family=exam, **tags)}
    table_path(exam, "sets").parent.mkdir(parents=True, exist_ok=True)
    for name in TABLES:                             # the choice is last: if it exists, the run has finished
        K._replace(table_path(exam, name), lambda tmp: tables[name].to_csv(tmp, index=False))
    report("wrote " + ", ".join(table_path(exam, name).name for name in TABLES))


def fresh_scores(saved: list, finals: list, full: S.Measure, measure, kl, practice, cfg) -> list:
    """The saved rows of the sets in finals, with the scores of this computer in place of the saved ones."""
    names, everything = {f.features for f in finals}, tuple(sorted(practice.attacks))
    return [Q.Scored(s.features, S.score(measure([(s.features, 0)])[0], full, practice, cfg), s.source, s.step,
                     None if s.kl is None else float(kl(s.features, everything))) for s in saved if s.features in names]


def repeat(exam: str, jobs: int, cfg) -> None:
    """Measure the sets of the final choice again on this computer and compare the result with the committed tables:
    the choice, the final table, and the rows of these sets in the saved list."""
    tags, practice, measurer, kl = start(exam, True, jobs, cfg)
    committed = {name: D.committed_csv(tags["git_sha"], table_path(exam, name).relative_to(K.REPO_ROOT).as_posix())
                 for name in TABLES}
    for name in ("path", "final", "choice"):
        for tag in ("protocol_sha256", "a14_sha256", "code_sha256"):
            if set(committed[name][tag]) != {tags[tag]}:
                raise SystemExit(f"{table_path(exam, name).name}: its {tag} is not the signed one")
    rows = read_sets(committed["sets"], sorted({a["family"] for a in practice.attacks.values()}))
    with measurer as measure:
        full = measure([(tuple(features_for(cfg)), 0)])[0]
        check_gate5(full)
        final, choice, finals = decide(exam, [s for s in rows if s.source != "random"],
                                       [s for s in rows if s.source == "random"], measure, kl, practice, cfg)
        sets = sets_table(exam, fresh_scores(rows, finals, full, measure, kl, practice, cfg), finals, measure,
                          practice, cfg, tags["git_sha"]).drop(columns="git_sha")
    listed = committed["sets"][committed["sets"].features.isin(sets.features)]
    bad = [f"{name}: {c}" for name, new, old in (("choice", choice, committed["choice"]),
                                                 ("final", final, committed["final"]), ("sets", sets, listed))
           for c in same_table(new, old, new.columns)]
    if bad:
        raise SystemExit("NOT the same as the committed result, so the exam does not start. It differs in: "
                         + ", ".join(bad))
    print(f"exam family {exam}: the same S* and B*, the same final table and the same scores of these sets")


def main(argv=None):
    ap = argparse.ArgumentParser(description="RQ4: delay-aware feature selection (amendment A14)")
    ap.add_argument("cmd", choices=["hash", "run", "repeat"])
    ap.add_argument("--exam")
    ap.add_argument("--jobs", type=int, default=1)
    a = ap.parse_args(argv)
    if a.cmd == "hash":
        manifest = code_manifest(K._git("rev-parse", "HEAD"))
        print(manifest.decode() + "hash for the CHANGELOG row: " + hashlib.sha256(manifest).hexdigest())
        return
    if a.jobs < 1 or not a.exam:
        ap.error("--exam is needed, and --jobs must be 1 or more")
    (run if a.cmd == "run" else repeat)(a.exam, a.jobs, P.load())


if __name__ == "__main__":
    main()
