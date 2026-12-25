"""first_delay against the independent reference (delay_reference.py, written from the rule text) on random cases,
with the same uniform draws. The score styles are those of the coordinator's comparison."""
from collections import Counter

import numpy as np
import pytest

from delay_reference import reference_delay
from iomt import protocol as P
from iomt.detectors import make
from iomt.experiments import delay as D


@pytest.mark.parametrize("name", ["conformal_e", "cusum", "threshold"])
def test_first_delay_agrees_with_the_reference(cfg, name):
    seen = Counter()
    for i in range(300):
        r = np.random.default_rng([7, i])

        def scores(n, shift=0.0):
            x = r.normal(size=n) + shift                        # smooth, tied, mostly zero, and a random walk
            return [x, np.round(x, 1), np.where(r.random(n) < .05, np.abs(x), 0.0),
                    np.round(np.cumsum(x) * .05 + x, 2)][i % 4]

        n = int(r.choice([r.integers(1, 60), r.integers(60, 500), r.integers(500, 2700)]))
        o = int(r.integers(0, n))
        ref, lead = scores(int(r.integers(5, 80))), scores(359)
        capture = scores(n // 10, float(r.choice([0, 0, .5, 2])))
        if len(capture) and r.random() < .5:
            capture[min(o // 10, len(capture) - 1):] += 1.5
        h = {"conformal_e": r.uniform(20, 250), "cusum": r.uniform(1, 12), "threshold": r.uniform(.5, 4)}[name]
        if name == "threshold" and r.random() < .3:             # exact ties with the threshold
            h = float((max(capture.max() if len(capture) else 0, lead.max()) - ref.mean()) / (ref.std() or 1.0))
        c, key = D.censor_seconds(n, o, cfg), (i % 5, i % 40, i % 5, i % 3, 6)
        got = D.first_delay(make(name, cfg).fit_reference(ref), h, np.concatenate([lead, capture]), o // 10, o % 10, c,
                            D.delay_rng(*key))
        want = reference_delay(name, P.require(cfg, "detectors"), list(ref), h, list(lead), list(capture), o, n,
                               list(D.delay_rng(*key).random(359 + len(capture))))
        assert (None if got["censored"] else got["delay_s"], got["censoring_value_s"], got["pre_origin_alarms"]) == (
            want["delay_s"], want["censoring_value_s"], want["pre_origin_alarms"]), i
        seen.update(detected=want["detected"], missed=not want["detected"], pre_origin=want["pre_origin_alarms"] > 0,
                    partial_block=o // 10 >= n // 10)
    assert min(seen[k] for k in ("detected", "missed", "pre_origin", "partial_block")) > 0, seen
