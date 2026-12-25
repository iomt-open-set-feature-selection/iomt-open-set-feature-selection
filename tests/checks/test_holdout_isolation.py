"""No committed ranking lists its held-out family among its training families."""
import json

import pytest

from iomt.paths import RESULTS

FILES = sorted((RESULTS / "rankings").glob("*.json"))


@pytest.mark.skipif(not FILES, reason="no rankings yet")
def test_holdout_isolation():
    for f in FILES:
        r = json.loads(f.read_text(encoding="utf-8"))
        assert r["held_out_family"] not in r["trained_on_families"], f.name
        assert f.name == f"{r['selector']}__holdout-{r['held_out_family']}.json"