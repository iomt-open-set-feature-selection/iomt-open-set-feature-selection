"""A9 section 9: block-score quantiles, tuning part against audit part, at k = 39 and seed 0. Descriptive only.

    python -m iomt.validity.score_quantiles

It reads the saved base pass of run_length_k run. It stops unless A9 and A10 are signed, the tree is clean, the RQ6
blind file and run_length_k_pairs.csv are committed and made under this A10 (run_length_k.check_rq6), and the pass is
from the commit of that table, made under A9 and A10, and audits the 4 cameras and 6 controls.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from iomt import protocol as P
from iomt.paths import AGG, ensure
from iomt.validity import run_length_k as K
from iomt.validity import self_audit as S

OUT = "score_quantiles.csv"
QUANTILES = (0.5, 0.9, 0.99, 1 - 1 / 180)


def quantile_rows(devices: dict) -> list[dict]:
    """One row per device and q. tuning_blocks_beyond and audit_blocks_beyond count the blocks of a part above the
    quantile of that same part; the two extra_ columns are cross counts: they use
    the quantile of the other part."""
    rows = []
    for device, saved in devices.items():
        tune, audit = (np.concatenate(saved[part]) for part in ("tune", "audit"))
        for q in QUANTILES:
            q_tune, q_audit = np.quantile(tune, q), np.quantile(audit, q)
            rows.append({"device_id": device, "q": q, "q_tuning": q_tune, "q_audit": q_audit, "ratio": q_audit / q_tune,
                         "tuning_blocks_beyond": int((tune > q_tune).sum()),
                         "audit_blocks_beyond": int((audit > q_audit).sum()),
                         "extra_audit_blocks_beyond_q_tuning": int((audit > q_tune).sum()),
                         "extra_tuning_blocks_beyond_q_audit": int((tune > q_audit).sum())})
    return rows


def main():
    rev, plan, a10 = S.guard()
    pairs = AGG / "run_length_k_pairs.csv"
    K.check_rq6(rev, a10, AGG / S.OUT, pairs)       # so only after the RQ6 blind file is committed
    cfg = P.load()
    job = ("none", "none", K.K_FULL, 0)
    passes_sha, _ = S.check_passes([job], K.RAW, plan, a10, cfg)
    if set(pd.read_csv(pairs, dtype=str).git_sha) != {passes_sha}:
        raise SystemExit(f"the saved pass is not from the commit of {pairs.name}")
    roles, excluded = K.device_roles(), set(P.require(cfg, "validity.audit_excluded_roles"))
    devices = K.read_pass(*job, folder=K.RAW)["devices"]
    table = pd.DataFrame(quantile_rows({d: v for d, v in devices.items() if roles.get(d) not in excluded}))
    ensure(AGG)
    K._replace(AGG / OUT, lambda tmp: table.assign(protocol_sha256=P.sha256(), plan_sha256=plan, a10_sha256=a10,
                                               passes_git_sha=passes_sha).to_csv(tmp, index=False))
    print(table.to_string(index=False))


if __name__ == "__main__":
    main()
