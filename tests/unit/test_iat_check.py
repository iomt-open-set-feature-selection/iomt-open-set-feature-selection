"""The IAT check of A10 part o. Synthetic data only; tests 1 and 2 read the committed rankings."""
import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt import protocol as P
from iomt.contracts import features_for
from iomt.experiments import delay as D
from iomt.experiments import iat_check as I
from iomt.validity import run_length_k as K

SIX = {"ARP", "Rate", "ack_count", "IPv", "Number", "Tot sum"}


def test_the_next_feature_takes_the_place_of_iat():
    cfg = P.load()
    assert I.features(cfg) == [f for f in features_for(cfg) if f in SIX]        # protocol order
    assert "IAT" in features_for(cfg)                                           # the 39 keep it


def test_a_dropped_feature_outside_the_top_6_stops(monkeypatch):
    monkeypatch.setattr(I, "DROPPED", "Tot sum")                                # rank 7
    with pytest.raises(SystemExit, match="not in the top 6"):
        I.features(P.load())


def by_hand():
    """Five recon attacks: rho 1, 2, 8, one on an unmatched device (rho 100) and one censored in both arms."""
    delays = {"x1": (10.0, 10.0), "x2": (20.0, 10.0), "x3": (80.0, 10.0), "x4": (1000.0, 10.0), "x5": (np.nan, np.nan)}
    attacks = pd.DataFrame([{"attack_id": a, "device_id": f"d{a}", "family": "recon", "counts": True,
                             "capture_id": a, "first_attacker_packet_after_capture_start_s": 0.5} for a in delays]
                           + [{"attack_id": "other", "device_id": "dx1", "family": "arp_spoofing", "counts": True,
                               "capture_id": "other", "first_attacker_packet_after_capture_start_s": 0.5}])
    rows, pairs = [], []
    for a, (low, full) in delays.items():
        for selector, k, delay in ((I.SELECTOR, 6, low), ("none", 39, full)):
            rows += [{"attack_id": a, "device_id": f"d{a}", "family": "recon",
                      "held_out_family": "recon" if k == 6 else "none", "detector": "conformal_e",
                      "selector": selector, "k": k, "seed": seed, "delay_s": delay,
                      "detected_within_horizon": not np.isnan(delay), "censoring_value_s": 1800.0,
                      "delay_origin_t": 0.0, "attacker_active_s": 1800.0, "observable_s": 3600.0} for seed in (0, 1)]
        zero = a == "x4"
        pairs.append({"device_id": f"d{a}", "detector": "conformal_e", "selector": I.SELECTOR,
                      "held_out_family": "recon", "k": 6, "status": "unmatched_zero_alarms" if zero else "matched",
                      "alarms": 0 if zero else 10, "alarms_39": 10, "ratio": np.inf if zero else 1.0, "ratio_39": 1.0,
                      "false_alarms_per_hour": 1.0, "false_alarms_per_hour_39": 1.0, "not_confirmed": False})
    cell = {"detector": "conformal_e", "selector": I.SOURCE, "family": "recon", "k": 6, "analysis": "primary",
            "n_admitted": 9, "n_censored_both": 1, "n_censored_num_only": 2, "n_censored_den_only": 3, "n": 8,
            "ratio_median": 1.5, "hl_ratio": 1.25, "n_devices": 7, "devices": "a;b", "p_diff": 0.01}
    rq1 = pd.DataFrame([cell, cell | {"analysis": "secondary", "n": 99}, cell | {"k": 12, "n": 98}])
    return pd.DataFrame(rows), pd.DataFrame(pairs), attacks, rq1


def test_result_by_hand():
    delays, pairs, attacks, rq1 = by_hand()
    cfg = W.test_cfg()
    rho, table = I.result(cfg, delays, pairs, attacks, rq1)
    assert cfg == W.test_cfg()                                                  # the caller's cfg is not changed
    assert rho.attack_id.tolist() == ["x1", "x2", "x3", "x4", "x5"]
    assert rho.status.tolist() == ["matched"] * 3 + ["unmatched_zero_alarms", "matched"]
    assert table.selector.tolist() == [I.SOURCE, I.SELECTOR] and table.k.tolist() == [6, 6]
    assert not [c for c in table.columns if c.startswith("p_")]
    primary, new = table.to_dict("records")
    assert {c: primary[c] for c in I.CELL_COLUMNS} == {c: rq1.iloc[0][c] for c in I.CELL_COLUMNS}
    assert (new["n_admitted"], new["n_censored_both"], new["n"], new["ratio_median"]) == (4, 1, 3, 2.0)
    assert new["hl_ratio"] == pytest.approx(2 ** 1.25)
    assert (new["n_devices"], new["devices"]) == (3, "dx1;dx2;dx3")


@pytest.mark.parametrize("change", [lambda t: t[t.analysis != "primary"], lambda t: pd.concat([t, t.iloc[:1]])])
def test_the_primary_row_must_be_exactly_one(change):
    delays, pairs, attacks, rq1 = by_hand()
    with pytest.raises(SystemExit, match="not exactly one primary row"):
        I.result(W.test_cfg(), delays, pairs, attacks, change(rq1))


def test_the_selector_index_shares_no_draws():
    assert I.SELECTOR_INDEX == 26                                               # A10 part o
    assert I.SELECTOR_INDEX not in range(len(P.require(P.load(), "selection.selectors")))
    assert I.SELECTOR_INDEX not in D.REFERENCE_INDEX.values()
