"""The contiguous check of A9 section 8 (e). Synthetic data only; test 2 reads the committed rankings."""
from itertools import product

import numpy as np
import pandas as pd
import pytest

import delay_world as W
from iomt import protocol as P
from iomt.experiments import contiguous_check as C
from iomt.experiments import delay as D
from iomt.validity import run_length_k as K


def test_the_calibration_is_the_contiguous_candidate():
    assert C.calibration(P.load()) == {"method": "contiguous"}


def test_a_protocol_without_the_candidate_stops():
    cfg = P.load()
    cfg["detectors"]["calibration"]["candidates"] = [W.CALIB]
    with pytest.raises(SystemExit, match="not exactly one contiguous"):
        C.calibration(cfg)


def test_the_expected_passes_are_155():
    cfg = P.load()
    got = C.expected(cfg)
    assert len(got) == 155
    assert sorted(key for key in got if key[2] == 39) == [("none", "none", 39, s) for s in range(5)]
    assert sum(key[1] == "recon" and key[2] < 39 for key in got) == 150
    assert got.items() <= D.expected_passes(cfg).items()


# --- by hand: the full grid ---------------------------------------------------------------------

def by_hand(alarms=lambda device: 10):
    """12 recon attacks, one on each device, and one attack of another family. rho rises with the attack.

    alarms: the alarm count of a device below k = 39; at k = 39 each device has 10."""
    cfg = P.load()
    selectors = P.require(cfg, "selection.selectors")
    ks = [k for k in P.require(cfg, "selection.k_grid") if k < 39]
    arms = [("none", 39), *product(selectors, ks)]
    delays, pooled, attacks = [], [], [{"attack_id": "other", "device_id": "d00", "family": "arp_spoofing"}]
    for i in range(12):
        attack, device = f"x{i:02d}", f"d{i:02d}"
        attacks.append({"attack_id": attack, "device_id": device, "family": "recon"})
        for selector, k in arms:
            held = "none" if k == 39 else "recon"
            delays += [{"attack_id": attack, "device_id": device, "family": "recon", "held_out_family": held,
                        "detector": "conformal_e", "selector": selector, "k": k, "seed": seed,
                        "delay_s": 100.0 if k == 39 else 110.0 + 5 * i, "detected_within_horizon": True,
                        "censoring_value_s": 1800.0, "delay_origin_t": 0.0, "attacker_active_s": 1800.0,
                        "observable_s": 3600.0} for seed in P.require(cfg, "selection.seeds")]
            n = 10 if k == 39 else alarms(device)
            pooled.append({"device_id": device, "detector": "conformal_e", "selector": selector,
                           "held_out_family": held, "k": k, "audit_blocks": 1000, "alarms": n, "E": 40.0,
                           "ratio": 1000 / n / 100, "false_alarms_per_hour": 1.0, "calibration_reached": True,
                           "not_confirmed": False})
    attacks = pd.DataFrame(attacks).assign(counts=True, capture_id=lambda t: t.attack_id,
                                           first_attacker_packet_after_capture_start_s=0.5)
    # in another order than the tests, and with rows of another analysis: only (selector, k) may join them
    rq1 = pd.DataFrame([{"analysis": analysis, "selector": s, "k": k, "n_admitted": j, "n": 100 * j + extra,
                         "n_devices": 7, "devices": f"{s}{k}", "ratio_median": 1.5, "hl_ratio": 1.25,
                         "hl_ci_low": 1.0, "hl_ci_high": 2.0, "p_diff_holm": 0.01, "p_tost_holm": 0.5,
                         "diff_result": "H0 rejected", "tost_result": "equivalence not shown"}
                        for analysis, extra in (("secondary", 1), ("primary", 0))
                        for j, (s, k) in enumerate(reversed(list(product(selectors, ks))))])
    pairs = K.pairs(pd.DataFrame(pooled), K.band_from(cfg))
    return pd.DataFrame(delays), pairs, attacks, rq1


def test_the_30_tests_by_hand():
    cfg = P.load()
    delays, pairs, attacks, rq1 = by_hand()
    rho, table = C.result(cfg, delays, pairs, attacks, rq1)
    assert len(table) == 30 and set(table.detector) == {"conformal_e"} and set(table.family) == {"recon"}
    assert set(table.n) == {12}
    assert table.p_diff_holm.tolist() == pytest.approx([30 * 2 / 4096] * 30)        # 0.0146
    assert set(table.diff_result) == {"H0 rejected"}
    assert set(table.analysis) == {"contiguous_calibration"} and set(table.calibration) == {"contiguous"}
    assert set(table.audit_split) == {"not blind (seen 11 Nov, protocol f5db6416, commit 8e0df96)"}
    assert len(rho) == 12 * 30 and set(rho.detector) == {"conformal_e"} and set(rho.family) == {"recon"}
    want = rq1[rq1.analysis == "primary"].set_index(["selector", "k"])
    for row in table.to_dict("records"):
        primary = want.loc[(row["selector"], row["k"])]
        assert {c: row[f"primary_{c}"] for c in C.PRIMARY_COLUMNS} == {c: primary[c] for c in C.PRIMARY_COLUMNS}


def test_a_device_outside_the_band_leaves_the_test():
    """At k = 39 each device has 10 alarms. 8 alarms give the ratio 1.25 (in the band), 7 give 1.43."""
    cfg = P.load()
    rho, table = C.result(cfg, *by_hand(lambda device: 7 if device == "d11" else 8))
    assert cfg == P.load()                                                  # the caller's cfg is not changed
    assert set(rho.status[rho.device_id == "d11"]) == {"unmatched_band"}
    assert set(rho.status[rho.device_id != "d11"]) == {"matched"}
    assert set(table.n) == {11} and not table.devices.str.contains("d11").any()
    assert table.primary_n.tolist() == C.result(cfg, *by_hand())[1].primary_n.tolist()
