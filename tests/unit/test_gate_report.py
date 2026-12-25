"""handoff.gate_report on small synthetic artefacts: header, kept sections, new lines."""
import json

import pandas as pd

from iomt import handoff, protocol as P


def write(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")


def setup_items_1_to_5(tmp_path, monkeypatch):
    for mod, names in ((handoff, ("STAGE1", "AUDIT", "AGG")),):
        for n in names:
            monkeypatch.setattr(mod, n, tmp_path)
    write(tmp_path / "device_inventory.json", {"n_usable_streams": 1, "usable_device_ids": ["dev_a"]})
    write(tmp_path / "attack_inventory.json", {"passes": False, "per_family": {"recon": {"attacks": 31}},
          "amended_gate3": {"status": "complete", "n_families_with_enough": 3, "recorded_families_enough": 2,
                            "ramp_attacks": {"ramp_syn_flood": 11}, "passes": True}})
    write(tmp_path / "block_size.json", {"block_windows": 10, "block_seconds": 10.0, "devices_above_threshold_at_block": ["dev_a"],
          "mean_abs_acf_at_block": {"dev_a": 0.2}, "per_device": {"dev_a": {"mean_abs_acf_lag1": {"1": 0.1}}}})
    write(tmp_path / "gate5_run_length.json", {"passes": True, "calibration": {"method": "contiguous"},
          "pooled": {k: {"ratio": 0.9, "alarms": 5, "measured_arl_blocks": 80.0, "nominal_arl_blocks": 180.0}
                     for k in ("conformal_e/calibrated", "conformal_e/calibrated_audited", "conformal_e/theory")},
          "detectors": {"conformal_e": {"verdict": "pass", "passed": 1, "audited": 1, "failed": [], "inconclusive": []}}})
    write(tmp_path / "gate5_calibration_study.json", {"chosen_label": "contiguous",
          "pooled_all_devices": {"would_choose_label": "mbb30"}})
    pd.DataFrame({"device_id": ["dev_a"], "score_block_acf1_audit": [0.4]}).to_csv(tmp_path / "run_length.csv", index=False)
    monkeypatch.setattr(handoff, "manifest", lambda: {"streams": {}})


def test_gate_report(tmp_path, monkeypatch):
    setup_items_1_to_5(tmp_path, monkeypatch)
    cfg = P.load()
    handoff.gate_report(cfg)
    text = (tmp_path / "GATE_REPORT.md").read_text(encoding="utf-8")
    assert f"frozen on {cfg['frozen_on']}" in text and "draft, not frozen" not in text
    cfg["frozen_on"] = None
    handoff.gate_report(cfg)
    assert "draft, not frozen" in (tmp_path / "GATE_REPORT.md").read_text(encoding="utf-8")
    for kept in ("### Item 2: excluded features", "## Closer review (B, 26 Oct 2026)", "## Autocorrelation per device",
                 "Amended gate 3 count (changelog A1, complete): 3 families", "choose contiguous",
                 "would choose mbb30", "test_enough_non_flood_classes", "test_block_size_below_threshold_on_every_device",
                 "`usable_windows`"):
        assert kept in text, kept
    assert "For the protocol freeze" not in text
    assert "| 6 | MISSING | results/stage1/gate6_phases.json not found |" in text
    assert "A ran the closer" not in text and "Gate 6 is B's item" not in text
    assert "Item 6 (phase separation)" not in text


CLOSER = "Gate 6 is B's item; A ran the closer (22 Dec 2026): 0 differences against B's committed result."


def gate6_report(tmp_path, monkeypatch, devices, sha=None, perm=True):
    setup_items_1_to_5(tmp_path, monkeypatch)
    sha = sha or P.sha256(handoff.REPO_ROOT / "protocol" / "gate6.yaml")
    write(tmp_path / "gate6_phases.json", {"rule_sha256": sha, "block_windows": 10,
                                           "permutation_run": perm, "devices": devices})
    handoff.gate_report(P.load())
    return (tmp_path / "GATE_REPORT.md").read_text(encoding="utf-8")


def dev(status, passed, n_phases):
    return {"status": status, "score": 0.7, "p_value": 0.01, "passed": passed, "phases": list("abcd"[:n_phases])}


def sha8():
    return P.sha256(handoff.REPO_ROOT / "protocol" / "gate6.yaml")[:8]


def test_gate_report_item_6_pass(tmp_path, monkeypatch):
    text = gate6_report(tmp_path, monkeypatch, {
        "cam": dev("tested", True, 3), "pager": dev("tested", True, 2), "hub": dev("tested", False, 3),
        "phone": dev("not_testable", False, 0)})
    assert ("| 6 | PASS | 1 pass with >= 3 phases (cam); 1 pass with fewer (pager); 1 fail; "
            f"1 not testable (phone); rule {sha8()}; permutations run |") in text
    assert CLOSER in text


def test_gate_report_item_6_fail_when_only_two_phase_devices_pass(tmp_path, monkeypatch):
    text = gate6_report(tmp_path, monkeypatch, {
        "pager": dev("tested", True, 2), "hub": dev("tested", False, 3)})
    assert ("| 6 | FAIL | 0 pass with >= 3 phases (none); 1 pass with fewer (pager); 1 fail; "
            f"0 not testable (none); rule {sha8()}; permutations run |") in text


def test_gate_report_item_6_fail_without_permutations(tmp_path, monkeypatch):
    text = gate6_report(tmp_path, monkeypatch, {"cam": dev("tested", True, 3), "hub": dev("tested", None, 3)}, perm=False)
    assert ("| 6 | FAIL | 1 pass with >= 3 phases (cam); 0 pass with fewer (none); 0 fail; 1 not decided (hub); "
            f"0 not testable (none); rule {sha8()}; permutations not run |") in text


def test_gate_report_item_6_fail_on_stale_rule(tmp_path, monkeypatch):
    text = gate6_report(tmp_path, monkeypatch, {"cam": dev("tested", True, 3)}, sha="4d65341f" + "0" * 56)
    assert ("| 6 | FAIL | 1 pass with >= 3 phases (cam); 0 pass with fewer (none); 0 fail; "
            "0 not testable (none); rule sha stale (4d65341f); permutations run |") in text
