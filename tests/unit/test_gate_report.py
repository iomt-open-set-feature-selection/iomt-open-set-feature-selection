"""handoff.gate_report on small synthetic artefacts: header, kept sections, new lines."""
import json

import pandas as pd

from iomt import handoff, protocol as P


def write(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")


def test_gate_report(tmp_path, monkeypatch):
    for mod, names in ((handoff, ("STAGE1", "AUDIT", "AGG")),):
        for n in names:
            monkeypatch.setattr(mod, n, tmp_path)
    write(tmp_path / "device_inventory.json", {"n_usable_streams": 1, "usable_device_ids": ["dev_a"]})
    write(tmp_path / "attack_inventory.json", {"passes": False, "per_family": {"recon": {"attacks": 31}},
          "amended_gate3": {"status": "complete", "n_families_with_enough": 3, "recorded_families_enough": 2,
                            "ramp_attacks": {"ramp_syn_flood": 11}, "passes": True}})
    write(tmp_path / "block_size.json", {"block_windows": 10, "block_seconds": 10.0, "devices_above_threshold_at_block": ["dev_a"],
          "mean_abs_acf_at_block": {"dev_a": 0.2}, "per_device": {"dev_a": {"mean_abs_acf_lag1": {"1": 0.1}}}})
    write(tmp_path / "gate_5_run_length.json", {"passes": True, "calibration": {"method": "contiguous"},
          "pooled": {k: {"ratio": 0.9, "alarms": 5, "measured_arl_blocks": 80.0, "nominal_arl_blocks": 180.0}
                     for k in ("conformal_e/calibrated", "conformal_e/calibrated_audited", "conformal_e/theory")},
          "detectors": {"conformal_e": {"verdict": "pass", "passed": 1, "audited": 1, "failed": [], "inconclusive": []}}})
    write(tmp_path / "gate_5_calibration_study.json", {"chosen_label": "contiguous",
          "pooled_all_devices": {"would_choose_label": "mbb30"}})
    pd.DataFrame({"device_id": ["dev_a"], "score_block_acf1_audit": [0.4]}).to_csv(tmp_path / "run_length.csv", index=False)
    monkeypatch.setattr(handoff, "manifest", lambda: {"streams": {}})
    cfg = P.load()
    handoff.gate_report(cfg)
    text = (tmp_path / "gate_report.md").read_text(encoding="utf-8")
    assert f"frozen on {cfg['frozen_on']}" in text and "draft, not frozen" not in text
    cfg["frozen_on"] = None
    handoff.gate_report(cfg)
    assert "draft, not frozen" in (tmp_path / "gate_report.md").read_text(encoding="utf-8")
    for kept in ("### Item 2: excluded features", "## Closer review (B, 26 Oct 2026)", "## Autocorrelation per device",
                 "Amended gate 3 count (changelog A1, complete): 3 families", "choose contiguous",
                 "would choose mbb30", "test_enough_non_flood_classes", "test_block_size_below_threshold_on_every_device",
                 "`usable_windows`"):
        assert kept in text, kept
    assert "For the protocol freeze" not in text
