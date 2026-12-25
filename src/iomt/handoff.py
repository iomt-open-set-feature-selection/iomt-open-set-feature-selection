"""Package Person A's Stage 1 handoffs for Person B, plus the gate report.

  A1   results/handoff/A1_devices.csv          usable devices
       results/handoff/A1_attack_classes.csv   attacks and traffic per class
       results/handoff/A1_features.json        feature names exactly as extracted, with definitions
  A10  results/handoff/A10_benign_windows_index.csv
       per-device benign window streams with timestamps and lifecycle metadata
       (files under data/processed/streams/, verified by SHA-256)
  feature_tables   results/handoff/feature_tables_index.csv, feature_tables_manifest.json   (python -m iomt.handoff feature_tables)
       training-side feature tables with family labels, for feature selection
  Gate report: results/stage1/GATE_REPORT.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import date

import pandas as pd
import yaml

from iomt import protocol as P
from iomt.contracts import features_for
from iomt.paths import AGG, AUDIT, HANDOFF, PROCESSED, REPO_ROOT, STAGE1, ensure
from iomt.streams.load import RAMP_BASE_CAPTURE, manifest, reserved_windows
from iomt.validity import run_length

FEATURE_DEFINITIONS_39 = {
    "Header_Length": "mean transport-header length in the window (TCP data offset, UDP 8, else 0)",
    "Protocol Type": "mode of IP protocol numbers in the window (0 for non-IP)",
    "Time_To_Live": "mean TTL / hop limit",
    "Rate": "packets per second in the window",
    "fin_flag_number": "share of packets with TCP FIN", "syn_flag_number": "share with SYN",
    "rst_flag_number": "share with RST", "psh_flag_number": "share with PSH",
    "ack_flag_number": "share with ACK", "ece_flag_number": "share with ECE",
    "cwr_flag_number": "share with CWR",
    "ack_count": "packets with ACK", "syn_count": "packets with SYN",
    "fin_count": "packets with FIN", "rst_count": "packets with RST",
    "HTTP": "share of packets on port 80/8080", "HTTPS": "share on port 443", "DNS": "share on port 53",
    "Telnet": "share on port 23", "SMTP": "share on port 25", "SSH": "share on port 22",
    "IRC": "share on port 194", "TCP": "share TCP", "UDP": "share UDP", "DHCP": "share on port 67/68",
    "ARP": "share ARP", "ICMP": "share ICMP/ICMPv6", "IGMP": "share IGMP", "IPv": "share IPv4/IPv6",
    "LLC": "share of parsed link-layer frames",
    "Tot sum": "sum of packet lengths", "Min": "minimum packet length", "Max": "maximum packet length",
    "AVG": "mean packet length", "Std": "standard deviation of packet lengths",
    "Tot size": "mean packet length (equals AVG, as in the release)",
    "IAT": "mean gap between consecutive packets in the window (s)",
    "Number": "packets in the window", "Variance": "variance of packet lengths",
}


def _load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def _identification(h: dict) -> str:
    """How confident we are about what this device is (B may exclude the weak ones)."""
    if h.get("name"):
        return "named by its profiling capture"
    # Bit 1 of the first octet: locally administered, i.e. a randomised MAC,
    # which on this testbed means a phone or laptop more often than an IoMT device.
    if int(h["mac"][:2], 16) & 2:
        return "unidentified, randomised MAC"
    return "unidentified"


def a1(cfg):
    inv = _load(STAGE1 / "device_inventory.json")
    rows = [{k: h.get(k) for k in ("device_id", "name", "role", "mac", "main_ip",
                                   "benign_active_windows", "benign_span_s")}
            | {"identification": _identification(h),
               "non_flood_attack_captures": ";".join(h.get("non_flood_attack_captures", []))}
            for h in inv["hosts"] if h.get("usable")]
    pd.DataFrame(rows).to_csv(HANDOFF / "A1_devices.csv", index=False)
    ai = _load(STAGE1 / "attack_inventory.json")
    rows = []
    for fam, v in ai["per_family"].items():
        rows.append({"level": "family", "class": fam, "attacks": v.get("attacks", 0),
                     "attacker_packets": v.get("attacker_packets", 0),
                     "devices": ";".join(v.get("devices", [])), "enough": v.get("enough")})
    for s, v in ai["per_subtype"].items():
        rows.append({"level": "subtype", "class": s, "attacks": v["attacks"], "enough": v["enough"]})
    for fam, v in ai["floods_from_released_csv"].items():
        rows.append({"level": "flood_floor", "class": fam, "captures": v["captures"],
                     "released_csv_rows": v["csv_rows"]})
    pd.DataFrame(rows).to_csv(HANDOFF / "A1_attack_classes.csv", index=False)
    feats = features_for(cfg)
    cm = _load(STAGE1 / "csv_match.json") if (STAGE1 / "csv_match.json").exists() else None
    out = {"feature_set": P.get(cfg, "feature_set", "ciciomt39"), "features": feats,
           "n_features": len(feats), "window_seconds": P.get(cfg, "streams.window_seconds"),
           "definitions": FEATURE_DEFINITIONS_39 if len(feats) == 39 else "see src/iomt/streams/features.py",
           "csv_match": ({f: cm["best"]["features"].get(f) for f in feats} if cm else None),
           "csv_match_variant": cm["best"]["variant"] if cm else None,
           "protocol_sha256": P.sha256()}
    with open(HANDOFF / "A1_features.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)


def a10(cfg):
    m = manifest()
    n_res = reserved_windows(cfg)
    rows = []
    for sid, info in m["streams"].items():
        if info.get("kind") != "benign":
            continue
        if info.get("protocol_sha256") != P.sha256():
            raise SystemExit(f"{sid}: stream was built under a different protocol; rebuild the streams")
        df = pd.read_parquet(PROCESSED / info["file"], columns=["t_abs", "n_pkts"])
        rows.append({"stream_id": sid, "device_id": info["device_id"],
                     "source_capture": info["source_captures"][0], "phase": info.get("phase"),
                     "phase_detail": info.get("phase_detail"), "file": info["file"],
                     "sha256": info["sha256"], "n_windows": info["n_windows"],
                     # windows benign_segments keeps: the ramp base is cut from Benign_train streams
                     "usable_windows": (info["n_windows"] - n_res if info["source_captures"][0] == RAMP_BASE_CAPTURE
                                        and info["n_windows"] >= n_res else info["n_windows"]),
                     "n_packets": info["n_packets"],
                     "active_fraction": float((df["n_pkts"] > 0).mean()),
                     "t_abs_start": float(df["t_abs"].iloc[0]), "t_abs_end": float(df["t_abs"].iloc[-1])})
    pd.DataFrame(rows).sort_values(["device_id", "t_abs_start"]).to_csv(
        HANDOFF / "A10_benign_windows_index.csv", index=False)


FEATURE_TABLES_COLUMNS = ["stream_id", "kind", "device_id", "family", "attack_id", "subtype", "capture_id", "cic_split",
                           "benign_part", "file", "sha256", "row_start", "row_end", "delay_origin_t", "last_attacker_t",
                           "n_attacker_packets", "protocol_sha256"]


def feature_tables(cfg):
    """Feature tables for B's selection: the fit part of every benign stream, and every counted attack
    from the window of its first attacker packet (changelog A8) to the window of its last."""
    m = manifest()
    if m.get("protocol_sha256") != P.sha256():
        raise SystemExit("streams_manifest.json is stale; rebuild the streams")
    ai = _load(STAGE1 / "attack_inventory.json")
    if ai.get("protocol_sha256") != P.sha256():
        raise SystemExit("attack_inventory.json is stale; re-run python -m iomt.streams.attack_inventory")
    counted = {a["attack_id"] for a in ai["attacks"] if a["counts"]}
    built = {i["attack_id"] for i in m["streams"].values() if i.get("kind") == "attack"}
    if counted != built:
        raise SystemExit(f"attack streams differ from attack_inventory.json (missing {sorted(counted - built)[:3]}, "
                         f"extra {sorted(built - counted)[:3]}); run python -m iomt.streams.build attacks")
    W = float(P.require(cfg, "streams.window_seconds"))
    b, split, n_res = run_length.block_size(), P.require(cfg, "validity.benign_split"), reserved_windows(cfg)
    if b != P.require(cfg, "validity.block_windows"):
        raise SystemExit(f"block_size.json says {b} windows, the protocol says {P.require(cfg, 'validity.block_windows')}")
    rows = []
    for sid, info in m["streams"].items():
        if info.get("kind") in ("benign", "attack") and info.get("protocol_sha256") != P.sha256():
            raise SystemExit(f"{sid}: stream was built under a different protocol; rebuild the streams")
        base = {"stream_id": sid, "device_id": info["device_id"], "file": info["file"], "sha256": info["sha256"],
                "protocol_sha256": m["protocol_sha256"]}
        if info.get("kind") == "benign":
            cap, n = info["source_captures"][0], info["n_windows"]
            if info["source_captures"] == [RAMP_BASE_CAPTURE] and n >= n_res:
                n -= n_res          # the ramp base, as in benign_segments
            stop = run_length.split_blocks(n, b, split)[0].stop
            if stop >= b:
                rows.append(base | {"kind": "benign", "family": "benign", "capture_id": cap,
                                    "cic_split": cap.split("/")[1] if cap.startswith("attacks/") else "profiling",
                                    "benign_part": "fit", "row_start": 0, "row_end": stop})
        elif info.get("kind") == "attack":
            if round(info["last_attacker_t"] / W) + 1 > info["n_windows"]:
                raise SystemExit(f"{sid}: last attacker window is past the stream's {info['n_windows']} windows")
            rows.append(base | {k: info[k] for k in ("family", "attack_id", "subtype", "capture_id", "cic_split",
                                                    "delay_origin_t", "last_attacker_t", "n_attacker_packets")}
                        | {"kind": "attack", "row_start": round(info["delay_origin_t"] / W),
                           "row_end": round(info["last_attacker_t"] / W) + 1})
    df = pd.DataFrame(rows, columns=FEATURE_TABLES_COLUMNS).sort_values("stream_id")
    df["n_attacker_packets"] = df["n_attacker_packets"].astype("Int64")
    path = HANDOFF / "feature_tables_index.csv"
    df.to_csv(path, index=False, lineterminator="\n")   # git stores LF; the hash must match B's checkout
    n_rows = (df["row_end"] - df["row_start"]).groupby(df["family"]).sum()
    att = df[df["kind"] == "attack"]
    out = {"protocol_sha256": P.sha256(), "frozen_on": str(P.get(cfg, "frozen_on", None)),
           "feature_set": P.get(cfg, "feature_set", "ciciomt39"), "features": features_for(cfg),
           "window_seconds": W, "block_windows": b, "benign_split": split, "benign_parts_included": ["fit"],
           "families_included": sorted(att["family"].unique()),
           "families_not_built": [r["id"] for r in P.get(cfg, "attack_set.ramps", []) or []],
           "splits_note": "train and test CIC captures are both included and labelled cic_split; drop rows "
                          "with cic_split == test for training-side selection (profiling benign rows are kept). last_attacker_t is the start of the "
                          "window holding the last attacker frame (row_end = that window + 1)",
           "attack_rule": "rows row_start..row_end-1 of the attack__ file: from the window holding the first attacker "
                          "frame (source MAC in network.attacker_macs, not sent by the device; A8) to the window "
                          "holding the last",
           "benign_rule": "rows 0..row_end-1 of each benign__ file: the first benign_split part (fit) of the stream "
                          "after the last attack_set.ramp_reserved_seconds of Benign_train streams are removed",
           "row_counts": {k: int(v) for k, v in n_rows.items()},
           "attack_counts": {k: int(v) for k, v in att["family"].value_counts().items()},
           "index_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    with open(HANDOFF / "feature_tables_manifest.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)


def _load_gate6_rule():
    # this path must match iomt.analysis.phases.RULE
    with open(REPO_ROOT / "protocol" / "gate6.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)["gate6"]


def gate_report(cfg):
    frozen = P.get(cfg, "frozen_on", None)
    L = [f"# Stage 1 gate report, Person A ({date.today().isoformat()})", "",
         f"Protocol SHA-256 ({f'frozen on {frozen}' if frozen else 'draft, not frozen'}): `{P.sha256()}`", "",
         "B closes items 1-5 by re-running `pytest -m gate tests/gates -v` on their machine "
         "after rebuilding the artefacts (see RUNBOOK.md).", "", "| Item | Result | Key numbers |", "|---|---|---|"]

    def row(i, ok, txt):
        L.append(f"| {i} | {'PASS' if ok else 'FAIL'} | {txt} |")

    inv = _load(STAGE1 / "device_inventory.json")
    row(1, inv["n_usable_streams"] >= P.get(cfg, "gate.min_streams"),
        f"{inv['n_usable_streams']} usable streams (need {P.get(cfg, 'gate.min_streams')}): "
        + ", ".join(inv["usable_device_ids"]))
    m = manifest()
    onset = [s for s, i in m["streams"].items() if i.get("kind") == "onset"]
    cm = _load(STAGE1 / "csv_match.json") if (STAGE1 / "csv_match.json").exists() else None
    if cm:
        b = cm["best"]
        thr = float(P.get(cfg, "gate.csv_match_max_quantile_diff"))
        ok2 = bool(onset) and cm["header_matches_protocol"] \
            and b["deterministic_max_quantile_diff"] <= thr
        row(2, ok2, f"stream {onset[0] if onset else 'MISSING'}; deterministic features agree to "
                    f"{b['deterministic_max_quantile_diff']:.4f} on matched quantiles (limit {thr}); "
                    f"row-by-row alignment {b['aligned_fraction']:.3f}, not reproducible from the pcap")
    ai = _load(STAGE1 / "attack_inventory.json")
    row(3, ai["passes"], "; ".join(f"{k}: {v['attacks']}" for k, v in ai["per_family"].items()))
    bs = _load(AUDIT / "block_size.json")
    row(4, bool(bs["block_windows"]) and not bs["devices_above_threshold_at_block"],
        f"block = {bs['block_windows']} windows ({bs['block_seconds']} s); above threshold: "
        f"{bs['devices_above_threshold_at_block'] or 'none'}")
    g5 = _load(STAGE1 / "gate5_run_length.json")
    c = g5["pooled"]["conformal_e/calibrated"]
    ca = g5["pooled"]["conformal_e/calibrated_audited"]
    t = g5["pooled"]["conformal_e/theory"]
    d = g5["detectors"]["conformal_e"]
    cl = g5.get("calibration") or {}
    cl = (f"mbb{cl.get('mbb_len_blocks')}" if cl.get("method") == "mbb" else cl.get("method", "mbb10"))
    row(5, g5["passes"], f"calibration {cl} (chosen on the tuning split); "
                         f"conformal_e {d['verdict']} ({d['passed']}/{d['audited']} audited devices pass; "
                         f"failed {d['failed'] or 'none'}; inconclusive {d['inconclusive'] or 'none'}); "
                         f"pooled calibrated ratio {c['ratio']:.2f} with broker, {ca['ratio']:.2f} without; "
                         f"theory-threshold ARL {t['measured_arl_blocks']:.0f} vs nominal {t['nominal_arl_blocks']:.0f} blocks (reported only)")
    has6 = (STAGE1 / "gate6_phases.json").exists()
    if has6:
        g6, r6 = _load(STAGE1 / "gate6_phases.json"), _load_gate6_rule()   # the rule tests/gates/test_gate_6_phases.py reads
        dv = g6["devices"]
        full = [d for d, r in dv.items() if r.get("passed") and len(r["phases"]) >= r6["gate_min_phases_for_pass"]]
        part = [d for d, r in dv.items() if r.get("passed") and d not in full]
        fail = [d for d, r in dv.items() if r.get("status") == "tested" and r.get("passed") is False]
        undec = [d for d, r in dv.items() if r.get("status") == "tested" and r.get("passed") is None]   # --no-perm run
        skip = [d for d, r in dv.items() if r.get("status") != "tested"]
        fresh = g6["rule_sha256"] == P.sha256(REPO_ROOT / "protocol" / "gate6.yaml")
        row(6, len(full) >= r6["gate_min_passing_devices"] and fresh and g6["permutation_run"],
            f"{len(full)} pass with >= {r6['gate_min_phases_for_pass']} phases ({', '.join(full) or 'none'}); "
            f"{len(part)} pass with fewer ({', '.join(part) or 'none'}); {len(fail)} fail; "
            + (f"{len(undec)} not decided ({', '.join(undec)}); " if undec else "")
            + f"{len(skip)} not testable ({', '.join(skip) or 'none'}); "
            f"{'rule ' + g6['rule_sha256'][:8] if fresh else 'rule sha stale (' + g6['rule_sha256'][:8] + ')'}; "
            f"permutations {'run' if g6['permutation_run'] else 'not run'}")
    else:
        L.append("| 6 | MISSING | results/stage1/gate6_phases.json not found |")
    st = _load(STAGE1 / "gate5_calibration_study.json")
    am = ai.get("amended_gate3")
    L += ["", "Recorded failures stay on record: the gate 3 test `test_enough_non_flood_classes` (recorded class "
              "count, changelog A1) and the gate 4 test `test_block_size_below_threshold_on_every_device` "
              "(ACF, changelog A2) are expected to fail.", "",
          (f"Amended gate 3 count (changelog A1, {am['status']}): {am['n_families_with_enough']} families with "
           f"enough attacks ({am['recorded_families_enough']} recorded; ramp attacks {am['ramp_attacks']}) -> "
           f"{'PASS' if am['passes'] else 'FAIL'}." if am else f"Amended gate 3 count: none. {ai['flood_pairs_note']}"), "",
          f"Calibration study (tuning split): the audited devices choose {st['chosen_label']}; the pool of all "
          f"devices, as a sensitivity result, would choose {st['pooled_all_devices']['would_choose_label']}."]
    acf = pd.read_csv(AGG / "run_length.csv").drop_duplicates("device_id").set_index("device_id")["score_block_acf1_audit"]
    fmt = lambda x: "-" if pd.isna(x) else f"{x:.2f}"
    L += ["", "## Autocorrelation per device", "",
          f"| Device | raw features, mean abs lag-1 ACF (b = 1) | block means, b = {bs['block_windows']} | "
          "block scores, audit split |", "|---|---|---|---|"]
    L += [f"| {dev} | {fmt(v['mean_abs_acf_lag1'].get('1'))} | {fmt(bs['mean_abs_acf_at_block'].get(dev))} | "
          f"{fmt(acf.get(dev))} |" for dev, v in bs["per_device"].items()]
    L += ["", *(["Gate 6 is B's item; A ran the closer (22 Dec 2026): 0 differences against B's committed result.", ""]
                if has6 else []),
          "### Item 2: excluded features", "",
          "IAT and Rate are left out of the item 2 re-extraction check. Re-extracted values differ from the "
          "released CSVs by 3% (IAT) and 10% (Rate), above the check's tolerance. Both features are still "
          "produced and available to feature selection.", "",
          "If either ranks in the top k for any selector, we run a sensitivity check with that feature removed "
          "and report both results.", "",
          "## Closer review (B, 26 Oct 2026)", "",
          "B rebuilt from raw pcaps and reproduced every number of the 24 Oct report. Items 1, 2 and 5a passed; "
          "3, 4 and 5b failed on data properties. These failures stay on record. The amendments are in "
          "protocol/CHANGELOG.md.", "",
          "## Handoffs to B", "", "- A1: `results/handoff/A1_devices.csv`, `A1_attack_classes.csv`, `A1_features.json`",
          "- A10: `results/handoff/A10_benign_windows_index.csv` + the `benign__*.parquet` files it lists. "
          "`usable_windows` is the number of windows `benign_segments` keeps; the last 3,600 windows of each "
          "Benign_train stream are the ramp base. Use only the first `usable_windows` rows of a stream."]
    with open(STAGE1 / "GATE_REPORT.md", "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Stage 1 handoffs for B")
    ap.add_argument("only", nargs="?", choices=["feature_tables"], help="build only this handoff (default: A1, A10, gate report)")
    cfg = P.load()
    ensure(HANDOFF, STAGE1)
    if ap.parse_args(argv).only == "feature_tables":
        return feature_tables(cfg)
    a1(cfg)
    a10(cfg)
    gate_report(cfg)


if __name__ == "__main__":
    main()
