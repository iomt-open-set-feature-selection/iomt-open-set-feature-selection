# Stage 1 gate report, Person A (2026-12-23)

Protocol SHA-256 (frozen on 2026-11-29): `cbaf65851cc9350a717a0796b483c3c415807558841fb92dfcca93eb60f27fe9`

B closes items 1-5 by re-running `pytest -m gate tests/gates -v` on their machine after rebuilding the artefacts (see RUNBOOK.md).

| Item | Result | Key numbers |
|---|---|---|
| 1 | PASS | 11 usable streams (need 10): broker, Ecobee_Camera, dev_192_168_137_185, dev_192_168_137_210, Blink_Camera, Multifunctional_Pager, Singcall, SenseU, M1T_Camera, dev_192_168_137_59, Owltron_Camera |
| 2 | PASS | stream onset__M1T_Camera__attacks~train~Benign_train__attacks~train~ARP_Spoofing_train; deterministic features agree to 0.0018 on matched quantiles (limit 0.01); row-by-row alignment 0.108, not reproducible from the pcap |
| 3 | FAIL | recon: 31; malformed_mqtt: 2; arp_spoofing: 7 |
| 4 | FAIL | block = 10 windows (10.0 s); above threshold: ['Blink_Camera', 'Ecobee_Camera', 'M1T_Camera', 'Multifunctional_Pager', 'Owltron_Camera', 'SenseU', 'Singcall', 'broker', 'dev_192_168_137_210'] |
| 5 | FAIL | calibration mbb30 (chosen on the tuning split); conformal_e fail (4/10 audited devices pass; failed ['Blink_Camera', 'Ecobee_Camera', 'M1T_Camera', 'Owltron_Camera']; inconclusive ['Singcall', 'dev_192_168_137_210']); pooled calibrated ratio 0.62 with broker, 0.65 without; theory-threshold ARL 83 vs nominal 180 blocks (reported only) |
| 6 | PASS | 2 pass with >= 3 phases (Blink_Camera, Owltron_Camera); 2 pass with fewer (dev_192_168_137_185, dev_192_168_137_59); 6 fail; 1 not testable (dev_192_168_137_210); rule 4d65341f; permutations run |

Recorded failures stay on record: the gate 3 test `test_enough_non_flood_classes` (recorded class count, changelog A1) and the gate 4 test `test_block_size_below_threshold_on_every_device` (ACF, changelog A2) are expected to fail.

Amended gate 3 count (changelog A1, complete): 3 families with enough attacks (2 recorded; ramp attacks {'ramp_syn_flood': 11, 'ramp_mqtt_publish_flood': 0}) -> PASS.

Calibration study (tuning split): the audited devices choose mbb30; the pool of all devices, as a sensitivity result, would choose contiguous.

## Autocorrelation per device

| Device | raw features, mean abs lag-1 ACF (b = 1) | block means, b = 10 | block scores, audit split |
|---|---|---|---|
| Blink_Camera | 0.13 | 0.42 | 0.49 |
| Ecobee_Camera | 0.10 | 0.19 | 0.46 |
| M1T_Camera | 0.30 | 0.26 | 0.38 |
| Multifunctional_Pager | 0.16 | 0.24 | 0.36 |
| Owltron_Camera | 0.12 | 0.18 | 0.52 |
| SenseU | 0.26 | 0.33 | 0.51 |
| Singcall | 0.53 | 0.55 | 0.69 |
| broker | 0.35 | 0.57 | 0.77 |
| dev_192_168_137_185 | 0.09 | 0.09 | 0.09 |
| dev_192_168_137_210 | 0.43 | 0.47 | 0.47 |
| dev_192_168_137_59 | 0.10 | 0.01 | 0.42 |

Gate 6 is B's item; A ran the closer (22 Dec 2026): 0 differences against B's committed result.

### Item 2: excluded features

IAT and Rate are left out of the item 2 re-extraction check. Re-extracted values differ from the released CSVs by 3% (IAT) and 10% (Rate), above the check's tolerance. Both features are still produced and available to feature selection.

If either ranks in the top k for any selector, we run a sensitivity check with that feature removed and report both results.

## Closer review (B, 26 Oct 2026)

B rebuilt from raw pcaps and reproduced every number of the 24 Oct report. Items 1, 2 and 5a passed; 3, 4 and 5b failed on data properties. These failures stay on record. The amendments are in protocol/CHANGELOG.md.

## Handoffs to B

- A1: `results/handoff/A1_devices.csv`, `A1_attack_classes.csv`, `A1_features.json`
- A10: `results/handoff/A10_benign_windows_index.csv` + the `benign__*.parquet` files it lists. `usable_windows` is the number of windows `benign_segments` keeps; the last 3,600 windows of each Benign_train stream are the ramp base. Use only the first `usable_windows` rows of a stream.
