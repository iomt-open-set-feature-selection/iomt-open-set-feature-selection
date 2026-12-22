# Ranking rules (B, 22 Dec 2026; revised 23 Dec 2026 after A's review on PR #12)

Fixed before any ranking is computed on real data. protocol.yaml is unchanged (cbaf6585).

1. Rows: feature_tables_index.csv with cic_split != test. The held-out family is dropped first; trained_on_families is the other two.
2. Attack label: a window with at least one attacker frame (A8 definition). Other windows in the attack interval are not used. Reason: in arp_spoofing train, 239 attacker frames fall in 30,784 windows.
3. Benign rows: non-empty windows (n_pkts > 0) of the fit part. mi, binary_mi and lgbm_importance use profiling captures and Benign_train. After the devices in rule 4 are left out, profiling captures are 77.2% of the benign rows with recon held out and 77.6% with either other family held out.
4. Weights (mi, binary_mi, lgbm_importance): benign 1/2, the attack families share 1/2 equally. Benign weight per device equals attack weight per device; devices with no attack windows are left out.
5. mi and binary_mi: weighted plug-in MI over 10 weighted-quantile bins, computed inside each device, then averaged with each device weighted by its sum of training weights. An edge value holding at least 10% of the weight gets its own bin. No randomness, so the seeds do not change it. Reason: malformed_mqtt is only on the broker, so a feature that only marks the broker would otherwise score high in mi.
6. lgbm_importance: init_score is the log of the device's weighted class shares, with 1e-6 added to each share. Gain is scaled to sum to 1 per seed and averaged over seeds 0 to 4. Settings are in selectors.py.
7. benign_variance: Benign_train, pooled over devices, raw values (the detector score uses signed log1p first, streams/load.py). Features with IQR > 0 come first, by variance / IQR². Features with IQR 0 that are not constant come next, by the share of windows whose value is not the feature median. Constant features come last. This replaces "usable_windows" in the protocol.yaml comment with non-empty fit windows. Reasons: the later benign parts calibrate and audit the detectors, and 89% of Benign_train windows are empty, so every pooled IQR would be 0.
8. random: run_length_k.random_ranking.
9. Ties (equal to 12 decimals) keep protocol order.

Known consequence of rule 5: with recon held out, each device has only one of the two training families (malformed_mqtt on the broker, arp_spoofing elsewhere). Inside a device the family label then equals benign vs attack, so mi and binary_mi give the same ranking. The A9 primary analysis keeps its 30 tests, 6 of which repeat. The paper states this.