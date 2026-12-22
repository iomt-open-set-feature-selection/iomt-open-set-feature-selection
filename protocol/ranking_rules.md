# Ranking rules (B, 22 Dec 2026)

Fixed before any ranking is computed on real data. protocol.yaml is unchanged (cbaf6585).

1. Rows: feature_tables_index.csv with cic_split != test. The held-out family is dropped first; trained_on_families is the other two.
2. Attack label: a window with at least one attacker frame (A8 definition). Other windows in the attack interval are not used. Reason: in arp_spoofing train, 239 attacker frames fall in 30,784 windows.
3. Benign rows: non-empty windows (n_pkts > 0) of the fit part.
4. Weights (mi, binary_mi, lgbm_importance): benign 1/2, the attack families share 1/2 equally. Benign weight per device equals attack weight per device; devices with no attack windows are left out.
5. mi and binary_mi: weighted plug-in MI over 10 weighted-quantile bins; an edge value holding at least 10% of the weight gets its own bin. No randomness, so the seeds do not change it.
6. lgbm_importance: gain, scaled to sum to 1 per seed, averaged over seeds 0 to 4. Settings are in selectors.py.
7. benign_variance: Benign_train, pooled over devices, scaled by IQR; a zero IQR falls back to the SD, as in detectors/score.py. This replaces "usable_windows" in the protocol.yaml comment with non-empty fit windows. Reasons: the later benign parts calibrate and audit the detectors, and 89% of Benign_train windows are empty, so every pooled IQR would be 0.
8. random: run_length_k.random_ranking.
9. Ties (equal to 12 decimals) keep protocol order.