# Primary test: comparison of the versions on synthetic data

Synthetic data only. `scripts/primary_test_comparison.py` writes this file; do not edit it.

Result: every difference in the hand cases and random settings has a class. Every hand case holds, except the ceiling count of A_before under activity censoring.

## Versions

| Version | Commit | File | Blob |
|---|---|---|---|
| A_before | ecd34c6b7430c18e87944447ccac8a1b2ac9a327 | src/iomt/analysis/stats.py | ec3a18377ab96cfbc7c902db9fe67055fe9e9955 |
| A_after | 3fa6d5ffcb1aeff3e29add4e86752b50ef481a1c | src/iomt/analysis/stats.py | 5e6bdc5ffb17d1f8a77e740f1e5a1087f0578768 |
| B | 70875e373236a7dee7a2c806bffd1d36e4a0607e | src/iomt/analysis/primary_test.py | b3c4ce90381ea69376cd3edd80c99c4d3c28fa1a |

Python 3.11.9, numpy 2.4.6, scipy 1.17.1, pandas 3.1.0.
protocol.yaml SHA-256 `cbaf65851cc9350a717a0796b483c3c415807558841fb92dfcca93eb60f27fe9`.

Command: `python scripts/primary_test_comparison.py`. Seed: `SeedSequence([20260101, setting, dataset])`, indexes from 0.
The setting "seeds" uses `random_world` with the seeds 0 to 399. The script draws one observable
time per attack, at or near 1.25 times a delay at k = 39. So the ceiling falls on, above and below the limit 1.25.
The script copies `matched` from the input to B. The equality of `matched` says nothing about B.

## Data

| Setting | Datasets |
|---|---|
| corner | 4,000 |
| null | 2,000 |
| margin | 2,000 |
| effect | 1,000 |
| seeds | 400 |

The first 200 corner datasets and hand case 10 have bootstrap intervals. Elsewhere the script compares no
interval: A uses `n_boot=0` and B uses one draw. Floats agree to a relative 1e-09. Counts, flags, decisions and words
agree exactly. The versions call the same scipy function, and the script sends equal series to it once.

A writes no claim. The script derives it from the decisions of A with the claim table of A10.

A gives no estimate and no decision for a rerun. For A_after, the script derives them from the attainable p, the Holm
value and A's own estimate function. A_before gives no attainable p for a rerun. So the script compares the testability,
decisions and claims of the reruns only between A_after and B.

A pair compares only the columns that both sides have. B does not have these columns, so only the pair
A_before/A_after compares them: attacks, devices, n_admitted, n_devices, n_low_ceiling, n_not_confirmed, p_device, p_device_holm, p_diff_worst, p_diff_worst_holm, p_equiv_worst, p_equiv_worst_holm, tested_diff, tested_equiv.
Only the pair A_after/B compares these columns: rr_den_claim, rr_den_hl_rho, rr_den_min_p_diff, rr_den_min_p_equiv, rr_den_reject_diff, rr_den_reject_equiv, rr_den_testable_diff, rr_den_testable_equiv, rr_num_claim, rr_num_hl_rho, rr_num_min_p_diff, rr_num_min_p_equiv, rr_num_reject_diff, rr_num_reject_equiv, rr_num_testable_diff, rr_num_testable_equiv.
The class interval_below_5 needs the interval that A's own function gives for the same pairs.
In the tables of 30 cells, no pair compares these columns:
`min_p_device` of A_after, `method` and `n_unmatched` of B.
B's reruns also give counts, zeros, ties, quartiles and an interval. No pair compares these rerun columns.

## Differences

| Versions | Quantity | Class | Values | First example |
|---|---|---|---|---|
| A_after/B | ci_high | interval_below_5 | 531 | corner dataset 0, cell mi/9: nan against 1.4977521625192354 |
| A_after/B | ci_high | one_device_interval | 509 | hand case 10 one device, cell mi/30: 1.9155408290138962 against nan |
| A_after/B | ci_low | interval_below_5 | 531 | corner dataset 0, cell mi/9: nan against 1.4772281280426756 |
| A_after/B | ci_low | one_device_interval | 509 | hand case 10 one device, cell mi/30: 1.9155408290138962 against nan |
| A_after/B | p_diff_holm | untested_blank_or_1 | 23,009 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_after/B | p_equiv_holm | untested_blank_or_1 | 23,009 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_after/B | rr_den_p_diff_holm | untested_blank_or_1 | 27,965 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_after/B | rr_den_p_equiv_holm | untested_blank_or_1 | 27,965 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_after/B | rr_num_p_diff_holm | untested_blank_or_1 | 28,139 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_after/B | rr_num_p_equiv_holm | untested_blank_or_1 | 28,139 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_before/A_after | claim | holm_p1 | 26 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/18: 'small difference, not attributed to the features; inside the margin' against 'inside the margin' |
| A_before/A_after | p_device_holm | holm_p1 | 121,832 | hand case 2 twelve positive pairs, cell mi/30: 0.234375 against 1.0 |
| A_before/A_after | p_diff_holm | holm_p1 | 12,569 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | p_diff_worst_holm | holm_p1 | 8,179 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | p_equiv_holm | holm_p1 | 11,088 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | p_equiv_worst_holm | holm_p1 | 6,664 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | reject_diff | holm_p1 | 15 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/18: True against False |
| A_before/A_after | reject_equiv | holm_p1 | 11 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/18: True against False |
| A_before/A_after | rr_den_p_diff_holm | holm_p1 | 14,097 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | rr_den_p_equiv_holm | holm_p1 | 12,778 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | rr_num_p_diff_holm | holm_p1 | 14,023 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | rr_num_p_equiv_holm | holm_p1 | 12,835 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | ci_high | interval_below_5 | 531 | corner dataset 0, cell mi/9: nan against 1.4977521625192354 |
| A_before/B | ci_high | one_device_interval | 509 | hand case 10 one device, cell mi/30: 1.9155408290138962 against nan |
| A_before/B | ci_low | interval_below_5 | 531 | corner dataset 0, cell mi/9: nan against 1.4772281280426756 |
| A_before/B | ci_low | one_device_interval | 509 | hand case 10 one device, cell mi/30: 1.9155408290138962 against nan |
| A_before/B | claim | holm_p1 | 26 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/18: 'small difference, not attributed to the features; inside the margin' against 'inside the margin' |
| A_before/B | p_diff_holm | holm_p1 | 12,569 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | p_diff_holm | untested_blank_or_1 | 23,009 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_before/B | p_equiv_holm | holm_p1 | 11,088 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | p_equiv_holm | untested_blank_or_1 | 23,009 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_before/B | reject_diff | holm_p1 | 15 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/18: True against False |
| A_before/B | reject_equiv | holm_p1 | 11 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/18: True against False |
| A_before/B | rr_den_p_diff_holm | holm_p1 | 14,097 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | rr_den_p_diff_holm | untested_blank_or_1 | 27,965 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_before/B | rr_den_p_equiv_holm | holm_p1 | 12,778 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | rr_den_p_equiv_holm | untested_blank_or_1 | 27,965 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_before/B | rr_num_p_diff_holm | holm_p1 | 14,023 | hand case 11 Holm, diff, weak cell of 10, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | rr_num_p_diff_holm | untested_blank_or_1 | 28,139 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_before/B | rr_num_p_equiv_holm | holm_p1 | 12,835 | hand case 11 Holm, equiv, weak cell of 9, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | rr_num_p_equiv_holm | untested_blank_or_1 | 28,139 | hand case 1 five positive pairs, cell mi/24: nan against 1.0 |
| A_before/A_after | attacks with a low ceiling, 8(g) | known defect of A_before | 1 | hand case 13 ceiling: 1 against 5 |

## Classes

| Class | Plan text | What differs |
|---|---|---|
| holm_p1 | A9 section 7, "Testability", gives no rule for the p that enters Holm. | One version enters the real p and the other enters p = 1. The authors decide this together. |
| untested_blank_or_1 | A9 section 7: "with fewer it is reported descriptively (median, IQR, n) with no test." | A leaves the Holm value blank and B writes 1. |
| interval_below_5 | A9 section 8(f): "The Hodges-Lehmann estimate with its device-cluster bootstrap CI, for every test." | With n below 5, B gives an interval and A does not. A's interval function gives the values of B. |
| one_device_interval | A9 section 7 asks for a 90% device-cluster bootstrap interval. It does not settle one device. | A gives a zero-width interval and B a blank. The authors decide this together. |

The script accepts the class holm_p1 only with these conditions. The pair has A_before. Raw p, attainable p and flags
agree. The family has a tested cell that is not testable. Both adjusted values equal the Holm values that the script
computes itself. A_before has no attainable p for the reruns, so the rerun flags come from the other version.

## Hand-worked cases

The script takes each expected value from arithmetic.

| Case | Version | Holds |
|---|---|---|
| 1 five positive pairs | A_before | yes |
| 1 five positive pairs | A_after | yes |
| 1 five positive pairs | B | yes |
| 2 twelve positive pairs | A_before | yes |
| 2 twelve positive pairs | A_after | yes |
| 2 twelve positive pairs | B | yes |
| 3 one zero pair | A_before | yes |
| 3 one zero pair | A_after | yes |
| 3 one zero pair | B | yes |
| 4 two tied pairs | A_before | yes |
| 4 two tied pairs | A_after | yes |
| 4 two tied pairs | B | yes |
| 5 eleven pairs with rho = 1 | A_before | yes |
| 5 eleven pairs with rho = 1 | A_after | yes |
| 5 eleven pairs with rho = 1 | B | yes |
| 6 thirteen pairs at 1.25 | A_before | yes |
| 6 thirteen pairs at 1.25 | A_after | yes |
| 6 thirteen pairs at 1.25 | B | yes |
| 6 thirteen pairs at 0.8 | A_before | yes |
| 6 thirteen pairs at 0.8 | A_after | yes |
| 6 thirteen pairs at 0.8 | B | yes |
| 7 logs ln2 x (1, 2, 4) | A_before | yes |
| 7 logs ln2 x (1, 2, 4) | A_after | yes |
| 7 logs ln2 x (1, 2, 4) | B | yes |
| 8 censoring | A_before | yes |
| 8 censoring | A_after | yes |
| 8 censoring | B | yes |
| 9 four attacks | A_before | yes |
| 9 four attacks | A_after | yes |
| 9 four attacks | B | yes |
| 10 one device | A_before | yes |
| 10 one device | A_after | yes |
| 10 one device | B | yes |
| 12 unmatched pairs | A_before | yes |
| 12 unmatched pairs | A_after | yes |
| 12 unmatched pairs | B | yes |
| 11 Holm, diff, weak cell of 10 | A_before | yes |
| 11 Holm, diff, weak cell of 10 | A_after | yes |
| 11 Holm, diff, weak cell of 10 | B | yes |
| 11 Holm, equiv, weak cell of 9 | A_before | yes |
| 11 Holm, equiv, weak cell of 9 | A_after | yes |
| 11 Holm, equiv, weak cell of 9 | B | yes |
| 13 ceiling | arithmetic | yes |
| 13 ceiling | A_before | NO, known defect |
| 13 ceiling | A_after | yes |
| 13 ceiling | B | yes |

Case 13 counts the recon attacks with a ceiling below 1.25. It reads the attack times of `results/stage1/attacks.csv`.

| Version | Count | Expected | Got |
|---|---|---|---|
| arithmetic | primary | 1 | 1 |
| arithmetic | activity limit alone | 4 | 4 |
| arithmetic | activity and capture limit | 5 | 5 |
| A_before | primary | 1 | 1 |
| A_before | activity censoring | 5 | 1 |
| A_after | primary | 1 | 1 |
| A_after | activity censoring | 5 | 5 |
| B | primary | 1 | 1 |

A9 section 8(g) also limits the ceiling with the end of the attacker activity. A_before does not apply this limit.
This is a known defect of A_before. B has no activity censoring.

## Random settings

| Setting | Version | Share of | Value | Standard error |
|---|---|---|---|---|
| null | A_before | datasets with a difference in any cell (a false one) | 0.0465 | 0.0047 |
| null | A_after | datasets with a difference in any cell (a false one) | 0.0465 | 0.0047 |
| null | B | datasets with a difference in any cell (a false one) | 0.0465 | 0.0047 |
| margin | A_before | datasets with an equivalence in any cell (a false one) | 0.0395 | 0.0044 |
| margin | A_after | datasets with an equivalence in any cell (a false one) | 0.0395 | 0.0044 |
| margin | B | datasets with an equivalence in any cell (a false one) | 0.0395 | 0.0044 |
| effect | A_before | cells with a confirmed difference | 1.0000 | - |
| effect | A_after | cells with a confirmed difference | 1.0000 | - |
| effect | B | cells with a confirmed difference | 1.0000 | - |

The values of null and margin are estimates from 2,000 datasets each.

In null, margin and effect, each cell has 31 pairs without censoring, zeros or ties. So each cell is testable in both
tests, and the two Holm rules give the same adjusted values. The equal error rates hold by construction.
They are no evidence for a choice between the versions.

The Holm rules differ there only in these quantities: p_device_holm.

Each version confirms the same share of cells in effect. This setting does not separate the versions.

Corner datasets reach these cases (cells per shape, matched pairs per censoring type):
matched 13,205, unmatched 13,425, n1_4 13,271, n5_13 13,378, one_device 13,330, rho1 13,282, three_rho 13,373, grid10 13,302, continuous 13,434, censored_k_only 276,830, censored_39_only 274,106, censored_both 290,893.

The setting "seeds" reaches these ceilings (pairs of attack and arm, over all detectors):
ceiling_exact 29,850, ceiling_low 787,440, ceiling_low_by_floor 242,910. They are at 1.25, below 1.25, and below 1.25 only
because of the floor to 10 s.

## Bad input (no verdict)

Two versions can accept the same input and give different results. The last column shows the first values that differ.
A class name follows a quantity if the difference has a class.

| Input | A_before | A_after | B | Results of the versions that accept it |
|---|---|---|---|---|
| no fault | accepted | accepted | accepted | A_before/B: equal; A_after/B: equal; A_before/A_after: p_device_holm, holm_p1 (0.14033204943141772 against 1.0) |
| missing seed | refused | refused | refused | - |
| duplicate row | refused | refused | refused | - |
| no k = 39 arm | refused | refused | refused | - |
| one arm missing at one k | refused | refused | accepted | - |
| two censoring values | refused | refused | refused | - |
| delay later than the censoring value | accepted | accepted | accepted | A_before/B: n_cens_k_only (1 against 0), rr_num_p_diff (4.320463057827488e-08 against 4.0661424565988155e-08), rr_num_p_equiv (0.9999999783976847 against 0.9999999796692877), d_k (696.0 against 736.0), n_missed_k (1 against 0), cens_k (True against False), rho (3.3142857142857145 against 3.5047619047619047); A_after/B: n_cens_k_only (1 against 0), rr_num_p_diff (4.320463057827488e-08 against 4.0661424565988155e-08), rr_num_p_equiv (0.9999999783976847 against 0.9999999796692877), rr_num_min_p_diff (4.320463057827488e-08 against 4.0661424565988155e-08), rr_num_min_p_equiv (2.160231528913744e-08 against 2.0330712282994078e-08), d_k (696.0 against 736.0), n_missed_k (1 against 0), cens_k (True against False), rho (3.3142857142857145 against 3.5047619047619047); A_before/A_after: p_device_holm, holm_p1 (0.14033204943141772 against 1.0) |
| duplicate attack in a cell | accepted | accepted | refused | A_before/A_after: p_device_holm, holm_p1 (0.14033204943141772 against 1.0) |
| grid that is not 30 cells | accepted | accepted | refused | A_before/A_after: p_device_holm (0.046777349810472574 against 1.0) |

For a delay later than the censoring value, A uses the censoring value and B keeps the delay. This input does not occur
in real tables. The delay code writes such a delay as blank (`src/iomt/experiments/delay.py`, lines 115 to 117).

## Files

- `primary_test_comparison_counts.csv` SHA-256 `8b2ecb91ba36a877df0aebea8571e7628ecbfa2a7caf65792f246a10bf649dc4`
- `primary_test_comparison_decisions.csv` SHA-256 `8f14430d24957815cde3b15d5dcf3c1faf95a5ca66bc4757103d2bf519c6955d`
