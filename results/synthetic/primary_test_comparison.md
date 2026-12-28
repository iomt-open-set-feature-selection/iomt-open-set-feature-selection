# Primary test: comparison of the versions on synthetic data

Synthetic data only. `scripts/primary_test_comparison.py` writes this file; do not edit it.

Result: every difference has a class, and every hand case holds.

## Versions

| Version | Commit | File | Blob |
|---|---|---|---|
| A_before | ecd34c6b7430c18e87944447ccac8a1b2ac9a327 | src/iomt/analysis/stats.py | ec3a18377ab96cfbc7c902db9fe67055fe9e9955 |
| A_after | 3fa6d5ffcb1aeff3e29add4e86752b50ef481a1c | src/iomt/analysis/stats.py | 5e6bdc5ffb17d1f8a77e740f1e5a1087f0578768 |
| B | 70875e373236a7dee7a2c806bffd1d36e4a0607e | src/iomt/analysis/primary_test.py | b3c4ce90381ea69376cd3edd80c99c4d3c28fa1a |

Python 3.11.9, numpy 2.4.6, scipy 1.17.1, pandas 3.1.0.
protocol.yaml SHA-256 `cbaf65851cc9350a717a0796b483c3c415807558841fb92dfcca93eb60f27fe9`.

Command: `python scripts/primary_test_comparison.py`. Seed: `SeedSequence([20260101, setting, dataset])`, indexes from 0.
The setting "seeds" uses `random_world` with the seeds 0 to 399.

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
agree exactly.

A writes no claim. The script derives it from the decisions of A with the claim table of A10.

A pair compares only the columns that both sides have. These columns can be on one side only:
min_p_device, n_devices, p_device, p_device_holm, p_diff_worst, p_diff_worst_holm, p_equiv_worst, p_equiv_worst_holm, rr_den_min_p_diff, rr_den_min_p_equiv, rr_den_testable_diff, rr_den_testable_equiv, rr_num_min_p_diff, rr_num_min_p_equiv, rr_num_testable_diff, rr_num_testable_equiv.
No pair compares B's columns `n_unmatched` and `method`.

## Differences

| Versions | Quantity | Class | Values | First example |
|---|---|---|---|---|
| A_after/B | ci_high | interval_below_5 | 510 | corner dataset 0, cell mi/9: nan against 1.4977521625192354 |
| A_after/B | ci_high | one_device_interval | 548 | hand dataset 10, cell mi/30: 1.9155408290138962 against nan |
| A_after/B | ci_low | interval_below_5 | 510 | corner dataset 0, cell mi/9: nan against 1.4802855661047218 |
| A_after/B | ci_low | one_device_interval | 548 | hand dataset 10, cell mi/30: 1.9155408290138962 against nan |
| A_after/B | p_diff_holm | untested_blank_or_1 | 22,207 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_after/B | p_equiv_holm | untested_blank_or_1 | 22,207 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_after/B | rr_den_p_diff_holm | untested_blank_or_1 | 26,578 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_after/B | rr_den_p_equiv_holm | untested_blank_or_1 | 26,578 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_after/B | rr_num_p_diff_holm | untested_blank_or_1 | 26,754 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_after/B | rr_num_p_equiv_holm | untested_blank_or_1 | 26,754 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_before/A_after | claim | holm_p1 | 24 | hand dataset 12, cell benign_variance/18: 'small difference, not attributed to the features; inside the margin' against 'inside the margin' |
| A_before/A_after | p_device_holm | holm_p1 | 118,766 | hand dataset 1, cell mi/30: 0.234375 against 1.0 |
| A_before/A_after | p_diff_holm | holm_p1 | 17,154 | hand dataset 12, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | p_diff_worst_holm | holm_p1 | 11,341 | hand dataset 12, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | p_equiv_holm | holm_p1 | 11,566 | hand dataset 13, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | p_equiv_worst_holm | holm_p1 | 6,889 | hand dataset 13, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | reject_diff | holm_p1 | 13 | hand dataset 12, cell benign_variance/18: True against False |
| A_before/A_after | reject_equiv | holm_p1 | 11 | hand dataset 13, cell benign_variance/18: True against False |
| A_before/A_after | rr_den_p_diff_holm | holm_p1 | 17,599 | hand dataset 12, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | rr_den_p_equiv_holm | holm_p1 | 13,223 | hand dataset 13, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | rr_num_p_diff_holm | holm_p1 | 17,477 | hand dataset 12, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/A_after | rr_num_p_equiv_holm | holm_p1 | 13,369 | hand dataset 13, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | ci_high | interval_below_5 | 510 | corner dataset 0, cell mi/9: nan against 1.4977521625192354 |
| A_before/B | ci_high | one_device_interval | 548 | hand dataset 10, cell mi/30: 1.9155408290138962 against nan |
| A_before/B | ci_low | interval_below_5 | 510 | corner dataset 0, cell mi/9: nan against 1.4802855661047218 |
| A_before/B | ci_low | one_device_interval | 548 | hand dataset 10, cell mi/30: 1.9155408290138962 against nan |
| A_before/B | claim | holm_p1 | 24 | hand dataset 12, cell benign_variance/18: 'small difference, not attributed to the features; inside the margin' against 'inside the margin' |
| A_before/B | p_diff_holm | holm_p1 | 17,154 | hand dataset 12, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | p_diff_holm | untested_blank_or_1 | 22,207 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_before/B | p_equiv_holm | holm_p1 | 11,566 | hand dataset 13, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | p_equiv_holm | untested_blank_or_1 | 22,207 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_before/B | reject_diff | holm_p1 | 13 | hand dataset 12, cell benign_variance/18: True against False |
| A_before/B | reject_equiv | holm_p1 | 11 | hand dataset 13, cell benign_variance/18: True against False |
| A_before/B | rr_den_p_diff_holm | holm_p1 | 17,599 | hand dataset 12, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | rr_den_p_diff_holm | untested_blank_or_1 | 26,578 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_before/B | rr_den_p_equiv_holm | holm_p1 | 13,223 | hand dataset 13, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | rr_den_p_equiv_holm | untested_blank_or_1 | 26,578 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_before/B | rr_num_p_diff_holm | holm_p1 | 17,477 | hand dataset 12, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | rr_num_p_diff_holm | untested_blank_or_1 | 26,754 | hand dataset 0, cell mi/24: nan against 1.0 |
| A_before/B | rr_num_p_equiv_holm | holm_p1 | 13,369 | hand dataset 13, cell benign_variance/24: 0.021484375 against 1.0 |
| A_before/B | rr_num_p_equiv_holm | untested_blank_or_1 | 26,754 | hand dataset 0, cell mi/24: nan against 1.0 |

## Classes

| Class | Plan text | What differs |
|---|---|---|
| holm_p1 | A9 section 7, "Testability", gives no rule for the p that enters Holm. | One version enters the real p and the other enters p = 1. The authors decide this together. |
| untested_blank_or_1 | A9 section 7: "with fewer it is reported descriptively (median, IQR, n) with no test." | A leaves the Holm value blank and B writes 1. |
| interval_below_5 | A9 section 8(f): "The Hodges-Lehmann estimate with its device-cluster bootstrap CI, for every test." | With n below 5, B gives an interval and A does not. |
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
| 13 ceiling | A_before | yes |
| 13 ceiling | A_after | yes |
| 13 ceiling | B | yes |

Case 13 counts the recon attacks with a ceiling below 1.25. It reads the attack times of `results/stage1/attacks.csv`.

| Version | Count | Expected | Got |
|---|---|---|---|
| arithmetic | primary | 1 | 1 |
| arithmetic | activity limit alone | 4 | 4 |
| arithmetic | activity and capture limit | 5 | 5 |
| A_before | primary | 1 | 1 |
| A_before | activity censoring | 1 | 1 |
| A_after | primary | 1 | 1 |
| A_after | activity censoring | 5 | 5 |
| B | primary | 1 | 1 |

## Random settings

| Setting | Version | Share of | Value |
|---|---|---|---|
| null | A_before | datasets with a difference in any cell (a false one) | 0.0465 |
| null | A_after | datasets with a difference in any cell (a false one) | 0.0465 |
| null | B | datasets with a difference in any cell (a false one) | 0.0465 |
| margin | A_before | datasets with an equivalence in any cell (a false one) | 0.0395 |
| margin | A_after | datasets with an equivalence in any cell (a false one) | 0.0395 |
| margin | B | datasets with an equivalence in any cell (a false one) | 0.0395 |
| effect | A_before | cells with a confirmed difference | 1.0000 |
| effect | A_after | cells with a confirmed difference | 1.0000 |
| effect | B | cells with a confirmed difference | 1.0000 |

Corner datasets reach these cases (cells per shape, matched pairs per censoring type):
matched 13,205, unmatched 13,425, n1_4 13,271, n5_13 13,378, one_device 13,330, rho1 13,282, three_rho 13,373, grid10 13,302, continuous 13,434, censored_k_only 278,526, censored_39_only 275,950, censored_both 292,845.

## Bad input (no verdict)

| Input | A_before | A_after | B |
|---|---|---|---|
| no fault | accepted | accepted | accepted |
| missing seed | refused | refused | refused |
| duplicate row | refused | refused | refused |
| no k = 39 arm | refused | refused | refused |
| one arm missing at one k | refused | refused | accepted |
| two censoring values | refused | refused | refused |
| delay later than the censoring value | accepted | accepted | accepted |
| duplicate attack in a cell | accepted | accepted | refused |
| grid that is not 30 cells | accepted | accepted | refused |

## Files

- `primary_test_comparison_counts.csv` SHA-256 `48f5396fce0b8b5f4ef5c9f5c7ba58e884743c3460e58787889f24f5f1af406a`
- `primary_test_comparison_decisions.csv` SHA-256 `c6bbb4fdab70f85a7d5e30ab0cdbb6028311d1e77b3f4e5fe94e1ed413a26a47`
