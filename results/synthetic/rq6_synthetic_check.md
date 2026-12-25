# RQ6 synthetic check (numpy only, seed 0, no real data)

## 1. Size: p ~ Uniform(0,1), 2000 replicates, reject threshold 20

| n | B | rate mixture | rate fixed 0.5 | limit (0.05 + 3 MC SE) |
|---|---|---|---|---|
| 200 | 5 | 0.0175 | 0.0180 | 0.0646 |
| 200 | 10 | 0.0305 | 0.0335 | 0.0646 |
| 200 | 20 | 0.0255 | 0.0345 | 0.0646 |
| 1000 | 5 | 0.0300 | 0.0370 | 0.0646 |
| 1000 | 10 | 0.0300 | 0.0430 | 0.0646 |
| 1000 | 20 | 0.0385 | 0.0445 | 0.0646 |
| 5000 | 5 | 0.0315 | 0.0395 | 0.0646 |
| 5000 | 10 | 0.0355 | 0.0425 | 0.0646 |
| 5000 | 20 | 0.0365 | 0.0410 | 0.0646 |

## 2. Power, p ~ Beta(a,1) (too many small p-values), n = 1000, 1000 replicates

Median time = median first-reject step among rejected streams (nan = no rejects).

| a | B | rate mixture | median time mixture | rate fixed 0.5 | median time fixed 0.5 |
|---|---|---|---|---|---|
| 0.9 | 5 | 0.214 | 489 | 0.296 | 497 |
| 0.9 | 10 | 0.170 | 536 | 0.218 | 475 |
| 0.9 | 20 | 0.107 | 329 | 0.120 | 237 |
| 0.8 | 5 | 0.976 | 351 | 0.986 | 312 |
| 0.8 | 10 | 0.973 | 399 | 0.981 | 335 |
| 0.8 | 20 | 0.926 | 451 | 0.933 | 403 |
| 0.7 | 5 | 1.000 | 139 | 1.000 | 128 |
| 0.7 | 10 | 1.000 | 139 | 1.000 | 120 |
| 0.7 | 20 | 1.000 | 159 | 1.000 | 134 |
| 0.5 | 5 | 1.000 | 34 | 1.000 | 35 |
| 0.5 | 10 | 1.000 | 32 | 1.000 | 33 |
| 0.5 | 20 | 1.000 | 34 | 1.000 | 35 |

## 3. Power, p ~ Beta(1, 0.7) (too few small p-values), n = 1000, B = 10, mixture only, 1000 replicates

| rate mixture | median time mixture |
|---|---|
| 1.000 | 135 |

## 4. Size under dependence: p_t = Phi(AR(1) z), uniform marginals, 1000 replicates (no assert)

| phi | n | B | rate mixture | rate fixed 0.5 |
|---|---|---|---|---|
| 0.3 | 1000 | 5 | 0.111 | 0.118 |
| 0.3 | 1000 | 10 | 0.085 | 0.102 |
| 0.3 | 5000 | 5 | 0.107 | 0.122 |
| 0.3 | 5000 | 10 | 0.087 | 0.103 |
| 0.6 | 1000 | 5 | 0.436 | 0.450 |
| 0.6 | 1000 | 10 | 0.350 | 0.397 |
| 0.6 | 5000 | 5 | 0.508 | 0.541 |
| 0.6 | 5000 | 10 | 0.405 | 0.442 |
| 0.9 | 1000 | 5 | 0.995 | 0.996 |
| 0.9 | 1000 | 10 | 0.990 | 0.989 |
| 0.9 | 5000 | 5 | 1.000 | 1.000 |
| 0.9 | 5000 | 10 | 1.000 | 1.000 |

## 5. Thinning: phi = 0.9, n = 5000 (same streams), keep every m-th p-value, B = 10, mixture

| m | p-values per stream | rate mixture |
|---|---|---|
| 1 | 5000 | 1.000 |
| 10 | 500 | 0.108 |
| 30 | 167 | 0.023 |

## 6. Localised drift: fraction pi of p ~ U(0, 0.05), rest U(0, 1); n = 1000, mixture, 1000 replicates

| pi | B | rate mixture | median time mixture |
|---|---|---|---|
| 0.02 | 5 | 0.040 | 47 |
| 0.02 | 10 | 0.052 | 80 |
| 0.02 | 20 | 0.066 | 256 |
| 0.05 | 5 | 0.251 | 561 |
| 0.05 | 10 | 0.501 | 595 |
| 0.05 | 20 | 0.792 | 510 |
| 0.1 | 5 | 0.970 | 374 |
| 0.1 | 10 | 0.999 | 237 |
| 0.1 | 20 | 1.000 | 140 |

## 7. Block-bootstrap calibrated threshold (B = 10, mixture), AR(1) phi, 300 replicates, 200 resamples, n_cal = 2000, n_test = 1000

Same streams are used for every L and for size and power (common random numbers). Power uses p^(1/a) on the test part only. Median time is among rejects.

| phi | L | median c | size rate | power a=0.8 rate | power a=0.8 median time | power a=0.7 rate | power a=0.7 median time |
|---|---|---|---|---|---|---|---|
| 0.3 | 10 | 86.5 | 0.043 | 0.883 | 421 | 1.000 | 158 |
| 0.3 | 30 | 89.7 | 0.040 | 0.877 | 419 | 1.000 | 158 |
| 0.3 | 90 | 84.5 | 0.043 | 0.880 | 431 | 1.000 | 164 |
| 0.3 | 100 | 83.5 | 0.050 | 0.873 | 430 | 1.000 | 162 |
| 0.6 | 10 | 5.96e+03 | 0.050 | 0.703 | 452 | 0.993 | 234 |
| 0.6 | 30 | 2.24e+04 | 0.037 | 0.653 | 498 | 0.987 | 260 |
| 0.6 | 90 | 2.42e+04 | 0.033 | 0.633 | 456 | 0.987 | 265 |
| 0.6 | 100 | 2.45e+04 | 0.037 | 0.627 | 464 | 0.983 | 263 |
| 0.9 | 10 | 3.63e+13 | 0.240 | 0.493 | 324 | 0.753 | 306 |
| 0.9 | 30 | 8.73e+21 | 0.073 | 0.273 | 404 | 0.553 | 450 |
| 0.9 | 90 | 1.94e+26 | 0.037 | 0.210 | 467 | 0.490 | 491 |
| 0.9 | 100 | 2.49e+26 | 0.043 | 0.217 | 496 | 0.477 | 480 |

Run time: 51.8 s

## Summary (experiments 4-6)

1. Dependence: 24 of 24 size rates exceed 0.05. The largest rate is 1.000 (phi = 0.9, n = 5000, B = 5). At phi = 0.3 the largest rate is 0.122; at phi = 0.6 it is 0.541; at phi = 0.9 it is 1.000.
2. Thinning (phi = 0.9, n = 5000, B = 10, mixture): rate 1.000 at m = 1, 0.108 at m = 10, 0.023 at m = 30. m = 10 is above 0.05; m = 30 is at or below 0.05, with only 167 p-values per stream. Rates have a Monte Carlo SE near 0.007 at 0.05 (1000 replicates).
3. Localised drift, best B by mixture reject rate (ties on rate: lower median time): pi = 0.02: B = 20 (rates B=5: 0.040, B=10: 0.052, B=20: 0.066); pi = 0.05: B = 20 (rates B=5: 0.251, B=10: 0.501, B=20: 0.792); pi = 0.1: B = 20 (rates B=5: 0.970, B=10: 0.999, B=20: 1.000).
4. At pi = 0.02 all three rates are close to the null size level (about 0.04 to 0.07), so no B shows clear power there. One seed (0), smooth Gaussian AR(1) dependence only, one localised shape (U(0, 0.05)). These numbers do not cover other dependence types or other drift shapes.

## Summary (experiment 7)

1. Calibrated size (rate) by L: L = 10: phi=0.3: 0.043, phi=0.6: 0.050, phi=0.9: 0.240; L = 30: phi=0.3: 0.040, phi=0.6: 0.037, phi=0.9: 0.073; L = 100: phi=0.3: 0.050, phi=0.6: 0.037, phi=0.9: 0.043. Ville threshold is 20; the median c ranges from 83.5 to 2.49e+26. MC SE near 0.05 with 300 replicates is about 0.013.
2. Power at L = 30 (rate, median time): phi=0.3: a=0.8 0.877 (419), a=0.7 1.000 (158); phi=0.6: a=0.8 0.653 (498), a=0.7 0.987 (260); phi=0.9: a=0.8 0.273 (404), a=0.7 0.553 (450).
3. L sensitivity (size at L = 10 / 30 / 100): phi=0.3: 0.043 / 0.040 / 0.050; phi=0.6: 0.050 / 0.037 / 0.037; phi=0.9: 0.240 / 0.073 / 0.043.
4. One seed (0), Gaussian AR(1) only, n_cal = 2000, B = 10; the calibration and test parts come from the same stream, so the same dependence holds in both.

## Summary (experiments 1-3)

1. Size holds in these runs: all 18 reject rates (mixture and fixed 0.5) are between 0.0175 and 0.0445, below 0.05 and below the 0.0646 limit. The test is conservative here. This covers Uniform i.i.d. p-values and three stream lengths only.
2. The mixture has a lower size than fixed 0.5 in every row (for example 0.0355 against 0.0425 at n = 5000, B = 10). It also rejects less often under drift (for example 0.973 against 0.981 at a = 0.8, B = 10).
3. Under Beta(a,1) drift, all B reject every stream for a = 0.7 and a = 0.5 (median time 32 to 34 steps at a = 0.5). At a = 0.8 the mixture rate is 0.976, 0.973 and 0.926 for B = 5, 10 and 20. At a = 0.9 it is 0.214, 0.170 and 0.107, so weak drift is mostly missed in 1000 steps.
4. B = 10 is reasonable: it matches B = 5 within 0.003 at a = 0.8 and beats B = 20 at a = 0.8 and 0.9. These runs do not show B = 10 is best: B = 5 had equal or higher mixture power in every drift row and was faster at a = 0.8 (351 against 399 steps). Only smooth drift was tested, so the runs say nothing about drift in a narrow part of [0, 1].
5. Beta(1, 0.7) (too few small p-values) is rejected in 100% of streams at B = 10, median time 135. All results use one seed (0), so the run-to-run spread is not measured. Median times at a = 0.9 are over a small, selected set of rejects and compare poorly across rows.
