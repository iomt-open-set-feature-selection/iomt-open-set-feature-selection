# Evidence analysis: rules (secondary, pre-registered)

Status: Draft. Not signed.

The simulations behind these rules are exploratory. The official synthetic run (section 9) uses new seeds.
That run is in progress.

Code: `src/iomt/analysis/evidence.py`. Reference code of the simulations: `final.py` (tests), `gen.py` (synthetic data)
and `checks.py` (self-checks).

## 1. Status

- This analysis is secondary. It does not change, confirm or replace a result of the A9 section 7 primary.
- It uses the detector conformal_e and the attack family recon.
- It uses the 5 selectors, k in {39, 30, 24, 18, 12, 9, 6} and seeds 0 to 4.
- It uses no threshold h. Therefore the A9 matching rule is not necessary, and all 31 counted attacks enter.
- The program stops on real data until A and B sign A10 and the changelog row of this file.

## 2. Data for one attack, arm and seed

An arm is k = 39, or one of the 30 cells (selector, k).

1. Build the block scores again with `delay.fit_score` and `delay.join_blocks`. `delay.py` does not change.
2. Compute the conformal p-values of the full sequence: 359 lead-in blocks, then the capture. Use
   `ConformalE.pvalues(blocks, delay_rng(seed, attack, selector, family, k))`. These are the p-values of the delay run.
3. `first` is the delay origin window // 10.
4. `last` is the smaller of two values: (window of the last attacker packet // 10) and (number of full blocks - 1).
5. `first` and `last` count capture blocks from 0. The active blocks are `first` to `last`, with both ends.
   All 31 attacks have 1 to 20 active blocks.
6. The own evidence is X = sum of (-ln p - 1) over the active blocks.
7. Average X over the 5 seeds. Seeds are not replicates.

The reason for X: each bet of the detector is f(p) = theta * p^(theta - 1). Thus ln f = ln theta + (1 - theta)(-ln p).
The product of the bets over n blocks depends only on n and on the sum of -ln p. X is that sum, minus its mean for
uniform p. For uniform p the mean of X is 0, for any dependence between blocks.

## 3. Same-time control

A control of attack i is a different counted recon attack j that obeys all of these conditions:

- Attack j is in the same capture, on a different device.
- `last_j + 1 < first_i`, or `first_j > last_i`.

For each control j:

1. Take the p-values that step 2 of section 2 gives for j, at the block numbers `first_i` to `last_i`.
2. Compute X on them.

Average over the controls of i, then over the seeds. The result is CX.

- Stop if two streams of one capture have a different start time or a different number of windows.
- 28 of the 31 attacks have one or more controls (8 devices, 6 captures).
- Three attacks have no control: Recon-Ping_Sweep_train on Singcall, Recon-OS_Scan_test on Singcall and
  Recon-Port_Scan_test on SenseU. They stay in the own test. They are absent from the control test.

## 4. Contrasts

D = X(cell) - X(39) for each attack and cell. Let x_k = ln(39 / k).

- Trend, all selectors: T = sum over the 30 cells of x_k * D / (5 * sum over the 6 k of x_k^2).
- Trend, one selector: T_s = sum over the 6 k of x_k * D / (sum of x_k^2).
- Cell: D.

The control-adjusted version uses D - DC, with DC = CX(cell) - CX(39). A negative value shows less evidence with fewer
features.

## 5. Tests

**Flip test for a set of columns.**

1. Sum the values of each group (device or capture).
2. For each column, u = |sum of the group sums| / square root of the sum of their squares.
3. Change the sign of full groups, in all columns together, for all 2^G patterns.
4. Adjust with step-down max-T. Compare the largest u with the largest value over all columns. Then compare the next u
   with the largest value over the remaining columns, and continue.
5. p is the share of patterns with a value of u or more (tolerance 1e-10). The pattern without a flip is included.

**Claim a column only if all of these are true:**

1. Device flips on the own contrast give p <= 1/32.
2. Capture flips on the own contrast give p <= 1/32.
3. Device flips on the control-adjusted contrast give p <= 0.05.
4. The own mean and the control-adjusted mean have the same sign.
5. The controls are silent: device flips on the trend of DC alone give p > 0.05.

Condition 5 is one test for the full analysis. If the controls are not silent, claim nothing.

**Order (the steps share the error rate).**

1. Trend over all selectors: one column.
2. Only if you claim step 1: the five selector trends, step-down over 5 columns.
3. You can claim a cell only if you claim its selector: step-down over 30 columns.

A later step cannot make an earlier step true. The three steps do not split alpha. If the trend is real, the selector
step and the cell step can each make an error, each at its own level.

Note: with 7 captures there are 64 different patterns. In a step-down test, one column without a loss can add patterns
and increase all p-values. In the simulations at 60 s and 2x, the test finds 0.55 of four selectors with a loss. It
finds 0.91 if all five selectors have a loss.

**Size of the loss: the headline claim.** Do this test only if you claim step 1 with less evidence.

- L = sum over the cells of x_k * (X(cell) - 0.8 * X(39)) / (5 * sum of x_k).
- The test is one-sided (mean below 0).
- Both flips must give p <= 1/32. Device flips on the control-adjusted L must give p <= 0.05.
- The claim is: "the loss, weighted over k, is more than 20% of the evidence".
- Only this claim can be in the abstract.
- If step 1 is true and this test is not, the paper says: "The test finds a loss. We do not claim that the features
  cause it", with the estimate. The A10 claim table uses the same form for a small difference.

**Retained evidence.**

- For each k, take the mean over selectors of X(cell) - 0.8 * X(39).
- The test is one-sided (mean above 0), with the same two conditions and silent controls. Each k is tested alone.
- Start at k = 30, then decrease k. Stop at the first k that fails.
- The claim is: "down to this k, the selectors keep on average more than 80% of the evidence".

This question is separate from the trend question. Each question has its own error rate of 0.05.

## 6. Special cases

| Case | Rule |
|---|---|
| A pass, a stream or a score is missing | Stop. Do not fill in a value. |
| An attack has no control | It stays in the own test only. |
| Fewer than 7 captures | With 6 captures, the smallest capture p is 2/64 = 1/32: a claim is possible. With 5 or fewer, it is 2/32 = 0.063: no claim is possible, report estimates only. |
| Fewer than 6 devices | Report estimates only. |
| M9 rejects one capture | Do everything again without that capture, also as a control. A claim must be true in both. |
| M9 rejects two or three captures | 5 captures or fewer remain. The analysis is descriptive, and the paper says "not confirmed". |
| An arm did not reach calibration | No effect, because h is not used. Report the count. |
| Two selectors have the same feature set | Keep both columns. The joint flips include their dependence. |
| All values of a column are 0 | u = 0 and p = 1. |

## 7. Negative control

Print the trend of DC (device flips and capture flips) beside the result. If the device flips reject, the paper says:
"Devices that were not under attack show the same type of change in the same seconds. We make no claim."

In the simulations, this rule loses about 5% to 8% of the claims in clean data. It loses about 40% of them under a
capture shift of 0.2. It loses almost all of them if controls still react after their own attack.

Sensitivity rows (descriptive):

- only matched pairs (A9 section 5);
- only controls that are not yet attacked (20 attacks);
- W = ln of the mean over theta of the product of f(p);
- E = W / ln h;
- Z = sum of the normal quantile of (1 - p), with p limited to [1e-9, 1 - 1e-7];
- part n (leave one capture out).

## 8. Output

`results/aggregated/evidence_attacks.csv` has one row for each attack, arm and seed, with these columns:

```
attack_id, device_id, capture_id, selector, k, seed, first, last, n_blocks, X, Z, W, n_controls, CX,
pass_sha256, stream_sha256, a10_sha256, evidence_sha256, git_sha
```

`results/aggregated/evidence_tests.csv` has one row for each tested column, with these columns:

```
level, selector, k, n_attacks, n_devices, n_captures, mean_nats, percent_x39,
p_device, p_capture, p_adjusted, p_control_trend, signs_agree, claimed, analysis
```

- `level` is trend, loss, retained, selector, cell or control.
- `mean_nats` is the mean per attack in nats. `percent_x39` is that mean as a percent of X(39).
- `analysis` is "all" or "without rejected capture".

Give the percent of X(39) only if the mean of X(39) is above 0 in both flip tests at 0.05. If not, print "no measurable
evidence at 39 features". The tests do not change.

## 9. Official synthetic run (before any real delay)

- Generator: `gen.py`. Change only the first number of the seed. Take the structure from attacks.csv only.
- Settings: the five files below, without changes. They hold 78 settings, and 46 of them have no effect.
- Seeds: `SeedSequence([20261226, setting id, study])`. The exploratory runs used 990001 to 990005.
- Run 2,000 studies for each setting.
- Write one checkpoint for each 50 studies, with an atomic write. The tag is the SHA-256 of code, calibration and
  settings.
- The exploratory data (1,000 studies, 600 in one file) use 4.0 GB. Keep 12 GB free.
- Do not fit `calibration.json` again.

| File | SHA-256 |
|---|---|
| settings.json | `2568aebcb59933d697764c9939c5e52cd9509ea6376a19c378f45f2868edf529` |
| settings_extra.json | `7353ab816a2b067bd1e3a120434419975155baa18ca9e42e74452353a29201c5` |
| settings_shift.json | `f6450af2468bfdefef220287b8cc0c5c92d9b06692020ed9e9004df93174cd8e` |
| settings_stress.json | `f66e5c0693118b3b48d00e7d3d04d65289090afb8b8a5195c419d18c9b224f14` |
| settings_adverse.json | `c43edc9e0813c19e853ffdb2dd5195147fbe892fd70773045822477e8a15b984` |
| calibration.json | `9244449b774ecf1c483c668cbc6eef67111218a4506fe2427d10af2ebb00f5cf` |

A setting with a name that starts with "null" has no effect of the features. "global" is a change of the block scores
that all attack captures share. It is in SD of the benign scores, k arms against the 39 arm. "grows" means that the
change is larger for higher scores.

**Pass criteria, fixed now.** 0.060 is 0.05 + 2 SE for 2,000 studies.

| Check | Settings | Pass | Exploratory value |
|---|---|---|---|
| False "loss above 20%" | all 46 null settings | at most 0.060 | largest 0.002 |
| False "loss above 20%", true loss about 20% | the 6 "retain" settings | at most 0.060 | largest 0.007 |
| False "keeps above 80%" | the 6 "retain" settings | at most 0.060 | largest 0.023 |
| Any false trend | the null settings in the first four files (37) | at most 0.060 | largest 0.017 |
| Any false selector or cell | the same 37 | at most 0.060 | largest 0.011 |
| Any false trend | the 9 null settings in settings_adverse.json | no bar, always reported | **largest 0.068** |
| "Loss above 20%" found | "x2 at 120" | at least 0.75 | 0.823 |
| Trend found | "x2 at 120" | at least 0.80 | 0.859 |
| Wrong direction of the trend | all settings with a loss | at most 0.01 | 0.000 |

In the six "retain" settings, the loss in the population is 17% to 20%. The reason: the spread between attacks moves the
ratio (measured 0.80 to 0.83).

Report everything else without a bar.

- If a false-claim check fails, do not propose the analysis.
- If only a power check fails, report X as a description, with no claim.
- Do not change a definition after the official run. A second version needs a new record, new seeds and both results.
