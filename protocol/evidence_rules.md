# Evidence analysis: rules (secondary, pre-registered)

Status: these rules apply only after A and B sign the changelog row "A10 evidence rules," with the SHA-256 of this file.

The simulations behind these rules are exploratory. The official synthetic run (section 9) uses new seeds.
That run is complete, and it meets all pass criteria.

Code: `src/iomt/analysis/evidence.py`. The code of the simulations is in `scripts/evidence_synthetic_check/`:
`final.py` (tests), `gen.py` (synthetic data) and `checks.py` (self-checks).

## 1. Status

- This analysis is secondary. It does not change, confirm or replace a result of the A9 section 7 primary.
- It uses the detector conformal_e and the attack family recon.
- It uses the 5 selectors, k in {39, 30, 24, 18, 12, 9, 6} and seeds 0 to 4.
- It uses no threshold h. Therefore the A9 matching rule is not necessary, and all 31 counted attacks enter.
- The program stops on real data until A and B sign A10 and the changelog row of this file.
- Sign before the per-k run starts. The program checks this with the commit of the saved passes. That commit must
  already hold the signed row with the SHA-256 of this file. If the row is not signed then, the run does not wait, and
  we leave this analysis out. The program does not run on real data without the row.
- Run this analysis on real data only after both authors sign the changelog row of the statistics code (A10).
- The program cannot detect an earlier run of the passes. If someone opens per-k tables before the signature, tell the
  other author and write it in the changelog.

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

**Size of the loss: the main claim of this analysis.** Do this test only if you claim step 1 with less evidence.

- L = sum over the cells of x_k * (X(cell) - 0.8 * X(39)) / (5 * sum of x_k).
- The test is one-sided (mean below 0).
- Both flips must give p <= 1/32. Device flips on the control-adjusted L must give p <= 0.05.
- The claim is: "the loss, weighted over k, is more than 20% of the evidence".
- This claim is in the results section only. It is not in the abstract, because claims in the abstract rest on the A9
  section 7 primary.
- The paper prints this limit beside the result: "In simulations, a change of the recording gave a false loss above 20%
  in up to 66% of the studies at a usual delay of 30 s. The features had no effect there."
- **Meaning of this claim.** "More than 20% of the evidence is lost" describes the evidence in these recordings. It
  does not prove that the missing features cause the loss, in these recordings or in others (section 10, known limit).
  The paper always uses the words "in these recordings".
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
| Fewer than 7 captures | With 6 captures, the smallest two-sided capture p is 2/64 = 1/32: a claim is possible. With 5, 2/32 = 0.063 is the two-sided floor. The one-sided floor is 1/32. By rule, 5 or fewer captures give no claim in any test: report estimates only. |
| Fewer than 6 devices | Report estimates only. |
| M9 rejects one capture | Do everything again without that capture, also as a control. A claim must hold in both. |
| M9 rejects two or three captures | 5 captures or fewer remain. Nothing holds. The analysis is descriptive, and the paper says "not confirmed". |
| An arm did not reach calibration | No effect, because h is not used. Report the count. |
| Two selectors have the same feature set | Keep both columns. The joint flips include their dependence. |
| All values of a column are 0 | u = 0 and p = 1. |

**M9 result.**

- The program reads the committed file `results/audit/splice_classifier.json`.
- M9 rejects a capture if `groups[capture]["status"]` is "not_at_chance".
- The file must have the current protocol_sha256 and the rule_sha256 of the signed changelog row "A10 splice rule,".
- The program stops if the file is missing, or if its groups differ from the groups of the signed rule.
- It stops on an unknown status, or if a rejected capture has no counted recon attack.
- After a rejection, the program runs the tests two times: all attacks, then without all rejected captures.

The column `holds` gives the result. Without a rejection, `holds` is the same as `claimed`.

| Level | It holds if |
|---|---|
| trend | you claim it in both runs, with the same direction |
| selector | the same is true, and the trend holds |
| cell | the same is true, and its selector holds |
| loss | you claim it in both runs |
| retained | you claim that k in both runs |

## 7. Negative control

Print the trend of DC (device flips and capture flips) beside the result. If the device flips reject, the paper says:
"Devices that were not under attack show the same type of change in the same seconds. We make no claim."

In the simulations, this rule loses about 5% to 8% of the claims in clean data. It loses about 40% of them under a
capture shift of 0.2. It loses almost all of them if controls still react after their own attack.

The paper also prints this row beside each "later" of the A9 section 7 primary, as a description only. It is one trend
over the 30 cells, so it is the same row for each cell. It changes no decision of the primary.

**Sensitivity rows (descriptive).** They have no claim.

| `analysis` | Content | Rows |
|---|---|---|
| W | W = ln of the mean over theta of the product of f(p), in place of X | trend |
| E | E = W / ln h, in place of X | trend |
| Z | Z = sum of the normal quantile of (1 - p), with p limited to [1e-9, 1 - 1e-7], in place of X | trend |
| controls not yet attacked | only controls with `first_j > last_i` (20 attacks have one) | trend, loss |
| without (capture) | part n: leave one capture out, one time for each capture | trend, loss |
| matched pairs | only matched pairs (A9 section 5) | 30 cell means and n |

- W, E and Z have no loss test. The loss test is not valid for W.
- The matched pairs have no p, because the set of attacks differs between cells. Thus no trend exists for them.
- For E, h is the calibrated threshold of the device whose p-values give W. For a control, it is the device of the
  control.

## 8. Output

`results/aggregated/evidence_attacks.csv` has one row for each attack, arm and seed, with these columns:

```
attack_id, device_id, capture_id, selector, k, seed, first, last, n_blocks, X, Z, W, n_controls, CX,
pass_sha256, stream_sha256, a10_sha256, evidence_sha256, git_sha, E, CZ, CW, CE, CX_before
```

CZ, CW and CE are the means over the controls, as CX is for X. CX_before is CX over the controls that are not yet
attacked.

`results/aggregated/evidence_tests.csv` has one row for each tested column, with these columns:

```
level, selector, k, n_attacks, n_devices, n_captures, mean_nats, percent_x39,
p_device, p_capture, p_adjusted, p_control_trend, signs_agree, claimed, analysis, holds,
protocol_sha256, plan_sha256, a10_sha256, git_sha, evidence_sha256
```

- `level` is trend, loss, retained, selector, cell or control.
- `mean_nats` is the mean per attack in nats. `percent_x39` is that mean as a percent of X(39).
  In the loss and retained rows, both give the distance from the 80% line, not the loss. For example, -10 in a loss row
  is a loss of 30%.
- `analysis` is "all" or "without rejected capture".

`results/aggregated/evidence_sensitivity.csv` has the same columns without `claimed` and `holds`. Its `analysis` column
names the sensitivity row (section 7). In the rows for W, E and Z, `percent_x39` is empty, and `mean_nats` is in the
unit of that measure.

Give the percent of X(39) only if the mean of X(39) is above 0 and both flip tests give a two-sided p <= 0.05. If not,
print "no measurable evidence at 39 features". The tests do not change.

## 9. Official synthetic run (before any real delay)

- Generator: `gen.py`. Change only the first number of the seed. Take the structure from attacks.csv only.
- The code is in `scripts/evidence_synthetic_check/`. `results/synthetic/evidence_synthetic_check.md` gives the commands
  and the SHA-256 of each file.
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

**Pass criteria, fixed now.** 0.060 is 0.05 + 2 SE for 2,000 studies. We set the power limits 0.75 and 0.80 after the
first simulations gave 0.823 and 0.859.

| Check | Settings | Pass | Exploratory value | Official value |
|---|---|---|---|---|
| False "loss above 20%" | all 46 null settings | at most 0.060 | largest 0.002 | largest 0.003 |
| False "loss above 20%", true loss about 20% | the 6 "retain" settings | at most 0.060 | largest 0.007 | largest 0.009 |
| False "keeps above 80%" | the 6 "retain" settings | at most 0.060 | largest 0.023 | largest 0.0225 |
| Any false trend | the null settings in the first four files (37) | at most 0.060 | largest 0.017 | largest 0.0145 |
| Any false selector or cell | the same 37 | at most 0.060 | largest 0.011 | largest 0.009 (selector), 0.002 (cell) |
| Any false trend | the 9 null settings in settings_adverse.json | no bar, always reported | **largest 0.068** | **largest 0.098** |
| "Loss above 20%" found | "x2 at 120" | at least 0.75 | 0.823 | 0.8175 |
| Trend found | "x2 at 120" | at least 0.80 | 0.859 | 0.8585 |
| Wrong direction of the trend | all settings with a loss | at most 0.01 | 0.000 | 0.000 |

**Result of the official run.** It used 2,000 studies for each of the 78 settings. All nine pass criteria are met.
The tables are in `results/synthetic/`.

In the six "retain" settings, the loss in the population is 17% to 20%. The reason: the spread between attacks moves the
ratio (measured 0.80 to 0.83).

Report everything else without a bar.

- If a false-claim check fails, do not propose the analysis.
- If only a power check fails, report X as a description, with no claim.
- Do not change a definition after the official run. A second version needs a new record, new seeds and both results.

## 10. Earlier bars and choices, and why they changed

| Earlier | Now | Why |
|---|---|---|
| 0.80 of the cells found (plan v1, before any simulation) | 0.80 for the trend and 0.75 for the 20% claim, no bar for cells | Three estimates found 0.25 to 0.63 of the cells. The question moved to one trend. This is a change after simulation and before real data. |
| 0.30 above the primary, for cells | Removed | The primary has no trend row. Both cell values are in the report of the exploratory runs. |
| Null limit 0.079 (500 studies) | 0.060 (2,000 studies) | The standard error is smaller. |
| Device flips | Device and capture flips | Under a capture shift, false studies were up to 0.41 to 0.43. |
| Both flips at 0.05 | Both at 1/32, plus the control | Both at 0.05 reaches 0.064 to 0.076 with device and capture effects together, and up to 1.00 under a common shift. |
| Version 1 of these rules: control-adjusted test on two scales, X and Z | Control-adjusted test on X, and silent controls | Version 1 failed. It looked safe (0.023) only while the common shift was additive on the normal scale, as in the generator. With a shift that grew with the score, it gave up to 0.234 false trends. The record of version 1 is not in this repository. |
| Headline "a trend" | Headline "a loss above 20%" | Settings made to attack version 2 gave 0.068 false trends, above the limit. The 20% claim stayed at 0.002. |
| E = W / ln h, then D = W(k) - W(39) | X | The mean of W is not 0 without a signal. The W trend gives up to 0.21 false claims under a device-by-capture shift. X gives 0.04. |
| Test E(k) - 0.8 E(39) with a gate | The same form on X, no gate | Trend form, two flips, no signal: 0.549 false claims with W and 0.018 with X. |
| Selection rule for the measure: highest power, 120 s, 2x | X, not Z | By that rule Z wins (cells 0.523 against 0.458). The synthetic signal is Gaussian, which favours Z. With signals in one third of the blocks, Z finds 0.158 and X 0.400. **This is a deviation from our own rule, made after that result.** |
| Pre-attack blocks as a warning | Same-time control as a condition | 28 attacks in place of 22, and the control now enters the claim. |

**After the official run.** This adds to the record. It changes no definition.

- One value became worse. "null at 60 global-.03 grows3" has no effect of the features. In the official run it gives
  any false trend in 0.098 of studies; the first value was 0.068.
- False selectors in that setting are 0.080; the first value was 0.049.
- The claim "loss above 20%" is 0 there.
- A trend or a selector alone is not a claim about the features.

**Known limit, found after the official run.** A change of the recording can lower only high scores, and only in the
smaller sets. Such a change can stay invisible in the controls, because controls rarely have high scores. The features
have no effect in these settings, but the evidence falls by 24% to 32%. We did not change the test.

The table gives the share of studies with a false "loss above 20%". Each run has 1,000 studies for each setting, and the
two runs use different seeds. SD is the standard deviation of the benign scores.

| Change in the smaller sets | Median delay at 39 features | Run 1 | Run 2 |
|---|---|---|---|
| the part of a score above 2 SD is 80% smaller | 30 s | 0.658 | 0.655 |
| the part of a score above 1.5 SD is 50% smaller | 30 s | 0.385 | 0.358 |
| the part of a score above 2 SD is 65% smaller | 30 s | 0.154 | 0.135 |
| the part of a score above 1.5 SD is 50% smaller | 60 s | 0.064 | 0.053 |

At a median delay of 120 s, the share is at most 0.005 (200 studies, one seed).
`results/synthetic/evidence_synthetic_check.md` gives the command for the four rows.

## 11. Additions after the freeze

We froze the specification on 25 December 2026 at 01:52 (UTC+05:30). We added these items later.

Before the result of the official run (25 December, 03:05):

- the reason of the rule for 5 or fewer captures (section 6);
- the two-sided test for the percent of X(39) (section 8);
- the M9 result and the `holds` table (section 6);
- the loss row for "controls not yet attacked", and the details of the other sensitivity rows (section 7);
- more output columns, and the third table `evidence_sensitivity.csv` (section 8).

After the result:

- the official values (sections 9 and 10);
- the sentence on a trend or a selector alone (section 10);
- the known limit (section 10);
- the meaning of the main claim (section 5);
- the check of the commit of the saved passes, and the note on an earlier run (section 1);
- the meaning of `percent_x39` in the loss and retained rows (section 8);
- the status line;
- the note on the time of the power limits (section 9).

After the review of the proposal (25 December), before any real score or delay:

- the main claim is not in the abstract, and the known limit is printed beside it (section 5);
- the control row is printed beside each "later" of the primary (section 7);
- the analysis is left out if its row is not signed before the per-k run, and it runs after the statistics row
  (section 1).

These items change no test and no limit.
