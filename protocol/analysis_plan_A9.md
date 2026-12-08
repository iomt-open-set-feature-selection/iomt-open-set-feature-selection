# Analysis plan for amendment A9 (not hashed yet)

The A9 text was posted on PR #3 (comment 7509357849, 8 Dec 2026), and B approved it the same day (comment 7509808688). This file is not final while any open-item marker for B remains.

**Who writes what** (B, same comment):
- A writes the calibration and audit sections: §1 to §6, §9 and §11.
- B writes the statistics (§7, §7b, §8) and censoring (A8).
- The file is hashed once both halves are in.

Once complete, its SHA-256 goes in the A9 changelog row, committed before any audit at k < 39, any audit at seeds 1 to 4, or any delay is computed.

This file governs the details, and the A9 changelog row governs the scope. Where they disagree, the row wins, and this file is corrected by a new dated amendment, not by an edit.

## 1. Frozen inputs (unchanged by A9)

| Item | Value | Where |
|---|---|---|
| Protocol SHA-256 | `cbaf65851cc9350a717a0796b483c3c415807558841fb92dfcca93eb60f27fe9` | protocol.yaml |
| k grid | 39, 30, 24, 18, 12, 9, 6 | `selection.k_grid` |
| Selectors | mi, lgbm_importance, binary_mi, benign_variance, random | `selection.selectors` |
| Seeds | 0, 1, 2, 3, 4 | `selection.seeds` |
| Detectors | conformal_e, cusum, threshold | `detectors.names` |
| Nominal ARL | 1800 windows (180 blocks at b = 10) | `detectors.nominal_arl_windows`, `validity.block_windows` |
| Benign split | score fit / conformal reference / threshold tuning / audit = 0.4 / 0.2 / 0.2 / 0.2, chronological per capture | `validity.benign_split` |
| Minimum expected audit alarms | 30 | `validity.min_alarms_for_audit` |
| Minimum attacks per family | 5 | `gate.min_attacks_per_class` |
| Equivalence margin | [0.8, 1.25] | `statistics.equivalence_margin` |
| Tests | Wilcoxon signed-rank over attacks, Holm, alpha 0.05; equivalence on delay inflation with margin [0.8, 1.25] | `statistics` in protocol.yaml (README §10 still shows an older ±20% margin; protocol.yaml governs) |
| Unit | the attack, nested in family; seeds averaged within an attack (delays) | `statistics.unit`, README §10 |

## 1b. Disclosures carried from the A9 row

- The gate 5 audit is the k = 39, seed 0 audit. Its ratios, the broker's 0.46 included, were known when the pairing rule and bands were chosen.
- The contiguous audit under protocol f5db6416 (commit 8e0df96, 11 Nov) was also seen. The audit split is not blind for mbb30 at k = 39 or for contiguous.
- Which attacks enter each test depends on which pairs are matched, and so on audit ratios at k < 39. This outcome-dependent selection is deliberate and is reported (§7 step 4). Secondary analysis (a) uses every point, with no selection.
- Correction to A3: in the frozen run, the broker reaches calibration and has an audit ratio. It is excluded from gate 5 by role only.

## 2. Scope

- **In:** RQ1 (delay inflation over k), RQ3 (selectors at matched k), and the RQ2 relation between delay inflation and KL on the same matched pairs.
- **Still blocked:** RQ2 add-back ablation delays, RQ4, RQ5.
- **RQ2 relation procedure (B's, since RQ2 is his):** Written in section 7b (estimator, pairing and test).B approved the RQ2 scope on 8 Dec.

## 3. Calibration and audit per k

1. **Method.** mbb30 at every k, fixed by A9. The calibration study is not rerun per k.
1b. **Feature subset at k.** Take the ranking's top-k feature *set*, in `features_for(cfg)` (protocol) order, not ranking order. IsolationForest depends on column order, so this keeps k = 39 identical to gate 5 for every selector.
1c. **Random selector:** Drawn once per held-out family, from a fixed generator default_rng(SeedSequence([20260101, family_index])), independent of the run seed. One permutation of the 45 features; the subset at k is the first k of that permutation (nested across k, like a ranking). Seeds 0 to 4 then pool over the same subset as for every other selector (section 4), so the audit unit is unchanged. Limitation stated in the paper: the random null is one draw per family.
2. **Units audited.** Every (device, detector, selector, held-out family, k, seed) with k < 39. k = 39 does not depend on selector or family, so it is audited once per (device, detector, seed), seeds 0 to 4.
3. **Code.** The gate 5 functions (`validity/run_length.py`: `device_block_scores`, `device_audit`; `detectors/calibrate.py`: `calibrate_with`, which dispatches to `calibrate` for mbb), given the k-feature subset and the seed. Any new code is reviewed and committed before it runs.
3b. **Random number generation.** Gate 5's `run()` draws from one `np.random.default_rng(seed)` shared across devices in sorted device_id order. Every audit pass keeps that structure: one pass = one (detector set, selector, held-out family, k, seed), with a fresh `default_rng(seed)` and all devices in sorted device_id order, as in `run()`. Results therefore do not depend on the order in which passes run, and the (k = 39, seed 0) pass is exactly gate 5's `run()`.
4. **Splits.** Thresholds are tuned on the third part of `validity.benign_split` and audited on the fourth. No threshold is retuned after its audit.
5. **Reproduction check (stop rule).** Before any k < 39 unit runs, (k = 39, seed 0) is recomputed. Every row must equal `results/aggregated/run_length.csv` at commit ac635462fee8f712628a9d19abfbbe6411e65172 in every shared column: floats to 1e-9 relative, everything else exactly, with NaN equal to NaN and inf equal to inf. The A9 text asks only for ratios and alarm counts; the other columns and the tolerance are added here. Device order and rng order are kept as in gate 5. Any mismatch stops the run.
6. **Per-unit record.** Each unit records `audit_blocks`, `alarms`, `E` (= audit_blocks / γ), `ratio`, `false_alarms_per_hour`, `calibration_reached`, the protocol SHA and this file's SHA.

## 4. Seed pooling

For one unit across seeds s = 0..4:

- pooled ratio = (Σ_s audit_blocks_s) / (Σ_s alarms_s) / nominal ARL in blocks
- pooled alarms = Σ_s alarms_s

A pooled unit has `calibration_reached = True` only if every seed reached calibration.

`E` (the `expected_alarms` column) is taken per seed, never summed: the seeds share the same audit windows, so 5·E is not five times the information. A device with E < 30 stays "not confirmed" at every k and every seed.

## 5. Pairing rule (primary definition of "matched")

**RQ1.** Within one (device, detector, selector, held-out family), pair each k < 39 with k = 39. Let r_k and r_39 be the pooled ratios. The pair is:

| Status | Condition (checked in this order) |
|---|---|
| unmatched | either side has `calibration_reached = False` |
| unmatched | either side has 0 pooled alarms |
| unmatched | r_k / r_39 < 0.8 or r_k / r_39 > 1.25 |
| matched | otherwise (both endpoints count as matched) |

The band reuses the values of `statistics.equivalence_margin` for a different quantity. It is log-symmetric (0.8 = 1/1.25), so pair order does not matter. It is a rule on a point estimate, not a test of equality. "Matched" means matched to each other, not to nominal.

**RQ3.** The check is per (device, detector, held-out family, k). At one k, an attack on that device enters the S1-versus-S2 comparison only if both of its RQ1 pairs (for S1 and for S2) are matched, and r_k(S1) / r_k(S2) lies in [0.8, 1.25], endpoints included.

Unmatched pairs are reported with counts per (device, detector, k). They are never rescued by recalibration.

## 6. Device flags

| Device | Flag | Reason |
|---|---|---|
| broker | not confirmed | role-excluded from gate 5 only (A1, A3); has an audit ratio (0.46 at k = 39, seed 0) |
| Singcall | not confirmed | E = 17.95 < 30 |
| dev_192_168_137_210 | not confirmed | E = 10.0 < 30 |
| Blink, Ecobee, M1T, Owltron | gate 5 fail | flag carried on every point; does not exclude |
| all others with counted attacks | none | |

Matched pairs on "not confirmed" devices stay in the primary analysis, flagged.

## 7. Primary analysis

Per k < 39, per detector, per selector:

1. Take the attacks whose (device, detector, selector, held-out family) pair is matched.
2. Count matched attacks per family across all devices, for that (detector, selector, k). For each family with at least 5 such attacks, run the frozen Wilcoxon signed-rank test on delay inflation, with Holm correction (alpha 0.05), and the frozen equivalence test with margin [0.8, 1.25].
3. Report a family with fewer than 5 matched attacks at that k descriptively (median, IQR, n), with no test.
4. Report the device and attack set used at each k.
5. Report comparisons between detectors descriptively, with no test.
6. The per-attack Wilcoxon treats attacks on the same device as independent. This is stated in the paper. Dependence within a device is handled in secondary analysis (a) (B, 8 Dec).

**Test details (B's):**
- Definitions. d_a(k) is the time in seconds from the start of the delay-origin window (A8) to the end of the first alarming window, so d is at least one window and never 0. Seeds are averaged within an attack. Delay inflation rho_a(k) = d_a(k) / d_a(39). All tests below use log rho.
- Difference test: two-sided Wilcoxon signed-rank on log rho, H0: median = 0.
- Equivalence test (TOST): two one-sided Wilcoxon signed-rank tests on log rho, against -ln(1.25) and +ln(1.25) (ln(0.8) equals -ln(1.25) in absolute value). Equivalent if both reject at 0.05; the reported p-value is the larger of the two. Also report the Hodges-Lehmann estimate (its exponential is the median inflation) with a 90% device-cluster bootstrap CI (2000 resamples, fixed seed), which must lie inside [0.8, 1.25] for the two to agree.
- Holm family: separately for the difference tests and for the equivalence tests, the family is all tests within one (detector, selector): 6 values of k times the families with at least 5 matched attacks (at most 18 tests). No correction across detectors (compared descriptively) or across selectors (compared in RQ3). Sensitivity analysis: Holm over all (k, selector, detector, family) tests, reported next to the primary.
- Censoring rule (A8): a miss is right-censored at min(1800 s, end of the attack capture after the delay origin). Its delay is recorded at that value and the attack is flagged censored. A seed average uses the censoring value for missed seeds. In the Wilcoxon test, censored values stay in at their censoring value; the real delay is at least that, so inflation is understated, which is conservative for "delay increases". In the equivalence test, pairs censored at both k and 39 (rho = 1 by construction) are dropped and counted; for the rest, equivalence is declared only if it also holds when every k-arm censored attack is replaced by 2 times its censoring value (worst case). Miss rate per (detector, selector, family, k) is reported descriptively as n_missed / n_attacks with a Clopper-Pearson 95% interval.
- RQ3 (selectors at matched k): on the attacks admitted by section 5 (RQ3), two-sided Wilcoxon signed-rank on log(d_a(S1,k) / d_a(S2,k)); equivalence by the same TOST and margin. Holm family: the 10 selector pairs times 6 values of k, within (detector, family) and within each question (difference, equivalence). Families with fewer than 5 attacks are descriptive.

## 7b. RQ2 relation between delay and KL (B's)

Unit: the cell c = (device, held-out family), because KL is estimated per cell, not per attack. For each (detector, selector, k < 39): Y_c = median over the cell's matched attacks (section 5) of log rho; X_c = DeltaKL_c(k) = KL_c(39) - KL_c(k), from the RQ2 estimator (same windows, same feature subsets). Cells with no matched attack are omitted.

Test: Spearman correlation between X_c and Y_c across cells at that k, two-sided. It needs at least 8 cells, otherwise it is descriptive. Holm across the 6 values of k within (detector, selector). CI: 95% bootstrap that resamples devices, then cells within a device.

There is no pooled correlation across k as a primary test: the subsets nest and KL falls as k falls, so both X and Y trend with k by construction, and a pooled correlation would be trivial. The pooled version is secondary: partial Spearman controlling for k, or the slope on X in section 8(a) with k fixed. Add-back delays stay blocked (section 2).

## 8. Secondary analyses (declared now; none replaces the primary)

- (a) **Mixed-effects model** over all points, matched or not, with:
  - a device random intercept;
  - family as a fixed effect, with attacks nested in family;
  - k, selector and detector as fixed effects;
  - the measured false alarms per device-hour as a covariate.

  The detector term is reported without a test. Seed pooling into one ratio per unit handles the audit windows that the seeds share (B, 8 Dec). Full model: rows are one per (attack, detector, selector, k), all points whether matched or not, with the seed-averaged log delay as the outcome and censored values entered at their censoring value (section 7). Formula: log_d ~ C(k) + C(selector) + C(detector) + C(family) + C(k):C(selector) + fa_per_hour. Random effects: a device intercept, plus an attack intercept nested in device (each attack belongs to one family, and family is fixed). Attack is random, not fixed, because a fixed effect per attack would absorb the device and make the device intercept unidentifiable. Fitting: REML in statsmodels MixedLM, with the attack term as a variance component (optimiser lbfgs, falling back to powell). With about 10 devices, no Wald p-value is trusted: confidence intervals come from a device-cluster bootstrap (2000 resamples, fixed seed). The k by selector term is tested by likelihood ratio on ML fits; if it is not significant, the main effects are reported. Sensitivity: refit on detected attacks only, and a logistic mixed model for miss on the same fixed effects with a device intercept.
- (b) The primary analysis with the band [2/3, 3/2].
- (c) The primary analysis without "not confirmed" devices.
- (d) The primary analysis restricted to devices matched at every k.
- (e) The primary analysis under contiguous calibration on the same grid and seeds. The audit split is not blind for contiguous (seen 11 Nov under protocol f5db6416, commit 8e0df96).

If the analyses disagree, all are reported, and "matched" is used only for pairs inside the primary band.

## 9. Declared descriptive analysis: block-score quantiles

- **Devices:** all ten audited devices; the six non-camera devices act as controls for the four cameras.
- **Setting:** k = 39, seed 0, conformal_e block scores from `device_block_scores`. Q_tuning uses the third part of `validity.benign_split` and Q_audit the fourth.
- **Quantity:** for q in {0.5, 0.9, 0.99, 1 − 1/180}, the ratio Q_audit(q) / Q_tuning(q), computed with `numpy.quantile` (method "linear", the default), with the number of blocks beyond each quantile in each part.
- **Reading:** descriptive only. The paper writes any cause as "consistent with". No reading rule turns this into a test.

## 10. Reporting rules for the paper

- Gate 5 failed, and the seed 0 result is the record.
- Nominal calibration did not transfer on the four cameras.
- The anytime-valid guarantee is not claimed to hold.
- Theory-threshold pooled ratio: 0.53 over audited devices (0.46 with broker). Calibrated pooled ratio: 0.65 / 0.62. Both are at k = 39, seed 0.
- Every point carries its measured false alarms per device-hour.

## 11. Hashing order

1. B approved A9 on 8 Dec. Both authors approve this file, with every blank filled and its marker removed. The per-k audit code refuses a file that still contains the open-item marker.
2. The final file is committed, and its SHA-256 goes into the A9 changelog row in the same commit, together with the README wording fix and the "All nine amendments" footer.
3. The per-k audit code is reviewed and committed.
4. The §3 reproduction check runs.
5. Only then do audits at k < 39 or seeds 1 to 4, and later delays, run.
