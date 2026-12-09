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
- Which attacks enter each test depends on which pairs are matched, and so on audit ratios at k < 39. This outcome-dependent selection is deliberate and is reported (section 7, "Which attacks enter a test"). Secondary analysis (a) uses every recorded-attack point at k < 39, matched or not, with no selection on matching; pairs censored in both arms are dropped, as in section 7.
- Correction to A3: in the frozen run, the broker reaches calibration and has an audit ratio. It is excluded from gate 5 by role only.

## 2. Scope
- **In:** RQ1 (delay inflation over k) and RQ3 (selectors at matched k).
- **Still blocked:** the RQ2 delay-KL relation, the RQ2 add-back ablation delays, RQ4, RQ5.
- **RQ2 relation (B, 8 Dec):** removed from A9. No KL estimator code exists yet, so pinning an estimator now would be a guess that a later amendment would have to undo. The relation returns in its own dated amendment once the KL code exists and is reviewed. This withdraws the RQ2 scope that B approved earlier on 8 Dec.
## 3. Calibration and audit per k

1. **Method.** mbb30 at every k, fixed by A9. The calibration study is not rerun per k.
1b. **Feature subset at k.** Take the ranking's top-k feature *set*, in `features_for(cfg)` (protocol) order, not ranking order. IsolationForest depends on column order, so this keeps k = 39 identical to gate 5 for every selector.
1c. **Random selector:** one ranking per held-out family, independent of the run seed: `np.random.default_rng(np.random.SeedSequence([20260101, family_index])).permutation(features_for(cfg))`. `family_index` is the family's position in the sorted ids of `attack_set.non_flood` (arp_spoofing = 0, malformed_mqtt = 1, recon = 2). `features_for(cfg)` gives the 39 protocol features. This is `run_length_k.random_ranking`; `load_rankings` refuses a random file that differs. The subset at k is the top-k set (1b), nested across k. Seeds 0 to 4 pool over it as for every selector (section 4). Limitation stated in the paper: one draw per family.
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

A recorded attack is evaluated only under rankings whose held-out family is its own.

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

**Pre-declared primary analysis (B, 8 Dec).** Detector conformal_e, held-out family recon, all five selectors, k in {30, 24, 18, 12, 9, 6}: 30 tests. Holm correction (alpha 0.05) over these 30, applied separately to the difference tests and to the equivalence tests. Recon is the confirmatory family. Claims in the abstract rest on this analysis. Every other result is reported in full and labelled secondary.

**Which attacks enter a test.** For one (detector, selector, held-out family, k), the attacks whose (device, detector, selector, held-out family) pair is matched (section 5). Pairs censored in both arms are dropped and counted. A family needs at least 5 attacks after that drop; with fewer it is reported descriptively (median, IQR, n) with no test. The device and attack set used at each k is reported. Detectors are compared descriptively, with no test. malformed_mqtt (2 attacks, broker only) is always descriptive. The per-attack tests treat attacks on the same device as independent; this is stated in the paper, and the device-level row in 8(f) addresses it.

**Testability.** A cell is "testable" only if its non-zero pairs can reach the Holm threshold of its family (0.05/30 = 0.0017 in the primary). With no zeros or ties the exact test needs at least 11 pairs (minimum p 2/2^n); when zeros or ties force the approximate test, about 13. Each test reports its n, its number of zeros and ties, the share of pairs with rho = 1, and its attainable minimum p. A cell that cannot reach its threshold is reported as "not testable at this n", never as "no difference".

**Definitions.**
- Delay resolution: detectors alarm on blocks of b = 10 windows of 1 s, so delays move in 10 s steps. The blocks are the fixed partition of the device's window grid used by `split_blocks` and `device_block_scores`, not re-anchored at the delay origin. The first eligible block is the one containing the delay-origin window (A8).
- d_a(k) = seconds from the start of the delay-origin window to the end of the first alarming block (never 0; a same-block detection is 1 to 10 s). Seeds are averaged within an attack. Delay inflation rho_a(k) = d_a(k) / d_a(39). All tests use log rho.
- Per-attack ceiling (pre-declared): observable_s = capture_seconds - the first attacker packet's offset in the capture. ceiling_a = (10 x floor(observable_s / 10)) / d_a(39). It is computed per attack and reported. Attacks whose ceiling is below 1.25 are counted and reported separately; they stay in the test, flagged.
- The delay record carries delay_origin_t, censoring_value_s, censored, n_seeds_missed, attacker_active_s, observable_s and the ceiling.

**Tests.**
- Difference test: two-sided Wilcoxon signed-rank on log rho, H0: median = 0. scipy 1.17.1 `wilcoxon` with zero_method="pratt" and correction=False; method="exact" when n <= 50 and there are no zeros or ties, otherwise "approx".
- Equivalence test (TOST): two one-sided Wilcoxon signed-rank tests on log rho against -ln(1.25) and +ln(1.25), same settings. Its p-value is the larger of the two. Equivalence is decided on the Holm-adjusted TOST p-value. The Hodges-Lehmann estimate (its exponential is the median inflation) with a 90% device-cluster bootstrap CI (2000 resamples, fixed seed) is descriptive; if it and the TOST disagree, the TOST decides. With 8 devices the bootstrap CIs are approximate. Because of the 10 s resolution, below about 50 s equivalence effectively means the same block.

**Censoring (A8).**
- The censoring value of a recorded attack is min(1800 s, the capture end after the delay origin). For a ramp it is the end of the injected ramp. An alarm after the ramp has ended is not a detection of it.
- An arm is flagged censored if any of its 5 seeds missed; n_seeds_missed is recorded, and the seed average uses the censoring value for the missed seeds. A pair is censored in the k arm only, in the 39 arm only, or in both.
- In the primary tests, censored values stay in at their censoring value. Pairs censored in both arms are dropped and counted.
- Both directions are reported: the counts of pairs censored in the k arm only, in the 39 arm only and in both, with the test rerun dropping each group. Censoring in the 39 arm makes rho too large, which is anti-conservative for "delay increases"; censoring in the k arm makes it too small.
- Worst case (reported in 8(f)): each censored arm takes the extreme rank in the direction that works against the conclusion. For the difference test, 39-arm-censored pairs take the lowest rank. For the equivalence test, k-arm-censored pairs take the highest rank and 39-arm-censored pairs the lowest.
- Miss rate per (detector, selector, family, k) is reported as n_missed / n_attacks with a Clopper-Pearson 95% interval.

**Secondary cells.** Every other (detector, selector, family) cell for the recorded families recon and arp_spoofing (the primary cell excepted) is run with Holm over the 6 values of k within the cell, and labelled secondary.

**Ramps.** ramp_syn_flood is its own family, never pooled with recorded attacks (A1), with its own Holm family of 6 values of k within (detector, selector), labelled secondary. For a ramp attack, d_a is the seed average within each duration (60, 300, 900 s), and then the median over the three durations (A1: durations are repeated measures within an attack). Ramps are excluded from 8(a).

**RQ3 (selectors at matched k), secondary.** On the attacks admitted by section 5 (RQ3), two-sided Wilcoxon signed-rank on log(d_a(S1,k) / d_a(S2,k)), with the same settings and equivalence test. Pairs censored in both arms are dropped and counted, and the worst case is by extreme rank. Holm family: the 10 selector pairs times 6 values of k, within (detector, family) and within each question. Families with fewer than 5 attacks are descriptive.



## 8. Secondary analyses (declared now; none replaces the primary)

- (a) **Mixed-effects model (calibration-adjusted).** Rows are one per (attack, detector, selector, k) for k < 39 only, for the recorded families (recon, arp_spoofing, malformed_mqtt), whether matched or not; ramps are excluded. The outcome is log rho. Pairs censored in both arms are dropped, as in section 7. Model terms:
  - fixed effects: k, selector, detector, family, the k by selector interaction, and the measured false alarms per device-hour of the unit (device, detector, selector, family, k) as a covariate;
  - random effects: a device intercept, plus an attack intercept nested in device (each attack belongs to one family, and family is fixed).

  Formula: log_rho ~ C(k) + C(selector) + C(detector) + C(family) + C(k):C(selector) + fa_per_hour. Attack is a random effect, not a fixed one, because a fixed effect per attack would absorb the device and make the device intercept unidentifiable. The false alarm rate is downstream of k, so the covariate absorbs part of the k effect; this is why the analysis is labelled calibration-adjusted, and it stays because A9 names it. The detector term is reported without a test. Seed pooling into one ratio per unit handles the audit windows that the seeds share (B, 8 Dec).

  Fitting: REML in statsmodels MixedLM, with the attack term as a variance component (optimiser lbfgs, falling back to powell). statsmodels is pinned in requirements.txt together with the analysis code. There are 8 devices with counted attacks, so no Wald p-value is trusted: confidence intervals come from a device-cluster bootstrap (2000 resamples, fixed seed, labelled approximate). A refit that fails or loses a factor level is discarded and counted; if more than 10% of refits fail, no interval is reported for that term. The full model is always reported. The k by selector term is tested by likelihood ratio on ML fits and reported, but the test does not choose between models.
- (b) The primary analysis with the band [2/3, 3/2].
- (c) The primary analysis without "not confirmed" devices. This is a headline row, not a footnote: most recon attacks sit on devices that are flagged in section 6.
- (d) The primary analysis restricted to devices matched at every k. "Matched at every k" is defined per (detector, selector, held-out family): a device is kept for that cell only if its pair is matched at each k in {30, 24, 18, 12, 9, 6}.
- (e) The primary analysis under contiguous calibration on the same grid and seeds. The audit split is not blind for contiguous (seen 11 Nov under protocol f5db6416, commit 8e0df96).
- (f) **Declared sensitivity analyses (B, 8 Dec).** None replaces the primary.
  - The Holm correction over all tests (every k, selector, detector and family), reported next to the primary.
  - The extreme-rank worst case for censored pairs (section 7).
  - The Hodges-Lehmann estimate with its device-cluster bootstrap CI, for every test.
  - Miss rates with Clopper-Pearson intervals, and the censoring counts in both directions with the test rerun dropping each group.
  - The 8(a) model refitted on detected attacks only.
  - A device-level row: a Wilcoxon signed-rank test on the per-device median log rho, with devices as the units, because attacks on the same device are not independent.
- (g) **Attacker-activity censoring (B, 8 Dec).** The primary analysis rerun with each attack censored at the end of attacker activity plus one block (never later than the capture-based value), because some recon attacks have under 10 s of attacker traffic and an alarm long after the attacker stops is not a detection of that attack. A8 is frozen and capture end stays primary; this is a declared sensitivity. attacker_active_s is recorded for every attack.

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
3. The per-k audit code is reviewed and committed. The delay, selector and analysis code, including the RQ3 band check, is reviewed and committed before it runs. statsmodels is pinned (==) in requirements.txt in the same commit as the code that uses it.
3b. The rankings in results/rankings (selectors × held-out families, random included) are committed, before or after the hash. B posts `git rev-parse HEAD:results/rankings` in the rankings PR, and A sets `RANKINGS_TREE` in run_length_k.py in a commit B reviews. `run` refuses any other tree, a missing file, or a random ranking that differs from 1c.
4. The §3 reproduction check runs.
5. Only then do audits at k < 39 or seeds 1 to 4, and later delays, run.
