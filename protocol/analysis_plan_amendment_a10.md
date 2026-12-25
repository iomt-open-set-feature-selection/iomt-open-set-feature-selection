# Analysis plan amendment A10 (Stage 2)

Both authors sign this text with the A10 row of protocol/CHANGELOG.md.
After that, a change to this text needs a new dated amendment.

## 0. Scope and owners

This amendment applies to CICIoMT2024 only.
IoMT-TrafficData is not in this amendment. A later dated amendment specifies it.
No IoMT-TrafficData data is read or run under A10.

A10 does not change the A9 file or its hash.
The tests, the k grid, the selectors, the seeds, the detectors, mbb30, the band [0.8, 1.25] and the gate 5 record do not change.
A10 adds to A9 in these places:
- Part M3a fixes three things that A8 and A9 §7 leave open: the state of the detector at the onset, the exact capture end, and the random draws.
- §e can restrict a claim of the A9 §7 primary analysis. It cannot add a claim.
- §h counts testability for each test on its own. A9 §7 does not say how to count the pairs of the equivalence test.
- Part M3b completes three points of A9 §8: the count of lost refits in §8(a), the worst case for an estimate below 1, and the time of §8(e).

A and B are the two authors: A is @rana-rishith, B is @Adithyaa-06.
We compute no delay, ρ or test output before both authors sign this text.

| Section | Writes | Signs |
|---|---|---|
| a. Accuracy against delay (X1) | A | A, B |
| c. RQ2 add-back | B | A, B |
| d. RQ6 self-audit | A | A, B |
| e. Splice check (M9) | A | A, B |
| f. Deployment Pareto (X5) | A | A, B |
| g. RQ4 design | B | A, B |
| h. Testability | A | A, B |
| i. README fixes | A | A, B |
| k. Leakage audit (M10) | B | A, B |
| l. Placebo onsets | A | A, B |
| m. Reference subsets | A | A, B |
| n. Leave one capture out | B | A, B |
| o. IAT check | A, from B's proposal | A, B |
| M3a. Detector state, censoring value, random draws | A | A, B |
| M3b. Censoring and A9 §8 statistics | B | A, B |
| Harm count | A | A, B |
| Claim table and power | A | A, B |

## Order of steps

The git log shows the order.

1. Both authors sign this text.
2. B commits the rankings, and A commits RANKINGS_TREE in a commit that B reviews (A9 §11, 3b). This can also occur before step 1.
3. `reproduce` runs again.
4. The per-k run starts. Its tables are committed, but nobody opens them.
5. The RQ6 blind output is committed, with the SHA-256 of each saved pass.
6. We open the per-k tables. Testability is counted (§h).
7. The delay code is reviewed and committed, and tested on synthetic delays.
8. The delays and the placebo onsets run. Their tables are committed, but nobody opens them.
9. The statistics code is reviewed and committed, and tested on synthetic delays. Both authors sign its CHANGELOG row. This can also occur before step 8.
10. We open the delay tables. The statistics run.
11. The IAT run (part o), the reference subsets (part m) and the harm count run.

M9 runs after step 1. It runs before the per-k run starts, or after the per-k run is finished. Its output is committed before step 6.

## Rule for later changes

**Code.** The commit of the Stage 2 code is in a CHANGELOG row before the per-k run starts. After that, each change to analysis code needs a CHANGELOG row. The row gives the defect, the results that were already visible, and the result before and after the change. A change of a comment does not need a row. New analysis code that this amendment or a signed CHANGELOG row plans gets a row with its commit before it runs on real data. It needs no defect. The commit of the statistics code gets its own CHANGELOG row. The delay run can start before this row is signed. Nobody opens a delay table before both authors sign the row. "Open" means to read, print, plot, compare or push a delay value. A program that checks only hashes, tags or commits does not open a table. This rule applies to each file that the delay code writes. The statistics code does not run on real delays before the signature. If a person sees a value earlier, the row says who saw it and what they saw, and the paper says it.

**New run.** After a result is visible, we repeat a run only if the code or the data had a defect. A new dated amendment gives the reason. The paper reports both results.

## Claim table of the primary analysis

This table uses the decisions of A9 §7 and the Hodges-Lehmann estimate of ρ. It adds no test. A9 §7 calls the estimate descriptive. Here it only limits the words of a claim and never makes a claim. A "cell" is one selector at one k (30 cells). "Inside the margin" means that the estimate is from 0.8 to 1.25, with both ends included.

| Result | What the paper says |
|---|---|
| The difference test rejects, and the estimate is above 1.25 | "With this selector, detection is later at this k than with 39 features", with the estimate |
| The difference test rejects, and the estimate is below 0.8 | The same sentence with "earlier" |
| The difference test rejects, and the estimate is inside the margin | "The test finds a small difference. We do not claim that the features cause it", with the estimate. If the equivalence test also holds, we add its sentence |
| Only the equivalence test holds | "The delay stays inside [0.8, 1.25] of the delay with 39 features." The share of placebo alarms (part l) is in the same paragraph |
| No test holds, and at least one test is testable (§h) | "Not shown." We never write "no difference" |
| The two tests are not testable at this n | Median, IQR and n only |
| The cells disagree | The abstract gives the number of cells with each result. It makes no general sentence about "fewer features" without these numbers |
| M9 rejects one or more captures | Only results that hold in both analyses are claims (§e). The other results are "not confirmed" |
| M9 is "not assessable" for a capture | The claim stays. The same paragraph says that the splice was not cleared for this capture |

Attacks on one device share the lead-in (part M3a) and the thresholds. The difference test can therefore reject when the features have no effect. The third row prevents a claim from a small difference of this type. It does not prevent a false "later" or "earlier" outside the margin. For this reason, we give the device-level row of A9 §8(f) and the range of part n beside each "later" or "earlier". With 8 devices, the smallest possible p of the device-level row is 2/256. It can never pass Holm over 30, so we use it as a description.

If no cell is testable, the paper has no confirmatory claim about delay. It reports the audit, RQ6 and the descriptive delays.

## Power of the primary analysis

We checked the power on synthetic delays before any real delay existed (results/synthetic/primary_power_check.md). The power depends on the usual delay at 39 features, which we do not know. The table gives the share of the 30 cells with a confirmed result, for 31 matched attacks and for 23. The largest standard error in this table is 0.05. For an inflation of 1.5 or 2, "confirmed" means that the difference test rejects. The claim table also needs an estimate above 1.25, so "later" can be less frequent than these values, mostly at 1.5. "Stops" means that the signal ends with the last attacker packet, so only a chance alarm can come later. The real power can be lower than in both cases, for example if chance alarms come at the same time in all seeds.

| Usual delay | Signal | True inflation 1.5, confirmed (31 / 23) | True inflation 2, confirmed (31 / 23) | No change, confirmed (31 / 23) |
|---|---|---|---|---|
| 30 s | continues | 1.00 / 1.00 | 1.00 / 1.00 | 0.97 / 0.88 |
| 30 s | stops | 1.00 / 0.86 | 1.00 / 0.96 | 0.54 / 0.23 |
| 60 s | continues | 1.00 / 0.99 | 1.00 / 1.00 | 0.92 / 0.67 |
| 60 s | stops | 0.81 / 0.42 | 0.91 / 0.51 | 0.09 / 0.03 |
| 120 s | continues | 0.98 / 0.80 | 1.00 / 0.90 | 0.57 / 0.30 |
| 120 s | stops | 0.12 / 0.01 | 0.14 / 0.01 | 0.00 / 0.00 |
| 300 s | continues | 0.34 / 0.07 | 0.44 / 0.10 | 0.05 / 0.01 |
| 300 s | stops | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 |

The main reason for the loss is censoring: 12 of the 31 attacks have 150 s or less between the delay origin and the capture end, and the median attacker is active for 93 s.

We keep the A9 §7 primary. The paper states this power beside the result. A cell without a confirmed result is "not shown", not "no difference". The delays are recorded in steps of 10 s, so each claim is about the recorded delay.

At a true inflation of 1.25, the edge of the margin, a confirmed equivalence is false. In the synthetic check, up to 27% of the replicates had one or more such results (usual delay 30 s, signal continues, 31 attacks). The median estimate of the recorded delays was 1.20 there.

## a. Closed-set accuracy against audited delay (X1)

Classifier: random forest, 200 trees, class_weight balanced, random_state 0, no tuning. This is the gate 6 classifier (gate6.yaml, gate6.classifier).
Classes: benign and the two families in the selector's trained_on_families. One forest for each selector, held-out family and k, over all devices together. A row is one window, chosen as in rules 1 to 3 of protocol/ranking_rules.md.
Metric: balanced_accuracy_adjusted (sklearn, adjusted=True). 0 is chance and 1 is perfect. This is the gate 6 metric (gate6.yaml, gate6.score).

Split: train on the CICIoMT2024 train captures, and test on the test captures of the same classes. No capture session is in both. The rankings use train captures only, so the test captures are new for them. We give no label such as "flat" to an accuracy curve. Such a label needs an interval over test sessions, and arp_spoofing and malformed_mqtt have one test capture each.

For each selector and held-out family, we report the accuracy at each of the 7 values of k beside the median audited delay of conformal_e over the matched attacks. We also report Spearman's rank correlation between the two over the 6 values of k below 39.
This analysis is descriptive. We compute it only after the delays exist.

## b. KL prediction of delay inflation (RQ2)

Deferred to a later dated amendment. B commits the prediction before any delay is computed. If it is not ready by then, the delay run does not wait, and the paper calls the KL relation post-hoc.

If B commits the prediction after we open the per-k tables, the paper says this.

## c. RQ2 add-back design

Deferred to a later dated amendment. The add-back stays part of RQ2 and of this paper.

## d. RQ6: self-auditing detector

Question: can the detector find the time when its own false-alarm control fails?

Method. A histogram betting martingale on the detector's own benign
conformal p-values.
- Bins: 10 equal bins on [0, 1].
- Density at step t: from earlier p-values only, with +1 smoothing in each bin.
- Betting fraction: no single value. We use a mixture over λ in
  {0.25, 0.5, 0.75, 1.0}, with equal weights.
- For each λ, the wealth at each step is multiplied by 1 − λ + λ·f̂(p).

Threshold. Benign p-values are not independent. Stage 1 measured a lag-1
autocorrelation of 0.18 to 0.57 for block means on most devices
(results/audit/block_size.json). Under this dependence, the threshold
1/δ = 20 rejects too often on synthetic dependent benign streams. We do not use it.
We calibrate the threshold for each device on its benign threshold-tuning part:
1. Take 200 circular moving-block-bootstrap resamples of the p-values on that part.
   The block length is 30 block scores, as in the A9 mbb30 calibration
   (protocol.yaml, detectors.calibration.candidates, mbb_len_blocks: 30; one block is 10 windows of 1 s).
   Each resample has the length of the test half.
2. Run the martingale on each resample. Record the maximum mixture wealth.
3. The threshold is the 95th percentile of these 200 maxima.
Sensitivity: we also report the result with a block length of 90.
protocol.yaml already lists 90 as a calibration option.

Data split. The threshold comes from the threshold-tuning part. The martingale runs
on the first half of the audit part. The second half gives a separate count of alarms. None of these parts overlap.

Synthetic check, run before signing, with no real data. One seed, 300 replicates
for the calibrated rows (commit b320b2d: scripts/rq6_synthetic_check.py and
results/synthetic/rq6_synthetic_check.md):
- Independent p-values: the threshold 20 keeps size at or below 0.05.
- AR(1) dependence, lag-1 correlation 0.3 or 0.6: the threshold 20 gives a size of
  0.085 to 0.51 (mixture).
- Calibrated threshold, correlation 0.3 or 0.6, block lengths 10, 30, 90 and 100:
  size 0.033 to 0.050.
- Calibrated threshold, correlation 0.9: size 0.240 (block length 10),
  0.073 (block length 30), 0.037 (block length 90) and 0.043 (block length 100).
- Power with the calibrated threshold at correlation 0.6 and block length 30:
  0.65 for Beta(0.8, 1) drift and 0.99 for Beta(0.7, 1) drift.
Real benign data can have stronger long-range dependence than AR(1).
The block-length-90 result is our check on this.

Reading rule on the 10 audited devices, at k = 39, seed 0 and block length 30. RQ6 "separates" if the martingale rejects on at least 3 of the 4 cameras and on at most 1 of the 6 controls.
We also report the time to reject, in seconds, next to the benign seconds that the audit needs to reach 30 expected alarms (protocol.yaml, validity.min_alarms_for_audit). A device is "not assessable" if its whole audit part has fewer than 30 expected alarms, as in A3. At the gate 5 lengths, these are Singcall and dev_192_168_137_210. They stay in the count of 6 controls, and we mark them. A control without a reject is weak evidence if it is not assessable.

What a reject means. The threshold comes from the tuning part. A reject therefore
shows that the p-values in the audit part differ from those in the tuning part.
On the cameras, this is consistent with the gate 5 record (results/stage1/gate5_run_length.json):
calibration did not transfer. We do not claim a cause.

Blinding. This run is not blind. We know from gate 5 that the cameras failed.
We say so in the paper.

Blind part (per-k). The audit ratios at k < 39 are not yet seen.
1. The per-k run saves the block scores of the reference, tuning and audit parts, the thresholds and the state of the random generator. This replaces the block p-values. The run prints no ratio.
2. RQ6 computes the p-values from the saved scores, with its own random draws: SeedSequence([20260101, 5, seed, device, selector, family, k, part]). The parts are 0 (tuning p-values), 1 (audit p-values), 2 and 3 (resamples with block length 30 and 90). At k = 39, the selector and family indexes are 0. The index of the device is its place in the sorted list of devices of the pass. The tuning and the audit p-values both start from the reference part only.
3. RQ6 writes, for each device, selector, held-out family, k, seed and block length: reject or not, the time to reject, and assessable or not. It writes no alarm count, ratio or threshold.
4. We commit that file. It has the commit of the passes.
5. Only then do we open the per-k audit tables.

After step 4 of this list, we count the alarms in the second half of the audit part. We take them from the full audit sequence, so the detector state and the reference carry over from the first half. We report this count, the expected count and the ratio beside the RQ6 result (reject or no reject), for cameras and controls separately. We give no pass or fail label. The second half has at most 16.2 expected alarms for each device, and A3 needs 30 for a label.

We do not claim the anytime-valid guarantee on real data.

## e. Splice check (M9)

**Question.** Can a classifier tell the start of an attack capture from the end of Benign_train, before the first attacker packet reaches the device?

**Earlier work.** Two papers show that a classifier can recognise a recording without any attack traffic.
- IoT-PRISM (arXiv 2612.10484, Table 13) separates the benign capture of CICIoMT2024 from the benign background of its attack recordings. The AUC is 0.970 with all inputs and 0.790 with its main inputs. The 0.970 in IoT-PRISM is from before its authors removed four counters that follow the age of the capture. The 0.790 is with their main inputs, so it is the fairer comparison.
- Ozbek et al. (arXiv 2610.24128) separate windows before the first attack from held-out benign windows on another dataset. The AUC is 0.944 to 0.998 for three of their four data views.

We therefore expect that M9 can reject. We do not change the rule because of these values. Our addition is the reference level: in our synthetic check, slow drift alone gives healthy Port_Scan data a mean AUC of 0.76 to 0.89. A high AUC is not evidence until we compare it with placebos.

**Data.** A unit is the mean of 10 windows of 1 s, after signed log1p. The benign side is the last 199 units of Benign_train, before its final window. The attack side is the first units of the attack capture, up to 199. It stops before the window of the first attacker packet to the device. M9 reads the attack captures directly, not the spliced streams.

**Groups.** A group is one attack capture file. We test three: Recon-Port_Scan_train (7 streams), Recon-OS_Scan_train (7 streams) and Recon-VulScan_train (4 streams). We chose the captures that have at least 4 streams with 10 or more attack-side units. The other 22 counted streams are "not assessable". Of these, 20 have fewer than 10 units, and all arp_spoofing and malformed_mqtt streams are in these 20. The last two (Recon-OS_Scan_test on Singcall, 17 units; Recon-VulScan_test on Multifunctional_Pager, 19 units) have enough units, but each is the only such stream of its capture, so the capture is not a group.

**Classifier.** Logistic regression on standardised features, C = 0.1, balanced class weights. We use 5 folds that are contiguous in time. We remove the training units near a test unit: as many as the mean lag-1 autocorrelation needs to decay to 0.1, and at most one fold. T is the mean out-of-sample AUC over the streams of a group.

**Placebos.** We cut the start of Benign_train into 38 segments of 1,991 windows, all before its last 3,600 windows. They do not overlap. Placebo j joins segment j to segment j + 19, for j = 0 to 18, with the same number of units as the real splice. All devices use the same j. The two parts of a placebo are about 10.5 hours apart, because a real splice also joins two distant times. When the two parts are adjacent, a slow drift makes the test reject too many healthy groups.

**Test.** p = (1 + the number of placebos with an AUC of T or more) / 20. The test is one-sided. A group is not at chance if p ≤ 0.05. We do not correct for the three groups. The risk of one or more false rejections in the three groups is about 0.14, if each test has a size of exactly 0.05.

**Chance and power.** protocol.yaml (streams.splice_classifier) sets chance at AUC 0.5 and the effect at AUC 0.6. These values were set after Stage 1. We say so. Slow drift moves the AUC of healthy data above 0.5. We therefore measure the effect of 0.1 from the mean of the placebos. Power is the share of placebos whose AUC, plus 0.1, is higher than the AUC of each other placebo. If the placebo mean plus 0.1 is more than 1, power is 0. The minimum is 0.8.

**Result for each group.**
- "Not at chance": the test rejects.
- "At chance": neither the test nor the gate 6 random forest rejects, and power is at least 0.8.
- "Not assessable": all other cases.

The gate 6 random forest runs on the same splits. It does not decide a rejection. If only the forest is above all 19 placebos, we call the group "not assessable".

**What we do.** The A9 §7 primary analysis keeps all its streams. If a group is not at chance, we repeat the primary analysis without that whole capture file. If M9 rejects more than one group, we repeat it once, without all rejected capture files together. We report the two results in the same table. A confirmatory claim must hold in both: the same cell, the same test (difference or equivalence) and, for the difference test, the same direction. "Later" and "earlier" also need the estimate outside the margin on the same side in both. Holm uses 30 tests again. If fewer than 11 non-zero pairs remain (the same limit for the two tests, each counted as in §h), the second analysis is descriptive, and the paper says that the primary claim is not confirmed. This is stricter than §h for the equivalence test. This replaces the README rule that drops the streams.

**Cost of this rule.** The primary analysis has 31 recon attacks before matching. Without one rejected capture, 23 to 25 remain. Without two, 15 to 17 remain. Without all three, 9 remain. The exact test needs at least 11 non-zero pairs, and about 13 with zeros or ties (A9 §7). Matching can remove more. This rule only restricts a claim. It does not change the A9 primary analysis. If M9 rejects all three groups, the second analysis is not testable, and no primary claim is confirmed.

**What a rejection means.** All placebos are inside one recording session, Benign_train. A rejection says that the change of capture is larger than normal change over time. It does not give the cause.

**Session reference.** A real splice also changes the capture session, and a placebo does not. We therefore compute T again with a benign session as the attack side. We use sessions s1 to s6 and s8 of profiling/Active. These are all the benign sessions outside Benign_train with at least 1,990 windows on all seven devices. The benign side does not change. Each device uses the first n units of the session, where n is its number of units in the real splice. For each group we report the seven values and the number of values that are T or more. This is descriptive and is not a test. It does not change the status of a group. The Active sessions contain use of the devices, so they can differ from Benign_train more than an idle capture does.

**Synthetic check, before signing, with no real AUC** (`results/synthetic/m9_synthetic_check.md`, commit 225652c, run with the code of 7141da0). We used seven settings: lag-1 correlation 0, 0.5 and 0.9, the Stage 1 autocorrelation of each device, slow drift 0.98 and 0.995, and slow drift with sparse features. Size was 0.035 to 0.070 in all settings and groups. The limit was 0.05 plus 3 standard errors (0.071 for Recon-Port_Scan_train, 0.077 for the others). Power for Recon-Port_Scan_train was 0.99 at the Stage 1 autocorrelation, 0.97 to 0.99 at drift 0.98, and 1.00 at drift 0.995. At correlation 0.9 it was 0.49 to 0.50. At the Stage 1 autocorrelation, power was 0.71 to 0.78 for Recon-OS_Scan_train and 0.48 to 0.51 for Recon-VulScan_train. A real run decides "at chance" from the placebo share, not from these values. In the simulations at the Stage 1 autocorrelation, that share was 0.8 or more in 49% of the runs for Recon-OS_Scan_train and in 6% for Recon-VulScan_train. The simulated features are independent of each other, so the power on real features can differ.

**Rule file.** protocol/splice_classifier_rule.yaml holds the values of this section. A CHANGELOG row that starts "A10 splice rule," gives its SHA-256. The code does not run with another file.

## f. Deployment Pareto (X5)

For each selector and k, we plot three values for conformal_e with recon held out: the median delay over the matched attacks, the CPU latency of one block, and the measured false alarms per device-hour.
We measure on one machine: Intel Core i7-14650HX, 16 GB RAM, Windows 11.
We close other programs before the run. The run uses one CPU thread and mains power.
The output file records the CPU name and the run date.
The timing uses synthetic windows. It covers the score of one block and one step of conformal_e. It does not cover the extraction of the features.
A k is on the Pareto front if no other k is at least as good on all three
measures and better on one. This figure is descriptive.

## g. RQ4 design and batch format

No RQ4 runs under A10. RQ4 runs in Stage 4 under its own dated amendment, and its results are part of this paper.
A's idea of an attacker who hides in the dropped features is an input.

B writes the design and the batch format in the RQ4 amendment.

## h. Testability

A9 §7 counts "non-zero pairs", and it does not say how to do this for the equivalence test. If the delay does not change in most attacks (ρ = 1), these pairs are zeros for the difference test. A cell with a clear "no change" would then be "not testable", and we could never confirm it. We therefore check testability for each test on its own. The difference test uses the pairs with ρ ≠ 1. The equivalence test compares log ρ with −log 1.25 and +log 1.25, so a pair with ρ = 1 is not a zero there. The attainable minimum p is never smaller than 2/2^m for the difference test and 1/2^m for the equivalence test, where m is the number of non-zero pairs of that test. With Holm over 30, the difference test then needs 11 pairs and the equivalence test needs 10. The normal approximation alone can give a smaller value when many pairs are tied. No delay exists at this date.

For the rest, testability is the A9 §7 definition. We count it for the primary analysis, and again without the captures that M9 rejects.
A cell that is not testable uses the declared fallback: median, IQR and n.
We do not promote any other cell to replace it.
At step 6, the count of attacks is an upper bound. Zeros, ties and pairs that are censored in both arms need the delays.

## i. README fixes

The commit of this text also corrects README.md:
- "four selectors" becomes "five selectors" (two places);
- the title of arXiv 2609.27179 becomes "Optimal distribution-free sequential change detection with conformal martingales" (reference list), and the mark "check author list" goes, because the two authors are correct;
- the splice rule: a rejected group leads to a second analysis (§e). Its streams are not dropped.

## j. IoMT-TrafficData

See §0.

## k. Leakage audit (M10)

Descriptive. The released CSVs are used in two places only: the feature check of gate 2 and the flood row counts. No detector, selector or delay uses them. IoT-PRISM (arXiv 2612.10484) reports three defects in the released tables: labels taken from the capture file name, random row splits that put neighbouring rows on both sides, and an IAT column that acts as a capture clock. Our streams come from the pcaps. Attack windows are labelled by attacker MAC, and our IAT is the mean packet gap inside a window. B confirms the two uses in the code and reports them. The paper cites IoT-PRISM and does not claim these findings as new. Limitation: the flood counts keep the file-name labels.

## l. Placebo onsets: how many detections are chance?

**Why.** The nominal ARL and the detection horizon are both 1,800 s. Many alarms inside the horizon can therefore be false alarms. They pull ρ toward the ratio of the two chance alarm times. The matching band keeps the two false alarm rates near each other, so this ratio is often near 1. This can hide a real delay cost. The primary analysis does not show this effect.

**Method.** Detector conformal_e. For each recorded attack a, selector, held-out family, k and seed:
1. We take the block scores of the audit part of the same device and the threshold of the same unit.
2. Block t is a placebo onset if the same audit segment (one capture on one device) holds L_a blocks before t and all blocks up to the censoring value of the attack (part M3a). We use t = L_a, L_a + 10, L_a + 20 and so on in each segment.
3. The detector starts with an empty state L_a blocks before t. It restarts after each alarm and not at t. This is the M3a rule.
4. o_a is the number of seconds from the start of the block that holds the delay origin to the delay origin. The placebo delay is the end of the first alarm block at or after t, minus the start of block t, minus o_a. This is the A9 §7 definition of delay with the same position in the block.
5. A placebo onset with no alarm at or before the censoring time gets the censoring value, as in A8.

The onsets are fixed. They overlap, so we give no p-value and no confidence interval. The conformal reference starts from the same reference blocks as in the delay run.

**Output for each cell.**
- The share of placebo onsets with an alarm before the censoring time, beside the share of real attacks that the detector finds.
- For each attack, the share of placebo delays that are less than or equal to the real delay. We compute it for each seed and average it over the seeds. It is not a p-value. We report the full distribution over the attacks.
- Placebo ρ: for each attack in the matched set and each onset t, we average the placebo delay over the seeds at k and at k = 39 and take the ratio. An arm is censored at an onset if any seed is censored (A9 §7). We drop onsets that are censored in both arms and take the median over t. This gives one placebo ρ for each attack. For each cell, we take the median over the attacks that enter the real cell, and we report it beside their median real ρ. We give the number of onsets kept. This number can be small: 12 of the 31 recon attacks have a censoring value of 150 s or less.

**Use.** Descriptive. It does not change the primary analysis, the matching rule or any test. In the paper, each figure of delay against k shows the placebo level.

**What we know already.** The k = 39, seed 0 audit is known: on the cameras, the measured run length is shorter than nominal.

**Data.** The saved scores and thresholds of the per-k run (§d). The generator is SeedSequence([20260101, 4, seed, attack, selector, family, k, segment, t]).

## m. Reference subsets (RQ3)

**Why.** A9 uses one random ranking for each held-out family (A9 §3, 1c). One draw cannot show the spread of random subsets.

**When.** We run this part if time allows. We decide this before step 6, and a CHANGELOG row records the decision. If we do not run it, the paper says so.

**Method.** Held-out family recon, seed 0. Each audit pass is a full pass of A9 §3 (3b), with all three detectors and all devices. We report conformal_e only.
- 20 more random rankings: `np.random.default_rng(np.random.SeedSequence([20260101, 2, draw])).permutation(features_for(cfg))`, for draw = 1 to 20. We do not use draw 0, because it gives the A9 ranking again. The subset is the top-k set, at the six values of k below 39.
  In the delay run, draw d has the selector index 4 + d, and the one-feature detector has 25.
- One detector with a single feature, `Number` (packets in the window). This is k = 1, outside the k grid. We chose it before any delay, because packet count is the simplest signal of a scan.

This needs 121 more audit passes (20 × 6 + 1). They run after the §d blind output is committed. The code is new, and B reviews it before it runs. It writes to its own folder.

**Pairs.** A pair is "seed-0 matched" if it passes the conditions of A9 §5 on the seed 0 values. We use this rule for the draws, for the one-feature detector and for the five selectors. Pairs that are censored in both arms are dropped and counted.

**Output.** For each k: the median ρ of each selector at seed 0, the 20 values of the draws, and the number of draws with a smaller median ρ. For the one-feature detector: its median ρ. We give n for each value, because the matched attacks can differ.

**Use.** Descriptive. The draws and the one-feature detector are not selectors. They do not enter the primary analysis, the RQ3 tests or `results/rankings`.

## n. Leave one capture out (sensitivity of the primary)

**Why.** The 31 recon attacks come from 7 capture files (8, 8, 6, 3, 3, 2 and 1 attacks). Attacks in one capture share the same network state. A9 §8(f) has a device-level row, but no capture-level row.

**Method.** We repeat the primary analysis seven times. Each time we leave out all attacks of one capture file. The test settings and the Holm correction over 30 tests do not change.

**Output.** For each primary cell: the smallest and largest Hodges-Lehmann estimate over the seven runs. We count the runs in which the Holm decision changes, separately for the difference test and the equivalence test. We name each capture that changes a decision. A cell that cannot reach its threshold is "not testable at this n" (A9 §7).

**Use.** Descriptive. It does not replace the primary analysis. If M9 rejects a capture, the second analysis of §e governs the claim, not this part.

## o. The IAT check

**Why.** results/stage1/GATE_REPORT.md says: if IAT or Rate ranks in the top k for any selector, we repeat the analysis without that feature. Gate 2 did not check these two features. With recon held out, both rank in a top k. Rate has rank 2 or 3 for each selector except random. IAT is in the feature set of 16 of the 30 primary cells: 6 of lgbm_importance, 4 of benign_variance, 3 of mi and 3 of binary_mi.

**Rate.** With windows of 1 s, Rate is equal to Number, and gate 2 checked Number. Rate needs no run.

**IAT.** We do one run: lgbm_importance at k = 6, held-out family recon. In this cell, IAT is 1 of only 6 features. No other cell gives it a larger share. We take IAT out of the ranking, and the next feature takes its place. The set then has 6 features again. The set of 39 features does not change, so it still contains IAT.

**Method.** Five audit passes (seeds 0 to 4), as in A9 §3. They run after the §d blind output is committed. The delays use the rules of part M3a, with 26 as the selector index in the random draws. Part m uses 5 to 25. The matching rule is that of A9 §5. The code is new, and B reviews it before it runs.

**Output.** The status of each pair, n, the median ρ and the Hodges-Lehmann estimate, beside the primary cell. There is no test.

**Use.** Descriptive. It replaces the wider check of the gate report. It says nothing about the other 15 cells with IAT. We made this choice after we saw the rankings, and before any delay or audit at k < 39. The paper says all of this.

**Equal features.** Rate is equal to Number, and AVG is equal to Tot size. A set of k features can therefore hold fewer than k different signals. The rankings do not change. The paper says this.

## M3a. Detector state at the onset, censoring value and random draws

A8 fixes the delay origin and the restart after an alarm. It does not fix how long the detector runs before the origin. This length changes the result, because the conformal_e statistic grows with the time since the last alarm. On synthetic healthy data (independent p-values), the share of runs with an alarm inside the horizon was 0.22 with no lead-in and 0.88 with 180 blocks, at threshold 180. For thresholds of 146 to 242, the range was 0.13 to 0.90. Most devices have a threshold in this range at k = 39. With the rule below, the share was 0.57 at threshold 180, 0.89 at 146 and 0.68 at 242. The rule does not remove the effect. It gives each k the same lead-in, and part l measures the effect. No frozen text gives this length. Only the code of the gate 2 stream uses 3,600 s.

**Rule.** For each recorded attack, the detector starts on benign windows, 359 blocks (3,590 s) before the attack capture. Its statistic is empty, and its reference holds only the conformal reference blocks. These 359 blocks are windows 75,800 to 79,389 of the attacks/train/Benign_train stream of the device. This is on the block grid of A9 §7, after the audit part and before the final window. The final window is only partly filled, and M9 leaves it out too. We use them for test captures too. A9 does not use these windows in any split. They are the ramp base of A1; the ramps stay deferred. It then runs through the pre-attack windows of the attack capture. The blocks of the attack capture start at its first window, so no block crosses the splice. The detector restarts after each alarm (A8). It does not restart at the splice or at the delay origin. L_a is the number of blocks between the start and the block of the delay origin.

**Censoring value.** The capture end of A8 is the end of the last window of the capture. The censoring value is min(1,800, n − o) seconds, where n is the number of windows in the capture and o is the window of the delay origin. An alarm counts if its delay is at most this value. A partial last block is not used. With the capture length in seconds, an alarm in the last full block would be a miss in 11 of the 40 attacks.

**Random draws.** conformal_e uses a random number for each block. The delay run uses separate draws for each attack, selector, held-out family, k and seed. With shared draws at k and k = 39, a device with almost no traffic gives ρ = 1 by chance: 88% of synthetic cases, against 0% with separate draws. The cost is that fewer pairs on such a device are inside the equivalence margin: 67% with separate draws, against 96% with shared draws. The generator is SeedSequence([20260101, 3, seed, attack, selector, family, k]). The index of an attack is its place, from 0, in the sorted list of the 40 counted attack_ids. The index of a selector is its place in protocol.yaml, and the index of a family is its place in the sorted list of families. At k = 39, the selector and family indexes are 0.

**Equal subsets.** With recon held out, mi and binary_mi give the same ranking (protocol/ranking_rules.md, rule 5). At k = 30, benign_variance also gives the same feature set. So 7 of the 30 primary tests repeat the feature set of another test. Their delays can still differ, because the draws are separate for each selector. The paper says this.

## M3b. Censoring and A9 §8 statistics

Censoring follows A9 §7, with the censoring value of part M3a. A missed seed takes the censoring value in the seed average. An arm is censored if any of its 5 seeds missed. Pairs censored in both arms are dropped and counted. The three points below complete A9 §8 and change nothing else in it.

**A9 §8(a), confidence intervals.** Only the broker has malformed_mqtt attacks, so about one third of the device resamples lose this family. A9 discards a refit that loses a factor level. We count the lost refits for each term: malformed_mqtt then gets no interval, and the other terms keep these refits. A term with more than 10% lost refits gets no interval. A refit that loses the reference selector or the reference k also counts as lost for the effects of the other factor.

**A9 §8 worst case.** This is for the difference test. If the estimate is above 1, the pairs censored only at k = 39 take the lowest rank. If it is below 1, the pairs censored only at k take the highest rank. We use the one-sided p in the direction of the estimate, doubled. The equivalence test stays as A9 says.

**A9 §8(e), contiguous calibration.** We run it after the primary analysis, with its own passes and delays. It does not replace the primary. We decide before step 6 whether we run it, and a CHANGELOG row records the decision. If we do not run it, the paper says so.

## Harm count

The harm rules are in protocol/harm_rules.md. A CHANGELOG row that starts "A10 harm rules," gives the SHA-256 of that file, and both authors sign it. The harm code does not run without this row. The row can be later than the A10 row. We sign it before any harm count. If it is not signed by 31 December 2026, we do not count harm, and the delay run does not wait. CICIoMT2024 only. A family with fewer than 5 harm points is a case study.
