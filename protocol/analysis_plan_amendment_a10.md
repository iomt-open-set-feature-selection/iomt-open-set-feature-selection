# Analysis plan amendment A10 (Stage 2)

Status: draft for signature. Both authors sign this text on 27 Dec 2026.
After that date, a change to this text needs a new dated amendment.

## 0. Scope and owners

This amendment applies to CICIoMT2024 only.
IoMT-TrafficData is not in this amendment. A later dated amendment specifies it.
No IoMT-TrafficData data is read or run under A10.

A10 does not change the A9 file, its hash or the A9 §7 primary analysis.
These A9 items do not change: the k grid, the selectors, the seeds and the detectors.
mbb30, the band [0.8, 1.25], A8 censoring and the gate 5 record also do not change.

A and B are the two authors: A is @rana-rishith, B is @Adithyaa-06.
We compute no delay, ρ or test output before both authors sign this text.

| Section | Writes | Signs |
|---|---|---|
| a. Accuracy against delay (X1) | A | A, B |
| b. KL prediction (RQ1, RQ2) | B computes; A writes the reading rule | A, B |
| c. RQ2 add-back | B | A, B |
| d. RQ6 self-audit | A | A, B |
| e. Splice check (M9) | A | B |
| f. Deployment Pareto (X5) | A | A, B |
| g. RQ4 design | B | A, B |
| h. Testability | A | B |
| i. README fixes | A | A, B |
| k. Leakage audit (M10) | B | A, B |
| M3a delay curves | A | A, B |
| M3b censoring and §8 statistics | B | A, B |

## Order of steps

The steps occur in this order. The git log shows the order.

1. B commits the 15 CICIoMT2024 ranking files.
2. A commits the RANKINGS_TREE value. B reviews it.
3. B commits the KL estimator code. A reviews it.
4. Both authors sign this text. The text gives the tree hash and the estimator code SHA.
5. B commits the CICIoMT2024 prediction output and its SHA.
6. `reproduce` runs again at that commit.
7. M9 runs.
8. The per-k run starts.

## a. Closed-set accuracy against audited delay (X1)

Classifier: random forest, 200 trees, class_weight balanced, random_state 0,
no tuning. This is the gate 6 classifier (protocol.yaml, gate6.classifier).
[B to confirm.]
Training data: the selector's trained_on_families only.
Split: grouped by capture session. No session is in both train and test.
[B to confirm.]
Metric: balanced_accuracy_adjusted (sklearn, adjusted=True). 0 is chance and 1
is perfect. This is the gate 6 metric (protocol.yaml, gate6.score).

For each (selector, held-out family), we compute Spearman's rank correlation
between accuracy and audited delay over the 6 values of k.

"Flat accuracy" is an equivalence rule, set before any result.
For each k, we compute d_k = accuracy at k minus accuracy at k = 39.
We take a 95% bootstrap interval for d_k over test sessions, with 2000 resamples.
Accuracy is flat at k if this interval lies fully inside [-0.02, +0.02].
Accuracy is flat for a pair if it is flat at all 6 values of k.
We declare the margin 0.02. We did not estimate it from data.

We report one of two readings for each pair:
- "flat accuracy, rising delay": accuracy is flat, and Spearman between k and
  delay is at most −0.8 (delay rises as k falls);
- "both move together": accuracy is not flat, and Spearman between accuracy
  and delay is at most −0.8 (delay rises as accuracy falls).

If a pair matches neither reading, we report it as "neither".
This analysis is descriptive.
We compute it only after the delays exist.

## b. KL prediction of delay inflation (RQ1, RQ2)

This section reinstates the KL law as a pre-registered, descriptive analysis.
It does not change the A9 §7 primary. Any sentence about it in the abstract
says "pre-registered, descriptive".

Prediction. For each k, predicted inflation is ρ̂_k = KL_39 / KL_k.
This comes from delay ≈ log γ / KL. We also report the floor log γ / KL_k.
We do not test the floor.

Estimator. The Gaussian log-determinant estimator decides.
We report the kNN estimator beside it. The estimator code SHA is [B: estimator code SHA, before signing].
We do not compute the prediction again after we commit its SHA.

KL inputs. Benign training windows against attack windows. The attack windows
are labelled by attacker MAC in the unspliced pcaps. The prediction therefore
does not depend on the M4 onset fix.

Terms.
- A cell is one (detector, selector, held-out family).
- The deciding set is conformal_e × recon × the 5 selectors: 5 cells.
- All other cells are hashed in the same output and reported as replication.
- k = 39 is the reference level. It is not one of the 6 tested values of k.
- A k is "defined" if it has at least 3 matched, non-censored pairs.
- γ is the alarm threshold of each detector at each k.

Observed inflation. For each cell and k, observed inflation ρ is the median
over matched, non-censored pairs. Censoring follows A8.
We also report the A8 version, where a censored pair keeps its censoring value.
This is a declared sensitivity analysis.

Reading rule. A cell "holds" if both conditions are true:
1. Spearman(ρ̂, ρ) ≥ 0.8 over the defined values of k.
2. ρ̂ has a smaller mean absolute log error than each comparator:
   - the k-only comparator ρ̃_k = 39 / k;
   - the random-subset comparator: the KL path of the random selector.

A cell with fewer than 4 defined values of k, or with ties that make
Spearman undefined, is "not assessable".
The prediction holds overall if it holds in at least 4 of the 5 deciding cells.

We also report the result for each held-out family.
malformed_mqtt has 2 attacks. Its result is descriptive only.

Synthetic check. On the frozen synthetic grid, where the true KL is known,
we show whether delay ≈ log γ / KL and whether the ratio prediction holds.
We do this before the CICIoMT2024 prediction SHA.

Noise floor. Seeds 0-4 at k = 39 give the seed-to-seed spread of ρ.
We report it next to each cell.

This is descriptive evidence. It is not a significance test.

## c. RQ2 add-back design

[B: text, or "Deferred to a later amendment."]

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
   (protocol.yaml, mbb_len_blocks: 30; one block is 10 windows of 1 s).
   Each resample has the length of the test half.
2. Run the martingale on each resample. Record the maximum mixture wealth.
3. The threshold is the 95th percentile of these 200 maxima.
Sensitivity: we also report the result with a block length of 90.
protocol.yaml already lists 90 as a calibration option.

Data split. The threshold comes from the threshold-tuning part. The martingale runs
on the first half of the audit part. The audit ratio uses the second half.
None of these parts overlap.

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

Reading rule on the 10 audited devices. RQ6 "separates" if the martingale
rejects on at least 3 of the 4 cameras and on at most 1 of the 6 controls.
We also report the time to reject, in seconds, next to the benign seconds the
audit needs to reach 30 expected alarms
(protocol.yaml, selection.min_alarms_for_audit).
We call a device "not assessable" if it is too short for this.

What a reject means. The threshold comes from the tuning part. A reject therefore
shows that the p-values in the audit part differ from those in the tuning part.
On the cameras, this is consistent with the gate 5 record (GATE5_DECISION):
calibration did not transfer. We do not claim a cause.

Blinding. This run is not blind. We know from gate 5 that the cameras failed.
We say so in the paper.

Blind part (per-k). The audit ratios at k < 39 are not yet seen.
1. We compute RQ6 on each (device, selector, k) from the per-k run.
2. We hash that output.
3. Only then do we read the per-k audit ratios.

We report a 2 × 2 table, RQ6 reject against audit fail, stratified by camera
and control. This part needs the per-k run to store block p-values. That is a
change to frozen code: it has its own CHANGELOG row and B's yes before signing.

We do not claim the anytime-valid guarantee on real data.

## e. Splice check (M9)

The splice classifier tries to tell spliced attack windows from benign windows.
Chance is AUC 0.5. The test must have power 0.8 to see an AUC of 0.6
(protocol.yaml, splice_classifier). These values were set after Stage 1. We say so.
Test: [B: test procedure]. Bound: [B: AUC bound for a fail].
If the classifier is not at chance for a stream, we drop that stream.
We report every drop.

## f. Deployment Pareto (X5)

For each k, we plot delay against CPU latency against false alarms per hour.
We measure on one machine: Intel Core i7-14650HX, 16 GB RAM, Windows 11.
We close other programs before the run. The run uses one CPU thread and mains power.
The output file records the CPU name and the run date.
M8 timing uses the same machine.
A k is on the Pareto front if no other k is at least as good on all three
measures and better on one. This figure is descriptive.

## g. RQ4 design and batch format

[B: text.] Design only. No runs. Results are outside this paper.
A's idea of an attacker who hides in the dropped features is an input.

## h. Testability

Testability is the A9 §7 definition. We count it again after the M9 drops.
A cell that is not testable uses the declared fallback: median, IQR and n.
We do not promote any other cell to replace it.

## i. README fixes

This commit changes the README only. It does not change protocol/.
- Lines 270 and 355: "four selectors" becomes "five selectors".
- Line 407: correct the title of arXiv 2609.27179.
protocol.yaml has the same wrong title. We do not change it, because protocol/
is under the pinned protocol SHA. We list it as a known error.

## j. IoMT-TrafficData

See §0.

## k. Leakage audit (M10)

[B: text.] Descriptive.

## Harm count

The harm rule is in the harm note at commit [A: harm note commit, before signing]. That commit comes
before signing. CICIoMT2024 only. With fewer than about 5 harm points in a
family, that family is a case study.
