# Analysis plan amendment A12 (RQ2: KL prediction of delay inflation)
Status: final text. The A12 row of protocol/CHANGELOG.md holds the signatures.
Owner: B. Signed by: A, B. Applies to CICIoMT2024, held-out family recon.

## 1. Purpose
We predict the delay inflation of each cell (5 selectors x k = 30, 24, 18,
12, 9, 6) from KL divergence, without any delay. There are two predictions:
- KL_S, on the features: information available.
- KL_score, on the detector's score: information used.
KL is computed on real data only after both authors sign this text.

## 2. Data
- Benign: the fit part of the device's benign streams (results/handoff).
- Attack: rows row_start to row_end - 1 of each of the 31 counted attacks.
- One row is a window of 1 s.
- The held-out attacks are used here only. They change no ranking or detector.

## 3. KL_S
1. Transform: signed log1p, as in the detector.
2. Leave out a feature if it differs from its most common value in fewer than
   1 of 256 benign windows of the device. The benign SD of such a feature is
   close to 0 and comes from few windows, so one feature could give a very
   large and unstable KL. The detector can still use a feature that is rare
   but not constant: at a share of 1 in 257, a sample of 256 windows holds an
   unusual value in 63% of the cases. The value 1/256 is our choice. Checks
   (B), (E) and (F) show its effect.
3. Count equal features once (Rate = Number, AVG = Tot size).
4. d = the attack mean minus the benign mean, divided by the benign SD.
   R = the benign correlation matrix. S = the feature set. m = the number of
   attack windows. M = (R_S + lambda * I)^-1, with lambda = 0.01.
5. KL_S = 0.5 * (d_S' M d_S - trace(M R_S) / m). A negative value becomes 0.
The first term is the Gaussian KL divergence with equal covariance: half the
squared (ridge-regularised) Mahalanobis distance. The second term is a bias
correction: the value expected from noise alone.

## 4. KL_score
1. Fit the detector's score (BenignScore) on the benign windows, with the
   features of the cell, for seeds 0 to 4.
2. d = the mean attack score minus the mean benign score, divided by the SD
   of the benign scores.
3. KL_score = 0.5 * (d^2 - 1 / m). It is 0 if d is not above 0, because the
   detector alarms only on high scores. A negative value becomes 0.
4. Take the mean over the 5 seeds.
This replaces the KDE estimate in the README, which needs an arbitrary floor
where the benign density is 0.

## 5. Prediction
- For each attack: predicted inflation = KL_39 / KL_k.
- For each cell: the median over the attacks with at least 10 windows
  (27 of 31). A mean of fewer than 10 windows is not stable.
- If only KL_k is 0, the value is infinite. If both are 0, the attack is
  dropped and counted. An infinite median is reported as "no finite
  prediction".

## 6. Extra checks (they do not replace the predictions)
(B) Add to KL_S each feature left out in 3.2 as "differs from its usual
    value, yes or no", with the Bernoulli KL divergence. The benign rate uses
    Laplace (add-one) smoothing: q = (c + 1) / (n + 2).
(C) lambda = 0.001 and lambda = 0.1.
(D) All 31 attacks.
(E) A second cut: 1/25 in place of 1/256 in 3.2.
(F) A soft cut. No feature is left out unless it is constant. If the share s
    of unusual values is below 1/25, d is multiplied by sqrt(s / (1/25)). So
    the feature counts as if s was 1/25, and there is no jump at a cut. W is
    the diagonal matrix of the factors (1 for the other features).
    KL_F = 0.5 * (d_S' W M W d_S - trace(M W R_S W) / m). A negative value
    becomes 0.
We also report the number of features left out for each device, at both cuts,
and the number of constant features.

No bootstrap intervals. The README promises them for the KL work. We leave
them out of this prediction. It is descriptive and no claim rests on an
interval. Windows are autocorrelated, so an interval from single windows would
be too narrow, and 8 devices are few for an interval from devices. The output
has the KL of each attack, so the spread over the attacks is visible.

## 7. Comparison with the measured delays
For the 30 cells: both predictions beside the measured median rho of
conformal_e, and the Spearman correlation of each with it. The measured median
is the sample median of rho over the pairs of the A9 section 7 test. This is
descriptive, with no p-value, because the cells share attacks and features.
The 30 cells hold 23 different feature sets.
- An infinite prediction takes the highest rank. Equal values, also infinite
  ones, share their mean rank.
- A cell with no prediction or no measured median is left out of the
  correlation. We report the number of cells used.
- The two medians do not use the same attacks. The measured median uses only
  the pairs with matched false-alarm rates (A9). The prediction uses the 27
  attacks of section 5 in each cell, less the attacks dropped there. We report
  both numbers.

## 8. Limits
- Delay = log(gamma) / KL is an asymptotic bound for an ideal detector.
  KL_score is closer to our detector, but it is not a model of it: the
  detector uses means of 10 windows and conformal p-values.
- Both estimators use a change of the mean and assume Gaussian data. KL_S
  does not see a change of the spread. KL_score sees it only if it raises
  the mean score.
- The bias correction assumes independent windows and the same covariance in
  attack and benign data. Traffic windows are autocorrelated, so the
  correction can be too small and the predicted inflation too high.
- Four attacks are too short for the main prediction. Check (D) has them.
- KL_S depends on lambda. Check (C) shows how much.
- KL_S jumps at the cut of 3.2. In a synthetic case of A, a feature just below
  the cut gave 0 and just above it 22.6, and KL_score changed only from 2.53
  to 2.65. One such feature can decide KL_39 / KL_k. We report the Spearman
  correlation of each check with KL_S over the cells. The main result always
  uses sections 3 to 5.
- Check (F) is our own rule, not a published one. Its value 1/25 is also a
  choice. It counts a very rare feature that the detector almost never sees.
  One jump stays, at a constant feature: in a synthetic case of A, one unusual
  window in 50,000 moves (F) from 0 to 12.4.
- The detector counts its blocks from the start of the capture, not from the
  attack. So an attack of 10 windows or more can still hold no full block.
- The score is fitted and measured on the same benign windows.
- Check (B): Laplace smoothing is a standard choice, not one proven for these
  data. Its theory assumes independent samples. (B) also adds the features as
  if they were independent, and it counts signals that the detector may not
  use.

## 9. Order
1. A reviews the text and the code. The code is tested on synthetic data only.
2. Both authors sign a CHANGELOG row that starts with "A12," and gives the
   SHA-256 of this file.
3. A second row starts with "A12 code," and gives the commit of the code
   (A10, section "Code"). Both authors sign it before the code runs on real
   data.
4. The code runs once. B commits its output on the branch of B, not on
   a/stage-2-runs, because a push of that branch also shows the per-k tables.
   This is after the per-k run ends and before anyone opens the per-k tables.
5. The comparison of section 7 has no code yet. That code gets its own row
   that starts with "A12 comparison code,". Both authors sign it before the
   code runs on real data.
If the output of step 4 is later than that, A10 section b applies.

## 10. What we knew when we wrote this text
Known: all Stage 1 results, with gate 5; the 15 rankings; the number of
windows of each attack; and, from the CHANGELOG row of 23 December 2026, the
share of the benign fit windows in which 15 features leave their median (0.01%
to 3.7%). So we knew that many features are near or below the cuts.
The splice check (M9) of the three recon captures was pushed on 29 December,
before this text was final. The per-k run was then finished, and nobody had
opened its tables.
Not known: any KL on real data, any audit at k < 39, any RQ6 result, any delay.
