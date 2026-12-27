# Analysis plan amendment A12 (RQ2: KL prediction of delay inflation)
Status: DRAFT for review. Not signed.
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
   1 of 256 benign windows of the device. An isolation forest cannot split on
   a constant feature, and each tree samples 256 windows.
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
  (27 of 31).
- If only KL_k is 0, the value is infinite. If both are 0, the attack is
  dropped and counted. An infinite median is reported as "no finite
  prediction".

## 6. Extra checks (they do not replace the predictions)
(B) Add to KL_S each feature left out in 3.2 as "differs from its usual
    value, yes or no", with the Bernoulli KL divergence. The benign rate uses
    Laplace (add-one) smoothing: q = (c + 1) / (n + 2).
(C) lambda = 0.001 and lambda = 0.1.
(D) All 31 attacks.
We also report the number of features left out for each device.

## 7. Comparison with the measured delays
For the 30 cells: both predictions beside the measured median rho of
conformal_e, and the Spearman correlation of each with it. This is
descriptive, with no p-value, because the cells share attacks and features.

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
- The score is fitted and measured on the same benign windows.
- Check (B): Laplace smoothing is a standard choice, not one proven for these
  data. Its theory assumes independent samples. (B) also adds the features as
  if they were independent, and it counts signals that the detector may not
  use.

## 9. Order
The code is tested on synthetic data and reviewed by A. It runs once. Its
output is committed after the per-k run ends and before the per-k tables are
opened. If it is later than that, A10 section b applies.