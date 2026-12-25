# M9 splice check: synthetic go / no-go

**GO**

Synthetic data only. Written by `scripts/m9_synthetic_check.py`; do not edit.

- Commit: `7141da020b974c242eb4baaa8549f84b494ccdd8`
- protocol.yaml SHA-256: `cbaf65851cc9350a717a0796b483c3c415807558841fb92dfcca93eb60f27fe9`
- Seeds: `SeedSequence([20261222, setting, group, i])`; setting and group are the row order below (from 0); calibration uses i = 1000000 + 0..39.
- scikit-learn 1.9.1, numpy 2.4.6; runtime of this invocation 51 min.
- Attack-side units: Recon-Port_Scan_train: Blink_Camera 199, Ecobee_Camera 144, M1T_Camera 199, Multifunctional_Pager 192, Owltron_Camera 199, Singcall 199, broker 199; Recon-OS_Scan_train: Blink_Camera 49, Ecobee_Camera 39, M1T_Camera 63, Multifunctional_Pager 13, Owltron_Camera 73, Singcall 26, broker 85; Recon-VulScan_train: Blink_Camera 24, Ecobee_Camera 23, M1T_Camera 24, Owltron_Camera 24.
- Design: 19 placebos (segment j against segment j + 19), sides of up to 199 units, logistic regression, reject if p <= 0.05. The forest never rejects for the group, so it is not simulated.

## Bounds

- Size: share of rejections without a shift <= 0.05 + 3 SE, every setting and group.
- Power: Recon-Port_Scan_train share of rejections >= 0.8 for both shifts at Stage 1 ACF, drift 0.98, drift 0.995. Other power rows are reported only.

## Size (no shift; both sides of the real split drawn independently of the placebo series)

| Setting | Group | Sims | Rejected | Bound | Pass | Mean T | Mean placebo | Mean placebo+0.1 share | Sims with share >= 0.8 |
|---|---|---|---|---|---|---|---|---|---|
| rho 0 | Recon-Port_Scan_train | 1000 | 0.051 | 0.071 | yes | 0.499 | 0.499 | 1.000 | 1.000 |
| rho 0 | Recon-OS_Scan_train | 600 | 0.040 | 0.077 | yes | 0.498 | 0.498 | 0.944 | 0.923 |
| rho 0 | Recon-VulScan_train | 600 | 0.040 | 0.077 | yes | 0.499 | 0.497 | 0.689 | 0.253 |
| rho 0.5 | Recon-Port_Scan_train | 1000 | 0.041 | 0.071 | yes | 0.499 | 0.499 | 0.964 | 0.975 |
| rho 0.5 | Recon-OS_Scan_train | 600 | 0.048 | 0.077 | yes | 0.517 | 0.520 | 0.690 | 0.285 |
| rho 0.5 | Recon-VulScan_train | 600 | 0.058 | 0.077 | yes | 0.528 | 0.525 | 0.401 | 0.012 |
| rho 0.9 | Recon-Port_Scan_train | 1000 | 0.039 | 0.071 | yes | 0.537 | 0.536 | 0.486 | 0.034 |
| rho 0.9 | Recon-OS_Scan_train | 600 | 0.038 | 0.077 | yes | 0.757 | 0.762 | 0.560 | 0.058 |
| rho 0.9 | Recon-VulScan_train | 600 | 0.060 | 0.077 | yes | 0.943 | 0.943 | 0.000 | 0.000 |
| Stage 1 ACF | Recon-Port_Scan_train | 1000 | 0.046 | 0.071 | yes | 0.499 | 0.499 | 0.991 | 0.998 |
| Stage 1 ACF | Recon-OS_Scan_train | 600 | 0.062 | 0.077 | yes | 0.508 | 0.505 | 0.776 | 0.488 |
| Stage 1 ACF | Recon-VulScan_train | 600 | 0.035 | 0.077 | yes | 0.498 | 0.504 | 0.540 | 0.062 |
| drift 0.98 | Recon-Port_Scan_train | 1000 | 0.063 | 0.071 | yes | 0.763 | 0.762 | 0.975 | 0.990 |
| drift 0.98 | Recon-OS_Scan_train | 600 | 0.037 | 0.077 | yes | 0.806 | 0.809 | 0.901 | 0.833 |
| drift 0.98 | Recon-VulScan_train | 600 | 0.040 | 0.077 | yes | 0.816 | 0.818 | 0.771 | 0.435 |
| drift 0.995 | Recon-Port_Scan_train | 1000 | 0.054 | 0.071 | yes | 0.892 | 0.891 | 0.975 | 0.975 |
| drift 0.995 | Recon-OS_Scan_train | 600 | 0.070 | 0.077 | yes | 0.873 | 0.874 | 0.967 | 0.987 |
| drift 0.995 | Recon-VulScan_train | 600 | 0.065 | 0.077 | yes | 0.872 | 0.871 | 0.899 | 0.853 |
| drift 0.98 sparse | Recon-Port_Scan_train | 1000 | 0.040 | 0.071 | yes | 0.657 | 0.656 | 0.986 | 0.993 |
| drift 0.98 sparse | Recon-OS_Scan_train | 600 | 0.038 | 0.077 | yes | 0.681 | 0.681 | 0.878 | 0.758 |
| drift 0.98 sparse | Recon-VulScan_train | 600 | 0.058 | 0.077 | yes | 0.674 | 0.674 | 0.644 | 0.175 |

`Mean placebo+0.1 share` is the power figure that a real run computes (`shift_power`); `Sims with share >= 0.8` is how often a group without a rejection could be called at chance.

## Power (shift on the attack side of the real split)

The shift d (in SD units of a feature) is set on 40 separate datasets so that the mean T rises by 0.1. `not reached` means no d up to 10.0 does that.

| Setting | Group | Shift on | d | Rise of mean T | Sims | Rejected | Required | Pass |
|---|---|---|---|---|---|---|---|---|
| rho 0 | Recon-Port_Scan_train | one | 0.596 | +0.100 | 300 | 1.000 | - | - |
| rho 0 | Recon-Port_Scan_train | all | 0.098 | +0.105 | 300 | 1.000 | - | - |
| rho 0 | Recon-OS_Scan_train | one | 0.753 | +0.102 | 300 | 0.960 | - | - |
| rho 0 | Recon-OS_Scan_train | all | 0.119 | +0.100 | 300 | 0.947 | - | - |
| rho 0 | Recon-VulScan_train | one | 0.840 | +0.098 | 300 | 0.680 | - | - |
| rho 0 | Recon-VulScan_train | all | 0.133 | +0.100 | 300 | 0.667 | - | - |
| rho 0.5 | Recon-Port_Scan_train | one | 0.762 | +0.100 | 300 | 0.967 | - | - |
| rho 0.5 | Recon-Port_Scan_train | all | 0.121 | +0.101 | 300 | 0.957 | - | - |
| rho 0.5 | Recon-OS_Scan_train | one | 1.007 | +0.105 | 300 | 0.693 | - | - |
| rho 0.5 | Recon-OS_Scan_train | all | 0.159 | +0.108 | 300 | 0.730 | - | - |
| rho 0.5 | Recon-VulScan_train | one | 1.126 | +0.100 | 300 | 0.437 | - | - |
| rho 0.5 | Recon-VulScan_train | all | 0.187 | +0.112 | 300 | 0.467 | - | - |
| rho 0.9 | Recon-Port_Scan_train | one | 1.308 | +0.098 | 300 | 0.493 | - | - |
| rho 0.9 | Recon-Port_Scan_train | all | 0.193 | +0.099 | 300 | 0.500 | - | - |
| rho 0.9 | Recon-OS_Scan_train | one | 2.342 | +0.103 | 300 | 0.550 | - | - |
| rho 0.9 | Recon-OS_Scan_train | all | 0.313 | +0.105 | 300 | 0.567 | - | - |
| rho 0.9 | Recon-VulScan_train | one | 10.000 (not reached) | +0.056 | 300 | 0.987 | - | - |
| rho 0.9 | Recon-VulScan_train | all | 10.000 (not reached) | +0.057 | 300 | 1.000 | - | - |
| Stage 1 ACF | Recon-Port_Scan_train | one | 0.695 | +0.098 | 300 | 0.987 | >= 0.8 | yes |
| Stage 1 ACF | Recon-Port_Scan_train | all | 0.109 | +0.096 | 300 | 0.990 | >= 0.8 | yes |
| Stage 1 ACF | Recon-OS_Scan_train | one | 0.866 | +0.095 | 300 | 0.707 | - | - |
| Stage 1 ACF | Recon-OS_Scan_train | all | 0.140 | +0.097 | 300 | 0.780 | - | - |
| Stage 1 ACF | Recon-VulScan_train | one | 0.996 | +0.101 | 300 | 0.513 | - | - |
| Stage 1 ACF | Recon-VulScan_train | all | 0.153 | +0.096 | 300 | 0.480 | - | - |
| drift 0.98 | Recon-Port_Scan_train | one | 1.317 | +0.094 | 300 | 0.970 | >= 0.8 | yes |
| drift 0.98 | Recon-Port_Scan_train | all | 0.206 | +0.095 | 300 | 0.987 | >= 0.8 | yes |
| drift 0.98 | Recon-OS_Scan_train | one | 1.814 | +0.103 | 300 | 0.963 | - | - |
| drift 0.98 | Recon-OS_Scan_train | all | 0.273 | +0.100 | 300 | 0.937 | - | - |
| drift 0.98 | Recon-VulScan_train | one | 2.021 | +0.111 | 300 | 0.910 | - | - |
| drift 0.98 | Recon-VulScan_train | all | 0.302 | +0.109 | 300 | 0.890 | - | - |
| drift 0.995 | Recon-Port_Scan_train | one | 3.755 | +0.102 | 300 | 1.000 | >= 0.8 | yes |
| drift 0.995 | Recon-Port_Scan_train | all | 0.509 | +0.102 | 300 | 1.000 | >= 0.8 | yes |
| drift 0.995 | Recon-OS_Scan_train | one | 2.774 | +0.102 | 300 | 1.000 | - | - |
| drift 0.995 | Recon-OS_Scan_train | all | 0.410 | +0.101 | 300 | 0.997 | - | - |
| drift 0.995 | Recon-VulScan_train | one | 2.593 | +0.099 | 300 | 0.990 | - | - |
| drift 0.995 | Recon-VulScan_train | all | 0.402 | +0.101 | 300 | 0.970 | - | - |
| drift 0.98 sparse | Recon-Port_Scan_train | one | 1.300 | +0.102 | 300 | 0.997 | - | - |
| drift 0.98 sparse | Recon-Port_Scan_train | all | 0.229 | +0.101 | 300 | 0.977 | - | - |
| drift 0.98 sparse | Recon-OS_Scan_train | one | 1.416 | +0.104 | 300 | 0.873 | - | - |
| drift 0.98 sparse | Recon-OS_Scan_train | all | 0.287 | +0.098 | 300 | 0.883 | - | - |
| drift 0.98 sparse | Recon-VulScan_train | one | 1.410 | +0.103 | 300 | 0.680 | - | - |
| drift 0.98 sparse | Recon-VulScan_train | all | 0.304 | +0.102 | 300 | 0.657 | - | - |

## Drift fit (share of the slow part, fast AR parameter), from `results/audit/block_size.json`

| Device | drift 0.98 | drift 0.995 |
|---|---|---|
| Blink_Camera | 0.14, 0.34 | 0.12, 0.35 |
| Ecobee_Camera | 0.12, 0.11 | 0.11, 0.12 |
| M1T_Camera | 0.14, 0.14 | 0.13, 0.15 |
| Multifunctional_Pager | 0.06, 0.22 | 0.05, 0.22 |
| Owltron_Camera | 0.03, 0.17 | 0.03, 0.17 |
| Singcall | 0.08, 0.49 | 0.07, 0.49 |
| broker | 0.25, 0.47 | 0.22, 0.49 |
