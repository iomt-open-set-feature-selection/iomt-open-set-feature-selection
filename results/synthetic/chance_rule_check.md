# A13 synthetic check: is detection better than chance?

Synthetic data only. `scripts/chance_rule_check.py` wrote this file; do not edit it.

## What the check does

- Layout: the 31 counted recon attacks of `results/stage1/attacks.csv`, 8 devices, 7 captures.
- One arm (39 features), 5 seeds. The block scores are simulated. The detector is the conformal_e recursion.
- Placebo onsets: every 10th block of 5,800 benign audit blocks of the same device.
- 2,000 studies for each setting. Seed 990013 is the first run, seed 990014 the second run.
- n = 31 is all attacks. n = 23 and n = 11 are sets of whole devices, drawn in each study.
- A set of 23 attacks always has 6 devices.
- A claim means: the version says that detection is better than chance. The tables give the share of studies with a claim.

## Fixed before the run

- We wrote the versions, the limits and the choice before the first full run.
- The choice: version 21 first, then version 4. A version must pass twice. We did not choose by power.
- Before the choice, we had seen only trials of up to 32 studies and the tests of the program.
- After the choice and before the full run, we ran one check with 400 studies of A0, P60 and P120. It covered versions 21 and 4.
- That check compared placebo onsets every 10 blocks with every 40 blocks. Both versions stayed inside the limits. It changed nothing.
- The first version failed in a trial of 2 studies. Ties counted in full, so the mean share without a signal was 0.88, not 0.5.

## The 18 versions

18 versions exist. 12 had a pass limit. 6 had none in the run.
The run only measured those 6, in the settings with a shift (the last table of this file).
An earlier design listed limits for versions 1, 2, 3, 5, 6 and 7. The full run did not apply them.

Device flips: add the values of each device, then change the sign of whole devices in all possible ways. p is the share of ways with a sum at or above the observed sum. A claim needs p <= 0.05.
With fewer than 6 devices there is no claim. Signed-rank and sign tests are one-sided at 0.05.
Each version leaves out an attack without a placebo onset.

| Version | Name | Definition | Pass limit |
|---|---|---|---|
| 1 | signed-rank of the placebo share, ties in full | Each seed: share of placebo delays <= the real delay. Mean over seeds. Signed-rank test on 0.5 - share. | no |
| 2 | signed-rank, a miss counts half | As 1. A real miss counts only half of the placebo misses. Signed-rank test. | no |
| 3 | sign test, a miss counts half | The values of 2. One-sided sign test over the attacks with a value other than 0. | no |
| 4 | device flips, a miss counts half (the backup rule) | The values of 2. Device flips. | yes |
| 5 | version 4, and also capture flips | Claims if 4 claims and the same flips over whole captures give p <= 0.05. | no |
| 6 | signed-rank of the log delay ratio | Value -ln(mean real delay / mean placebo delay) of each attack. Signed-rank test. | no |
| 7 | detections against placebo alarm shares | z = sum(share of seeds that detect - placebo alarm share) / sqrt(sum p(1 - p)). Claims if z >= 1.645. | no |
| 21 | device flips of the rank against chance, half ties (the A13 rule) | u = share of onsets with a seed-mean placebo delay below the real one, plus half the equal share. Device flips of 0.5 - u. | yes |
| 22 | version 21 with a rank for each seed | u of each seed from its own delays (half ties), then the mean over seeds. Device flips of 0.5 - u. | yes |
| 23 | alarms before the attacker stops | Share of seeds that alarm before the attacker stops, minus the same share at the onsets. Device flips. | yes |
| 24 | version 22 with delays cut at the attacker stop | As 22. It first cuts each delay at the time when the attacker stops. | yes |
| 25 | first time above the placebo curve | Detection curve minus placebo curve at 12 times (10 to 1,800 s). Step-down max-T device flips. Claims if any time has p <= 0.05. | yes |
| 29 | agreement of the seeds | An attack is caught if 4 of 5 seeds alarm within 30 s of each other. Caught minus the share at the onsets. Device flips. | yes |
| 30 | version 21 that also holds without each capture | 21 claims, and it also claims without the attacks of each capture in turn. | yes |
| 31 | version 21, blocked if the controls react | 21 claims. Evidence of other devices in the same seconds does not show a rise (device flips, p > 0.05). | yes |
| 32 | version 21, blocked by alarms before the attack | 21 claims. Alarms before the origin are not above the audit false-alarm rate (Poisson p > 0.10). | yes |
| 33 | earlier windows of the same capture | Evidence of the attack window against all earlier windows of the same length. Only attacks with enough earlier blocks. Device flips of 0.5 - share of windows at or above it. | yes |
| 35 | version 21, attacks with 10 or more onsets | As 21. It leaves out an attack with fewer than 10 placebo onsets. | yes |

## The settings

Shifts are in standard deviations of the simulated block score. The audit part never has a shift.

| Setting | Content | In the second run |
|---|---|---|
| A0 | no signal, no shift | yes |
| A1 | no signal, scores AR(1) 0.5 | yes |
| A2 | no signal, threshold x 0.6 | yes |
| A3 | no signal, AR(1) 0.5 and threshold x 0.6 | yes |
| A4 | no signal, threshold x 1.6 | yes |
| A5 | no signal, short audit part (700 blocks for one device, 1,800 for two) | yes |
| S1 | attack captures shifted by 0.1 | no |
| S2 | attack captures shifted by 0.2 | yes |
| S3 | attack captures shifted by 0.3 | yes |
| S4 | attack captures shifted by 0.4 | yes |
| D1 | lead-in and attack captures shifted by 0.1 | no |
| D2 | lead-in and attack captures shifted by 0.2 | yes |
| C2 | random shift for each capture, SD 0.2 | no |
| C4 | random shift for each capture, SD 0.4 | no |
| P30 | signal, usual delay 30 s | no |
| P60 | signal, usual delay 60 s | yes |
| P120 | signal, usual delay 120 s | yes |
| P300 | signal, usual delay 300 s | no |
| P60r | signal 60 s, scores AR(1) 0.5 | no |
| P60b | signal 60 s in a random third of the active blocks, 2.2 times as large | no |
| P60c | signal 60 s that continues to the capture end | no |
| M25 | signal 60 s in 25% of the attacks | yes |
| M50 | signal 60 s in 50% of the attacks | yes |
| M75 | signal 60 s in 75% of the attacks | yes |
| A5P | signal 60 s, short audit part as A5 | yes |
| G60 | signal 60 s and attack captures shifted by 0.2 | no |

## Limits

- False claims: the largest rate over the named settings, n = 31 and 23, at most 0.05 + 2 SE = 0.0597.
- Named settings: A0 to A4. Versions 31, 32 and 33: A0 to A4, S2, S3, S4 and D2. Version 35: A5.
- Power (n = 31): 0.80 or more at P60. Version 35: at A5P.
- Versions 31 and 32, instead of power: they keep 0.80 or more of the claims of version 21 at P60.
- Version 22: power at P120 at least 0.05 above version 21. Versions 23 and 24: power 0.50 or more at P120.

## Result of the 12 versions with a limit

| Version | Name | First run: values | First run | Second run: values | Second run |
|---|---|---|---|---|---|
| 4 | device flips, a miss counts half (the backup rule) | false claims, largest (A3, n=23) 0.0345; power at P60 1.0000 | PASS | false claims, largest (A2, n=23) 0.0305; power at P60 1.0000 | PASS |
| 21 | device flips of the rank against chance, half ties (the A13 rule) | false claims, largest (A3, n=23) 0.0425; power at P60 1.0000 | PASS | false claims, largest (A1, n=31) 0.0415; power at P60 1.0000 | PASS |
| 22 | version 21 with a rank for each seed | false claims, largest (A3, n=23) 0.0400; power at P60 1.0000; power at P120 above version 21 0.0025 | FAIL | false claims, largest (A2, n=31) 0.0370; power at P60 1.0000; power at P120 above version 21 -0.0005 | not judged (failed the first run); these values fail |
| 23 | alarms before the attacker stops | false claims, largest (A1, n=31) 0.0250; power at P60 1.0000; power at P120 0.9995 | PASS | false claims, largest (A2, n=31) 0.0235; power at P60 1.0000; power at P120 0.9990 | PASS |
| 24 | version 22 with delays cut at the attacker stop | false claims, largest (A1, n=31) 0.0240; power at P60 1.0000; power at P120 0.9995 | PASS | false claims, largest (A2, n=31) 0.0235; power at P60 1.0000; power at P120 0.9990 | PASS |
| 25 | first time above the placebo curve | false claims, largest (A3, n=23) 0.0145; power at P60 1.0000 | PASS | false claims, largest (A2, n=23) 0.0195; power at P60 1.0000 | PASS |
| 29 | agreement of the seeds | false claims, largest (A3, n=31) 0.0110; power at P60 0.9925 | PASS | false claims, largest (A3, n=31) 0.0105; power at P60 0.9930 | PASS |
| 30 | version 21 that also holds without each capture | false claims, largest (A4, n=31) 0.0055; power at P60 0.9995 | PASS | false claims, largest (A3, n=31) 0.0080; power at P60 1.0000 | PASS |
| 31 | version 21, blocked if the controls react | false claims, largest (A3, n=23) 0.0385; share of the claims of 21 kept at P60 0.9475 | PASS | false claims, largest (A3, n=31) 0.0395; share of the claims of 21 kept at P60 0.9545 | PASS |
| 32 | version 21, blocked by alarms before the attack | false claims, largest (A3, n=23) 0.0370; share of the claims of 21 kept at P60 0.8245 | PASS | false claims, largest (A1, n=31) 0.0360; share of the claims of 21 kept at P60 0.8360 | PASS |
| 33 | earlier windows of the same capture | false claims, largest (A0, n=31) 0.0475; power at P60 1.0000 | PASS | false claims, largest (A4, n=31) 0.0550; power at P60 1.0000 | PASS |
| 35 | version 21, attacks with 10 or more onsets | false claims, largest (A5, n=31) 0.0375; power at A5P 1.0000 | PASS | false claims, largest (A5, n=31) 0.0375; power at A5P 1.0000 | PASS |

First run: 11 of 12 pass. Second run: 11 of 11 pass again. Failed in the first run: version 22.

Version 22 failed: its power at P120 was only 0.0025 above version 21 (limit 0.05).

11 versions passed twice.

## Power, first run (n = 31 / n = 23)

| Setting | 4 | 21 | 22 | 23 | 24 | 25 | 29 | 30 | 31 | 32 | 33 | 35 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| P30 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 0.95 / 0.94 | 0.83 / 0.84 | 1.00 / 0.22 | 1.00 / 1.00 |
| P60 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 0.99 / 0.85 | 1.00 / 0.98 | 0.95 / 0.95 | 0.82 / 0.83 | 1.00 / 0.21 | 1.00 / 1.00 |
| P120 | 0.99 / 0.95 | 0.99 / 0.94 | 0.99 / 0.95 | 1.00 / 0.98 | 1.00 / 0.98 | 1.00 / 0.94 | 0.53 / 0.19 | 0.93 / 0.72 | 0.94 / 0.89 | 0.81 / 0.80 | 1.00 / 0.22 | 0.99 / 0.94 |
| P300 | 0.47 / 0.35 | 0.50 / 0.38 | 0.50 / 0.36 | 0.65 / 0.47 | 0.64 / 0.46 | 0.41 / 0.27 | 0.00 / 0.00 | 0.20 / 0.11 | 0.48 / 0.36 | 0.40 / 0.32 | 0.87 / 0.18 | 0.50 / 0.38 |
| P60r | 1.00 / 1.00 | 1.00 / 0.99 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 0.98 / 0.76 | 1.00 / 0.93 | 0.95 / 0.94 | 0.83 / 0.83 | 1.00 / 0.23 | 1.00 / 0.99 |
| P60b | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 0.92 | 1.00 / 0.97 | 0.95 / 0.95 | 0.81 / 0.83 | 1.00 / 0.21 | 1.00 / 1.00 |
| P60c | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 0.95 | 1.00 / 1.00 | 0.00 / 0.00 | 0.81 / 0.82 | 1.00 / 0.24 | 1.00 / 1.00 |
| M75 | 1.00 / 0.98 | 1.00 / 0.96 | 1.00 / 0.98 | 1.00 / 0.99 | 1.00 / 0.99 | 1.00 / 0.98 | 0.95 / 0.62 | 0.96 / 0.77 | 0.95 / 0.92 | 0.83 / 0.81 | 0.99 / 0.21 | 1.00 / 0.96 |
| M50 | 0.98 / 0.86 | 0.92 / 0.76 | 0.98 / 0.86 | 1.00 / 0.90 | 0.99 / 0.90 | 0.99 / 0.85 | 0.74 / 0.31 | 0.63 / 0.37 | 0.88 / 0.71 | 0.76 / 0.64 | 0.83 / 0.17 | 0.92 / 0.76 |
| M25 | 0.59 / 0.39 | 0.42 / 0.31 | 0.61 / 0.41 | 0.71 / 0.43 | 0.71 / 0.43 | 0.59 / 0.34 | 0.17 / 0.04 | 0.11 / 0.06 | 0.39 / 0.29 | 0.34 / 0.25 | 0.33 / 0.06 | 0.42 / 0.31 |
| A5P | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 0.99 / 0.84 | 1.00 / 0.98 | 0.95 / 0.94 | 0.78 / 0.81 | 1.00 / 0.21 | 1.00 / 1.00 |
| G60 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 0.96 | 1.00 / 1.00 | 0.00 / 0.01 | 0.00 / 0.00 | 1.00 / 0.22 | 1.00 / 1.00 |

## The A13 rule (version 21) in the settings with a shift and no signal

These are claims without an attack signal. We do not know the size of the shift in the real captures.

| Setting | Content | First run 31 | First run 23 | Second run 31 | Second run 23 |
|---|---|---|---|---|---|
| S1 | attack captures shifted by 0.1 | 0.22 | 0.17 | not run | not run |
| S2 | attack captures shifted by 0.2 | 0.64 | 0.48 | 0.65 | 0.49 |
| S3 | attack captures shifted by 0.3 | 0.96 | 0.86 | 0.96 | 0.86 |
| S4 | attack captures shifted by 0.4 | 1.00 | 0.99 | 1.00 | 0.98 |
| D1 | lead-in and attack captures shifted by 0.1 | 0.12 | 0.10 | not run | not run |
| D2 | lead-in and attack captures shifted by 0.2 | 0.47 | 0.36 | 0.46 | 0.34 |
| C2 | random shift for each capture, SD 0.2 | 0.16 | 0.13 | not run | not run |
| C4 | random shift for each capture, SD 0.4 | 0.36 | 0.30 | not run | not run |

## The 6 versions without a limit, settings with a shift, first run (n = 31 / n = 23)

| Setting | 1 | 2 | 3 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|
| S1 | 0.00 / 0.00 | 0.11 / 0.10 | 0.00 / 0.01 | 0.11 / 0.07 | 0.07 / 0.07 | 0.12 / 0.10 |
| S2 | 0.00 / 0.00 | 0.55 / 0.43 | 0.04 / 0.06 | 0.46 / 0.30 | 0.40 / 0.32 | 0.63 / 0.48 |
| S3 | 0.00 / 0.00 | 0.96 / 0.89 | 0.31 / 0.32 | 0.84 / 0.68 | 0.89 / 0.79 | 0.99 / 0.95 |
| S4 | 0.00 / 0.00 | 1.00 / 0.99 | 0.78 / 0.71 | 0.95 / 0.88 | 1.00 / 0.97 | 1.00 / 1.00 |
| D1 | 0.00 / 0.00 | 0.06 / 0.06 | 0.00 / 0.01 | 0.05 / 0.03 | 0.03 / 0.04 | 0.07 / 0.06 |
| D2 | 0.00 / 0.00 | 0.32 / 0.28 | 0.01 / 0.02 | 0.27 / 0.18 | 0.22 / 0.21 | 0.44 / 0.36 |
| C2 | 0.00 / 0.00 | 0.09 / 0.08 | 0.00 / 0.01 | 0.05 / 0.03 | 0.07 / 0.06 | 0.14 / 0.11 |
| C4 | 0.00 / 0.00 | 0.24 / 0.21 | 0.03 / 0.03 | 0.08 / 0.07 | 0.20 / 0.17 | 0.38 / 0.34 |

## Files and history

- `chance_rule_check_rates.csv`: claims and rate of all 18 versions, every setting, n = 31, 23 and 11, both seeds.
- `chance_rule_check_first_50.csv`: every decision in the first 50 studies of each setting, first seed. t25 is the first time (s) of version 25, or 0. few33 = 1: fewer than 6 devices qualify for version 33.
- The full run ran on 29 and 30 December 2026 with a longer development version of this script.
- The committed tables of 1 January 2027 come from the stored decisions of that run, not from a full run of this script.
- This script gives the same decisions as that run in the first 50 studies of each setting for the first seed. For the second seed we checked the first 10.
- A full new run takes about 4 hours with 6 processes.
- `--check` compares the first 10 studies of each setting with the committed decisions.
