# Analysis plan amendment A13: is detection better than chance?

Status: DRAFT, second version, 1 January 2027. Not signed.

## 1. Why

A10 part l compares each real delay with the delays at placebo onsets. It is descriptive and gives no p-value.
The paper therefore has no rule that decides if detection with 39 features is better than chance.
A13 adds one rule for this question.

## 2. What does not change

- A13 does not change A9, A10 or their hashes.
- It does not change the per-k run, the delay run, the matching rule or the primary analysis.
- It adds one secondary test at level 0.05. This test is not in the Holm family of the primary analysis.
- It cannot confirm, block or change a claim of the primary analysis.

## 3. Conditions

1. Both authors sign the A13 row in `protocol/CHANGELOG.md` before anyone opens a delay table or a placebo table.
2. Keep `placebo_onsets_seed_mean.csv` after the delay run. Git ignores this file.
3. Record its SHA-256 when the run ends. Keep the file closed until the delay tables open.
4. If the file is lost or its hash is different, the paper makes no chance claim.
5. The rule needs its own code and its own signed code row. That code does not exist in the repository yet.

## 4. The rule

**Data.** Detector conformal_e, 39 features, seeds 0 to 4 and the 31 counted recon attacks.
The tables are `delay.csv` and `placebo_onsets_seed_mean.csv`.

1. For each attack, r is the mean delay over the five seeds. A miss counts as the censoring value of the attack.
2. For each placebo onset t of the same attack, q(t) is the mean placebo delay over the same seeds. A miss counts in the same way.
3. u is the share of onsets with q(t) below r, plus half the share with q(t) equal to r.
   Two values are equal if they differ by 1e-9 s or less.
4. For each attack, d = 0.5 - u, rounded to 12 decimals. A positive d means that the real alarm came early.
5. Leave out an attack that has no placebo onset. Report how many attacks this removes.
6. Add d over the attacks of each device. Then add the device sums. This is the observed sum.
7. Change the sign of whole devices in all possible ways. With 8 devices, there are 256 ways.
8. p is the share of these ways with a sum at or above the observed sum. The test is one-sided.
9. The rule claims if p is 0.05 or less.
10. With fewer than 6 devices, the rule makes no claim. The paper then reports only the values of part l.

The smallest possible p is 1/256 with 8 devices and 1/64 with 6.
The test treats the device as the unit, because attacks on one device share their thresholds and lead-in.

## 5. What the paper says

| Result | Text |
|---|---|
| The rule claims | "We tested [n] attacks on [d] devices in [c] captures. In these recordings, the detector with 39 features raised its first alarm earlier after the attack origin than after placebo onsets. The placebo onsets are in benign data of the same devices. The result is for the attacks together (one-sided device-flip test, 0.05). This test cannot separate the attack from other differences between the recordings. The splice check could not assess the three recon captures that it tested. It therefore does not show if these recordings differ from the benign ones." |
| The rule does not claim | "We did not find that detection was earlier than at placebo onsets." |

- We put the synthetic rates of section 7 beside the claim, and we call them synthetic.
- The result of A13 stands beside each primary claim that the delay stays inside [0.8, 1.25]. If A13 does not claim, we add: "We did not find that detection was earlier than at placebo onsets. Equal delays can therefore come from false alarms in both arms."
- This text stands beside the primary claim. It does not change the claim or its test.
- We never write that detection is early "because of the attack".
- We do not write that detection is "no better than chance".
- The claim is about 39 features and about the attacks together. It names no single attack.

## 6. Table beside the result (A10 part l)

The rule does not use this table. It gives one row for k = 39 and one row for each of the 30 primary cells.

| Column | Content |
|---|---|
| Real found | Share of real attacks with an alarm at or before the censoring time |
| Placebo found | Share of placebo onsets with an alarm at or before the censoring time |
| Share at or below real | For each attack, the share of placebo delays at or below the real delay: median and quartiles |
| Real ρ | Median over the attacks of the cell |
| Placebo ρ | Median over the same attacks |
| Onsets kept | Smallest and median number for an attack |

For k = 39, the two ρ columns and the last column are empty.
A10 part l defines all values. The table adds no test.

## 7. Synthetic check, before any real delay

All data are synthetic. They use the layout of the 31 attacks, with 8 devices and 7 captures.
Each setting has 2,000 studies. The set of 23 attacks always has 6 devices.
We fixed the rule and its limits before the first run. Then we ran the rule again with new seeds.

**False claims and power**

| Check | Limit | First run | Second run |
|---|---|---|---|
| Largest rate of false claims: 5 settings with no signal and no shift, 31 and 23 attacks | 0.060 or less | 0.043 | 0.042 |
| Power, usual delay 60 s, 31 attacks | 0.80 or more | 1.00 | 1.00 |

**Power in other settings (first run)**

| Setting | 31 attacks | 23 attacks |
|---|---|---|
| Usual delay 120 s | 0.99 | 0.94 |
| Usual delay 300 s | 0.50 | 0.38 |
| 60 s, signal in 75% of the attacks | 1.00 | 0.96 |
| 60 s, signal in 50% of the attacks | 0.92 | 0.76 |
| 60 s, signal in 25% of the attacks | 0.42 | 0.31 |

A slow or rare signal can therefore stay unseen. This is why a missing claim does not show chance.

**The main limit: a different recording also "beats chance"**

In these settings there is no attack signal. Only the benign level differs from the audit part.
The shift is in standard deviations of the simulated block score.

| Setting without a signal | 31 attacks | 23 attacks |
|---|---|---|
| Attack captures shifted by 0.1 | 0.22 | 0.17 |
| Attack captures shifted by 0.2 | 0.64 | 0.48 |
| Attack captures shifted by 0.3 | 0.96 | 0.86 |
| Lead-in and attack captures shifted by 0.1 | 0.12 | 0.10 |
| Lead-in and attack captures shifted by 0.2 | 0.47 | 0.36 |
| Random shift for each capture, SD 0.2 | 0.16 | 0.13 |
| Random shift for each capture, SD 0.4 | 0.36 | 0.30 |

The table gives the share of studies with a claim. We do not know the size of the shift in the real captures.

**Number of rules.** The script holds 18 versions of a chance rule.

- Twelve versions had a pass limit. Eleven passed the first run, and the same eleven passed the second.
- The other six are earlier versions. We only measured them in the settings with a shift, and they have no pass limit in this check.
- Before the choice, we had seen only trials of up to 32 studies and the tests of the program. After it, one check with 400 studies covered this rule and the backup. It changed nothing.
- In the first trial, equal delays counted in full. Without a signal, the mean of u was then 0.88 and not 0.5. This rule therefore counts them half.

We fixed the choice before the runs: this rule first, then one backup. We did not choose by power.

The script is `scripts/chance_rule_check.py`. The results are in `results/synthetic/chance_rule_check.md`, with one table of rates and one of the first 50 studies.

## 8. Signatures

| Author | Signs the exact SHA-256 of this file | Date |
|---|---|---|
| A (@rana-rishith) | pending | |
| B (@Adithyaa-06) | pending | |
