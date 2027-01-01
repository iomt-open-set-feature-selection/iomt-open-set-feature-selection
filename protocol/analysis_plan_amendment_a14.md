# Analysis plan amendment A14 (RQ4: delay-aware feature selection)
Status: text for signature. The A14 row of protocol/CHANGELOG.md holds the
signatures.
Owner: B. Signed by: A, B. Applies to CICIoMT2024, detector conformal_e.

## 1. Question
The five selectors of A9 rank features without looking at delay. Can we choose
features directly by detection delay, so that an attack family that was not
used in the choice is detected faster than with those selectors, at the same k?

## 2. What does not change
A14 changes no rule, run or claim of A9, A10 or A12. It is a separate analysis
with its own tests. A10 section g asks for it.

One exception, only in practice: A14 scores an attack with a ranking or a
feature set that holds out another family. A9 section 5 does not allow this,
and attack_delays in delay.py stops in that case. The search therefore has its
own program, and delay.py does not change. The exam follows A9 section 5.

## 3. Practice and exam
- The families are recon (31 counted attacks), arp_spoofing (7) and
  malformed_mqtt (2).
- Each family is the exam family once. The other two are the practice families.
- The search never reads an attack of the exam family. The program stops if it
  is asked to.
- Recon as exam is the main result. arp_spoofing as exam is secondary.
  malformed_mqtt as exam is descriptive only.
- S* and B* (section 6) for recon are committed before the other two searches
  start, because the recon attacks are practice data for those searches.
- The detector learns from benign data only. So the hidden family changes the
  choice of the features and not the training, and one pass of a feature set
  serves all three exams.

## 4. Score of a feature set S in practice
1. D_a(S) is the delay of practice attack a: the mean over the seeds used and
   over 20 random draws of the detector for each seed. A miss takes the
   censoring value (A10 part M3a). The draws use
   SeedSequence([20260101, 6, seed, attack, draw]), with draw = 0 to 19 and the
   attack index of A10 part M3a. All feature sets share these draws, also the
   39 features. So two sets are compared with the same luck in the draws.
2. L_a(S) = log(D_a(S) / D_a(39)), where 39 is all features, measured in the
   same way. The attacks have very different censoring values (about 200 s to
   1,800 s). In seconds, the family with the longest limit would always decide.
3. The value of a family is the mean of L_a(S) over its attacks.
4. First score: the value of the slowest family. Second score: the mean of the
   two family values. Both are rounded to the nearest 0.05 (about 5%), so that
   a very small gain counts as a tie.
5. Third score: KL_score by the formula of A12 section 4, on the practice
   attacks and with seed 0. It is the mean over the attacks of a family, for
   the family where it is smallest. Higher is better. We compute it only if the
   first two scores are equal.
S is better than T if its first score is lower. If these are equal, the second
score decides, then the third. If all are equal, the set that comes first in
the order of the features in protocol.yaml wins.

Reason for the first score: an attacker can choose the attack that we detect
last. Reason for the second: two sets with the same slowest family can differ
in the other one.

**False alarms.** A set that alarms more often also looks faster. So a set is
allowed only if its number of false alarms is near the number with 39
features. We check each practice family on its own, on the devices of its
attacks:
- The ratio of the two numbers must be from 0.8 to 1.25.
- malformed_mqtt is on one device, the broker. One device has few alarms, and
  luck alone would often break this band. For a family on one device, the ratio
  must be from 2/3 to 3/2, the wider band of A9 section 8(b).
We count only alarms in the first half of the audit blocks of each device, in
time order. The search and the final choice do not use the second half.

## 5. Search
One search for each exam family, up to 12 features, with seed 0. The results
are the sets at k = 6, 9 and 12.
1. Start with no feature.
2. Add the feature that gives the best set.
3. Drop check: try the set without each of its older features. If a smaller
   set is better than the best set known at its size, keep it and go on from
   there. So a feature that was chosen early can be removed later. This is
   sequential forward floating search (Pudil et al., 1994).
4. At k = 6, 9 and 12, also score the top-k set of each of the five selectors,
   from the ranking that holds out the exam family. If one is better than our
   set, go on from it.
5. Stop when the best set of 12 features passes its drop check.
If no set is allowed at a step, we take the set whose ratios are nearest to 1:
the smallest value of the largest |log ratio| over the two families. We report
each such step.
Equal features (Rate = Number, AVG = Tot size) are candidates once, as Number
and Tot size, so the search has 37 candidates. This needs about 460 sets for each exam
family if no feature is dropped, and more if features are dropped. A set that
was scored before is not run again.

## 6. Final choice in practice
For each exam family and k:
- The best 5 sets of the search are measured again with seeds 0 to 4. An attack
  counts if its device is matched with 39 features: the rule of A9 section 5,
  on the first half of the audit blocks, with the alarms of the 5 seeds added.
- A set needs at least half of the attacks of each practice family to be
  matched. If no set has this, we take the set with the most matched attacks.
  The best set by section 4, on its matched attacks, is S*.
- The five selectors are measured in the same way. The best one is B*. It is
  the opponent in the exam. It is chosen in practice, not in the exam.
- If S* and B* are the same set, the search found nothing better. We report
  this, and there is no test at this k.
S* and B* are committed before the exam.

## 7. Exam
- S*, B* and 39 features on the attacks of the exam family, with the matching
  rule, the seeds and the draws of A9 and A10. S* has the selector index 27 in
  the random draws.
- We compare S* with B* as A9 section 7 compares two selectors (RQ3):
  log(D_a(S*) / D_a(B*)), the difference test and the equivalence test, with
  the same settings and the same rule for censored pairs.
- Main result: recon at k = 6, 9 and 12. Holm over these 3 tests, separately
  for the difference and the equivalence. To reach 0.05 / 3, the difference
  test needs at least 7 non-zero pairs and the equivalence test at least 6. Each
  test counts its own non-zero pairs (A10 section h). So a pair with equal
  delays is a zero only for the difference test.
- arp_spoofing: the same with its own Holm family. It has 7 attacks, so the
  difference test can decide only if all 7 are matched and none is equal.
  malformed_mqtt: values only.
- Beside each match, we give the false alarm rate of S* and B* in the second
  half of the audit blocks. This half had no part in the choice.

| Result at one k | What the paper says |
|---|---|
| The difference test rejects, and the estimate is below 0.8 | S* detects the exam family faster than the best selector of the practice |
| The difference test rejects, and the estimate is above 1.25 | S* is slower |
| The difference test rejects, and the estimate is from 0.8 to 1.25 | A small difference. We do not claim that the features cause it |
| Only the equivalence test holds | The delay stays inside [0.8, 1.25] of the best selector |
| No test holds | Not shown |

We report all three values of k and all three exam families, also if S* loses.

## 8. Is it the search or luck?
For recon as exam and k = 6, we also score random sets of 6 features, as many
as the search scored up to size 6. Random set i, from 1, is the first 6
features of np.random.default_rng(SeedSequence([20260101, 7, i])).permutation
of the 37 candidates. The best one goes through sections 6 and 7 in the same
way, with the selector index 28. This is descriptive. It shows if the floating
search is better than the same number of random trials.
We also report the scores of S* in practice beside those in the exam. A large
gap shows overfitting to the practice attacks (Reunanen, 2003).

## 9. What is not allowed after the exam starts
No change of the opponent, of k, of the attacks, of the seeds or of a rule. No
second exam. A repeat needs a new dated amendment.

## 10. Who runs what
- B writes the search code and runs the search and the final choice. A reviews
  the code before it runs.
- Before the search, `run_length_k reproduce` must pass on the computer of B.
- A repeats the final choice from the saved list of sets. If A gets another S*
  or B*, the exam does not start. A runs the exam.
- The code is new. It gets its own CHANGELOG row before it runs on real data.

**Format of the saved list.** One CSV row for each set and seed: exam_family,
step, k, features (names joined with ";", in the order of protocol.yaml),
source (search, selector or random), seed, first_score, second_score,
kl_score (blank if there was no tie), one false alarm ratio for each practice
family, allowed, git_sha.

## 11. Limits
- With recon as exam, the practice has 9 attacks from 4 recordings. This is the
  main limit. Luck can decide the choice, and section 8 measures this only in
  part.
- malformed_mqtt has two attacks, both on the broker. This family alone can
  decide the first score.
- recon may differ strongly from the practice families. Then a good set in
  practice can be a bad set in the exam.
- The search gives a good set, not the best set.
- The first half of the audit part has a role in the choice, and the exam uses
  the whole audit part to match the pairs. So the false alarm rate of S* in the
  first half is selected. Only the second half is an independent check.
- Delays move in steps of 10 s. Many sets can be equal.
- An attacker who knows S* could hide in the features that we drop. A14 does
  not test this.

## 12. Order, and what we knew
Both authors sign the hash of this text before anyone opens a delay table of
A10. Those tables hold the recon delays of the five selectors at k = 6, 9 and
12. One of these selectors is B*, so the tables show half of the exam. If the
signatures are later, the paper says that the exam was not blind.

First draft: commit e315121 on 1 January 2027, before the KL prediction of A12
ran. Known then: all Stage 1 results, the 15 rankings and the splice check
result.
This text: after the KL prediction (commit 3f51fdb). B has seen it. It holds the
KL of the five selectors on the recon attacks, and no delay. The changes since
the first draft answer the review of A. None of them uses the prediction, and
the search does not read it.
Not known when we wrote this text: any audit at k < 39, any RQ6 result, any delay.

References: Pudil, Novovicova and Kittler, Pattern Recognition Letters 15
(1994) 1119-1125. Reunanen, Journal of Machine Learning Research 3 (2003)
1371-1382.
