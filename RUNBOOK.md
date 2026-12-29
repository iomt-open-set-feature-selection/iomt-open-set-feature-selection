# Runbook

How to rebuild every Stage 1 artefact from the raw CICIoMT2024 pcaps and re-run the gates.

## 1. Setup

- Python 3.11.9, packages from `requirements.txt`.
- Raw data at `<repo parent>/DATASETS/CICIoMT2024`, or set `IOMT_CICIOMT_ROOT` to its path.
- Check the raw files against `data/raw/CHECKSUMS` before building.

## 2. Full rebuild (Windows PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File .\finish_stage1.ps1
```

A full run deletes `data/processed` and rebuilds everything from `device_map` onward. `pcap_parse` skips captures it has already parsed. Output is appended to `results/stage1/finish_run.log`.

To resume from a step, keeping `data/processed`:

```powershell
powershell -ExecutionPolicy Bypass -File .\finish_stage1.ps1 -From csv_match
```

## 3. Steps

Run from `src/`, in this order. Each is one step of `finish_stage1.ps1`.

| Step | Command |
|---|---|
| unit | `python -m pytest tests/unit -q` (from the repo root) |
| pcap_parse | `python -m iomt.streams.pcap_parse` |
| device_map | `python -m iomt.streams.device_map` |
| build_benign | `python -m iomt.streams.build benign` |
| build_gate2 | `python -m iomt.streams.build gate2` |
| csv_match | `python -m iomt.streams.csv_match` |
| attack_inventory | `python -m iomt.streams.attack_inventory` |
| autocorr | `python -m iomt.audit.autocorr` |
| calibration_study | `python -m iomt.validity.calibration_study` |
| run_length | `python -m iomt.validity.run_length` |
| handoff | `python -m iomt.handoff` |
| gates | `python -m pytest -m gate tests/gates -v` (from the repo root) |

## 4. Closing a gate

The closer rebuilds from raw pcaps (section 2), runs the unit tests and the gate tests, and posts the commands, environment and output in the gate PR. Neither person closes their own gate.

## 5. Stage 2 run order

Do the steps in this order. Only step 3 can also come after step 4. Run the `python` commands from `src/`. Run the `git` commands from the repo root.

Each command stops with a message if an input is not ready. Read the message. Correct the cause. Then run the same command again.

The code of step 3 and of steps 5 to 11 comes in other pull requests. A command of these steps is in the repo only after its pull request is merged. The signature check of step 1 also needs the code of step 3.

### Rules

- Do not commit while step 4, 8, 8g, 9 or 10 runs.
- Do not change A10 after step 4 starts. If A10 changes, you must repeat the full run. After step 5, do the full reset first (see the end of this section).
- After step 4 starts, each change to analysis code needs a row in `protocol/CHANGELOG.md`. The row gives the defect, the results that were already visible, and the result before and after. New code that A10 or a signed row plans needs a row with its commit, but no defect. The statistics code has its own row (step 8b).
- Do not open `run_length_k.csv`, `run_length_k_pairs.csv` or the CSV files in `results/raw/run_length_k/` before the commits of step 5: the blind file and, if A10 keeps the RQ1 prediction, the prediction output. They hold the audit ratios. A10 keeps them blind until then. You can commit the tables without opening them. `git show`, `git diff` and a pull request page also show the audit ratios. Push the two tables only after the commit of the blind file and, if A10 keeps the RQ1 prediction, after the commit of the prediction output.
- Do not open a file that step 8 writes before A and B sign the row of the statistics code (step 8b). This includes the files in `results/raw/delay/`. `git show`, `git diff` and a pull request page also show the delays. After you commit the delay tables, push nothing from the run branch until this row is signed.
- Use the same machine and the same Python environment for steps 4, 8, 8g, 9 and 10.
- The steps here have their own numbers. Steps 9 to 11 here are step 11 of A10.

### Run day

Check these points before each long run:

1. The computer uses mains power.
2. Sleep is off.
3. The best-performance mode is on.
4. No other heavy program runs.
5. Only one long run runs at a time.
6. The disk has enough free space.

Do not use a GPU for these runs. A GPU forest gives other numbers, and gate 5 is then not reproduced.

### Step 1. Freeze the inputs and sign

1. Put the rankings in `results/rankings/`. There is one file for each selector and each held-out family. Merge them. Late rankings delay step 2, not the signature.
2. Run `git rev-parse HEAD:results/rankings`. Put the value in `RANKINGS_TREE` in `src/iomt/validity/run_length_k.py`. Commit this change alone. B reviews this commit (A9 section 11, item 3b).
3. Add `protocol/splice_classifier_rule.yaml`.
4. After PR #8 is merged, add a row of its own to `protocol/CHANGELOG.md` on the run branch. It gives the SHA of the `main` commit that has the code for steps 2 to 8. A and B sign it before step 4.
5. If A10 keeps the RQ1 prediction: B writes the estimator code, A reviews it, and B commits it. A CHANGELOG row of its own gives its commit SHA. A10 names this row.
6. Add three rows to `protocol/CHANGELOG.md`. The Change cells start with `A10 splice rule,`, `A10,` and `A10 harm rules,`. They give the SHA-256 of the splice rule file, of A10 and of `protocol/harm_rules.md`. Each cell has only one hash. Get each hash with `python -c "from iomt import protocol as P; print(P.sha256('../protocol/<file>'))"`.
7. A and B sign the rows. The "Approved by" cell has pull request numbers, for example `A, B (A: PR #8; B: PR #8)`. The rows for the saved passes and the resume of `run_length_k` also need this form. Their Change cells must not start with `A9,` or `A10,`.
8. For the evidence analysis (step 8g), add a row that starts with `A10 evidence rules,`. It gives the SHA-256 of `protocol/evidence_rules.md`. A and B sign it before step 4 starts. A later signature is too late for this analysis.
9. Commit all files. Merge the A10 pull request (PR #8).

Check the signature on `main` after PR #8 is merged. `check_ready` alone does not read A10, so run all three checks:

```
python -c "from iomt import protocol as P; from iomt.validity import run_length_k as K; from iomt.audit import splice_classifier as S; rev = K._git('rev-parse', 'HEAD'); K.require_signed(rev); K.check_ready(rev); S.load_rule(S.signed_rule()[0], P.load()); print('signed', rev)"
```

After the rankings and the pin are merged, also check the pin:

```
python -c "from iomt.validity import run_length_k as K; K.check_ready(K._git('rev-parse', 'HEAD'), True); print('pinned')"
```

If the evidence analysis runs, also check its row. Do this before step 4:

```
python -c "from iomt.analysis import evidence as E; from iomt.validity import run_length_k as K; rev = K._git('rev-parse', 'HEAD'); K._signed_sha(rev, K._head(rev, E.RULES), E.ROW); print('evidence rules signed')"
```

The harm row can also come later, in its own pull request, but before any harm count and by 31 December 2026. If it is not signed by then, do not run step 11. The delays do not wait.

Commit: all files of this step.

Stops and recovery (the later steps show them):

- `row is not approved`: get the signature of A and B. Then commit.
- `must hold exactly one hash`: put the SHA-256 of the file in the row. Then commit.
- `still has a [B or [A: marker`: close the open item in A10. Then make the hash and the row again.

### Run branch

1. Cut `a/stage-2-runs` from `origin/main` after these are merged: PR #12, the rankings, the per-k run code, the splice check, PR #8 and the pin.
2. Push each commit at once, but not the two per-k tables of step 4. After you commit the tables, push nothing more until the commits of step 5 are made (the blind file with the two decision rows and, if A10 keeps the RQ1 prediction, the prediction output), because a push also sends the tables.
3. Merge `main` into this branch only when step 8 is finished and A and B have signed the row of the statistics code (step 8b).
4. Never squash this branch.

### Step 2. Reproduce gate 5

```
python -m iomt.validity.run_length_k reproduce
```

Commit: nothing. The command writes no file.

Stops and recovery:

- `uncommitted or untracked files`: commit the files, or remove your local change.
- A list of differences and exit code 1: do not continue. The code or the environment does not give the gate 5 table.

### Step 3. Splice check (M9)

Run this step after the signature and before any delay (step 8). Run it and commit its JSON before step 4 starts, or after step 4 is finished and before anyone opens its tables. Never run it while step 4 is not finished: the commit moves HEAD, and step 4 then computes the saved passes again.

```
python -m iomt.audit.splice_classifier
```

Commit: `results/audit/splice_classifier.json`. Step 4 stops if this file is there but not committed.

Stops and recovery:

- `the splice rule is not signed`, or a message about the `A10 splice rule,` row: complete step 1.
- A stopped run: run the command again. It uses the saved parts in `results/raw/splice/`.

### Step 4. Run-length passes

```
python -m iomt.validity.run_length_k run --jobs N
```

`--jobs N` runs the passes after the first one in N processes. The first pass and its gate 5 check run first and alone. The default is 1. N does not change the arrays or the tables. Each process uses its own share of the processor threads. Choose N from a measurement on this computer, so that 3 GB of memory stays free. At N = 1, one process used about 1.6 GB of working set and 3.2 GB of commit, on synthetic data of the real size.

Commit: `results/aggregated/run_length_k.csv` and `results/aggregated/run_length_k_pairs.csv`.

Then copy `results/raw/run_length_k/` to a safe place. Git ignores this folder. Steps 5, 6, 8, 8g and 10 read it.

Then make the list of the pass hashes. Run this command from the repo root in Git Bash. You commit the list in step 5.

```
sha256sum results/raw/run_length_k/*.npz results/raw/run_length_k/*.csv > results/aggregated/run_length_k_passes.sha256
```

Stops and recovery:

- `not the pinned tree`: do step 1, items 1 and 2.
- `rq6_self_audit.csv exists`: step 5 is done. To repeat step 4, do the full reset.
- A stopped run: run the command again at the same commit. You can use another N. It computes the first pass again. It does not repeat the other saved passes.
- `pass ... failed`: the message names the pass. The finished passes stay. Correct the cause. Then run the command again.
- `a worker process stopped`: use a smaller N. Then run the command again. It computes the passes that were running again.
- If you kill the main process, its worker processes stay and each holds about 1 GB. Find them in PowerShell with `Get-CimInstance Win32_Process -Filter "Name='python.exe' AND CommandLine like '%multiprocessing-fork%'" | Select-Object ProcessId, CommandLine`. Stop each one whose `parent_pid` no longer runs: `Stop-Process -Id <ProcessId>`. A file of about 1 GB (`per_k_ctx_*.pkl`) then also stays in `$env:TEMP`: delete it.

### Step 5. Self-audit, blind part

```
python -m iomt.validity.self_audit blind
```

Commit: `results/aggregated/rq6_self_audit.csv`, `results/aggregated/run_length_k_passes.sha256` and the two decision rows in `protocol/CHANGELOG.md` (see below).

If A10 keeps the RQ1 prediction: B commits the prediction output before anyone opens the per-k tables, and before step 8. It holds only the KL values and the predicted inflation. Do not commit it while step 4 runs. Push the two per-k tables only after this commit too.

After the command, add two rows to `protocol/CHANGELOG.md`: one row for the decision on part m (reference subsets) and one row for the decision on A9 section 8(e). Each row says if we run that part. Their Change cells must not start with `A9,` or `A10,`. Commit the two rows in the same commit as the blind file, before you push.

Stops and recovery:

- `is missing: run python -m iomt.validity.run_length_k run`: complete step 4.
- `pass ... is missing`: restore the copy of `results/raw/run_length_k/`, or run step 4 again.
- `second-half alarms are out`: step 6 started. Do not run step 5 again.

### Step 5b. Block-score quantiles (A9 section 9)

This step needs the committed blind file and pairs table of the steps above.

```
python -m iomt.validity.score_quantiles
```

Commit: `results/aggregated/score_quantiles.csv`.

Stops and recovery:

- `the saved pass is not from the commit of run_length_k_pairs.csv`: do not continue. The saved passes are not the passes of the table.

### Step 6. Self-audit, compare part

```
python -m iomt.validity.self_audit compare
```

Commit: `results/aggregated/rq6_second_half.csv`.

Stops and recovery:

- `rq6_self_audit.csv is not committed`: do the commit of step 5.
- `not the blind output of these passes`: run step 5 again. Then commit the file.
- `replay of ... does not give`: use the machine and the environment of step 4. If the message stays, stop.
- A stopped run: run the command again.

### Step 7. Testability

```
python -m iomt.validity.testability --drop-capture <capture_id>
```

Give `--drop-capture` once for each capture file that M9 rejects (`results/audit/splice_classifier.json`). The command then prints the counts with and without these captures. If M9 rejects no capture, run it without this option.

Commit: nothing. The command only prints.

Stops and recovery:

- `is not committed at HEAD and unchanged`: commit the file that the message names.

### Step 8. Delays

Before this step:

The statistics code does not have to be ready. If its row is not signed, run this step, commit the tables, and do not open or push them.

```
python -m iomt.experiments.delay run
```

Commit: `delay.csv`, `delay_placebo.csv` and `delay_placebo_rho.csv` in `results/aggregated/`.

Stops and recovery:

- `is not committed at HEAD and unchanged`: commit the file that the message names.
- `writing the tables failed`: close the program that holds the table open. Run the command again.
- A stopped run: run the command again. It uses the saved passes in `results/raw/delay/`.

Then copy `results/raw/delay/` and the three tables to a safe place. Post the SHA of the commit on the pull request. Do not post a value.

### Step 8b. Statistics

1. The statistics code is reviewed and tested on a synthetic `delay.csv`.
2. The last commit of its pull request adds a CHANGELOG row. The row gives the SHA of the last code commit and the SHA-256 of `src/iomt/analysis/stats.py`. It says which results were already open. Do not put this row on the run branch.
3. A and B sign the row. Merge the pull request with a merge commit.
4. When step 8 is finished, merge `main` into the run branch.
5. Now you can open and push the delay tables. Run:

```
python -m iomt.analysis.stats
```

Commit: `stats_*.csv` in `results/aggregated/`.

The IAT run (A10 part o) also comes after step 8. Its command comes with its code.

### Step 8g. Evidence analysis

This analysis is secondary. `protocol/evidence_rules.md` gives its rules.

Before this step:

- A and B signed the row `A10 evidence rules,` before step 4 started. The commit of the saved passes holds this row.
- Step 8b is done. The run branch has the code of this step and `stats.py`.
- The row `Statistics code,` also gives the SHA-256 of `src/iomt/analysis/stats.py`. A and B signed it.
- A row of its own gives the commit and the SHA-256 of `src/iomt/analysis/evidence.py`. Its Change cell starts with `Evidence code,`. A and B signed it. The program does not check this row.

```
python -m iomt.analysis.evidence --jobs N
```

`--jobs N` runs the passes in N processes. The default is 4. N does not change the tables.

Commit: `evidence_attacks.csv`, `evidence_tests.csv` and `evidence_sensitivity.csv` in `results/aggregated/`. Commit them before you open them. The program stops a second run only after this commit.

A claim of a loss above 20% stays in the results section only. Print the known limit beside it (`protocol/evidence_rules.md`, sections 5 and 10).

A repeat needs a new dated amendment, also after a full reset.

Stops and recovery, before the run starts (`guard`):

- `is not committed at HEAD`, or `uncommitted or untracked`: restore a file that an earlier step committed, with `git checkout -- <file>`. Do not commit a changed result table.
- `assume-unchanged or skip-worktree`: remove this flag with `git update-index`.
- `evidence_rules.md missing at HEAD`, or `stats.py missing at HEAD`: merge `main` into the run branch.
- `row is not approved` or `needs exactly one ... row`, not for `A10 evidence rules`: A and B correct and sign the row. For `Statistics code`, do this on `main`. Then merge `main` into the run branch.
- The same messages for `A10 evidence rules`: restore the row that the commit of the saved passes holds.
- If that commit holds no signed `A10 evidence rules` row, leave this analysis out (rules, section 1).
- `must hold exactly one hash`, evidence rules: restore the signed rules file. Do not sign a new hash after step 4 starts.
- `must hold exactly one hash`, statistics code: restore the signed `stats.py`. A change to it needs a new signature.
- A different message about A9, A10, the protocol or the rankings: restore the signed files. Do not make a new hash or a new pin. A change needs the full reset.
- `is at HEAD: a repeat needs a new dated amendment`: this analysis ran before. Outside a full reset, do not remove the tables.

Stops and recovery, the signature at the saved passes (`require_signed_before_passes`):

- `the commit of the saved passes`: if the rules file or its row changed after step 4, restore the signed ones.
- If the row was not signed at that commit, do not run this step. Leave this analysis out (rules, section 1).

Stops and recovery, the splice check (`rejected_captures`):

- `the M9 splice check is not committed`: commit the JSON of step 3. If step 3 did not run, A and B decide.
- A message about the `A10 splice rule` row: restore the signed rule, or get the signature of A and B.
- `not made under this protocol`, `not exactly the groups` or `without a counted recon attack`: A and B decide. Do not edit the JSON.

To resume:

- A stopped run: run the command again at the same commit. It does not repeat the passes in `results/raw/evidence/`.
- After a new commit, all passes run again.
- `writing the tables failed`: close the program that holds the table open. Run the command again.

### Step 9. Reference subsets

Run this step only if the CHANGELOG row for part m says so.

```
python -m iomt.experiments.reference_subsets run
```

Commit: nothing. The output is in `results/raw/reference_subsets/`.

Stops and recovery:

- A stopped run: run the command again at the same commit. It does not repeat the saved passes.

### Step 10. Reference delays

Run this step only if part m runs (the CHANGELOG row for part m).

```
python -m iomt.experiments.delay reference
```

Commit: `delay_reference.csv` and `delay_placebo_reference.csv` in `results/aggregated/`.

Stops and recovery:

- `no reference pass in`: run step 9 first.
- `more than one commit`: a commit came before step 9 was complete. Run step 9 again to the end. Then run step 10.
- `made with other tags`: a table of step 8 is from an older A10, plan or protocol. Do the full reset.
- A stopped run: run the command again.

### Step 11. Harm points

The `A10 harm rules,` row of step 1 must be signed.

```
python -m iomt.experiments.harm_points
```

Commit: `harm_streams.csv` and `harm_families.csv` in `results/aggregated/`.

Stops and recovery:

- A message about the `A10 harm rules,` row: the row is missing or not signed, or the rules changed after the signature. Restore the signed rules, or sign a new row.
- `truncated capture file`: get a complete copy of the capture.
- `attack_inventory.json is stale`, or `rebuild the inventory`: run `python -m iomt.streams.attack_inventory`. Commit. Then run again.
- `onsets differ`: do not continue. The harm onsets and the delay onsets do not agree.

### Full reset

Use the full reset to repeat the run after step 5. Without it, steps 4 and 5 refuse to run.

1. A and B agree to the reset.
2. Add one row to `protocol/CHANGELOG.md`. It records why. Its Change cell must not start with `A9,` or `A10,`. If A10 changes, also put the new SHA-256 in the `A10,` row. A and B sign again. After a result is visible, this row alone is not sufficient: repeat the run only if the code or the data had a defect, write a new dated amendment that gives the reason, and report both results in the paper (A10, "New run").
3. Remove the blind file, the second-half file, the per-k tables, the list of pass hashes, the quantile table, the delay tables and the evidence tables from the commit and from disk:

```
git rm -f --ignore-unmatch "results/aggregated/rq6_*.csv" "results/aggregated/run_length_k*.csv" "results/aggregated/run_length_k_passes.sha256" "results/aggregated/delay*.csv" "results/aggregated/score_quantiles.csv" "results/aggregated/evidence_*.csv"
```

4. If one of these files is still on disk, delete it. It was not committed.
5. Delete these folders: `results/raw/rq6_self_audit/`, `results/raw/run_length_k/` (the passes), `results/raw/delay/`, `results/raw/delay_reference/` (the delay checkpoints), `results/raw/evidence/` (the evidence checkpoints) and `results/raw/reference_subsets/` (the reference passes).
6. Commit the removals, the CHANGELOG and A10.
7. Start again at step 2. Do not restore an old copy of the passes.
