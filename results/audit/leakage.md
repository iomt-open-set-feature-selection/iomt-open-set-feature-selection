# Leakage audit of the released CSVs (M10)

Scope: amendment A10, section k. Descriptive. Checked on commit f8030fa (main, 25 December 2026).

## Result

Two modules read the released CICIoMT2024 CSVs. Both belong to Stage 1.

| Module | What it reads | What it is for |
|---|---|---|
| `src/iomt/streams/csv_match.py` | `profiling/CSV/Idle.pcap.csv` (32,689 rows, benign) | Gate 2: check that our feature extraction gives the same values |
| `src/iomt/streams/attack_inventory.py` | The number of rows in the 57 flood CSVs | Volume per flood family, in `results/handoff/A1_attack_classes.csv` |

No detector, selector or delay reads a released CSV. The rankings and the streams come from the packet captures.
`tests/unit/test_released_csv_use.py` fails if a third module names these files.

## Method

- I searched `src/` and `scripts/` for each CSV reader, for the CSV folder names of the release, and for each use of the dataset folder.
- I counted the rows of the flood CSVs again. The totals are equal to those in `results/stage1/attack_inventory.json`.
- `src/iomt/streams/captures.py` lists the captures for all other modules. It returns `.pcap` files only.
- All other CSV files that the code reads are our own outputs.
- `src/iomt/handoff.py` copies the flood row counts into `A1_attack_classes.csv`. No gate decision and no later step uses them.

## Defects reported by IoT-PRISM

IoT-PRISM (arXiv 2612.10484, Supplementary Note B) reports these defects. We did not find them and we do not claim them as new.

| Defect in the released tables | Our streams |
|---|---|
| Each row has the name of its capture file as its label. In the ARP spoofing capture, 3.0% of the packets belong to the attack. In the malformed MQTT capture, 13.1% | An attack window needs at least one packet from an attacker MAC. The name of the family still comes from the capture file |
| Studies often split the rows at random, so neighbouring rows are on both sides. The official split is a cut in time | We do not use the rows or their split |
| In the attack tables, `IAT` is a capture clock and not a time between packets | Our `IAT` is the mean gap between the packets of one window |

## One capture is in the release twice

`TCP_IP-DoS-ICMP1_train.pcap` is in `PCAP/train` and in `PCAP/test`. The two files are identical (839,000,042 bytes, SHA-256 `a9717ae6e4d49a0bd0298b64f4919c7f88c6cac37a9210c45d3c58e096f3cf23`). Its CSV is only in `CSV/train`.

- The code lists 58 flood captures. Without the second copy, there are 57. For `icmp_flood`, `A1_attack_classes.csv` gives 16 captures. The correct number is 15.
- The row totals are correct, because the code finds one CSV for this capture and counts it once.
- No gate decision, ranking or delay uses this capture. An analysis of the flood captures must use it only once.

## Indirect use

The released CSVs did not give us data, but they decided two definitions of our features:

- `Std` and `Variance` use the sample formula (`streams.std_ddof: 1`). With this formula, the largest difference over the features that gate 2 tests is 0.0018. With the population formula, it is 0.099.
- `IRC` counts port 194 only, because the released CSVs have `IRC` = 0 also for traffic on port 6667.

Both follow the feature definitions of the release, and gate 2 made the comparison on a benign capture. No attack label was used.

## Limitations

- The flood row counts keep the file-name labels. They describe volume only.
- The search finds file names that are written in the code. It does not find a path that a user gives on the command line (`csv_match.py --csv`).
- We did not search the released tables for duplicate rows or constant columns, because no result uses them.
- Closed-set baselines do not exist yet. If they use the released CSVs, this audit must be repeated.
