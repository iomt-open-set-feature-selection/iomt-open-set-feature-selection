# Evidence analysis: synthetic check

Status: the official synthetic run is complete. All nine pass criteria are met.

The run used 2,000 studies for each of 78 settings, with seeds `SeedSequence([20261226, setting id, study])`. It took
4,224 s. Code, calibration and settings did not change after the pass criteria were fixed.

- Code: `scripts/evidence_synthetic_check/`.
- Rules and pass criteria: `protocol/evidence_rules.md`, section 9.
- Data: synthetic only. The scripts take the structure from `results/stage1/attacks.csv`.
- Versions: numpy 2.4.6, pandas 3.1.0, scipy 1.17.1 (`requirements.txt`).

## Results

| Check | Pass | First simulations | Official run |
|---|---|---|---|
| False "loss above 20%", 46 null settings | at most 0.060 | 0.002 | 0.003 |
| False "loss above 20%", 6 "retain" settings | at most 0.060 | 0.007 | 0.009 |
| False "keeps above 80%", 6 "retain" settings | at most 0.060 | 0.023 | 0.0225 |
| Any false trend, 37 null settings | at most 0.060 | 0.017 | 0.0145 |
| Any false selector, the same 37 | at most 0.060 | 0.011 | 0.009 |
| Any false cell, the same 37 | at most 0.060 | 0.002 | 0.002 |
| Any false trend, 9 settings in settings_adverse.json | no bar | 0.068 | **0.098** |
| "Loss above 20%" found, "x2 at 120" | at least 0.75 | 0.823 | 0.8175 |
| Trend found, "x2 at 120" | at least 0.80 | 0.859 | 0.8585 |
| Wrong direction of the trend, all settings with a loss | at most 0.01 | 0.000 | 0.000 |

Each false-claim value is the largest over its settings.

**Where the method is weak (no bar).** Values are shares of the 2,000 studies.

- "null at 60 global-.03 grows3" has no effect of the features. It gives any false trend in 0.098 of studies (first
  value 0.068) and any false selector in 0.080 (first value 0.049). The claim "loss above 20%" is 0 there. A trend or a
  selector alone is not a claim about the features.
- A capture shift removes most of the power. "Loss above 20%" is found in 0.8175 without a shift, 0.287 with a shift of
  0.2 ("x2 at 120 cap.2") and 0.0705 with 0.4 ("x2 at 120 cap.4").
- Only one selector loses evidence ("one selector x2 at 120"): any trend in 0.0345, "loss above 20%" in 0.0005.
- The attacker does not stop ("x2 at 120 throughout"): any trend in 0.0275, "loss above 20%" in 0.026.

Read the two settings tables with `keep_default_na=False, na_values=[""]` in pandas. One setting has the name "null",
and pandas reads that name as a missing value without this option.

| File | Content | SHA-256 |
|---|---|---|
| evidence_synthetic_check_settings.csv | each setting, means over 2,000 studies | `3ad91fecec8b00a1c74ce1dd39bc2d667918ca5f29fb027295de200cdb2b5b5b` |
| evidence_synthetic_check_criteria.csv | the pass criteria | `ac035b7b1d06dbb693b523d2b84a40ae1feee7eb8df9d83e349a4bda9a8560d3` |
| evidence_synthetic_check_first_50.csv | each setting, means over the first 50 studies | `1b653cf49d16a4e09be2ee2aa8421c142180072720f2baf306f53cf06bb66a0f` |

## Run it

Run these commands from the repository root. Give the number of processes as the last argument.

```
python scripts/evidence_synthetic_check/checks.py
python scripts/evidence_synthetic_check/official.py 50 4
python scripts/evidence_synthetic_check/official.py 2000 4
```

The outputs go to `results/raw/evidence_synthetic_check/`, which is not versioned. The run with 50 studies writes
`official_settings_pilot50.csv` and `official_criteria_pilot50.csv`. The full run writes the same names without
`_pilot50`.

**Check your run.** Compare `official_settings_pilot50.csv` with `evidence_synthetic_check_first_50.csv`. On Windows
with the versions above, the run of the files here with 50 studies and 12 processes (120 s) gave the same file, byte
for byte. On another system the line ends can differ, so compare the values. The first-50 table comes from the scored
files of the official run. The pass criteria of a run with 50 studies are not the result: its values are too noisy.

## Files

Only paths differ between the files of the run and the files here. The SHA-256 values are of the files with their
CRLF line ends.

| File | SHA-256 of the file that the run uses | SHA-256 of the file here |
|---|---|---|
| gen.py | `a6c34613d0207f521dceb9509328bc02e6a0c8d1904533f6dc39c2a1a55dc050` | `bf210b7d1c914a8cfdff941d805e0307ecc2c07fe5d6e03d735bd5b1c76d394d` |
| analyse.py | `ce11e8767757f3f1d32b3637d7cf029d2321769f16cf8872048e69d6d616bb9d` | `3a015628953fa5418495be4f9a86c4eb13a509b08fe69186f1752b142e5202d1` |
| official.py | `3bd08fcfa6ba4abd3ef7cd99fe6372058f49775e8bc843e5d414477658b3016a` | `7c856b2f87ca7099f7a4c06d8b8a3d2a32d47664df571afb2380aadbfb504b84` |
| checks.py | `84a47c7bb6f115ff7fae735b2842002542cbceed704eb6e6cd9d7dec645ddc19` | `29497781ecfd145e82c17d1bafce7a0453ac06e42e304f650584fe51aea2793c` |
| final.py | `8ccf69cf3b1d3662b5f95cafa4890f90f55154ca240b71248940c6fa56f69799` | the same |
| layout.csv | `776946f94cb584fdb7cb8cda96ee136d9eda5b7f93801696d2d398cbad87519c` | the same |

`calibration.json` and the five settings files are the same. Their SHA-256 values are in section 9 of the rules.

`official.py` writes a code tag into each checkpoint. The tag covers gen.py, analyse.py, final.py, calibration.json,
layout.csv and the five settings files, in this order.

- Tag of the run: `c8c224cbeb66a38ed532f61e3ea734b1b0ab3f178bd6d605f5b77662c544af46`
- Tag of the files here: `8a31691829f3d84c5798c2b0b0c9d300d57f3359b85f3f49f5dadade893a6927`

`study()` of the two copies of gen.py gives identical arrays for settings 0 and 17 with seeds 0 and 1.

## A change that lowers only high scores

We found this after the official run. We did not change the test. Rules: `protocol/evidence_rules.md`, section 10.

The features have no effect in the four settings of `settings_tail.json`. A change of the recording makes the part of a
score above a threshold smaller. It does this only in the smaller sets, in every device of the capture. In a name,
"tail>2.0 -0.8" means that the part above 2 SD of the benign scores is 80% smaller.

| Setting | Median delay at 39 features | Evidence, smaller sets / 39 features | False "loss above 20%", seed 77412025 | Seed 31415926 |
|---|---|---|---|---|
| null 30 tail>2.0 -0.8 | 30 s | 0.679 / 0.680 | 0.658 | 0.655 |
| null 30 tail>1.5 -0.5 | 30 s | 0.727 / 0.728 | 0.385 | 0.358 |
| null 30 tail>2.0 -0.65 | 30 s | 0.760 / 0.761 | 0.154 | 0.135 |
| null 60 tail>1.5 -0.5 | 60 s | 0.745 / 0.747 | 0.064 | 0.053 |

Each value uses 1,000 studies. In the third column, the two numbers are for the two seeds.

At a median delay of 120 s, the false "loss above 20%" is at most 0.005. That value uses 200 studies and one seed. It
covers four changes of this type: above 1 SD by 30%, above 1.5 SD by 50%, and above 2 SD by 50% and by 80%.
`settings_tail.json` does not hold those settings, so `tail.py` does not give this value.

Run this command from the repository root. It does 1,000 studies for each setting and each seed, with 12 processes.

```
python scripts/evidence_synthetic_check/tail.py 1000 12
```

It writes `tail_77412025_n1000.csv` and `tail_31415926_n1000.csv` to `results/raw/evidence_synthetic_check/`. The column
`lost20` is the false "loss above 20%". The column `ratio` is the evidence of the smaller sets over that of 39 features.

`tail.py` changes the text of `gen.study()` when it starts: it sets the first seed number and adds one line. `gen.py`
does not change.

The 1,000-study values come from runs made before `tail.py`, with copies of `gen.py` that have the same change. We did
not run them again with `tail.py`. For "null 30 tail>1.5 -0.5", `tail.py` and those copies give identical arrays for
studies 0 to 49 with both seeds.

| File | SHA-256 |
|---|---|
| settings_tail.json | `eaf6da64873451bbc5aae36ace21e37bbda79388fe64c615ed0f457c32a1f5bf` |
| tail.py | `21c12072df70b7112a67122aa799b95237ca1d2cebb9d6a5dca0e3aba21c178d` |

The docstring at the top of `gen.py` names the seed 990001 of the first simulations. The code of `gen.py` uses 20261226.
We keep the file as it is, because its SHA-256 is published.

## Limits

`official.py` is the only script that the check needs. `analyse.py` and `final.py` as commands need `cells.csv` of the
exploratory runs, which is not here. `analyse.py` as a command also needs `iomt.analysis.stats`.
