# Evidence analysis: synthetic check

Status: the official synthetic run is in progress. This file holds no result yet.

- Code: `scripts/evidence_synthetic_check/`.
- Rules and pass criteria: `protocol/evidence_rules.md`, section 9.
- Data: synthetic only. The scripts take the structure from `results/stage1/attacks.csv`.
- Versions: numpy 2.4.6, pandas 3.1.0, scipy 1.17.1 (`requirements.txt`).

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

## Limits

`official.py` is the only script that the check needs. `analyse.py` and `final.py` as commands need `cells.csv` of the
exploratory runs, which is not here. `analyse.py` as a command also needs `iomt.analysis.stats`.
