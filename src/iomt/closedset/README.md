# closedset/ (Person B)

Closed-set accuracy at each k: the number the field reports, and the contrast for RQ1.

A10 section a replaces the first plan for this folder (`baselines.py` with LightGBM and an MLP, and `closedset.csv`). We do not write these two files.

Rules of A10 section a, in short:

- A random forest for each selector, held-out family and k. It trains on our own windows and not on the released CSVs.
- It trains on the train captures and is tested on the test captures. There is no shuffled split.
- It uses the same rankings and k grid as the delays, so RQ1 compares like with like.
- It is computed only after the delays exist.
