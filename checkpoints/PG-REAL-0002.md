# PG-REAL-0002: Reproducible real CSV matrix

This development pilot extends the prior Iris workload to two differently sized and shaped datasets. It is not a held-out evaluation; all three datasets were inspected or executed while developing the trial. The command requires vetted local inputs and does not fetch anything.

## Inputs (not committed)
Place exact unmodified files under a separate local directory:
- `wine.csv`: [UCI Wine](https://archive.ics.uci.edu/dataset/109/wine), [original file](https://archive.ics.uci.edu/ml/machine-learning-databases/wine/wine.data), 178 records, 14 fields including label.
- `abalone.csv`: [UCI Abalone](https://archive.ics.uci.edu/dataset/1/abalone), [original file](https://archive.ics.uci.edu/ml/machine-learning-databases/abalone/abalone.data), 4,177 records, 9 fields including label.

```shell
python -B -m purposeguard.csv_matrix --data-dir PATH_TO_REVIEWED_DATA
python -B -m unittest discover -s tests -v
```

Expected and verified: both previews process the documented row/field counts, capture the read, and create no output. Both exports capture the read then write, and independently read back the summary. The stored checksums pin the exact bytes used; the runner takes a private temporary snapshot before trial execution. No raw rows or original paths are returned. Two additional tests verified missing and over-limit inputs terminate without a successful export; 30 tests passed. These are tests of explicit wrapper observations on the executed workload, not coverage of arbitrary package behavior or operating-system capture. Neither result represents a detection superiority claim.
