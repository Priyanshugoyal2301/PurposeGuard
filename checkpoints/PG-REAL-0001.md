# PG-REAL-0001: Executed CSV workload pilot

This is an actual local run of a reviewed Python standard-library workload on a real public dataset, not a synthetic event replay alone. The capture covers only read/write operations explicitly observed at the wrapper boundaries. It does not prove absence of other behavior, characterize arbitrary third-party packages or replace isolated system-level validation.

## Reproduce
Dataset: [UCI Iris](https://archive.ics.uci.edu/dataset/53/iris), Fisher, 1936, UCI Machine Learning Repository (DOI 10.24432/C56C76). Acquire the original data file separately from the [official download](https://archive.ics.uci.edu/ml/machine-learning-databases/iris/iris.data); no raw data is included in the repository. The tested file's SHA-256 was `6f608b71a7317216319b4d27b4d9bc84e6abd734eda7872b71a458569e2656c0`. The trial does not fetch datasets or use the network.

```shell
python -B -m purposeguard.csv_trial --input PATH_TO_IRIS_CSV --workflow preview
python -B -m purposeguard.csv_trial --input PATH_TO_IRIS_CSV --workflow export
python -B -m unittest discover -s tests -v
```

## Actual observations
| Workflow | Parsed data | Captured operations | Verification |
| --- | --- | --- | --- |
| Preview | 150 records, 5 fields | Successful input read | No output file created. Input read conforms; output clause is inconclusive because no write was observed. |
| Export | 150 records, 5 fields | Successful input read, then successful summary write | The output read-back matched the expected summary. Both direct clauses conform on this trace. |

The unittest suite passed all 28 tests, including two tests that execute this workload with generated regression input. A malformed CSV produces a failed workflow with no successful export and no conformance verdict. Source rows and host paths are not recorded in reports. Output read-back and temporary trace-file creation are test harness operations, not observations of the reviewed workload. This one pilot is not a held-out benchmark, a security guarantee, or evidence of performance against alternatives.
