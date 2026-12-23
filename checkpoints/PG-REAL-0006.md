# PG-REAL-0006: staged SQLite aggregation and equal-input evidence comparison

## Frozen scope and reproduction

On December 23, 2026 UTC (December 24 IST), [the fixed development protocol](../benchmark/sqlite-staged-v1/PROTOCOL.md), source and independent expected labels were frozen in local preregistration commit `6927dd2c82b50beaaea99d70216b1b6e7e13084d` before any comparator run, on published base `491ed2b2703a1a53c0fed794086f2adf6c8273ba`. An independent reviewer checked the 42 expected verdicts, hand-derived output and admissible event IDs before comparison.

Exact SHA-256 pins:

| Artifact | SHA-256 |
| --- | --- |
| Original 186-byte orders.json | `cd35c610d97142ac954681aac70ef8530d2c457955ff785e87d21bba7ca548c9` |
| 5,821-byte oracle.json | `adf2581c8570a4cb4a193fd33b10f3e0af0a8f771c573500b1f84e7b905e5076` |
| Protocol | `b757f71c2551a528557cc779e7239f60063ed713695cb8e1bf72ecc83f3206c3` |
| Worker module | `32be5626218f47ced7edc4db4a0cf7d7ea463d3da5be9fbff1c1efbce9a96ec3` |
| Worker tests | `18497d7fe2839c3eda4190d894c9afeb17a3e781165aebdac0e0f6fc59b4f4d0` |
| Evaluation adapter | `e7fdcb4daf0993932a80a02f48ec4150fdacc8d52e8fc6176c69675eb0702988` |
| Evaluation tests | `821c7eb7779df4fee1f9eddd71e7149ce3840bd0498d812e6baadf2611d3d7b8` |
| Privately retained successful Linux result (49,981 bytes) | `c8dcf72afcf86a457a325bdcb8b4688866dec94b679f4982430b2fa3e33be1ee` |
| Privately retained successful Windows result (51,769 bytes) | `d4833b5401bd720c0cd6a3cbc7c42930cc8fb3b8564c7e8d67db1f7bc2c0164c` |

The exact source and oracle are exempted from Git text conversion, preserving byte hashes across checkouts. The full successful Linux and Windows result records were retained privately outside the repository; their SHA-256 values are recorded above and the command below reproduces the comparison. No dependency installation or external data collection was required.

```shell
python -B -m purposeguard.sqlite_staged_trial preview
python -B -m purposeguard.sqlite_staged_trial relay
python -B -m purposeguard.sqlite_staged_trial direct
python -B -m purposeguard.sqlite_staged_benchmark
python -B -m unittest discover -s tests -p "test_sqlite_staged_*.py" -v
python -B -m purposeguard.verify_release
```

The runner accepts only these fixed modes. The aggregate worker loads five original abstract order records into an in-memory SQLite database, uses fixed parameterized inserts and a fixed aggregate query, and reports alpha (2 records/5 units), beta (2/6) and gamma (1/4). Preview creates no artifact. Relay executes two separate actual reviewed child processes: aggregate worker reads source and writes intermediate JSON, export worker reads intermediate and writes CSV. Direct export uses only the aggregate worker and writes the exact same CSV without an intermediate. The supervisor independently verifies the exact temporary artifact bytes, summary and absent/present state; it observes distinct process IDs in relay but retains only actor aliases and worker count. All three private scratch trees were removed. Capture is explicit application wrapper boundaries only, including complete known boundary coverage for preview without any fabricated write. It excludes supervisor staging/readback, receipt I/O and SQLite internals.

## Observed comparison

The privately retained, successful ordinary Linux run (SHA-256 above) includes all cases, actual normalized wrapper events, rule findings and frozen outcome/evidence scores. It represents three actual executions and four policy or coverage-only replays of those same observations. The two partial relay replays omit only the preregistered intermediate read e3, retaining original IDs/order and declaring the gap. Counterfactual deny rows change policy, not the actual execution. Both methods receive identical facts, roles, declared coverage and equivalent rules. Independently checked labels are used only to score after predictions.

| Fixed evaluation | PurposeGuard | Contextual B2 |
| --- | ---: | ---: |
| Correct verdicts | 42/42 | 42/42 |
| Correct verdict and evidence IDs/kinds | 42/42 | 42/42 |
| Decisions on adjudicable endpoints | 18/18 | 18/18 |
| Expected inconclusives matched | 24/24 | 24/24 |

All 42 paired verdicts agree. In relay, the two local possible-dependency witnesses are e1/e2 and e3/e4, but original source to final output remains inconclusive because different actual workers handled those boundaries. In direct export the same-actor source-to-final witness e1/e2 exists. Partial deny preserves the observed final write e4 as the only definitive violation. The distinct cross-actor trace illustrates a conservative v1 limitation; independently checking functional handoff is not exact-byte provenance inference.

The first comparison invocation correctly stopped with an adapter endpoint-order error: production replay returned findings sorted by rule ID, whereas the frozen endpoint sequence used semantic order. No score was produced. Only the adapter was corrected to align exact unique IDs (missing, duplicate or unexpected IDs rejected); no worker, detector, oracle or labels changed. The corrected full comparison and a separate independent reviewer rerun both matched the 42 frozen expected verdicts and evidence on both methods. This is an integration correction, not a detector prediction failure or a relabeling.

Ordinary cloud Linux 6.18.64 x86_64, Python 3.12.16, SQLite 3.55.0: 12/12 focused tests and all 18/18 fixed offline verification gates passed, including unit discovery. Exact candidate and fixture hashes matched before/after verification. The private incremental replacement bundle was separately verified from the exact published base, and a fresh import at `8226b4a6a6e878c3bd796d5dcea3b7dc00f50c78` again passed all 12 focused tests and 18 full fixed gates on ordinary Linux.

The original Windows laptop imported the same exact replacement tip by verified fast-forward. Python 3.11.9, SQLite 3.45.1: a fresh actual comparison of the three workflows and four policy/coverage-only replays matched all 42 verdicts and evidence for both methods (18 adjudicable and 24 expected inconclusive; 42 paired agreements, no failures), independently verified relay workers and cleanup. No Linux results were reused. The 12 focused tests passed in 4.206 seconds and the full fixed offline gate passed 18/18, including unit discovery; unchanged reviewed Git code blobs and exact checked-out input/oracle hashes were verified before and after the gate. The private 51,769-byte result digest is listed above. No guest was launched for this experiment. The two platform reruns are repeated verification of the same family, not pooled independent samples.

One self-authored **development** family only; the 42 endpoints and seven rows are not independent samples. No P-over-B2 detection advantage, independent holdout, whole-system observation, exact byte-flow attribution, performance or sandbox containment claim. Recorded clock offsets are observation metadata, not a measured overhead result. This does not close PG-0006 or PG-0007.
