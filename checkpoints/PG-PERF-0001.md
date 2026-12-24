# PG-PERF-0001: what does the audit add to one small task?

**Status:** measured and reviewed for this fixed offline Linux pilot only (December 24, 2026). Windows reproduction and broader performance and isolation evaluation remain open.

A developer can run the same 17-byte PGM through a plain preview/export path or add completed-operation records, contract replay and an HTML evidence report. The question is the **added wall time of the entire audit path**, not the speed of the detector alone. Both arms call the same workload and independently check the same expected result. Preview checks that no output exists, but the audited `preview_no_output` finding remains inconclusive. Export checks the written catalog in a fresh temporary directory. Neither arm displays HTML or starts a guest.

## Reproduce without collecting research data

From the repository root, with its normal Python requirements:

```sh
python -B -m purposeguard.audit_overhead --check-only
```

This runs each of the four workflow/arm combinations once without collecting elapsed times. A success record must report `status: functional_checks_passed` and `timed: false`; the fixed release check accepts only the untimed success. Tests also use controlled clock values for schedule and summary arithmetic; no duration or speedup is a release criterion.

## Frozen experiment and actual primary measurement

- Source base: `b4c4a807811f44579a33db39db800dfd78ef70b2`; [prespecified protocol](../benchmark/overhead-v1/PROTOCOL.md) frozen before timing at `bad266b8706e8429280576b4a7a93c534378ea14`.
- Exact reviewed and timed candidate: `a5463964ffba7125adaa9a31f60bb8a7dde39f5e`. The benchmark fixture, policies and replay/evidence code from the base were unchanged. The H1 primary experiment was not rerun.
- One process on ordinary shared cloud Linux 6.18.64 x86_64, Python 3.12.16, jsonschema 4.26.0. Not dedicated hardware. No network or VM.
- One primary batch ran `python -B -m purposeguard.audit_overhead`: exit 0 and empty stderr. Under the frozen schedule, each workflow had three untimed pairs before 21 measured pairs (12 warmup arms and 84 measured arms overall). The raw successful record contains all 42 measured pairs; warmup execution is not independently observable in that record, though the reviewed code and controlled-clock tests verify the schedule.
- Preview order alternated, beginning baseline-first (11 baseline-first and 10 audit-first pairs); export began audit-first (10 and 11, respectively). Each elapsed value is a positive integer from `perf_counter_ns`; all recorded within-pair differences were positive in this batch. Every arm had to pass the functional oracle.
- Independent methodology review recomputed all aggregate statistics, verified record identity, complete pair counts, order and the 84 measurements. The 5,171-byte primary stdout with SHA-256 `14778b6cee726723951088953f5739e67b4a458b16e050383db7ef0f8fa3e904` was backed up privately. No raw rows, trace, HTML, local paths or host identifiers are committed.

### Results

All times in nanoseconds. Q1 and Q3 are the sixth and sixteenth sorted **paired differences**, not marginal durations; IQR is their difference.

| Workflow | Pairs | Baseline median (ns) | Audit median (ns) | Paired difference median (ns) | Difference Q1 (ns) | Difference Q3 (ns) | Difference IQR (ns) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Preview | 21 | 136581 | 2844467 | 2726225 | 1598370 | 3111218 | 1512848 |
| Export | 21 | 224924 | 3156678 | 2900744 | 2036914 | 3785545 | 1748631 |

The median added wall time was about **2.73 ms for preview** (middle half of paired differences, about 1.60–3.11 ms) and **2.90 ms for export** (about 2.04–3.79 ms), for this tiny workload on this host. These are medians of per-pair differences, not differences between two medians. No outlier exclusions, pooling or repeat to select a favorable batch.

The timed interval includes both arms' scratch lifecycle, pinned input read and hash, metadata parsing and artifact checking; only the audit arm also records application-level events, writes temporary evidence files, validates/replays the contract and renders HTML in memory. Raw serialization, interpreter/import startup, browser display and post-call oracle comparisons are excluded. The additional time does not isolate capture costs, pure replay costs or review time. Warmed caches, host contention and measurement order may still influence it despite alternating order. Repetition does not make this one development fixture 42 independent workloads: no hypothesis test, detector or B2 comparison, holdout result, generalization, performance guarantee or production-readiness claim follows.

## Verification and independent hard test

- Normal implementation QA: nine focused tests and independent untimed execution of all four workflow/arm combinations passed against the fixed result and rule/evidence oracle. Separate clock-controlled coverage checks all 96 scheduled arm invocations and 168 measurement clock reads, paired-difference quartiles/medians, incomplete/invalid record handling and redacted failure output.
- Independent final tester on exact candidate `a5463964ffba7125adaa9a31f60bb8a7dde39f5e`: scoped pass. All four real correctness-only arms passed. Malformed CLI inputs and an altered same-length pinned fixture were rejected. Clock-controlled tests checked 42 fake pair records and their 12 summary fields, retention of 21 + 3 previously completed pairs without a success aggregate after a simulated late failure, and rejection of a nonadvancing measurement clock. Existing supported CLI smoke checks also passed. No real timing sample was collected by the tester.
- `python -B -m unittest discover -s tests -q` passed all 232/232 Linux unit tests (22.119 s reported by unittest; not an experiment sample).
- `python -B -m purposeguard.verify_release` passed all 20/20 fixed Linux offline checks, including its unit suite and the new audit-cost **check-only** invocation. No release check reruns the timed pilot.

For a separately planned replication, use the timing command above and retain complete stdout **outside Git**, with protocol and exact runner revision, environment and attempt status. Preserve failed or partial attempts. No timing repeat was needed for this primary result. Independent QA, regression and primary measurement all used the same executable candidate. Closing record updates only documentation. Windows review and a separate publication decision are still required before promoting this cloud-only checkpoint. PG-0006 and PG-0007 are not closed by this work.
