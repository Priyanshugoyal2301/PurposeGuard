# PG-PERF-0002: stage-specific audit-cost development experiment

**Status: measured and independently reviewed for this fixed ordinary Linux development pilot (December 26, 2026).** Windows correctness-only verification subsequently passed; broader qualification remains open.

See the [frozen experimental protocol](../benchmark/overhead-v2/PROTOCOL.md). This checkpoint extends [PG-PERF-0001](PG-PERF-0001.md) to four fixed workflows and four nested audit stages, with no additional external software, guest execution or independent held-out family. Run the fixed functional check without taking timing observations:

```sh
python -B -m purposeguard.audit_stage_cost --check-only
```

Expected exact success status `functional_checks_passed` and `timed: false`. The release verifier only uses this untimed entry point. The single measured and independently reviewed experiment is recorded below. Timings are descriptive of two tiny project-authored development task families on the recorded host; they cannot demonstrate production performance or comparator superiority.

## Preregistered scope and actual primary

- Protocol frozen at `d0dd420621d7a86361e209d3f683ce0c86008663` after concurrent design/implementation drafts and before final candidate and nominal measurement. Exact candidate `1e0a88f12dcf0eb4c084bea6856d1e386b485950`; runner SHA-256 `13e0d10b13c7fdb58a4a96e436f29cb8c7334fd3950d5e00b9662e6f2cfeb422`.
- Ordinary shared cloud Linux 6.18.64 x86_64, CPython 3.12.16, jsonschema 4.26.0, `perf_counter_ns` using CLOCK_MONOTONIC. Default ordinary scheduling; no arranged concurrent experiment or regression, no hardware exclusivity or cache flush. No VM, external software or network target.
- One nominal `python -B -m purposeguard.audit_stage_cost` invocation, exit 0, no stderr. Canonical stdout 49,214 bytes, SHA-256 `91b469430cdd369978d0f6f1d807c917171d98a2a57c9d654d5156490a2af0b4`; 96 complete blocks and 384 measured arms, all verified. Protocol schedules 64 untimed warmup arms; their execution count is supported by reviewed runner and fake-clock tests, not directly visible in primary rows. Private raw receipt was sealed; independent reviewer recomputed all summaries and checked exact schedule, typed records and evidence counts. No nominal rerun.

### Per-arm latency (median / nearest-rank p95, nanoseconds)

| Cell | A plain | B capture + serialization | C + replay | D + HTML |
| --- | ---: | ---: | ---: | ---: |
| pgm.preview | 162798 / 346994 | 271611 / 602665 | 1708297.5 / 2779906 | 1454895 / 2136081 |
| pgm.export | 204252 / 462662 | 342261.5 / 991656 | 1588298 / 2028653 | 1715043 / 2242861 |
| schema.preview | 369889 / 730903 | 488428 / 939430 | 1959540 / 3437395 | 2079715.5 / 2674628 |
| schema.export | 456766 / 837219 | 570499.5 / 1033252 | 2233087.5 / 3042126 | 2127361 / 2573303 |

### Within-block signed differences (median / Q1 / Q3 / IQR, nanoseconds)

| Cell | B−A | C−B | D−C | D−A |
| --- | ---: | ---: | ---: | ---: |
| pgm.preview | 113518.5 / 61308 / 161651 / 100343 | 1477889 / 1016075 / 1730681 / 714606 | -128776 / -591245 / 208737 / 799982 | 1301104.5 / 1201094 / 1469541 / 268447 |
| pgm.export | 99316.5 / 72341 / 214183 / 141842 | 1219245 / 1131568 / 1369221 / 237653 | 56200.5 / -137996 / 248006 / 386002 | 1384371 / 1321374 / 1672712 / 351338 |
| schema.preview | 128818 / -34035 / 272840 / 306875 | 1505540 / 1153059 / 1704961 / 551902 | 79401.5 / -369889 / 228573 / 598462 | 1648933.5 / 1382536 / 2099676 / 717140 |
| schema.export | 89740.5 / 37455 / 190021 / 152566 | 1615157 / 1481345 / 1771841 / 290496 | -144259 / -528307 / 187622 / 715929 | 1580367 / 1442155 / 1861637 / 419482 |

### Evidence size and scope (actual recorded bytes)

A has no manifest, trace or events. For B/C/D, every record had the expected completed-event counts, the fixed per-cell manifest size, and these observed trace-size ranges (bytes):

| Cell | Events | Manifest | B trace | C trace | D trace |
| --- | ---: | ---: | ---: | ---: | ---: |
| pgm.preview | 1 | 276 | 223–224 | 223 | 223 |
| pgm.export | 2 | 274 | 447–448 | 447–448 | 447–449 |
| schema.preview | 2 | 295 | 450–451 | 450–451 | 450–452 |
| schema.export | 3 | 293 | 673–674 | 673–675 | 673–674 |

Full audit-path within-block median added wall time D−A was approximately **1.30 / 1.38 ms** (PGM preview/export) and **1.65 / 1.58 ms** (schema preview/export). In this run C−B had the largest positive paired median in each cell, but these are nested-arm contrasts, not isolated operation costs. The D−C medians are negative in PGM preview and schema export; retain them and their wide signed quartile ranges, not a rendering speedup claim. Shared-host noise, warmed caches, tiny workloads and paired ordering effects limit interpretation. No outlier removal, pooling, hypothesis test, independent-workload sample-size or comparative B2 performance claim. This adds descriptive RQ4 development evidence, not a new H1, external holdout, production or isolation claim.

## Exact candidate verification

10/10 focused tests, 9/9 prior cost tests, three additional normal QA control checks; 224/224 independent security/functional cases; independent methodology checks traversed 448 mocked warmup/measured arms and 768 fake clock reads, 384 measured-failure injections and 154 further partial-attempt/clock cases. Independent final hard tester checked a separate exact clean extraction: 2,842/2,842 assertions, 16 real check-only arms, 16 direct untimed arms, four B2 check-only semantic comparisons, all 448 synthetic failure positions, exact paired arithmetic, clock bound, negative partial retention, altered fixed assets and redacted argument rejection. B2 and P matched all ten expected findings on equal input in the independent untimed check, not part of the measured batch. Known setup location uses explicit phase `setup` with null selectors; no caller-controlled diagnostic. All 521 Linux unit tests and 21/21 fixed release checks passed (separate discovery zero errors). Release verification executes only check-only. Candidate source kit checked 321 reviewed files; no raw private evidence or authentication claim. The Windows correctness gate below is separate and did not remeasure this primary.

## Actual Windows correctness-only verification

On the original Windows checkout the exact three-commit cloud result, tip c59ed6c65e8d88ea14a08d359cb975194f4177ad, was restored by hash-verified private Git bundle from clean public base dba83c7. Python 3.11.9 AMD64, jsonschema 4.26.0: full fixed release verification exited 0 with 21/21 checks, separate discovery 521 with zero loader errors; all 519 applicable tests passed and the verifier accepted only the two existing named Linux-only platform skips. The new gate ran --check-only, not the nominal timed experiment.

An independent Windows targeted reviewer passed 405/405 assertions, including actual 16 check-only arms, 16 direct untimed arms, four equal-input B2 checks, fixture pin and output/trace bytes, replay/render call depth, mocked schedule/clock/partial attempts and three invalid CLI argument checks. The 321-file kit was built and checked on the exact restored source; 322 archive members including manifest, valid CRC and byte-for-byte agreement of all 321 allowed files with the local checkout. Windows ZIP 1,662,405 bytes SHA-256 f9d6063d234d86480389adb8f79953233720ead04a8c9015d8452167458cb2d2; no Windows/Linux byte-parity claim. This is correctness-only reproduction, not a second timing batch, cross-platform speed estimate, live VM or production qualification.
