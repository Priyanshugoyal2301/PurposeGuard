# PG-PERF-0001: what does the audit add to one small task?

**Status:** protocol frozen; primary measurements and final candidate review pending.

A developer can run the same 17-byte PGM through a plain preview/export path or add completed-operation records, contract replay and an HTML evidence report. The question is the **added wall time of that entire audit path**, not the speed of the detector alone. Both arms use the same workload and check the same result. Preview checks that no output exists; it cannot turn an unobserved write into a conforming finding. Export checks the written catalog in a fresh temporary directory. Neither arm displays HTML or starts a guest.

## Reproduce without collecting research data

From the repository root, with its normal Python requirements:

```sh
python -B -m purposeguard.audit_overhead --check-only
```

This runs each of the four workflow/arm combinations once without collecting elapsed times. A success record must report `status: functional_checks_passed` and `timed: false`; the fixed release check accepts only that result. Regular tests use controlled clock values for schedule and summary arithmetic; no duration or speedup is a release criterion.

## Study boundary

The [prespecified protocol](../benchmark/overhead-v1/PROTOCOL.md) was frozen in `bad266b8706e8429280576b4a7a93c534378ea14`, from base `b4c4a807811f44579a33db39db800dfd78ef70b2`. The separate timing command is `python -B -m purposeguard.audit_overhead` (no flags). It writes pair data to stdout, so keep the complete record **outside Git**. Run one primary batch on a quiet host. Keep failed attempts; do not re-run to seek a lower value.

Report each workflow independently: the two arm medians, plus median and quartiles of the 21 **within-pair** differences. Even 21 pairs come from just one development fixture, not a population of real applications. Neither the existing H1 holdout nor the contextual comparator participates. No new detection, containment, Windows reproduction or production-performance claim follows.
