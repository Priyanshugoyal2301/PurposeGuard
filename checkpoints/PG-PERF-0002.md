# PG-PERF-0002: stage-specific audit-cost development experiment

Status: prospective until the exact candidate passes the independent gates and a single planned primary measurement is sealed and reviewed.

See the [frozen experimental protocol](../benchmark/overhead-v2/PROTOCOL.md). This checkpoint extends [PG-PERF-0001](PG-PERF-0001.md) to four fixed workflows and four nested audit stages, with no additional external software, guest execution or independent held-out family. Run the fixed functional check without taking timing observations:

```sh
python -B -m purposeguard.audit_stage_cost --check-only
```

Expected exact success status `functional_checks_passed` and `timed: false`. The release verifier only uses this untimed entry point. No measured result is asserted here before the one independently reviewed experiment. Timings are descriptive of two tiny project-authored development task families on the recorded host; they cannot demonstrate production performance or comparator superiority.
