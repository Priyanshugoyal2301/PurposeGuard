# PG-EVAL-0003: matched path-witness quality and kernel timing

[Protocol and ten frozen synthetic cases](../benchmark/witness-v1/PROTOCOL.md) committed at d8d4919 before comparison. Use:

```shell
python -B -m purposeguard.witness_benchmark --score-only
python -B -m purposeguard.witness_benchmark
```

Independent score-only QA on Windows found all ten P/B2 kernels, health-gated findings, and actual replay matched the frozen expectations. Multiple-deny permits two valid witness pairs; PurposeGuard chose e2/e3 and B2 chose e1/e4. Partial allow and failed health expose no visible pair despite a raw candidate; partial deny retains supported evidence. Neither method demonstrated a detection advantage or exact byte dependency.

The [recorded integrated Windows timing result](../benchmark/witness-v1/results-windows-20261222.json) at 94baf23 was obtained in Python 3.11.9 by 10 untimed warmups, 21 alternating paired batches, 100 calls per kernel per batch; both methods receive identical prepared observations and return a candidate pair or none. Timings exclude validation, I/O, replay, reporting and scoring. Nine 2–4-event cases had P median 202–489 ns/call and B2 99–418 ns/call; paired P−B2 differences +52 to +141 ns. The 64-event no-pair case had P 7,960 ns/call, B2 98,187 ns/call; paired difference −90,329 ns. The author separately measured the same qualitative pattern; fixed developer host was not exclusive and a separate verification job could contribute concurrent load. These are descriptive single-host in-memory microbenchmark results, not end-to-end latency, deployment overhead, stable speedup across workloads, or a detection-rate claim.

Windows complete suite: all 90 tests passed at 94baf23. No push/deployment. Further research should measure repeated controlled runs on dedicated hardware, stronger diverse workload families and separately judged evidence/report quality, before any performance or adoption claim.
