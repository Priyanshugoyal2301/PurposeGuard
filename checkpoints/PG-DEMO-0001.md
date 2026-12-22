# PG-DEMO-0001: purpose intake to actual reviewed replay

[Frozen protocol](../benchmark/review-demo-v1/PROTOCOL.md) committed at 8e6cb23. Run from checkout:

```shell
python -B -m purposeguard.review_demo --task preview --read allow --write deny --reviewed
python -B -m purposeguard.review_demo --task export --read allow --write allow --reviewed
python -B -m purposeguard.review_demo --task export --read allow --write deny --reviewed
```

The first case creates the approved v1 preview contract, actually reads the pinned benign image, creates no artifact, and replays its captured observations; input read conforms, output write is inconclusive because it was not observed. The second uses the compiled export contract, performs a read and a temporary metadata write, then replays the actual trace: both rules conform on the observed trace. The third is blocked by the fixed local demo gate; no workload or replay runs. Unreviewed or unknown cases return a checklist only. A zero exit may return diagnostic blocked/incomplete status; it is not authorization.

Independent QA verified these actual CLI paths and exact compiled contract/observation use; reviewer checked 33 non-admitted combinations without calling the fixture. Windows integrated 98 unit tests and all 15 fixed regression checks passed via `python -B -m purposeguard.verify_release` at 9e651df. Exact earlier 94-test checkpoint also passed all 12 fixed checks and separately 94 tests on Linux Python 3.12.16; the newer guided demo was not part of that exact Linux run.

This is an auditable fixed self-authored fixture demonstration, not enforcement, sandboxing, security certification, actual authenticated reviewer approval or arbitrary third-party execution.
