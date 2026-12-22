# PG-OBS-0001: controlled audit attempt sidecar

Predeclared protocol: [attempt-v1](../benchmark/attempt-v1/PROTOCOL.md), freeze 2be0ca6 before scoring. Run:

```shell
python -B -m purposeguard.attempt_trial read-write
python -B -m purposeguard.attempt_trial missing
python -B -m purposeguard.attempt_trial open-only
python -B -m unittest discover -s tests -q
```

On the original Windows laptop, Python 3.11.9, integrated f734d3c: all 65 tests passed, including ten new observer tests. Independent QA verified three actual child executions and the full attempt/outcome distinction:

| Mode | Alias-tagged open attempts | Explicit wrapper outcome |
|---|---|---|
| read-write | input, output | read success, write success |
| missing | missing | open failure, read not performed |
| open-only | input | open success, read not performed |

Each expected scoped alias sequence was observed without truncation, and the fixed fixture check passed. The parent rejects malformed/extra child output, redacts timeout/parser errors, owns the private workspace and cleans it following child termination, limits the child environment to necessary platform/temp variables, and exits nonzero if sidecar coverage is uncertain or truncated. Regression tests inject failure/cleanup conditions; an actual hostile process or timeout attack was not attempted.

The sidecar stays separate from v1 replay. An observed open attempt is not a completed open, read or write, and even a successful read preceding write does not establish byte transfer. This is not a sandbox or OS-wide collection. No arbitrary code, user path, other process, network or deployment involved. A Linux run in a separately confirmed controlled environment remains unverified.

Next: expose the existing evidence and same-trace policy comparison in an offline demonstration dashboard. Continue validating observation boundaries and metrics before broader capture or any release.
