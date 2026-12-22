# PG-STATIC-0001: reviewed installed metadata candidate

The [frozen protocol](../benchmark/static-intake-v1/PROTOCOL.md) pins the known installed jsonschema 4.26.0 declaration from official PyPI/upstream metadata. No caller-selected package, path or network access. The stdlib metadata lookup compares only known Name, Version, Summary and four base declared requirements. Optional supported extras are excluded from base, not resolved. Match proposes a candidate task for human review, sets read/write/network unknown, review_required true and contract null. Missing or changed metadata yields sanitized unavailable without a candidate. No security verdict or automatically inferred permission.

```shell
python -B -m purposeguard metadata
python -B -m purposeguard verify
```

Actual original Windows inspection matched the official fixed declarations. Independent QA ran the CLI and five focused tests, confirmed an invalid argument performs no lookup and a fresh Python process does not import jsonschema during this metadata command. Full integrated Windows verification at 9a1813b: 114 discovered unit tests and 18/18 fixed regression checks passed. Earlier exact thesis checkpoint 3bd54a3 independently passed 109/109 tests and 17/17 gates on Linux and Windows; the later exact static-intake checkpoint 35817a8 also independently passed 114/114 tests and 18/18 gates on Linux, with actual fixed metadata output verified.

The stdlib lookup may internally parse whole metadata records, and selects the distribution visible in the installation. The named fields are the only compared/emitted evidence; neither actual source content, runtime identity, authenticity, complete dependency closure, behavior nor safety is verified. Android APK metadata classification and network collection are future work.
