# Grouped synthetic feasibility corpus

Run `python -m purposeguard.grouped_benchmark` from the repository root.
Corpus and scorer-only oracle were frozen in 28c2d49 before executing the
scorer. The same generated event, manifest, and contract facts feed the
project CLI and the context-matched reference. The result records separate
verdict matrices for direct authorization and possible dependency.
Inconclusive is a verdict category, not an omitted result. This corpus
does not test or score exact byte dependency.

Manifest and report are scenario groups sharing the same normalized
trace templates. Neither is an independent workload holdout. There are
six scenarios, no live execution, and no publication-scale result.
