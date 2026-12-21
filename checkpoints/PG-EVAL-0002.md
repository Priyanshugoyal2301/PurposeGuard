# PG-EVAL-0002: grouped synthetic comparisons

```bash
python -B -m purposeguard.split_guard benchmark/grouped-v2/split.json
python -B -m purposeguard.grouped_benchmark
python -B -m purposeguard.grouped_benchmark --corpus grouped-v2
python -B -m unittest discover -s tests -q
```

The first six scenarios exercised three shared templates across two groups.
The v2 freeze (`1a5fb07` in the integration history) pins four different
synthetic trace shapes, contracts generated from the frozen data, and a
scorer-only oracle. The declared split check accepted eight development
case IDs (including the three CSV datasets) and four v2 case IDs in two
groups. The CLI requires the v2 registry, and aborts if it is missing.
This guard checks declarations, not actual lineage or independence. The
earlier synthetic groups use similar domains and the separate document
trial is development evidence, not part of the comparison.

PurposeGuard and the context-matched reference matched the oracle on all
12 endpoint verdicts for the first corpus and all eight for v2. Both
methods saw identical input facts. In v2, two cases yield an observed
write verdict while possible dependency stays inconclusive. Both repeated
commands yielded identical outputs. These are functional checks on small
synthetic cohorts. They do not demonstrate an improvement, exact byte
dependency, independent real-system holdout results or publication-scale
evaluation. The next measurement step is to select and predeclare
independently sourced benign workflows and independently adjudicate
labels before running the methods.
