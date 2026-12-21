# Synthetic replay fixtures

Inputs are committed under `synthetic/`; the scorer's answers are separate under `benchmark/oracle/`. No package execution or real files are represented. Preview and export read the same JSONL file. Matched A/B use identical replay inputs with opposite scorer-side local dependencies, not differences in case IDs visible to the evaluator.

Run `python3 -B -m unittest discover -s tests -v` from the repository root. Fixture checks validate the contracts and events, references, and the matched-pair construction. They do not claim to evaluate a CLI or validate research detection results. Coverage comes from the manifest; an unsuccessful operation is still an observed event and does not itself imply an incomplete run.
