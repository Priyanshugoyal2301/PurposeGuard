# PG-EVAL-0001: Held-out split preflight

A structural gate, not a completed evaluation. Before scoring, make a bounded JSON array of case references with five fields: case_id, family, ancestry, trace_template, split (development or holdout). Run `python -B -m purposeguard.split_guard MANIFEST.json`. Scorer labels do not belong in that manifest or any detector input.

- Keep variants, repeats and matched pairs with their belonging family, implementation ancestry, and template. No declared family, ancestry or template can straddle the two splits. The holdout needs at least two independent families.
- All already-run formatter and Iris/Wine/Abalone CSV cases are development. Do not relabel them as holdout. Consider distinct benign workflows such as manifest assembly and document/report generation. Review near-duplicates and shared implementation ancestry manually; this structural tool cannot discover them.
- Freeze the input manifest and comparators before evaluating. Label authorization independently from predictions, and score actual byte dependence separately using scorer-only ground truth. Give PurposeGuard and the strong contextual comparator the same evidence, roles and workflow. Report per-family counts, abstention and coverage; a tie is not a detection improvement.
- Unit tests exercise isolated groups, rejection of leakage under each group field, matched pairs staying together, duplicate case IDs and missing families. No held-out outcomes were measured here.
