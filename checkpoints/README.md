# Checkpoints

Use a stable PG identifier from the table. A checkpoint is not locked until its stated validation is done, it is committed, and the working tree is clean. Use `git log --grep=PG-0001` or the analogous task ID to locate the closing commit; do not put a commit's own hash inside the files it commits.

| ID | Scope | Owner | State at planning baseline | Gate |
| --- | --- | --- | --- | --- |
| PG-0001 | Research, architecture, agent workflows and repository baseline | Integrator | Baseline | Documents verified; initial commit; no source code |
| PG-0002 | Contract, event and report schemas | Unassigned | Planned | Versioned schemas, examples and agreed evidence rules |
| PG-0003 | Synthetic fixtures and separate oracle | Unassigned | Planned | Preview/export, matched metadata, partial and failed traces |
| PG-0004 | Deterministic offline CLI and evidence report | Unassigned | Planned | Unit/integration/golden tests via CLI |
| PG-0005 | Equal-input baselines and minor demo | Unassigned | Planned | Fair comparison and repeatable benchmark |
| PG-0006 | Controlled benign Linux collector | Unassigned | Planned | Isolation, normalized output, incomplete-coverage tests |
| PG-0007 | Holdout experiment and major demo | Unassigned | Planned | Split frozen, metrics reproducible, negative findings retained |
| PG-0008 | Manuscript and reproducibility artifact | Unassigned | Planned | Claims mapped to evidence and release scope approved |

PG-0002 is a dependency for PG-0003 and PG-0004. That pair may then proceed in parallel with separate file ownership. PG-0005 integrates both; PG-0006 must not change offline benchmark inputs without a versioned decision. PG-0007 depends on a frozen protocol and stable inputs.
