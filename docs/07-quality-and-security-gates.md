# Quality and security gates

Goal: write the smallest maintainable change that proves the checkpoint. Fewer lines are not a goal if they weaken validation, tests, or clarity. Keep formatting separate from behavior changes, and add no abstraction, dependency or service without a current need and a named justification.

## Every implementation checkpoint
- Define scope, file ownership, trust boundary, expected failures and acceptance checks before writing code. Start from a clean baseline; separate unrelated edits. One integrator owns shared interfaces.
- Keep side effects explicit. Treat contracts, traces and dependency metadata as untrusted data. Never execute input as instructions. Validate versions, types, field sizes and supported operations; reject malformed input clearly. Redact sensitive values and don't collect them in fixtures.
- Add normal, invalid, and missing-data tests with harmless self-authored fixtures. For the replay CLI, verify actual exit codes, report output, stable ordering and repeated-run determinism. An incomplete trace must not produce a false clean verdict.
- Before locking, run the project's agreed build and test entry points from a clean checkout or clean environment. Once implemented, also run formatting/lint and dependency review when dependencies change. Record commands, actual outcomes and any skips. A required check not run keeps the task unlocked.
- Check staged scope, paths and whitespace; get independent review for changes affecting boundaries, verdict semantics, or shared interfaces. Commit only the task's files when the checks pass. Never claim a test ran if it did not.
- After those checks pass, freeze the candidate revision for the [independent final hard test](08-review-qa-frontend.md#final-candidate-hard-test). A blocking result goes back to the implementation team for a fix and regression test. The same independent tester must verify the new candidate before checkpoint lock or publication.

## Checkpoint-specific criteria
| Checkpoint | Gate |
| --- | --- |
| PG-0002: schemas | Small versioned contracts, event and report specs; valid/invalid examples; consistent conflict and missing-coverage semantics; no runner, web service, or network. |
| PG-0003: fixtures | Self-authored local data only; expected outcomes separated from detector inputs; cases for missing/failed operations and indeterminate flow. |
| PG-0004: CLI | Offline by default; no package execution, credentials, network or extra services; bounded inputs and clear failures; reproducible output, with end-to-end tests through the actual CLI. |
| PG-0005: benchmark | Same inputs for the strongest comparator; reproducible outputs and honest, scoped claims. |
| PG-0006: collector | Separate approved Linux environment; no arbitrary packages or external connectivity; enforce resource bounds, verify normal failure handling, and export only approved structured data. |
| Release, if authorized | Required CI passes, staged deployment and rollback validated, least privilege reviewed, operational limits and logs verified. Research demo is not a production deployment. |

This is a required checklist, not evidence that application checks have already run. See [project state](../PROJECT_STATE.md) for the current checkpoint.
