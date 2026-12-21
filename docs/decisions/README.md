# Architecture decision records

Record each new decision with date, context, alternatives, choice, consequences and reversal criteria.

| ID | Decision | Reason | Revisit when |
| --- | --- | --- | --- |
| ADR-001 | Offline replay before controlled runtime collection | Validates the main research hypothesis without coupling to host tooling or unsafe inputs. | Offline gates pass and an isolated Linux environment is verified. |
| ADR-002 | Separate observed actions, possible dependencies and independently verified content influence | Similar events do not prove true content flow. | The protocol has a legitimate independently validated evidence channel. |
| ADR-003 | Deterministic evaluator, no model in the verdict path | Makes comparisons reproducible and blocks unsupported evidence claims. | A separately scoped, measured extension is approved. |
| ADR-004 | Primary comparison against same-input context-matched provenance rules | Prevents attribution of gains to unequal information. | A stronger comparator can be implemented with identical inputs. |
| ADR-005 | One integrator, disjoint agent worktrees, sequential merges | Separates ownership and prevents concurrent edits to shared state. | The team adopts an equivalent documented workflow. |
