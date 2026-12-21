# Checkpoint owners and independent review

One integrator owns shared schemas, PROJECT_STATE.md, checkpoint records and merges. Agents use separate branches/worktrees for writes; read-only roles do not edit implementation branches. Assign roles at the start of each checkpoint and repeat review whenever relevant changes land. Publication is allowed only after the intended file list and content checks pass. Never stage private or unrelated files, environment files, credentials, personal data or unpublished source attachments.

| Role | Responsibility | Required evidence |
| --- | --- | --- |
| Code reviewer | Review the full relevant code and staged diff independently, prioritizing correctness, defensive boundaries, dependencies and maintenance. Report file, line, severity, impact and a defensive fix suggestion. | Record exact revision, findings, accepted limitations and follow-up IDs; blocking findings need resolution or explicit scope adjustment. |
| Functional QA | Verify through the actual public entry point on benign reviewed data, not the author's description. Check documented behavior with positive, negative, incomplete and repeatability cases. | Record commands, environment, expected vs actual, outputs, and skipped or unverified checks. Recheck after fixes. |
| Frontend owner | Own local presentation files and UI tests. Use versioned report inputs. Never alter evaluator verdicts, infer missing fields, or edit core/shared schemas in a frontend change. | Review layout with complete, partial, failed and invalid sample reports; verify keyboard and narrow-layout behavior and offline operation. |
| Integrator | Resolve interface issues, sequence merges, rerun checks against merged tree, and be the only writer to publish the reviewed branch. | Record exact commit, actual checks, clean working tree, and whether it was pushed. |

A checkpoint review is a scheduled step in development, not evidence that every possible bug has been found or that an agent continuously watches the repo. Record defects in the relevant checkpoint and follow with a separate task/commit. Tests must use synthetic or explicitly reviewed benign material only. Do not reproduce exploits or add live offensive automation.

## Frontend handoff
Use a static offline single-run report. Lead with coverage (complete, partial, failed), then three rule-result groups: violation, conforms on this trace, and inconclusive. The evidence panel displays rule ID, evidence kind, event IDs and limitation. Possible dependency must never display as verified transfer. No “safe,” “clean” or “passed security” verdicts. Omit unsupported fields; reject invalid versions rather than mapping them to conforming. Render input as inert text, use no external scripts/fonts, and add golden cases for malformed data and partial results. Show status in text, not color alone. Only add a graph if the evidence remains understandable without it.
