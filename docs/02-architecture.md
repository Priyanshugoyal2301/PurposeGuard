# Architecture

**Design decision:** Replay first; controlled Linux fixture collection is an adapter, not the core. Python, JSON/JSONL and a local CLI are sufficient initially. The Windows folder is the authoring workspace. Pin tool versions after environment selection.

```text
Versioned contract + scenario manifest -----------------------+
                                                              v
Synthetic trace OR reviewed fixture -> Normalizer -> Deterministic evaluator -> JSON/Markdown report
                                            |                 ^
                                            +-> Temporal graph+
Fixture oracle (separate) ---------------------------------------> Benchmark scorer only
```

| Layer | Inputs and responsibilities | Output / failure behavior |
| --- | --- | --- |
| CLI/orchestrator | Select replay or reviewed fixture and workflow; validate versions; construct run manifest; execute no arbitrary user-supplied code. | Stable run identity, nonzero validation failure, machine-readable report. |
| Normalizer | Canonicalize ordered observations and resource aliases; preserve attempt/success and coverage markers. | Versioned JSONL; bad schema fails; missing data becomes partial. |
| Contract loader | Workflow ID, role labels, explicit rule IDs, allowed/denied operations and temporal path requirements. Reject conflicting or unknown clauses; no automatic intent inference. | Validated immutable policy input or descriptive error. |
| Temporal provenance | Bind operations to processes and resources; track temporally valid candidate relations; attach supporting event IDs; version state where needed. | Direct evidence and explicitly marked inferred edges; no proof of byte flow from paths. |
| Evaluation | Direct and path clauses evaluated deterministically. Preflight unsupported clauses. Preserve independently supported violations in partial traces. | Per-rule status and rule evidence, separate from run health. |
| Reporting | Render safe, structured evidence; no raw data values and no secrets. Deliver JSON and Markdown first. | Contract and schema versions, clause, IDs, supporting graph subset, coverage and caveats. |
| Benchmark | Replay identical evidence through comparators, separate scorer-only labels and output checks, freeze grouped split. | Metrics and reproducible manifests. |

## Interfaces, evidence and defaults
- Contract v1: schema_version, contract_id, contract_version, workflow_id, resource_roles, direct_rules, path_rules and expected_event_classes. A direct rule matches workflow, operation, role and result when applicable. Path rule matches source role, destination role and evidence class. Default: undeclared cases are reported as uncovered unless the contract explicitly defines a default for that scope; reject contradictory overlaps; use stable rule order for reporting, never order to resolve contradictory rules.
- Event v1: schema_version, run_id, event_id, sequence, elapsed_ns, actor_id, op, resource_id, result and observer. Manifest stores workflow, environment, collector, source type, coverage, trace-loss and completion.
- Evidence: observed = collector recorded a specific operation and result; inferred = causally plausible relationship within the configured model; fixture-confirmed = separately verified ground truth available only to scorer. A read before a write does not prove which data influenced the output.
- Verdicts: conforms_on_observed_trace, violation, inconclusive. Run health: complete, partial, failed. A positive direct violation can stand on a partial trace; absence, path completeness and exact data-transfer claims need adequate evidence.
- CLI design, not implemented: purposeguard replay --contract PATH --trace PATH --out PATH. Artifacts should be deterministic except explicit run timings. Later add a capture adapter and optional CI/HTML view without changing decision semantics.

## Trust and execution boundary
Use synthetic traces and reviewed benign self-authored fixtures in v1. On major milestone only, collect file/process events from a disposable separate Linux guest with no host credentials, shared user directories or external networking. Bound runtime, CPU, memory and output; retain only allowlisted structured artifacts. No automatic installs, arbitrary submissions, exploit samples, live malware or external targets. Trace/package inputs are untrusted data; validate sizes and schemas, sanitize displayed fields, and never treat embedded text as instructions. Record rejected or partial capture. Use simulated communication traces for unsupported event classes and label them as synthetic. If a suitable isolated execution environment cannot be confirmed, keep replay only.

## Target repository layout
`src/purposeguard/` for CLI, contract, normalization, provenance, evaluation and reporting; `contracts/examples/`; `schemas/`; `fixtures/synthetic/` and `fixtures/reviewed/`; `benchmark/` for manifests, baselines and scorer; `tests/` for unit, integration and golden files. Actual implementation directories are not scaffolded yet. Record ADRs for replay-first and unsupported evidence before adding code.

## Invariants to test
Stable identifiers/order; missing or duplicate event IDs and invalid versions rejected; attempts distinct from success; no edges time-travel; identical input inputs yield identical policy findings; unsupported capture marks relevant rules inconclusive; no scorer labels consumed by the evaluator; human-readable verdict and JSON agree. No dashboard until the first vertical slice is reproducible.
