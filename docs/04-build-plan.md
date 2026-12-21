# Product and development plan

## Options considered
1. Generic malicious-package scanner: direct competition and poor fit for the submitted research hypothesis. Do not pursue.
2. Passive dashboard that renders event graphs: easier demo, but does not evaluate declared purpose. Use only as a later display layer.
3. Workflow-specific dependency review (recommendation): deterministic contract plus report showing which rule, observation and relationship support a finding and where coverage stops.
4. Automatic LLM contract generation: possible later usability study, never an MVP dependency or a basis for a verdict.

## Initial users and proposed gap
Initial user: a maintainer assessing a candidate Python dependency for a defined integration task. Job: quickly tell whether observed behavior fits the authorized workflow and assemble evidence another engineer can reproduce. Test this as a job-to-be-done, not a validated market claim. A later adoption study should ask consenting maintainers how they review dependencies today, what evidence changes a decision, how often they would maintain contracts, and whether a CI artifact or interactive review fits their workflow. Do not contact anyone or collect data without approval.

## Build order and acceptance gates
| Stage | Deliverable | Gate before continuing |
| --- | --- | --- |
| M0 | Versioned schema, provenance vocabulary, fixture catalog and architecture decision log | All planned outcomes and missing-coverage states have a clear meaning. |
| M1 / minor | Offline replay CLI, JSON and Markdown report, simple comparator, labeled benign fixtures | Same inputs yield byte-stable decision artifacts; preview/export and matched trace pairs pass; evidence IDs resolve. |
| M2 | Context-matched path comparator, held-out manifests, automated scoring | Both comparators receive identical permissible inputs; scorer-only material remains separate. |
| M3 / major | Read-only collector adapter and isolated benign fixture runner | No host access, external destinations or secrets; failure and timeout surface as incomplete coverage; paper results distinguish replay and capture. |
| M4 | UI/CI-facing report artifact, demo and reproducibility release candidate | Every claim backed by evidence; include negatives and tradeoffs; approve distribution and licenses separately. |

Workstreams: (a) protocol/prior art, (b) schema/evaluator/report, (c) fixture and comparator authoring, (d) reproduction/review. Parallelize only after schema boundary is versioned. A workstream owner should not validate their own ground-truth labels alone. Use roadmap stage gates rather than invented submission dates. Before implementation, record team/time constraints and Linux environment availability. If time runs short, cut the UI first and preserve the benchmark and clear report.

## First implementation tickets
1. Write architecture decision records for scope, evidence taxonomy and handling missing data.
2. Commit versioned contract/event/report specifications and stable validation rules.
3. Author preview/export and matched-trace fixtures; write truth tables and scorer separation.
4. Implement and verify replay, direct rules, graph projection and evidence report one at a time.
5. Add same-input baseline, benchmark protocol freeze and deterministic CI check.
6. Only then plan Linux collector integration; retain replay as the reproducible entry point.

## Agent setup
Open the actual repository root in Codex. Keep `AGENTS.md` in the root and the four project skills under `.agents/skills/`. These are repository instructions, not installed global skills or runtime product agents. Review any proposed execution before applying it. No model or reasoning tier is required by the project itself.
