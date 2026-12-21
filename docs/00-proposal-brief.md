# PurposeGuard: proposal and presentation brief

**Submitted title:** PurposeGuard: Purpose-Aware Runtime Security Analysis of Third-Party Software Using Execution Provenance and Behavioral Contracts.

## 1. Problem statement
Applications integrate third-party packages that execute with access to the application's files, processes or other resources. A package can perform its advertised function and still do something the specific task did not authorize. Knowing that access happened, or that a dependency has no known vulnerability, doesn't by itself answer whether that access fits a developer's intended workflow. The review problem is: given an explicitly declared task and an observed run, can reviewers distinguish supported policy violations, expected operations and evidence gaps?

## 2. Why we chose it
Dependency adoption is a concrete developer decision. We can demonstrate the problem with two legitimate tasks that produce the same activity but authorize it differently. It gives the minor project a small working prototype and the major project a falsifiable experiment. The research value is explaining the limits of the evidence as well as finding policy violations.

## 3. Existing solutions
- Package scanning, e.g. [GuardDog](https://docs.datadoghq.com/integrations/guarddog/), helps identify risky package indicators.
- [OpenSSF Package Analysis](https://github.com/ossf/package-analysis) and [Packj](https://github.com/ossillate-inc/packj/blob/main/packj/audit/README.md) collect package behavior, including through dynamic analysis.
- [CamQuery](https://camflow.org/publications/ccs-2018.pdf) already checks provenance paths and supports data-loss policies. [Purpose-of-use workflow research](https://crysp.uwaterloo.ca/mprime/WPES2009.pdf) already models purpose through workflow context. Therefore neither provenance monitoring nor workflow purpose, by itself, is our novelty.

## 4. Proposed solution
A developer selects a named workflow and writes an explicit behavioral contract. The prototype reads a normalized execution trace, constructs temporally plausible provenance relationships, applies the contract and produces a report that names the violated clause, supporting event IDs and limitations. Start with offline replay using harmless self-authored fixtures. In the major phase, capture file and process events for reviewed fixtures in an isolated Linux environment. Use synthetic labeled traces for unsupported event classes; do not describe synthetic input as captured behavior.

## 5. Proposed USP and differentiation
**Task-specific dependency review with traceable evidence and explicit uncertainty.** The report answers: “What did the component do in this workflow, why did that violate this rule, and which parts are uncertain?” The hypothesis is that wrapping these steps in a developer-facing contract and review artifact improves decisions or review effort. This is a positioning statement to test, not a market-wide novelty or performance claim.

**Demo:** In preview mode, a formatter may read the input but should not write its output file; export mode permits both. Replay the same events under each declared workflow: violation in preview, permitted on the observed export trace. Then show two traces with indistinguishable metadata but different true local output dependencies: the report should say exact data influence is inconclusive. This demonstrates the distinction between workflow policy and whether specific information flowed.

## 6. Evaluation and deliverables
Compare activity-only, task-aware event and task-aware graph rules to PurposeGuard. The strongest comparator gets identical events, resource labels and workflow context. Measure correctness, false positives, evidence correctness, inconclusive coverage and overhead. If detection ties, report the tie; only claim faster or better review if measured. Minor deliverable: offline contract/trace CLI and benchmark demo. Major deliverable: controlled collection, held-out evaluation, reproducibility artifact and manuscript candidate. Publication is a goal, not a guaranteed result.

## 7. Opening pitch (about a minute)
“When a developer adds a third-party package, seeing that it opened a file doesn't tell us whether it should have opened that file for the task it was asked to do. PurposeGuard evaluates an observed run against a task-specific contract. For example, the same file write can be valid when exporting and wrong when previewing. The report shows the rule and the exact evidence, and it tells us when the trace cannot prove a data dependency. Existing tools already scan packages and analyze provenance; our research tests whether putting that evidence into a workflow-specific review actually improves accuracy or review effort.”

## 8. Questions to confirm, not blockers to planning
When available: minor and major submission deadlines, required proposal template or rubric, and what Linux environment is approved for the controlled prototype. No title or scope change is assumed. See [research](01-research-gap.md), [architecture](02-architecture.md) and [evaluation](03-evaluation-publication.md).
