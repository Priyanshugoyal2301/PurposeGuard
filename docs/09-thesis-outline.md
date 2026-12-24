# PurposeGuard thesis draft and next research gate

**Submitted title:** PurposeGuard: Purpose-Aware Runtime Security Analysis of Third-Party Software Using Execution Provenance and Behavioral Contracts

## Chapter 1 — Problem and objectives

Third-party software can perform operations that are permitted by the system but inconsistent with a developer's intended workflow. PurposeGuard studies whether trace replay against a versioned behavioral contract can make task-specific dependency review reproducible. An observed violation is not proof of malice; a conforming trace is not proof of safety.

Research questions:
- RQ1: Does workflow context distinguish authorization decisions that generic activity-only rules cannot?
- RQ2: With the same trace, declared purpose, roles and rules, does PurposeGuard improve decisions or evidence quality over a context-matched reference?
- RQ3: Can scoped direct observations, possible dependencies and inconclusive findings remain explicitly separate when capture is incomplete?
- RQ4: What are the measured time and memory costs?

The hypothesis of an advantage over the strong contextual reference remains unproven.

## Chapter 2 — Literature and research gap

Use the primary sources and comparison dimensions in [the prior-art review](01-research-gap.md). Provenance queries, policy checking, purpose-based workflow enforcement and dynamic package analysis are established techniques. Position the contribution as a reproducible, evidence-graded review workflow for a narrowly defined task, not as an invention of these techniques or a claim to outperform existing systems. Expand the literature search and log dates and inclusion criteria before publication.

## Chapter 3 — System design

A versioned contract, run manifest and ordered event trace are validated before replay. Direct rules classify observed operations against the task; path rules supply conservative same-actor, ordered read/write witnesses only. The report shows relevant event IDs and uncertainty. The local CSV, document and USGS projection pilots observe explicitly instrumented application operations; no whole-system capture or exact byte-level information flow has been established.

## Chapter 4 — Experimental methods

Use [the evaluation protocol](03-evaluation-publication.md): B0 generic activity rules, B1 contextual direct rules, and the strongest equal-input contextual reference B2. Compare PurposeGuard and B2 using identical events, resource roles, workflow, rule semantics and coverage. Predeclare expected labels and separate functional verification from scoring. Group by implementation ancestry and template; do not treat repeated timing samples or policy-only counterfactuals as independent executions.

Measure strict accuracy (abstentions are counted as misses for adjudicable cases), coverage, expected inconclusive outcomes, evidence correctness, and capture/evaluation overhead. Report per-family results and uncertainty; avoid claiming statistical generalization from a very small sample.

## Chapter 5 — Current results

- Offline deterministic replay and standalone HTML reporting are implemented.
- The first four-case smoke comparison scored B0 3/4 and the contextual methods 4/4. The ten grouped synthetic cases in two frozen cohorts produced ties with the context-matched reference. These are feasibility checks, not independent real-system holdouts.
- The pinned historical USGS factual projection was actually read in preview and export; the counterfactual deny result reuses the same export trace. PurposeGuard and B2 matched all six predeclared endpoint verdicts. No exact-byte attribution is scored.
- On December 22, 2026, all 48 tests passed on cloud Python 3.12.16. All 48 also passed on original-laptop Windows Python 3.11.9 after fixing Git's line-ending conversion for the pinned fixture. Its SHA-256 and Git blob remained unchanged. See commit 9675911 and [PG-REAL-0004](../checkpoints/PG-REAL-0004.md).

These results show reproducibility and scoped evidence, not a detection advantage. Reviewer time, authoring effort and generalization are unmeasured.

## Chapter 6 — Next empirical gate

1. Freeze two genuinely distinct, reviewed benign workload families before scoring: local archive inventory (self-authored flat plain-text entries; metadata listing only; no extraction) and a metadata catalog using self-authored or verified public non-sensitive image metadata. Do not read user files, execute arbitrary packages or access live targets.
2. Record source provenance, permitted operations, exact bytes/digests, scenario IDs, ancestry, intended output artifacts, expected observation boundaries and independent labels. Document any overlap with prior workflows.
3. Use only reviewed offline local code and temporary storage. Independently verify expected output/absence of output and report evidence. Replay any policy-only mismatch without performing a new prohibited operation.
4. Score PurposeGuard and the context-matched reference on identical inputs. Keep exact byte flow outside the scored endpoints. Report ties, missing evidence and untested cases honestly. Preregister overhead run counts and environment before collecting measurements.
5. Progress to controlled OS-level observation only after the isolation and collection design is reviewed. Keep publication and release decisions separate from this prototype.

## Chapter 7 — Limitations and reproducibility

The current project uses curated small samples, manual declarations and application-level observations. The contribution is still provisional. Include frozen fixtures, hashes, tool versions, exact test and comparison commands, limitations, and a claim-to-evidence table in the thesis artifact. Any human study requires the appropriate institutional determination and informed consent; do not infer usability improvements from report format alone.

## December 22 evening verified progress

The project now includes the controlled CPython open-attempt sidecar (attempts are not completed read/write operations), an explicit reviewer-declared purpose intake, a version-bound declared identity comparison, an offline comparison dashboard, and a **simulated-only** isolation-readiness evidence validator that never authorizes launch. The full Windows suite passed 90 tests at 94baf23; an earlier 65-test observer revision also passed Linux. See [observer evidence](../checkpoints/PG-OBS-0001.md), [Linux verification](../checkpoints/PG-OBS-0001-LINUX.md), [purpose intake](../checkpoints/PG-PURPOSE-0001.md), [identity](../checkpoints/PG-ID-0001.md), [dashboard](../checkpoints/PG-UI-0002.md), [readiness](../checkpoints/PG-ISO-0001.md), and [matched witness benchmark](../checkpoints/PG-EVAL-0003.md).

Both methods still match all frozen verdict and admissible-evidence cases. The measured kernel-only comparison shows overhead for very short traces and lower cost for one 64-event no-pair synthetic trace; the host was not dedicated, and no end-to-end or detection gain has been established. See exact recorded timing, protocol and limitations in PG-EVAL-0003. The major project still needs separately authorized disposable guest isolation verified from the controller, truly independent reviewed workload families and reproducible controlled overhead measurements. Android APK and actual network collection are not implemented. Keep the thesis claims tied to the tested scope.

## December 24: measured evidence for the results chapter

In the [H1 source-family holdout](../checkpoints/PG-EVAL-0005.md), three actual Linux workflow runs yielded nine policy/coverage views. PurposeGuard and the contextual baseline each matched 26/26 preregistered endpoint verdicts and evidence. Of these, 11 were correct abstentions. The result supports faithful application of the workflow contracts on these fixtures but no accuracy advantage. Both family event shapes had been seen in development. Keep Windows replication, deployment qualification and measured reviewer benefit separate.
