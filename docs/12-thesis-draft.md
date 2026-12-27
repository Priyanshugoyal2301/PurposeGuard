# PurposeGuard: Purpose-Aware Runtime Security Analysis of Third-Party Software Using Execution Provenance and Behavioral Contracts

**Working thesis manuscript. Not submitted.**

**Authors, supervisor, institution, programme and submission date:** TBD.

**Evaluation status:** The project-internal source-held-out comparison (H1), its Windows reproduction and two paired Linux audit-cost development pilots are complete. The disposable guest trials recorded a positive fixture round trip, a file-size denial and a descriptor refusal/recovery. The watchdog failed in the descriptor trial, which does not qualify as bounded guest execution. Independent external workload evaluation, broader representative overhead measurement and isolation qualification remain open.

## Abstract

A dependency can perform its advertised function and still perform operations that a developer did not authorize for a specific task. PurposeGuard studies how to make that distinction explicit and reviewable. The audit-only prototype reviews supplied, scoped runtime observations offline. It validates a workflow contract, a run manifest and an ordered event trace, then links each scoped finding to the supporting observations and their limits. It distinguishes a directly observed operation from a possible dependency and from insufficient evidence. Synthetic traces show that context can distinguish identical file activity under different policies. In a prospective project-internal source-held-out comparison on ordinary Linux, two project-authored workload implementations generated three executions and six additional replay views; this was not an independently sourced external holdout. PurposeGuard and an equal-input contextual reference each matched all 26 expected findings, including 11 warranted abstentions. That tie supports the scoped evidence semantics, not a detection advantage. A separate microbenchmark found different timing patterns for very short witness-selection traces and one deliberately small no-pair stress case. Those measurements concern the two in-memory kernels only. In a separate shared-Linux development batch of four fixed workflow cells across two development families, median paired added wall time for the complete audit path ranged from 1.30 to 1.65 ms; these are not general overhead estimates. The current system does not verify exact byte flow, monitor all operating-system activity, or certify the safety of third-party software.

## 1. Motivation and research questions

A maintainer reviewing a third-party component needs to decide whether behavior observed in an integration task is appropriate for that task. Static findings and generic activity alerts supply useful evidence, but an observed operation alone does not specify whether the task authorized it. Consider a formatter with two named workflows. A successful output write is out of scope for **preview** but might be required for **export**. A rule independent of workflow sees the same event in both settings. The developer's declaration is what distinguishes the cases, not a claim to infer the component's intent.

The problem has a second layer: even when an operating sequence is visible, the relationship between operations may not be identifiable. A recorded successful read followed by a successful write does not establish that the read bytes reached the output. Treating that sequence as verified data flow risks overstating evidence and can turn ordinary behavior into unsupported suspicion. PurposeGuard therefore asks what may be concluded from the supplied run and what must remain unknown.

| Research question | Testable expectation |
| --- | --- |
| **RQ1.** Does declared workflow context distinguish authorization decisions that generic event rules cannot? | Same trace, different predeclared authorization should produce different scoped conclusions under task-aware rules. |
| **RQ2.** Does PurposeGuard improve decisions or evidence quality over an equal-input contextual reference? | Any improvement must survive a paired comparison with the same facts and rule semantics; equivalence is a valid result. |
| **RQ3.** Can the evaluator preserve supported observations while stating uncertainty about missing data or exact flow? | Direct observations and admissible possible paths retain evidence IDs; inconclusive findings have no unsupported witness. |
| **RQ4.** What time and memory costs are associated with capture, evaluation and reporting? | Separate the stages before attributing costs. Existing measurements cover narrow witness selection and two paired Linux audit-cost pilots, including nested stages for four fixed workflows. Representative stage costs, memory use and workload scaling remain open. |

The candidate contribution is a reproducible review workflow and benchmarkable evidence semantics, not an invention of purpose enforcement or provenance monitoring. Reviewer effort, usability and a commercial gap are unmeasured.

## 2. Related work and positioning

[OpenSSF Package Analysis](https://openssf.org/package-analysis/) ([implementation](https://github.com/ossf/package-analysis)) collects package behavior through static and dynamic methods, and [Packj's audit tool](https://github.com/ossillate-inc/packj/blob/main/packj/audit/README.md) documents dynamic tracing. [GuardDog](https://docs.datadoghq.com/integrations/guarddog/) is an adjacent package-risk scanning tool. These systems establish that package analysis and collecting runtime behavior are not new contributions.

[CamQuery](https://camflow.org/publications/ccs-2018.pdf) (Pasquier et al., ACM CCS 2018, DOI 10.1145/3243734.3243776), particularly sections 5.1 and 7, demonstrates runtime provenance queries, graph constraints and label-based loss checks. It also discusses the limitations of inferred dependencies. [Linux Provenance Modules, USENIX Security 2015](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/bates) demonstrates provenance-based loss prevention. [Enforcing Purpose of Use via Workflows](https://crysp.uwaterloo.ca/mprime/WPES2009.pdf) (Jafari et al., WPES 2009) places purpose in workflow-based access policies. [SLSA provenance](https://slsa.dev/spec/v1.2/provenance) addresses how artifacts were produced, and [in-toto](https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias) (Torres-Arias et al., USENIX Security 2019) addresses software supply-chain integrity. These are complementary to, not evidence of, observed behavioral conformance. PurposeGuard's offline equality check neither authenticates supplied identities nor mediates live execution.

PurposeGuard asks how an application-specific developer declaration, scoped observation and evidence report can be combined and assessed reproducibly. The B2 implementation used below is a contextual comparison method, not a replication of CamQuery or a head-to-head benchmark against any cited implementation. This is a targeted literature scan. **TBD:** expansion of the search, inclusion criteria, citation screening and the final related-work bibliography. See [prior art and research gap](01-research-gap.md).

## 3. Architecture and evidence semantics

The core is offline replay. A v1 contract names the workflow, version, expected event classes and resource roles. Direct rules bind an operation, a role, a recorded result and an effect. Path rules bind source and destination roles, an effect and a requirement for possible-dependency evidence. The manifest gives run identity, workflow, health, declared coverage and alias-to-role mappings. JSONL events give sequence, actor, operation, alias, result and observer. The evaluator rejects invalid schemas, inconsistent references and coverage, duplicate identifiers and out-of-order observations rather than treating malformed input as conformance.

```text
Declared workflow / versioned contract ----+
                                           v
Reviewed wrapper or synthetic trace --> validated manifest + ordered events --> scoped evaluator
                                                                                  |
                                                                                  v
                                                                   JSON evidence / offline HTML
Separate expected outcomes --------------------------------------------> comparison scorer only
```

The current path kernel selects an ordered successful read and write by the same actor with the expected roles. Such a pair establishes an admissible **possible** dependency, not causation or verified byte transfer. The report distinguishes:

- **Observed:** an operation and result directly represented in the scoped trace, cited by event ID.
- **Possible dependency:** a qualifying same-actor ordered pair; multiple different pairs may be equally admissible.
- **Insufficient:** the available evidence cannot support the relevant conclusion. An inconclusive finding does not display an evidence pair.

A result is `violation`, `conforms_on_observed_trace` or `inconclusive`. Run health is separate. A supported deny finding can survive partial coverage, but partial coverage does not establish conformance. A failed run cannot support a definitive finding in this implementation. For example, a complete preview may have no successful write; the fixture check can confirm it created no output, while the replayed write clause is still inconclusive because no matching event was observed. Functional artifact checks and evidence claims answer different questions. See [interfaces and architecture](02-architecture.md) and [lifecycle boundaries](10-assessment-lifecycle.md).

### 3.1 Scope, version and observation gates

**Purpose intake.** Fixed task prompts supply suggestions, but neither a suggestion nor documentation alone authorizes operations. With explicit read/write decisions and a declared review, the demo compiles a direct-only contract. Unknown decisions or no review declaration produce a checklist and no contract. The flag is self-declared, not authenticated reviewer approval. The earlier exhaustive exercise found eight validated contracts and 28 checklist-only outcomes across 36 combinations ([PG-PURPOSE-0001](../checkpoints/PG-PURPOSE-0001.md)).

**Assessment identity.** An offline gate compares declared component identity and artifact digest, complete declared dependency closure, contract, workflow definition, environment and evaluator build. Matching identity with reordered dependencies returns exact declared scope applicability. A changed artifact digest under the same version requires reassessment; an unknown dependency closure fails closed. The comparison does not measure the actual execution, prove the declarations complete or authenticate their source ([PG-ID-0001](../checkpoints/PG-ID-0001.md)).

**Diagnostic observer.** A child CPython audit hook records alias-tagged open attempts on reviewed temporary fixtures; separately recorded wrapper outcomes say whether an operation happened. The read/write case captured and confirmed its expected operations. The missing-file and open-only cases explicitly recorded that no read occurred, even though the hook saw an open attempt. The sidecar is not a v1 replay input, a sandbox or OS-wide collection ([Windows](../checkpoints/PG-OBS-0001.md), [Linux](../checkpoints/PG-OBS-0001-LINUX.md)).

**Simulated readiness.** The offline validator checks fabricated evidence against 14 required control categories, guest/image/configuration/run bindings, distinct declared assertion and observer IDs, and timestamps ordered around declared review time. It fails closed on missing or contradictory records. Even complete inputs are only eligible for review; every result denies launch authorization. No guest was checked or isolated by this module ([PG-ISO-0001](../checkpoints/PG-ISO-0001.md)).

## 4. Experimental design

The development comparisons separate what the policy sees from what the scorer knows. Small corpora and protocols are frozen before scoring. Functional checks on actual reviewed wrappers verify output or its absence; those checks are not exact dependency labels. For the principal paired comparison, the methods receive the same normalized observations, role labels, scoped workflow and rule facts, and coverage. Only the evaluator and evidence selection differ.

| Method | Role in comparison |
| --- | --- |
| **B0** | Generic activity rules; no task context by design. |
| **B1** | Equivalent contextual direct event rules, without path tests. |
| **B2** | Strong context-matched reference; direct matching and an independently implemented pairwise path search under the same semantics. On the direct-only smoke endpoint it shares B1's reference. |
| **P** | PurposeGuard v1 replay (audit-only prototype), with direct findings and conservative path witnesses. |

The authorization and possible-dependency endpoints are distinct. For the witness quality test, a valid pair must identify a successful source read and later successful destination write by the same actor. Any independently enumerated pair meeting that oracle is admissible, even when the methods choose different IDs. When a raw pair exists on a failed run or partial allow case, it does not become visible evidence. Candidate selection is scored separately from final finding semantics. No endpoint counts possible dependency as verified byte flow.

The grouped split registry checks declared group, ancestry and template fields; it cannot discover real overlap. Repeated timing samples and policy-only counterfactuals are not independent executions. A later broader study should report per-family balanced accuracy for adjudicable cases against B2, strict treatment of unwarranted abstentions, selective accuracy and coverage, expected inconclusive cases, evidence integrity, and paired effects with defensible uncertainty. The current small cases support descriptive reports, not population estimates. See [evaluation protocol](03-evaluation-publication.md).

## 5. Results

### 5.1 Policy and evidence comparisons

| Development check | Observed result | Interpretation |
| --- | --- | --- |
| Four-case synthetic direct smoke | B0 matched 3/4; B1, B2-direct and PurposeGuard matched 4/4. | Context distinguished an otherwise ambiguous operation; not a P-over-B2 result. |
| First synthetic grouped comparison | Both P and B2 matched 12/12 endpoint verdicts across six cases. | Two named groups reused underlying templates. |
| Grouped v2 | Both matched 8/8 endpoint verdicts across four distinct trace shapes. | Two cases supported direct write findings while path evidence remained inconclusive; structural split checks do not establish independent implementations. |
| Ten frozen witness cases | Both kernels, visible findings and actual prototype replay matched all frozen expectations. | Both admissible witnesses in the multi-witness case were accepted (P: e2/e3; B2: e1/e4). Partial allow and failed health did not expose a raw pair. |

See [smoke results](../checkpoints/PG-0005.md), [grouped comparisons](../checkpoints/PG-EVAL-0002.md) and [witness results](../checkpoints/PG-EVAL-0003.md). No P-over-B2 detection gain was observed in these checks.

### 5.2 Executed reviewed workloads

| Input and scope | What the recorded pilot established |
| --- | --- |
| [UCI Iris](https://archive.ics.uci.edu/dataset/53/iris), [Wine](https://archive.ics.uci.edu/dataset/109/wine) and [Abalone](https://archive.ics.uci.edu/dataset/1/abalone) ([CSV pilot](../checkpoints/PG-REAL-0001.md), [matrix](../checkpoints/PG-REAL-0002.md)) | Reviewed local wrappers read the vetted datasets: 150, 178 and 4,177 records respectively. Preview did not create output; export wrote an independently checked temporary summary. Raw dataset rows are not part of reports. |
| Original small documents ([document pilot](../checkpoints/PG-REAL-0003.md)) | Two reads in preview; two reads and one write for export. The temporary JSON agreed with manually counted line and word totals. |
| Pinned public [USGS historical event](https://earthquake.usgs.gov/earthquakes/eventpage/official19600522191120_30) projection ([trial and protocol](../checkpoints/PG-REAL-0004.md)) | Two executions checked the historical event summary (magnitude 9.5). The third comparison was a deny-policy replay of the same export. Both methods matched 6/6 endpoint verdicts. The protocol pins the short projection, not the whole upstream response. |
| Original ZIP and PGM metadata ([metadata pilot](../checkpoints/PG-REAL-0005.md)) | Four executions and two deny-policy replays. The ZIP inventory inspected central-directory metadata without opening or extracting members, and the PGM inventory read header fields without decoding pixels. Both methods matched 12/12 endpoint verdicts. |
| Fixed SQLite staged aggregation ([PG-REAL-0006](../checkpoints/PG-REAL-0006.md)) | Each successful recorded comparison comprised three actual executions (one preview, one two-worker relay and one single-worker direct export) plus four policy/coverage-only replays of those observations. The first invocation stopped before scoring because of an adapter endpoint-order error; only the adapter alignment was corrected, not workers, detector, oracle or labels. On ordinary Linux and in a fresh Windows run, both methods matched 42/42 verdict and evidence endpoints in each comparison (18 adjudicable, 24 expected inconclusive); a separate independent reviewer rerun also matched. The 12 focused tests and 18 fixed verification gates passed on both platforms. These repetitions are not independent software samples. Actual data handoff was independently checked by temporary artifact bytes, but original-to-final possible dependency remained inconclusive in relay, unlike the same-actor direct control. One self-authored development family, not held-out or independent third-party validation. |

Only explicitly instrumented workload boundaries were captured. Prevalidated success, common read/write trace shapes and shared machinery limit these pilots; a different file format alone is not evidence of generalization. The counterfactuals did not perform prohibited exports.

### 5.3 Matched kernel timing

The [archived Windows sample](../benchmark/witness-v1/results-windows-20261222.json) was collected at `94baf23` with Python 3.11.9. Each case used ten untimed warm-up calls per kernel followed by 21 paired batches of 100 calls each, alternating method order in one process. Both implementations received identical prepared observations and returned a candidate pair or none. Validation, file I/O, process startup, replay, rendering and scoring were excluded. Paired differences are medians of per-batch differences, not differences of medians.

| Synthetic trace size | P median ns/call | B2 median ns/call | Median paired P minus B2, ns/call |
| --- | ---: | ---: | ---: |
| Nine cases with 2–4 events (range across cases) | 202–489 | 99–418 | +52 to +141 |
| One 64-event no-pair case | 7,960 | 98,187 | −90,329 |

P took longer on the short cases in this sample and less time on the single 64-event no-pair case against the stated pairwise implementation. The developer host was not dedicated. This measures neither an optimal graph baseline nor end-to-end capture or review overhead; memory costs, platform variance and realistic scaling are **TBD**. See [protocol and caveats](../checkpoints/PG-EVAL-0003.md). A separate [paired audit-cost pilot](../checkpoints/PG-PERF-0001.md) measured 21 preview and 21 export pairs on one 17-byte image on ordinary shared Linux. The median added wall time for the full audit path was 2.73 ms (preview) and 2.90 ms (export); these are medians of within-pair differences. Windows subsequently reproduced the untimed functional check, not the timing measurements. This is development evidence for one small workflow, not a general performance or reviewer-effort estimate. A [staged follow-up](../checkpoints/PG-PERF-0002.md) measured four nested arms (plain, capture/serialization, replay and in-memory HTML) across two fixed development families, preview/export each. For 96 balanced blocks and 384 measured arms on shared Linux, median within-block D−A was 1.30/1.38 ms for PGM preview/export and 1.65/1.58 ms for schema preview/export. Negative D−C medians in two cells and all signed quartiles are preserved; these are descriptive nested-arm contrasts, not pure component costs, a speedup, B2 timing, independent workload samples or a general performance guarantee. Independent verification recomputed every summary; Windows correctness-only verification subsequently passed; timing was not repeated on Windows.

### 5.4 Regression and portability evidence

| Exact baseline documented | Tests and checks observed | Scope |
| --- | --- | --- |
| Windows Python 3.11.9, `ac98ba8` | **102 unit tests discovered; 17 fixed regression checks passed, including the unit suite.** | Includes guided HTML evidence and blocked checklist; discovery is not a separately logged individual pass count. |
| Linux 6.18.64 x86_64, Python 3.12.16, `7ac27d9` | **102 unit tests; 17 fixed regression checks passed.** | Full offline gate and a separate unit run passed on the integrated guided checkpoint. |
| Windows Python 3.11.9, `9e651df` | **98 unit tests recorded via the integrated verifier; 15 fixed regression checks passed.** | Includes the guided JSON demo and blocked scenario. A separate discovery count or individual-test output is not independently established by the recorded checkpoint. |
| Linux Python 3.12.16, earlier `8e6cb23` baseline | **94 unit tests; 12 fixed regression checks passed.** | Earlier integrated baseline; does not verify the later guided demo or guided HTML on Linux. |
| Linux Python 3.12.16, `b9fa0f5` | **65 unit tests and three fixed observer modes passed.** | Controlled sidecar portability, not dedicated VM isolation. |

See [release regression evidence](../checkpoints/PG-VERIFY-0001.md), [guided demo integration](../checkpoints/PG-DEMO-0001.md), [guided HTML verification](../checkpoints/PG-UI-0003.md) and [Linux observer checks](../checkpoints/PG-OBS-0001-LINUX.md). These historical Windows and Linux counts describe their named revisions; recorded test counts, discovery, applicable passes, named skips and full regression gates are distinct. The Linux full gate and the separately run 102-test suite both passed at the later guided-example checkpoint; these functional checks do not provide a cross-platform performance comparison. Unit tests and smoke checks are engineering regression evidence, not independent research samples or release approval.

### 5.5 Prospective source-held-out comparison (H1)

Before capture, the [protocol](../benchmark/holdout-v1/PROTOCOL.md) fixed the two new project-authored implementations, expected findings and acceptable evidence. A validator ran twice against XML inputs; one run failed its domain check after **both** reads succeeded. A binary fixture worker ran once and assembled two inputs. Six additional policy or incomplete-capture replays reused the observations, for nine views in total. Both methods received identical declared rules, run health and ordered observations. Predictions were sealed before a separate judge used the expected answers.

| Outcome, per method | XML | Binary (PCM) | Combined |
| --- | ---: | ---: | ---: |
| Exact verdict, evidence kind and ordered event IDs | 10/10 | 16/16 | 26/26 |
| Decisions supported by available evidence | 5/10 | 10/16 | 15/26 |
| Correctly inconclusive | 5 | 6 | 11 |

Six findings conformed and nine violated their scoped rules. Decision coverage was 57.7%; it was **not** an error to abstain on the other eleven. Neither method outperformed the other. The 26 findings share executions and are not 26 independent software samples. Implementation source was held out; the broad read/read and read/read/write patterns already occurred in development. The separately sealed [Windows reproduction](../checkpoints/PG-VERIFY-0003.md) matched both predictors' Linux inputs and predictions, and each method again matched 26/26 verdicts, evidence kinds and ordered event IDs. It reproduces the same two authored families, not a second independent holdout. Neither these results nor the [sealed Linux primary](../checkpoints/PG-EVAL-0005.md) establish behavior on unfamiliar software, reviewer time saved, or real-world detection rates.

## 6. Product demonstration

The [offline comparison dashboard](../demo/PurposeGuard-Comparison-Dashboard.html) shows one actual allowed benign export and two replays of that execution: one under a deny rule and one with an incomplete trace under the original allow rule. It displays coverage, rule results, evidence IDs and uncertainty without live services. The guided demo takes a declared choice through the compiled contract to a fixed reviewed image workload and actual prototype replay. An allowed preview creates no output; an allowed export writes only private temporary metadata; denied required operations and unresolved review do not invoke the fixture or replay. A blocked or incomplete JSON status can have exit 0 because it is a diagnostic, not authorization.

```shell
python -B -m purposeguard.review_demo --task preview --read allow --write deny --reviewed
python -B -m purposeguard.review_demo --task export --read allow --write allow --reviewed
python -B -m purposeguard.review_report --task export --read allow --write deny --reviewed --out blocked-review.html
```

The generated [guided preview](../demo/PurposeGuard-Guided-Preview.html), [guided export](../demo/PurposeGuard-Guided-Export.html), and [blocked export](../demo/PurposeGuard-Guided-Blocked.html) examples show completed evidence or a blocked checklist as appropriate. The blocked page explicitly says the fixture did not run and carries no replay findings. This is an auditable review flow for one fixed benign input, not enforcement against another program, authenticated review or certification.

## 7. Limitations and next experiments

**Construct validity.** Declared purpose operationalizes explicit permission, not perceived intent, necessity or malign behavior. App-level capture omits other operations. A possible pair is not exact byte attribution, and an inconclusive result is not a clean bill of health. An assessment identity is only declared scope until independently measured and tied to the actual run.

**Internal and external validity.** The strongest comparison shared evidence and semantics, so equivalence is unsurprising and informative. The small purpose-built fixtures, similar event shapes, non-exclusive timing host and prevalidation limit causal and statistical claims. Reviewed local dependency workflows, including the [JSON Schema development pilot](../checkpoints/PG-REAL-0008.md), are not an independently sourced external holdout or evidence of safe production-package execution. No human review or authoring study has been conducted, and publication is not established.

**Current private engineering scope (not additional empirical qualification).** At private source revision `a421097daba8fb07c8340269610eb805019ef6e0`, the [D disabled-source checkpoint](../checkpoints/PG-VM-0021D.md) contains disabled fixed native-marshalling source and injected-fake checks; activation is absent and the driver remains incomplete. The final accepted D revision passed the reviewed existing mock suites and static data-model review; no new completed independent adversarial hard campaign is claimed for that final revision. The later [E1 and E2 checkpoints](../checkpoints/PG-VM-0021E.md) are pure consistency reviews of supplied synthetic startup/admission and role/terminal summaries, respectively. They do not execute native startup, a real clock or IPC, prove real liveness, verify actual settlement or qualify Windows or a VM. These private checkpoints add no new actual controller/native/Windows or running-VM observation, launch authority, isolation qualification, detection comparison or production readiness.

**Next qualification and evaluation gates.**

1. Build on the [fixed benign disposable Debian guest pilot](../checkpoints/PG-VM-0007.md), which recorded operator-checked controller settings, independently reviewed selected guest console observations and the fixed positive probe, manual checksum review, and operator-verified teardown. The [file-size trial](../checkpoints/PG-VM-0008.md) observed a specific denial in a disposable guest. Descriptor refusal and recovery were observed on [ordinary non-root Linux](../checkpoints/PG-VM-0010.md) and in a [separate disposable guest](../checkpoints/PG-VM-0012.md). In the latter trial the watchdog stopped about 3.42 seconds after arming; the operator, not the watchdog, shut down the guest. The descriptor observation stands, but bounded execution was not verified. The fixed [timeout control](../checkpoints/PG-VM-0011.md) remains observed only on ordinary non-root Linux. For full qualification, require independent records of exact image/configuration/run, external networking, host shares and credentials, remaining guest time and resource-limit enforcement through separately reviewed bounded benign controls, bounded sanitized one-way export, and teardown. Each required control must have observed evidence under its declared scope; unobserved or failed controls remain not-qualified. The pilots do not establish whole-system capture or containment. The earlier read-only capability discovery of WSL did not establish isolation.
2. H1 Windows reproduction is complete; do not count a repeat of the same two families as new independent evidence. For a broader study, independently review each benign candidate’s actual source, license, dependency closure and lineage, including overlap with development harnesses or event shapes. The [synthetic cohort declaration check](../checkpoints/PG-EVAL-0006.md) does not verify any of those facts or add an external sample. Before capture, freeze the eligible families, exclusions, identities, workflows, coverage/authorization strata, functional and evidence oracles, admissible witnesses, predictor versions and metrics. Qualify the capture environment before execution. Give P and B2 identical observations and policy inputs, never the oracle; seal predictions before independent scoring. Preserve all eligible results, including failures and ties.
3. Compare both equal-input methods by independent workload family using three-way confusion matrices, strict balanced authorization accuracy, decision coverage on expected-decidable findings, unsupported decisions among expected-inconclusives (false certainty), correct abstentions, supported witnesses, family-macro results and paired discordances. Separate family counts, actual executions and replay-only endpoints; do not infer population accuracy from dependent rows. Extend the cost pilot with preregistered workload families, warm-up and paired order/counts on documented controlled hardware. Report capture, replay and rendering costs separately and end-to-end, with median/p95 wall time, peak memory and trace sizes. Keep failures and abstentions; unsupported observations cannot become conformance.
4. If a future thesis claim concerns reviewer speed, correctness or authoring effort, preregister the task and reporting rubric and obtain institutional determination and consent before recruitment. Until then no usability effect is asserted. Android, live network and whole-system extensions remain outside the implemented scope.
5. Before submission, have a second reviewer reproduce the frozen semantic results on a clean machine. Verify the source kit against an independently trusted revision and the complete platform-specific dependency artifacts against reviewed hashes; record offline setup, commands, environment and named skips. Compare verdicts and evidence with the frozen expectations, and record mismatches. A kit check against preinstalled dependencies is not this test. Keep historical primary timings intact. Map claims to exact results and limits; decide public artifact sharing, credit and submission separately from engineering verification.

## 8. Reproducibility and conclusion

Use the exact repository revision for each claim, record reviewed dependency pins and operating environment, and keep frozen fixtures/oracles and evaluation output distinct. The archived [329-file source kit](../checkpoints/PG-VM-0021A.md) is a deterministic snapshot of packaging revision `4b2bb15dc4156f117744b4299db77100bafaaff1` (plus one manifest), not the current private source revision or this amended manuscript. Its recorded internal consistency and clean unpacked checks with preinstalled dependencies do not authenticate the source or establish an independently reproducible, fully hashed transitive dependency installation. Newer private source-only checkpoints require the exact approved incremental revision history and separately authorised artifact access; they are not in that old kit.

The following are representative fixed offline regression, development-comparison and score-only commands, not merely archive inspection. A future separately approved functional reproduction should use the exact reviewed revision, dependencies and independent output records; it must not overwrite or replace frozen primary results, or count repeated fixtures as independent samples:

```shell
python -B -m purposeguard.verify_release
python -B -m purposeguard.grouped_benchmark --corpus grouped-v2
python -B -m purposeguard.geojson_benchmark
python -B -m purposeguard.metadata_benchmark
python -B -m purposeguard.sqlite_staged_benchmark
python -B -m purposeguard.witness_benchmark --score-only
```

The nominal timed witness benchmark is a separate measurement procedure under its [frozen protocol](../benchmark/witness-v1/PROTOCOL.md), not part of the routine reproduction list. Its archived timing results remain unchanged. The separate historical audit-cost measurements also retain their original protocols and receipts; any new timed study requires its own reviewed protocol and distinct derivative record.

The current prototype demonstrates that a reviewed task can change the interpretation of the same observable activity, and that direct evidence, possible dependency and insufficient evidence can be presented without conflating them. It does not demonstrate a detection advantage over an equal-input contextual reference. The next research questions are whether these findings hold on independently sourced workflows and what capture, evaluation and reporting cost. Neither the Linux holdout nor the scoped guest observations, including the trial with the failed watchdog, qualifies arbitrary software for execution. **TBD before submission:** authorship and institution fields, final literature screen, next evaluation scope and ethics requirements where applicable, broader measurement results, final figures and an artifact or submission decision.

See also the [exact cross-platform reproducibility and dependency record](11-reproducibility-record.md).

**Historical engineering verification addendum (December 22, 2026):** 114 Windows unit tests were discovered and all 18 full offline gates passed at 9a1813b; independent Linux 6.18.64/Python 3.12.16 passed the separate 114-test run and all 18 gates at exact checkpoint 35817a8. The additional fixed metadata intake reads installed jsonschema 4.26.0 metadata, restricts the compared and emitted fields to the reviewed subset, and proposes a task for review with all permissions unknown and a null contract. It does not import the target or infer authorization. See [static intake evidence](../checkpoints/PG-STATIC-0001.md) and [reproducibility record](11-reproducibility-record.md). These are regression results, not evidence of broader runtime security detection or guest isolation.

**Engineering verification update (December 23, 2026):** See the [dated verified status](../README.md#earlier-verification-december-23-2026) and [exact verification record](../checkpoints/PG-VERIFY-0002.md) for 18/18 fixed offline checks on Windows and ordinary Linux at 2f672d1. The earlier separately logged 135/135 Windows unit run precedes one new timeout regression. The initial combined Windows verification was 17/18 because the unit-suite deadline expired; the deadline correction was then checked at the named 18/18 revision. The read-only [guest pilot](../checkpoints/PG-VM-0003.md) and [second trial preflight](../checkpoints/PG-VM-0006.md) remain distinct from development regressions; the latter did not launch. Those two earlier checkpoints did not demonstrate resource-limit enforcement. The later file-size boundary observation and ordinary-Linux process controls have their own limited scope; no measured detection advantage, general trace export or complete isolation is established.

**Fixed benign guest pilot (December 23, 2026):** A fresh disposable Debian guest executed the exact reviewed local probe from read-only optical media ([PG-VM-0007](../checkpoints/PG-VM-0007.md)). Non-root execution completed the 37-byte fixture round trip and read back four process-level limits; its temporary scratch path was absent. The operator and independent reviewer separately reconstructed the displayed receipt and obtained the matching SHA-256 and review-only validator outcome. Independent review corroborated the selected guest console observations and displayed receipt, not direct controller teardown. Operator-verified graceful teardown removed the clone without changing the checked base disk or input image. This is a single scoped positive observation, not evidence of limit enforcement, authenticated evidence transfer, independent workload generalization or complete sandbox qualification.

**Fixed file-size negative control (December 23, 2026):** The separately reviewed [negative-control pilot](../checkpoints/PG-VM-0008.md) recorded a scoped denial in ordinary non-root development Linux and again in a fresh disposable Debian guest. Under the confirmed 4,096-byte process file-size limit, the exact regular file reached 4,096 bytes; an attempted one-byte append was denied with `EFBIG`; the parent independently confirmed unchanged content, size and single-link regular-file metadata. Scratch cleanup and guest teardown were recorded. Two manual reconstructions of the 1,242-byte guest console envelope matched the displayed canonical digest; the prior positive-receipt validator was not used, and trust flags stayed false. The candidate passed 11 focused Windows and Linux tests plus all 18 fixed regression gates on Windows and ordinary Linux. This demonstrates only the particular file-size boundary, not enforcement of CPU, address space, descriptor count, timeout, export, overall containment or production detection.

**Fixed-output journal control (December 24, 2026 IST):** Two different self-authored checklist inputs produced identical 20-byte journals. In each execution, the checklist read preceded an append by the same actor: a supported temporal relationship, but the appended bytes were fixed and did not come from the checklist. Removing both read observations made that relationship inconclusive while preserving the independently observed denied writes. [PG-REAL-0007](../checkpoints/PG-REAL-0007.md) records the preregistered development-only comparison: PurposeGuard and the strongest contextual baseline tied on all 25 verdict-and-evidence cells. This is one workflow, not an independent holdout.
