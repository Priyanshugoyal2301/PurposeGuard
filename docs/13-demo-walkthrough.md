# A ten-minute PurposeGuard viva

**Opening:** “Imagine I add a library to preview a document. Reading the selected file is expected. Writing an output is not part of that preview, but it may be exactly what I requested during export. PurposeGuard helps the developer reviewing that integration ask: what did this run do, under which rule, and what evidence do we actually have?”

## 1. Who decides what the software is for? (1 minute)

The reviewer declares the task and its permitted operations **before** evaluating the observations. Metadata or a description can suggest a question; neither grants permission. An unreviewed or unknown choice in the guided demo yields a checklist, not a contract. This is an **audit** tool: a violation means a particular rule did not match what happened, not “this library is malware.”

[CamQuery and related work](01-research-gap.md) already query runtime provenance. Our question is narrower: can a workflow-specific contract produce an auditable finding and show where the evidence stops? Our measured comparator, **B2**, is an in-house implementation given the same inputs. We did not benchmark CamQuery or establish that reviewers work faster.

## 2. Follow one export across the system (3 minutes)

Open the [offline comparison dashboard](../demo/PurposeGuard-Comparison-Dashboard.html). No upload or live service is required. To generate a fresh copy from the repository root, choose an output filename that does not exist:

```shell
python -B -m purposeguard compare --walkthrough --out walkthrough.html
```

Use the actual export and its two replays: a deny policy on the same events, and a missing-write projection under the original allow policy. The saved comparison does not run a separate preview.

1. **Contract:** The reviewer names the workflow, the roles of the files and which operations are allowed or denied.
2. **Capture:** A reviewed Python fixture performs the export. The recorder gives completed operations ordered event IDs. A separate diagnostic observer can see an attempted file open; an attempt alone is not a successful read.
3. **Replay:** The evaluator takes the contract, a manifest (including run health and observation coverage), and the recorded events. The export write matches an allow rule. Replay the **same events** under a deny rule and that write becomes a violation. This is a different question about one run, not a second forbidden write.
4. **Report:** Point to the rule and event IDs on the page. An observed write is a fact about this trace. A read followed by a write by the same actor is only a *possible dependency*. Neither finding identifies which input bytes appeared in the output.

Contrast this with the [blocked guided export](../demo/PurposeGuard-Guided-Blocked.html): that demo refuses to start its own fixture when a required write is denied. It has **no run and no evidence findings**. The dashboard’s deny replay does have evidence, because the original export really ran.

## 3. How can a correct system say “inconclusive”? (2 minutes)

Use the [frozen partial-deny example](../benchmark/holdout-v1/pcm/oracle.json). The real worker read a left input (e1), read a right input (e2) and wrote an output (e3). The evaluation deliberately hides **e2** in one replay and declares partial coverage. No program is run again.

| Audience question | What the evaluator can say |
| --- | --- |
| Was there a write despite a deny rule? | Yes: **violation**, directly supported by e3. |
| Is there a forbidden *possible* path from the left input to output? | **Violation of that path rule**: e1 precedes e3 for the same actor. Not proof of copied bytes. |
| Was the right input read? Did it influence the output? | For the right-read rule and right-to-output path rule: **inconclusive**, no cited event IDs. Missing evidence is not evidence the read never happened. |

A separate functional check verified the output bytes. It was not supplied to the evaluator as a shortcut to the answer. Likewise, a higher-level task can fail **after** it reads both files: H1's XML validator did so on a missing reference, and its failed run did not earn a conformance verdict.

## 4. What do the numbers actually count? (2 minutes)

| Unit | Observed result | What not to claim |
| --- | --- | --- |
| Automated regression tests | The historical [55 Windows tests](../checkpoints/PG-REAL-0005.md) included checks such as “preview made no file” and “ZIP inventory did not extract members.” At the Linux H1 checkpoint **192 unit tests and 18 fixed release checks** passed. | Not 55 Windows apps, 192 attacks or 18 independent experiments. The two platform counts refer to different revisions. |
| Frozen H1 comparison | Two new, internally authored source families; **3 actual executions + 6 policy/coverage replays = 9 views**. Both PurposeGuard and B2 matched the expected verdict, evidence kind and ordered IDs on **26/26 findings**: 6 conform, 9 violate, 11 inconclusive. | Only 15/26 findings supported a decision. Views share underlying runs; neither method beat the other. The broad event patterns were not new. |

Open the [H1 result record](../checkpoints/PG-EVAL-0005.md) for the original measured Linux comparison; presenting it needs no rerun. H1 measured correct evidence under defined conditions, not security against unknown software.

## 5. Can I try an APK or reuse the report after an update? (2 minutes)

**No arbitrary application runs.** The simulated [readiness checker](../checkpoints/PG-ISO-0001.md) examines records; it does not start or isolate a guest. Separately, an actual disposable Debian guest completed a reviewed [37-byte round trip](../checkpoints/PG-VM-0007.md). Another guest trial [denied a one-byte append at a 4,096-byte file limit](../checkpoints/PG-VM-0008.md). Those are two concrete observations, not general containment. A later [descriptor-limit guest observation](../checkpoints/PG-VM-0012.md) had a failed watchdog gate; the [powered-off producer-exit rehearsal](../checkpoints/PG-VM-0014.md) passed as a separate host-side observation, but did not establish live running-VM shutdown or containment. H1 ran on ordinary Linux, not inside these guest trials.

**A new build needs its own review.** The [identity gate](../checkpoints/PG-ID-0001.md) compares the declared artifact, dependency closure, contract, workflow, environment and evaluator identities. A different digest under the same version label demands reassessment. A matching record does not authenticate the inputs, discover undeclared dependencies or certify a future version.

**Close:** “What works today is a reproducible review of a fixed task: the rule, its evidence, and its limits. What we have not shown is better detection than a context-aware baseline, complete isolation, or an APK scanner.” For deeper questions, use the [thesis results and limitations](12-thesis-draft.md) and [platform-specific reproducibility record](11-reproducibility-record.md).
