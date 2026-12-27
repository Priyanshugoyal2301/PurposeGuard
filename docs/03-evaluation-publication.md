# Evaluation and publication protocol

## Dataset and comparators
Pilot with two benign self-authored fixture families (formatters and document exporters), and synthetic traces for edge cases. Add distinct families for major evaluation before freezing a held-out split by fixture family; shared wrappers and near duplicates stay on one side. Freeze fixture, workflow, normalized trace, resource labels, expected authorization, coverage and separate ground truth. Have a second reviewer check labels without predictions. Choose and record fixture count and planned analysis before touching holdout. Report pilot and holdout separately.

| Variant | Evidence inputs |
| --- | --- |
| B0 activity rules | Normalized events; generic operation/resource rules, no workflow by design. |
| B1 contextual event rules | Same events, workflow context, declarations and resource labels, without graph rules. |
| B2 contextual provenance rules | Same evidence inputs as PurposeGuard: normalized events, workflow context, declarations, resource labels and graph. Allow equivalent rules; list any actual asymmetries. |
| P PurposeGuard | Same inputs as B2; versioned purpose contract and evidence-graded report. |

The grouped synthetic scorer requires each holdout case’s declared family to match its existing case-name prefix scoring group whenever a split registry is supplied. A mismatch is rejected before replay; this checks metadata consistency, not independent source lineage or behavioral leakage.

Use only the development set for tuning. Ground-truth marks, content checks and scorer metadata are unavailable to the detector. An in-house B2 is a comparator, not a replication of CamQuery. Do not compare held-out accuracy against a known weak rule set and imply superiority over established products.

## First benchmark: exact expected outcomes
Synthetic contract, manifest and trace JSON/JSONL files are byte-bound inputs for frozen receipts and reports. Their Git attributes preserve the committed bytes on checkout, including Windows with autocrlf enabled. Do not normalize runtime inputs or regenerate frozen outputs to compensate for checkout conversion.

1. Same local output write under preview and export. Preview violates its contract; export conforms on that trace. B0 cannot distinguish them from the trace alone. B1 and B2 can when configured equivalently, so this is a context demonstration, not proof P is better.
2. Two benign fixtures with the same decodable metadata (including size where recorded) but different actual local output dependency. Only the independent scorer tests dependency. Both must be inconclusive for exact data flow; direct authorization remains separately decidable.
3. Deliberately partial trace missing an event class: affected claims are inconclusive; independent directly observed violations still stand. Include failed versus successful operations.
4. Validate report links: event IDs exist; paths are supported and temporal; rule IDs resolve to the tested version; no text upgrades possible influence into verified transfer.

## Metrics
- Primary automated endpoint: balanced accuracy for adjudicable authorization cases against B2, with abstentions counted as incorrect in a strict score. Also report coverage, selective accuracy, confusion counts, precision, recall, false-positive rate and abstention. On cases where the expected state is inconclusive report that as its own endpoint. Report paired effects by fixture family, using grouped uncertainty estimates when the number of independent families supports it; otherwise give descriptive results and ranges.
- Evidence: score directly observable edges separately from inferred influence and independently verified fixture dependency. Track unsupported transfer claims and correct inconclusive findings. Predefine a report rubric: correct decision, valid rule, supporting event IDs, warranted explanation, and uncertainty.
- Overhead: capture-only, evaluator-only and end-to-end median/p95 wall time; peak memory and trace size; fixed environment, warm-up, run counts and resource settings. Timing repeats are not independent detection samples.
- Optional human study: obtain institutional determination and consent before recruiting; use matched tasks and counterbalanced report order. Measure correctness and time for review, separately from authoring. Without a human study, report rubric results, not a usability claim.

## Paper and reproducibility gates
Minor: offline two-pair demo, four variants, explicit uncertainty and reproducible reports. Major: controlled capture, frozen holdout and documented coverage and overhead. Release candidate: versioned synthetic fixtures, licenses, frozen manifests, environment pins, exact reproduction commands and seeds, raw result tables, and a mapping of claims to evidence. Paper outline: motivation, prior art, model/evidence semantics, experimental methods, results, limitations, reproducibility artifact. Discuss workload coverage, curated fixtures, manual policy effort, incomplete telemetry and sample size. Pick a venue after results and separately approve release or submission.

If B2 matches PurposeGuard, report no observed detection advantage. If reviewer time, accuracy or policy effort improves, report only the measured effect in its tested setting. If neither changes, the benchmark and observation limits can be the contribution; do not promise acceptance or claim a solved market gap.

The [H1 XML/PCM preregistration](../benchmark/holdout-v1/PROTOCOL.md) freezes
two new project-authored task families, source ancestry, predictive inputs,
independently checked labels and co-primary metrics before scoring. It
holds out their source lineage, not their coarse operation order. See the
[static qualification record](../checkpoints/PG-EVAL-0004.md) for which
checks actually ran.

[H1 Linux execution and co-primary results](../checkpoints/PG-EVAL-0005.md): both methods matched all 26 expected verdict/evidence triples across the two project-authored source families; strict balanced accuracy and family-macro exact evidence accuracy tied at 1.00. Eleven of 26 endpoints correctly remained inconclusive. These are descriptive results, not estimates of superiority.
