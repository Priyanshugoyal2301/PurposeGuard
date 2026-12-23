# H1: two new workflow implementations, frozen before scoring

**Question.** On two new fixed, benign local tasks, do PurposeGuard (P) and
the contextual reference (B2) produce the correct workflow-specific verdict
*and* supporting observations? In particular, can they distinguish a
completed read from a failed higher-level validation, and preserve supported
denials when a different read is missing? This protocol is a **prediction
lock**, not a security qualification or a result.

## Fixed design and independence

Two separate project contributors designed the XML cross-reference validator
and PCM stereo assembler and their fixtures from scratch after the comparison
code was frozen. Neither design author saw holdout predictions. An independent
reviewer derived expected observations and verdicts from the specified
operations before comparing either oracle. This separation is within one
project, not external authorship, recruitment, blinding of all maintainers or
a guarantee against all bias. There is no human study.

- XML: a worker reads a route and a catalog and checks referential integrity
  in memory. A bad reference is a semantic failure **after both successful
  reads**. It is not a failed file open or evidence of malicious behavior.
- PCM: a worker reads two fixed mono PCM streams and interleaves their frames
  into one stereo output. Byte checks performed by a supervisor establish the
  fixture task's correctness; they are **not** evidence supplied to P or B2.
- Every policy-deny view is a counterfactual replay. Missing-event views are
  controlled projections: delete only the specified event, retain original
  IDs and sequences, and declare the gap. Neither is another program run.
  Capture covers explicit completed wrapper boundaries, not system calls,
  internal library activity, or the whole host.
- See the two original family protocols and scorer-only oracles in
  [xml](xml/PROTOCOL.md) and [pcm](pcm/PROTOCOL.md). All inputs are tiny
  self-authored fixtures. No downloaded packages, live services, user files
  or non-project participants are inputs.

## Where the split holds, and where it does not

The holdout unit is the **authored family**, not an endpoint, view, file, or
execution. The split registry assigns one row per listed implementation/fixture
family or synthetic generator (not one row per policy projection). All earlier
corpora are development relative to **this** target, including the previously
inspected grouped-v2 cases. New input bytes, authored operation logic and
capture-template source belong only to the two new families. Counterfactuals,
paired input variants and failures stay with their parent.

The existing split checker checks only the declared family, ancestry and
template-source identifiers. It cannot discover actual dependence. In
particular **neither family has unseen event topology**: the earlier document
preview reads two documents with one actor (R,R); its export adds one write
(R,R,W). XML and PCM share those respective coarse shapes. Historical
synthetic grouped-v2 manifest assembly also has the latter shape. The family
records are *not* separated by coarse shape. A negative control intentionally
substitutes these coarse shape identifiers for the authored-template
identifiers and must detect the collision. Do not use the lineage check as a
pass for a shape-held-out study; holding out implementation source does not
hold out policy semantics, normalization or code-domain knowledge.

## Locked predictors, capture and scoring order

Base `2f9efb3d6e0a485da389f3d20577e72e96e8b086` freezes the entire repo,
including P's replay and linear temporal-witness implementation and the
in-house B2 direct/pairwise rules and witness selection. B2 is **not** a
CamQuery replication or any vendor product. The same `predict_pair` adapter
must receive the same contract, manifest, ordered normalized events, actor and
role aliases, run health and coverage for both. Differences in implementation
(the P adapter serializes and validates; B2 consumes the same sequence in
memory) preclude interpreting wall time here as a detector comparison.

1. Verify pinned family assets, registry, pipeline identity, unique groups
   and independent oracle review. Freeze them in Git **before** any holdout
   predictions. No label-driven case selection, exclusion or rule edits.
2. Run only each specified fixed fixture operation in a private temporary
   directory. Check real functional outcomes separately; mismatch, unexpected
   residue, invalid observations, input mismatch or timeout **invalidates the
   execution**. Log the failure rather than fabricating observations or
   replacing a difficult case. A planned XML semantic failure is intentionally
   distinguished from infrastructure failure.
   In this preregistration only the XML worker source is present; PCM is
   specified down to exact samples and output bytes, not implemented yet.
   Neither task has run for H1. Stage immutable XML inputs and the reviewed
   worker in a fresh private directory; the raw receipt includes a case
   identifier and real elapsed time. Preserve it privately for audit only.
3. Build the predefined views from the verified observations without looking
   at any oracle. Normalize with a fixed neutral run ID across variants,
   constant neutral observer label and elapsed_ns equal to preserved sequence
   (an order placeholder, not measured time); retain abstract resource/actor
   aliases, results, actual health and prescribed coverage. Apply the same
   deterministic mapping and masks before either method. Never renumber a
   retained event. Give both methods the same input tuple and retain a local
   canonical digest (UTF-8 JSON, sorted keys, compact separators, arrays in
   fixed order) over contract, manifest and events for the equivalence audit. Neither method
   receives filenames containing answer labels, expected bytes, expected
   findings, functional checks or scalar scores as features. Policy fields
   necessarily expose authorized behavior, never the answer. Seal predictions
   for **both families** before opening the answer files for scoring. The
   preflight/review process may inspect answers; it must be separate from
   prediction and cannot tune either method.
4. Match by family + view + rule ID, never incidental array order. Absent,
   duplicated or extra rows/rules are invalid outputs, not a tie. A potential
   dependency may only claim same-actor ordered observations, not content
   transfer. Score exact verdict, evidence kind and ordered visible IDs;
   all specified cells have at most one admissible temporal pair. Inconclusive
   must have insufficient evidence and no IDs. Preserve all mismatches.
5. No detector changes, revised labels, swapping families or additional
   training on this holdout. A material post-freeze correction gets a new
   version and explicit disclosure of what was seen; it cannot silently
   restore independence. A repeat on another OS is reproducibility, not
   another held-out family.

At the base commit, the Git blobs for production `replay.py` and
`provenance.py` are `3b5f6e996f49b5c921b08633de824c1d9e83a0d0` and
`f44d0f67abbbbba9445d4f7916fae3c75cfa5534`. The B2 reference in
`benchmark.py`, witness implementation in `witness_benchmark.py`, and
shared `contextual_compare.py` adapter are respectively
`fc2ba5291a9a1fdbf74eb5a9b6b32d6b4059fff3`,
`f1fcea9a84e57b5e7d13e4340172b9746abca28f`, and
`b335723f3138b414cf902bd3f9621a61dedb5e6a`. Schema tree:
`d3c04540598ab515bac85a771113a6186f1a1df0`. Any later holdout runner
must preserve these exact objects and the frozen fixture and protocol pins.

## Predeclared metrics and denominators

There are two families, three planned underlying executions (two XML inputs,
one PCM workload), nine views and 26 endpoint cells: 5 XML views × 2 direct
rules and 4 PCM views × 4 rules (2 direct, 2 possible-dependency). These are
dependent observations, **not 26 independent samples**. Preserve the
project-level primary authorization metric: strict balanced accuracy on
adjudicable cells (mean conformity and violation recall, treating
abstentions on those cells as incorrect). H1 additionally preregisters a
co-primary evidence metric: per-family proportion exactly matching the
frozen verdict/kind/ID triple for
each method; report both family values and their equally weighted mean, with
the descriptive P-minus-B2 difference. Also give paired endpoint counts
(P-only correct, B2-only correct, both correct, both wrong). Show separate
direct and possible-dependency totals, verdict-only matches, and each
family's expected-vs-reported three-way confusion table. The expected totals
from the distinct, independently checked oracles are 6 conformity, 9 violation,
11 inconclusive. This is a count of labels, **not** a prediction result. Coverage is the
fraction of cells producing a non-inconclusive finding; report against
expected decidable cells separately so that correct abstention is not
penalized. For expected decidable cells, report conform and violation recall,
their mean where both classes exist, and abstentions as incorrect.
Report balanced accuracy and signed paired difference by family and for all
adjudicable cells; report admissible per-family macro means separately. For
expected inconclusives report correct abstentions and unsupported positive
decisions. Zero denominators are N/A, not zero. No hypothesis test,
population confidence interval, superiority, human usability, system-wide
detection, timing or byte-flow inference follows from two authored families.

If either run protocol or prediction is not verified, report exactly the
preparation completed, **no held-out score**. Keep raw receipts local/private;
share only checked source, fixed inputs, aggregate results and reproducible
commands.
