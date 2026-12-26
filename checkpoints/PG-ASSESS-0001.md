# PG-ASSESS-0001: Offline assessment record for selected files and a supplied recording

Base: `e27ee09`. This checkpoint joins two existing reviewer operations: [measuring the selected files](PG-ID-0002.md) and [replaying a recording to create a receipt](PG-RECEIPT-0001.md). It answers two separate questions: **Do these selected bytes match the declaration? If so, what does this supplied recording show under the selected contract?** It cannot show that the selected component produced the recording.

## Decision and output

| Condition | Exit | Result |
| --- | --- | --- |
| Well-formed selection; one or more measured hashes differ | 1 | `identity_mismatch`, nested identity-file comparison, `replay_receipt: null`. Report the changed fields. Do not read, check the existence of, or evaluate the manifest or trace on this branch. Required CLI selectors must still be supplied. |
| All selected hashes match, contract ID/version/workflow agree, and replay inputs validate | 0 | `recorded_only`, nested identity-file comparison and a freshly computed replay receipt. Preserve the actual run health and verdict counts, including violations and inconclusives. Exit 0 means **record produced**, not **policy passed**. |
| Invalid request or selection; matching hashes but contradictory contract labels; invalid data needed for replay | 2 | Empty stdout and a fixed, redacted stderr diagnostic. No partial receipt. |

- Select the identity declaration, component, reviewed contract, workflow definition, evaluator build, environment descriptor, and every *declared* named dependency explicitly. Use bounded local regular-file reads. Do not discover files, install dependencies, execute a selected component, or read paths from the declaration.
- Read each original selector once **per role**. Use the same identity bytes for the measured identity and declared labels, and the same contract bytes for measuring, label checking, and replay. On the matching path, snapshot the manifest and trace once for replay and the receipt's input digests. Per-role snapshots under stable directories are **not** an atomic filesystem snapshot. Comparing labels also matters: hashing a contract does not validate what a separate declaration says its ID/version/workflow is.
- The record does not authenticate the source, prove an installed dependency closure, measure an actual execution environment, bind a recording to a running component, or certify safety. Matching file bytes do not grant an old assessment to a new build. A supplied recording could be unrelated; two consistently substituted inputs could also agree. Output does not include selected paths or file contents, but logical names and digests are not anonymous.

## Reproduce with existing fixtures

From the repository root, this complete example selects the [version A fixture](../benchmark/identity-files-v1/README.md) and the existing synthetic preview recording (POSIX shell):

```sh
D=benchmark/identity-files-v1
python -B -m purposeguard assessment-record \
  --identity "$D/identity.json" --component "$D/component-v1.txt" \
  --contract "$D/contract.json" --workflow "$D/workflow.txt" \
  --evaluator "$D/evaluator.txt" --environment "$D/environment.txt" \
  --dependency helper-a "$D/helper-a.txt" --dependency helper-b "$D/helper-b.txt" \
  --manifest fixtures/synthetic/manifests/preview.json \
  --trace fixtures/synthetic/traces/shared.jsonl
```

These are **expected results**, not new measurements:

| Variation | Expected evidence |
| --- | --- |
| As written | Exit 0. Complete preview recording: one allowed read (`conforms_on_observed_trace`), one denied successful write (`violation`), zero inconclusive. |
| Replace the manifest with `fixtures/synthetic/manifests/partial.json` and the trace with `fixtures/synthetic/traces/partial.jsonl` | Exit 0. Partial preview recording with a write-coverage gap: two inconclusive findings, no scoped conform or violation. This fixture does not contain an observed denied write. |
| Change only `--component` to `"$D/component-v2.txt"` | Exit 1. The equal-length version B differs by one byte; only `component.artifact_sha256` mismatches. There is no replay receipt and no verdict about the substituted component. |

## Acceptance checks

1. Compare each nested output with the standalone identity-file comparison or receipt using the same bytes. Check deterministic output and verify that the receipt digests identify the exact contract, manifest and trace used in replay.
2. Verify partial, failed and violating recordings preserve their replay semantics. Check the version-B case with nonexistent manifest/trace paths as well as valid ones; no input on that branch may cause a replay read. Missing required selectors remain invalid.
3. Test changed bytes between stages without reopening the original contract, contradictory identity labels despite matching hashes, undeclared/missing/duplicate dependencies, malformed or oversized inputs, unsafe path types, and redaction on late failure.
4. Independently review and hard-test the frozen candidate; record full regression and release verification separately. These are developer correctness fixtures, not a holdout study, sandbox qualification, or production validation.

## Verified ordinary-Linux result

Frozen candidate `5a660f642e50deef6513167d848eee11a758b4aa` (implementation `377f38bdaa28b9a73958055818ff80795705838e`, tests `b0e5aca6fe10bf0b2cc226190c9aa99539f3e50e`).

| Check | Actual result |
| --- | --- |
| Focused suite | 8/8 on Python 3.12.16 and 3.13.5 |
| Independent protocol | 37/37 actual unified CLI scenarios and one controlled snapshot mutation; 33 overlapping module invocations also passed |
| Independent security | 137/137 on each interpreter (including 12 public subprocess calls each) |
| Independent final hard test | 283/283 on both interpreters (14 real public subprocess invocations each) |
| Full unit discovery | 494/494 |
| Fixed offline release checks | 20/20 |

Repeated cases across interpreters and interfaces are not additional distinct scenarios. The final tester checked all 128 subsets of seven file changes, seven label-conflict subsets, read-once and cleanup faults, exact/over resource bounds, preserved partial/failed/violation semantics and redacted errors; no blocker.

Actual independently repeated bundled example yielded:
- Complete preview, matching file bytes: exit 0 and one scoped conform plus one violation; canonical 1,368-byte record SHA-256 `3bd68a1b99d3570a2aa6096af4f6874a47f5e0f85151c3eac2ca3e9c6e7f09fb`.
- Partial preview with missing coverage: exit 0 and two inconclusive findings; canonical 1,367 bytes SHA-256 `df55a0a47d99dbaee4cd54032f9fdadfc5e8c0c6b4c53c10b1c475d25ba52b89`.
- Version B one-byte substitution plus nonexistent replay paths: exit 1, only component digest mismatch, no replay receipt; canonical 862 bytes SHA-256 `ec28a90399ab4e28885aef2eecc75e208cabe790bd483f5fcc4874cb8bdf8b39`.

The nested matching identity and receipt objects agree exactly with their separately computed legacy commands. The comparison verifies supplied evidence only; it neither executes a component nor establishes that it produced the trace or that it is safe. No actual Windows, VM, external network or authenticated runtime binding. The updated source-kit inventory has 313 reviewed files; candidate build/check passed (SHA-256 `4aee7273bcfadbdeb921c94e55f28f6cf688ad4dd933c4344d157554a2f1ab54`); subsequent results-only documentation changes archive bytes.
