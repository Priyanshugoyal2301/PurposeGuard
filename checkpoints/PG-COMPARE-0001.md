# PG-COMPARE-0001: What changed between two recorded runs?

Starting point: `10d67fe`. This protocol defines expected behavior and acceptance checks, not measured results.

A reviewer has two recordings of the same workflow. Did a rule that one run satisfied have a recorded violation in the other? `run-compare` evaluates both recordings under **one shared contract**. It does not start either application or assume the recordings came from two authenticated versions of a package.

## Try a failed write versus a successful write

From the repository root, use the existing, self-authored preview fixtures:

```text
python -B -m purposeguard run-compare --contract fixtures/synthetic/contracts/preview.json --prior-manifest fixtures/synthetic/manifests/failed.json --prior-trace fixtures/synthetic/traces/failed.jsonl --current-manifest fixtures/synthetic/manifests/preview.json --current-trace fixtures/synthetic/traces/shared.jsonl
```

Expected from the fixture contents: both recordings declare complete coverage. `failed.jsonl` records a **failed write**, not a failed run. The contract denies *successful* writes to the output role. There should be one changed verdict:

| Rule | Prior recording | Current recording |
| --- | --- | --- |
| `preview_no_output` | `conforms_on_observed_trace`: the observed write `e2` failed | `violation`: the observed write `e2` succeeded |
| `read_input` | `conforms_on_observed_trace`: successful read `e1` | `conforms_on_observed_trace`: successful read `e1` |

Both recordings use the spelling `e2`; that does **not** identify the same event. Each witness belongs to its own recording. To see the effect of missing coverage, substitute `fixtures/synthetic/manifests/partial.json` and `fixtures/synthetic/traces/partial.jsonl` on the current side. Its two rule verdicts should now be inconclusive; a missing write observation is not proof that the write never happened.

## Input and output contract

- Require exactly one selection for each of the five input roles. Read bounded regular files from stable local directories controlled by the caller. Take one exact byte snapshot per role, replay both sides using the same contract snapshot, and hash the exact input bytes consumed. Separate snapshots are not an atomic transaction across files. No network, package execution, VM control, HTML rendering or persistent report output.
- Return deterministic, compact JSON with a trailing newline. Report the shared contract SHA-256 and separate prior/current manifest and trace SHA-256s, report health and count of replay-reported coverage gaps. Sort findings by rule ID. Show verdict, evidence kind and local witness IDs separately for each side; count only **verdict label changes**. Evidence may differ even when a verdict label agrees. A changed label is not proof of a behavioral regression: capture and manifest differences may explain it.
- Exit `0` for a valid comparison, **including one that reports a violation or different verdicts**. Invalid selections or malformed/inconsistent inputs return `2`, with empty stdout and a fixed diagnostic that does not echo caller values. Do not print input paths, file contents or free-form coverage descriptions. Rule IDs, event IDs and digests can identify a recording; the output is not anonymized.
- No equality of source identity, software, coverage, content flow, or security is claimed. Even identical reports do not authorize installation or reuse of a previous assessment. Use the separate identity gate for declared version changes. This is a reviewer tool, not a new B2 comparison, held-out sample or primary research measurement.

## Acceptance before locking

Use independent expected rows for the bundled cases, duplicate/invalid selections, mismatched manifests, incomplete and failed recordings, side swaps, stable ordering, and unchanged inputs across repeated invocations. Verify a same-label case with different evidence, path redaction, bounded input handling, role-scoped witnesses, and the distinction between possible dependency and proven content flow. Independent functionality QA and code/security review precede the dedicated hard test on the exact clean candidate. Resolve blockers and have the same tester retest the fix. Record actual full offline release results separately; Windows verification and publication remain pending unless independently performed.
