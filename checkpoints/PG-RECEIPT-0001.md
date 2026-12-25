# PG-RECEIPT-0001: Can a second reviewer reproduce an offline report?

**Scope:** offline replay, not VM qualification. **Starting point:** `8763661`. Verification criteria below are prospective, not test results.

The reviewer has three local files: the approved workflow contract, the run manifest, and the event trace. A receipt lets them answer two separate questions: *did I use the same bytes for each input, and did my replay produce the same report?* A match is useful even if the report says **violation** or **inconclusive**. It does not mean the software passed review.

## Try it with the bundled example

Run these commands from the repository root. Use a new output filename in a directory you control; the command must not overwrite an existing receipt. Do not use customer records, credentials, or downloaded executables.

```text
python -B -m purposeguard receipt --contract fixtures/synthetic/contracts/preview.json --manifest fixtures/synthetic/manifests/preview.json --trace fixtures/synthetic/traces/shared.jsonl --out preview.receipt.json
python -B -m purposeguard receipt --contract fixtures/synthetic/contracts/preview.json --manifest fixtures/synthetic/manifests/preview.json --trace fixtures/synthetic/traces/shared.jsonl --check preview.receipt.json
```

The first command creates a receipt; omit `--out` to print it instead. The second command reruns replay rather than trusting the receipt's verdict counts. Exit **0** with `receipt matches` means the recomputed fields match (receipt JSON key order and insignificant formatting may differ). Exit **1** means the receipt is well-formed but differs. Exit **2** means an input, receipt, argument, or file operation was invalid; it is not a mismatch or a pass.

## What is being compared?

- Three separately labelled SHA-256 digests cover the exact contract, manifest, and trace bytes consumed, including line endings. Each file is copied once for replay; the set is not an atomic snapshot of three live files. Prefer immutable, reviewed files in stable trusted local directories. File path checks are not containment or a guarantee about physical storage, and do not protect against a concurrently hostile directory owner.
- A fourth digest covers the full replay report as UTF-8 JSON with sorted keys, compact separators, ASCII escapes, and no trailing newline. It does **not** hash the HTML view or arbitrary pretty-printed JSON. Verdict counts and run health are included for interpretation, not as substitutes for that digest.
- The receipt does not include source file contents or paths. A digest can still identify a known fixture or allow guesses about low-entropy inputs; it is not anonymization. Treat unpublished receipts as private. Keep the original receipt separately if it will serve as a reference. Someone who replaces both evidence and receipt can make a new matching pair.
- The receipt is not a signature or a record of trusted capture. It establishes neither authorship, artifact or evaluator identity, observation completeness, software safety, nor containment. It never authorizes execution.

## Independent acceptance checks

| Check | Expected observation |
| --- | --- |
| Generate twice from the same exact files in different local directories | Receipt bytes agree. Independently hash the three originals and canonical report, not just the verdict summary. |
| Change JSON whitespace only in a **copy** of the contract; compare to the original receipt | Exit 1. The contract-byte digest changes even though replay semantics and the report can stay the same. |
| Replace only the report digest in a receipt with another well-formed digest | Exit 1 even if the verdict counts still match. |
| Supply an incomplete trace using the bundled partial fixture and its matching manifest | A matching receipt preserves the actual replay health and verdicts; it cannot upgrade incomplete evidence to a pass. |
| Supply malformed files, unknown receipt fields, or an existing output path | Exit 2, no success claim; an existing file stays byte-identical. |
| Check on another platform | Preserve the exact fixture bytes before comparing. Record OS, evaluator commit, command and observed exit codes separately; the receipt does not certify the platform. |

Use only reviewed local fixtures. No VM, external network, third-party workload execution, or changes to the laptop are needed for these checks.
