# PG-RECEIPT-0001: Can a second reviewer reproduce an offline report?

**Scope:** offline replay, not VM qualification. **Starting point:** `8763661`. The requirements below were specified before the final candidate was frozen; observed results follow.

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

## Observed verification (ordinary Linux)

Exact code candidate `448800d2cb0573c8df0a816b1c97ae7bcdc809f4`; source blob `5f86a0f30f93d00704a0e81bf32ad0fd559e3dd0`, focused test blob `a8cb11057d163f0582690e8b6a8a990b1184fa34`, dispatcher `aea3bf944337714ef9ab5d636c5e3c45f66fea04`. A Python 3.13 deprecation warning could disclose the local checkout path; independent security review found it before freeze. Replaced the deprecated reserved-name helper with a stable explicit lexical predicate and repeated tests on both interpreters. No added platform skips.

| Check | Observed result |
| --- | --- |
| `python -B -m unittest discover -s tests -p test_evidence_receipt.py -q` | 9/9 each on Linux Python 3.12 and 3.13 |
| Unified actual CLI integration tests | 2/2 on Linux Python 3.12 |
| Independent normal QA | 197/197 distinct checks repeated per interface and interpreter (3.12/3.13), not multiplied for aggregate claims |
| Independent protocol review | 36/36 actual unified CLI checks plus 2/2 snapshot-lifecycle cases |
| Independent security review | 44/44 per interpreter, 108/108 lexical Windows-name reference samples; no path warning on direct/unified 3.13 `-Werror` checks. Lexical reference is not a Windows filesystem test. |
| Dedicated exact-candidate hard gate | 233/233 independent Linux scenarios repeated on Python 3.12 and 3.13.5 (22 integrity, 111 malformed receipts, 7 valid mismatches, 20 malformed inputs, 13 caps, 41 filesystem, 18 CLI, 1 source mutation); no unresolved blockers; repeat targeted Python 3.13.5 `-Werror` subset 20/20, not counted as additional unique cases. |
| `python -B -m unittest discover -s tests -q` | 421/421; no skips |
| `python -B -m purposeguard.verify_release` | 20/20, exit 0 |

The preview fixture yielded one conforming and one violating finding. Its canonical report SHA-256 was `155cbbd629913a3fa2454c1afdb1a01ad1ba6ed45eeafed5343e082961e43aa6`; same bytes matched the reference receipt. The export fixture returned two conforming findings and canonical report SHA-256 `9bb3597d064d86a56b829128684da034ccaca90df4f9847bd8dd416aa0ccd0e9`. The incomplete fixture returned two inconclusive findings, digest `23ce63b98b1d701ebe4e6c894259b02549f4c3a415c1d064ee0bb67b05675efe`. Whitespace/CRLF changes to exact input bytes failed receipt comparison while equivalent parsed reports retained canonical report digests. A second verification is a recomputation, not an independent execution of the reviewed software.

No actual Windows path, VM, unknown package, network, or publication validation. Reproduce the existing Windows release gate on the original laptop before a public push.
