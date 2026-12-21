---
name: purposeguard-contract-review
description: Design or review workflow contracts, evidence semantics, schema changes, and defensive test expectations for PurposeGuard.
---

1. Define workflow, scoped resource labels, operation, and whether a clause is event-based or dependency-based.
2. State the exact evidence required. Distinguish observed, possible, and independently validated evidence. For independent ground truth, never expose oracle labels to the detector.
3. Reject ambiguous overlap, unsupported schema versions and unexplained defaults. Use explicit rule IDs and stable ordering.
4. Test allowed, violation, missing coverage, and equal-metadata/different-content scenarios using harmless local fixtures.
5. Output the changed contract/interface, representative expected verdicts, and open questions. Do not infer intent or call inference proof.
