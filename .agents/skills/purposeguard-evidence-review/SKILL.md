---
name: purposeguard-evidence-review
description: Audit a PurposeGuard report, prototype result, or demo for traceability, defensive boundaries, and overstated conclusions.
---

1. Trace each reported claim to an event or edge ID, a contract clause, and the coverage indicators.
2. Check that evidence and inference are visible separately and no missing edge silently turns into a safe verdict.
3. Check input and output boundaries: no host files, secrets, unsafe downloads, public sharing, unintended execution or hidden external tool calls.
4. Verify tests from the user's entry point if available. Report observed result separately from predictions and proposed features.
5. List blocking issues first; include confidence, reproducible test identifiers, missing context, and suggested next step.
