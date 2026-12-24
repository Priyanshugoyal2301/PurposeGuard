# PG-DEMO-0002: one export, two replays

The question is not whether a write is inherently safe, but whether the observed write was allowed for the declared task. This example executes the reviewed, pinned image-catalog export once, in the application's temporary workspace, and reuses its observations. It is not a new benchmark or a third-party application test.

| View of the output-write rule | Input change | Coverage | Verdict | Supporting event |
| --- | --- | --- | --- | --- |
| Recorded export | Allow the output write | Complete for this wrapper | Conforms on this trace | `e2`: successful catalog write |
| Policy-only replay | Forbid that write, keep the exact same events | Complete for this wrapper | Violation | Same `e2` |
| Missing-write replay | Keep allow, withhold the write observation | Partial; only `e1` (read) is visible | Inconclusive | None |

The separately labeled H1 panel quotes [the frozen comparison](PG-EVAL-0005.md); it does not execute or rescore it. The fixed software example does not authorize an arbitrary package, enable networking, monitor the OS, or establish byte flow. Rendering a local HTML page is not a sandbox. Use a trusted local checkout, temporary directory and output location.

## Reproduce the walkthrough

The runnable implementation is `33ae006` (including backend `2cb2f2f` and dashboard `4eb763a`). From the repository root, with the pinned development dependency installed:

```shell
python -B -m purposeguard compare --walkthrough --out walkthrough.html
python -B -m purposeguard.evidence_walkthrough
python -B -m unittest discover -s tests -q
python -B -m purposeguard verify
```

Choose a new filename. The first command generates a static, script-free HTML document; no file is replaced. Opening the shipped [example](../demo/PurposeGuard-Comparison-Dashboard.html) does not execute the fixture. The second command independently runs the same fixed example and prints JSON. Its visible IDs and supporting IDs are deliberately separate. The older `compare` mode with no `--walkthrough` flag still produces the original preview/export comparison.

## Verification scope

On ordinary Linux x86_64 (kernel 6.18.64, Python 3.12.16, jsonschema 4.26.0), **201/201 unit tests** and **19/19 fixed offline checks** passed, including the new public-command/snapshot gate. One existing-file repeat returned 2, preserved the prior bytes, and did not expose the destination in the diagnostic. The generated example matched the shipped 7,362-byte HTML exactly on Linux (SHA-256 `52b7fbc6db1b75f4050f078b5b7b7f13c8ecb1c48deeb4fbb90d17277aa45a2b`). The release gate normalizes only CRLF and the optional terminal print newline; different content fails. The H1 inputs, predictor, independent comparator, oracle and original measurements were not changed or rerun for this walkthrough.

A separate functional check ran both documented entry points, compared two JSON results, checked the three witness lists directly and repeated all 17 focused backend, dashboard and release-check tests. Independent code review verified scoped rendering, the static H1 tie and absence of a change to the frozen measurement machinery. These are functional, not user-study or visual-accessibility results.

No actual Windows regression run for this revision, new guest trial, end-to-end overhead study, production approval or broader detection result is claimed here. The next portability check is to restore this exact history on the original Windows workspace, compare the generated page to the shipped example and run the full suite before promotion.
