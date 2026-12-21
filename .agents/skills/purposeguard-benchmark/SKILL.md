---
name: purposeguard-benchmark
description: Plan or review a reproducible PurposeGuard evaluation, run existing benign replay tests, and summarize comparative results.
---

1. Confirm a versioned fixture manifest, development/held-out split by fixture family, seeds, comparator access to equal inputs, and separately stored ground truth.
2. Use synthetic traces and harmless self-authored local fixtures only for the initial benchmark. Never create exploits, evasion samples, or real data exposure tests.
3. Reproduce results from pinned manifests; record unknown coverage, omitted tests, and versions. Do not silently exclude abstentions.
4. Report paired outcomes, counts, coverage and uncertainty along with performance. Keep changes away from held-out labels until the protocol is frozen.
5. Output a reproducible summary and the strongest supported claim, including null effects.
