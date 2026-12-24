# H1: two held-out source families, measured on Linux

**Result.** PurposeGuard and the frozen in-house contextual baseline B2 tied. Each matched all 26 expected verdicts, evidence kinds and ordered witness IDs. These are **26 dependent endpoints from two project-authored families**, not 26 applications. The families' source implementations were held out, but the coarse read/read and read/read/write patterns appeared during development. This result does not establish superior detection, generalization, usability, production isolation or malware safety.

## What actually ran

The [preregistration](PG-EVAL-0004.md) at `56dc2be` fixed the families, labels and metrics against predictors previously fixed at `2f9efb3`. Four static integrity tests and independent human-readable label recomputation were already in place. On ordinary cloud Linux, the [fixed capture code](../purposeguard/holdout_capture.py) was reviewed, including source pins, exclusion of worker variant and raw timings, staged file guards and invalid-batch handling. Ten mock/negative adapter tests passed before the first real run. Both predictors got the same contract, manifest and events; nine canonical input digests bind those tuples to the findings.

- A local XML validator completed both reads in each of two actual runs. The first found all referenced stations and exited 0. The second found one unlisted station, D, after reading both files and exited 3 as specified. Its *run* failed even though the file reads succeeded. Infra failure would have invalidated the batch instead.
- A local PCM worker decoded two 48-byte source fixtures, combined their three frames in order and finalized one 50-byte two-channel result. The supervisor checked the complete output SHA and decoded frame bytes, in addition to unchanged input bytes, directory inventory and cleanup. An observed read followed by a write supports a possible dependency. Independent fixture byte verification is not evidence used by either predictor.
- The three actual runs yield **nine views**: six policy/partial-capture replays, not six more executions. The missing-read projections preserve original event IDs and expose a gap. Failed XML health remains failed. Neither method saw domain diagnostics, real timings, source/output bytes, the case label, or a scorer answer as a feature.
- The complete first batch and both predictors' outputs were sealed before opening the judge. The [prediction-lock commit](PG-EVAL-0005-PREDICTION-LOCK.md) is `d6a91091a56fb9f19146e025b365d4fe6df3c0d4`. A separate reviewer checked raw-to-normalized records and private custody. The independently implemented judge then evaluated that seal, without rerunning the workers or tuning any rule. No cases were excluded, relabeled, or repeated to improve the score. The judge emitted 12,378 bytes, SHA-256 `ab128a4dbedc971750987a1db406772ebbb4a3584252b717aee8b3135d691af4`; raw artifacts stay outside Git.

## Preregistered measurements

Both methods had identical counts; all off-diagonal confusion entries were zero. Below C = conformity, V = violation, U = inconclusive. For each row the C, V and U counts are **expected and reported**. Every observed U had insufficient evidence and no IDs.

| Partition | Total | C/C | V/V | U/U | Verdict-only correct | Exact verdict, kind and IDs | Decided / total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| XML | 10 | 2 | 3 | 5 | 10 | 10 | 5/10 |
| PCM | 16 | 4 | 6 | 6 | 16 | 16 | 10/16 |
| All | 26 | 6 | 9 | 11 | 26 | 26 | 15/26 |
| Direct rules | 18 | 4 | 6 | 8 | 18 | 18 | 10/18 |
| Possible-dependency rules | 8 | 2 | 3 | 3 | 8 | 8 | 5/8 |

For **each** method, strict balanced authorization accuracy on adjudicable endpoints was 1.00 for XML, 1.00 for PCM, 1.00 pooled and 1.00 family macro; C recall 6/6 and V recall 9/9 pooled, with no adjudicable abstentions. The per-family exact evidence proportions were 10/10 and 16/16, family macro 1.00. Every signed P-minus-B2 difference on these metrics was zero. Paired exact outcomes: both correct 26, P alone 0, B2 alone 0, neither 0. Overall decision coverage was 15/26 (57.69%); coverage on expected-decidable cells was 15/15. Correct abstentions were 11/11; unsupported decisions among expected-inconclusives, 0/11. This is a scoped descriptive result, not a population estimate. Full three-way matrices by family and method, endpoint counts and any mismatches are returned by the judge.

## Reproduce without confusing a rerun with a new holdout

Python 3.12.16, Linux 6.18.64 x86_64, jsonschema 4.26.0, referencing 0.37.0. Use the repository's pinned development requirements. The prediction CLI accepts **one new, local private directory outside the checkout**; it never overwrites an existing directory. Run the two phases separately and record the printed seal digest before starting the judge. The judge requires that exact external digest. Do not use the original first-run seal for a new run, because raw elapsed times will differ.

```sh
python -B -m purposeguard.holdout_predict /path/outside/checkout/new-h1-run
python -B -m purposeguard.holdout_judge /path/outside/checkout/new-h1-run --seal-sha256 DIGEST_FROM_PREDICT
python -B -m unittest discover -s tests -p 'test_holdout_predict.py' -q
python -B -m unittest discover -s tests -p 'test_holdout_judge.py' -q
python -B -m unittest discover -s tests -q
python -B -m purposeguard.verify_release
```

The seal is a tamper check relative to the recorded digest, not cryptographic attestation of who ran the program or proof that the host is isolated. There is no unknown software execution, live network trial, or human study. If a fresh run or receipt is invalid, keep the discrepancy and do not count it as a pass. Project unit tests do not repeat H1's primary capture or score.

**Verified here:** 10/10 capture/prediction regression tests, 8/8 judge regression tests, 192/192 total unit tests and all 18 fixed offline release checks on Linux. Windows reproduction has not run for this checkpoint; neither publication-grade or production readiness nor a new sandbox qualification follows. Useful next evidence is Windows reproducibility and a separately designed end-to-end overhead or reviewer-effort evaluation (with any required ethics approval), not tuning on H1.
