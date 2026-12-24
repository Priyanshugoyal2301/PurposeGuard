# PG-VERIFY-0003: Windows reproduction and publication candidate

**December 24, 2026.** Tested exactly `111f13ae49854e177760106153383fdd8293dd62` after a verified fast-forward of 44 previously unpublished commits from `a78ae95ddd82f779724c67d3ee58e5666b331def`. Clean Windows checkout; no user edits overwritten. No guest run, general sandbox qualification or production release approval follows.

## Offline verification

Windows AMD64 build 10.0.26300, Python 3.11.9, jsonschema 4.26.0, referencing 0.37.0. The command `python -B -m purposeguard.verify_release` exited 0 after 338.682 seconds; all 20 distinct fixed gates passed, including full unit discovery. A separate read-only discovery counted 273 tests, zero discovery errors. The verbose unit gate accepts exactly the two predeclared Linux-only parent-file tests as skips on Windows, with matching test names and reasons; it rejects other skips. No direct full-suite test output was retained, so the 273 discovery count is not stated as 273 Windows passes. The private release JSON was independently checked, SHA-256 `33c3c515feed50b540f6375dc0842b49a2908988be7ad6cd50ec5ebddfa2dd69`. The audit-cost gate checked only the fixed functional arms; it did not repeat the Linux primary timing experiment.

A dedicated independent final Windows hard tester passed 47/47 focused test methods (canonical CLI selectors and five inert receipt suites) and 10/10 additional real CLI subprocess checks. Nine invalid or duplicated requests exited 2 without exposing the supplied marker or private path or creating output; readiness/identity stayed non-authorizing, and the valid walkthrough generated a temporary report. No actual FD/timeout control, H1 or timing rerun occurred in that hard-test pass.

## Separate Windows reproductions

| Family / study | Actual runs | Replay-only views | PurposeGuard | Contextual B2 |
| --- | ---: | ---: | ---: | ---: |
| Journal development control | 2 | 3 | 25/25 verdict, kind and ordered witness IDs | 25/25 |
| H1 existing fixed holdout, Windows reproduction | 3 | 6 | 26/26 verdict, kind and ordered witness IDs | 26/26 |

The journal reproduced two distinct fixed inputs yielding the same verified 20-byte output, SHA-256 `9c5336ee85382baa5f1dac773f1f50e5d5306b65adcbd15bc24329b3a84bda79`. Both methods reported 10 conforming, 3 violations and 12 expected inconclusives, with no mismatches. The private Windows journal result (32,746 bytes) had SHA-256 `f612443ae9aecd8bde989004183f0fe6f371fa09fe2124257043c67b2fdda4a4`. This remains one development family.

H1 predictions were generated and sealed in a new private Windows directory, before scoring with the Windows seal. The three actual workers exited 0, 3 and 0; the PCM artifact was 50 bytes and the fixture checks and cleanup passed. The new seal SHA-256 was `278efe0c7b728b524a45078b7de4c4755e78413352e4876f21b9f173dbb07b44`. An independent reviewer verified all three constituent hashes and confirmed that the recorded seal anchor preceded judging:

- Capture: `7cd0ccb42638e71060815dbbd90f850087121f2bcb26d3d8b37ff44d620c7156`
- Inputs: `6c4ae0eb3a3ccfe4fc124879ad7800ae4d35f82db9ee2598e3bd6b9d0a47a702`
- Predictions: `3e2ed24d53ab85d742e378761af3a9c0f4123b817618e4773516d4c0aea1281f`

The input and prediction digests match the frozen Linux primary; the capture and complete seal differ. The Windows judge printed 12,820 bytes, SHA-256 `b323b3ceb3ea7421a8322d6bed9e3aafa3c0faebdf1693a00cf8f1b9bed77eda`. Each method matched 26/26 verdicts and evidence: 6 conforming, 9 violations, 11 abstentions, no unsupported decisions or mismatches; XML 10/10 and PCM 16/16. The result is a reproducibility check of those same authored families, not another independent holdout or evidence of detector superiority. The [Linux primary](PG-EVAL-0005.md) and its prediction lock were not replaced or rerun.

## Offline browser walkthrough

`python -B -m purposeguard compare --walkthrough --out NEW_HTML` created a separate 7,403-byte Windows file; normalized LF bytes (7,362 bytes) matched SHA-256 `52b7fbc6db1b75f4050f078b5b7b7f13c8ecb1c48deeb4fbb90d17277aa45a2b` and the supplied Linux walkthrough. Actual offline Edge/Playwright 1.63.0 browser contexts were checked at 390×844 and 1280×900 CSS pixels. Document width equaled viewport width (390 and 1280 respectively), all three cards remained within the viewport, the narrow cards stacked and wide cards were in three columns, no checked element overflowed and no external requests were observed. Visually checked the two screenshots. The first direct headless command did not exit successfully; the independently isolated Playwright contexts provided the verified geometry. No live deployment or general accessibility certification follows.

Raw synthetic research results, browser screenshots and temporary profiles stay outside Git. The original Linux timed and guest trials retain their recorded scope. The derivative Windows run is not a sandbox or new guest trial. Actual Debian descriptor/timeout qualification and broader isolation remain open.
