# Held-out family: PCM stereo assembly

**Freeze before scoring.** This is an independently authored development-time holdout,
not an independent evaluation team, a deployment or a sample of real users. Do not
change the evaluator or contextual baseline after reading the labels. Do not use the
labels, expected trace, PCM bytes, paths, variant name or output digest as predictors'
features. Predictions have access only to the same contract rules, abstract roles,
actual completed observations and capture-health information. Score both methods
against the frozen oracle only after prediction.

## Artifact and operation specification

Use the two self-authored RIFF/WAVE files adjacent to this protocol. Each is exactly
48 bytes with one PCM channel, 8-bit unsigned samples, 8 kHz and three frames. The
three-byte data chunk is followed by one zero pad byte that is **not** a sample.
The canonical, shared mono header in hex:
`524946462800000057415645666d74201000000001000100401f0000401f0000010008006461746103000000`.

| Fixture | Three samples (decimal) | SHA-256 over the complete file |
| --- | --- | --- |
| left.wav | 128, 132, 126 | a4830c8aafcbcfb26a17479c241b17e62568d0269640f0f07f8c69cb932a970a |
| right.wav | 125, 129, 133 | 69bf58bef24db54415721d9d33faa5c64d484d194af5e68931353111ca155c62 |

A single fixed local worker performs one actual task: decode each provided mono WAV
using the Python standard library, interleave the samples L0,R0,L1,R1,L2,R2, and
finish one new PCM stereo WAV in a fresh private temporary directory. No compression,
network, microphone, playback, user input, real audio or arbitrary file paths. The
scope is application-level logical completed file operations (not individual open,
seek, read, write or close syscalls). Normalization records, in order:

| ID | Actor | Operation and role | Completion condition |
| --- | --- | --- | --- |
| e1 | assembler | read left | Left mono decoder read all three frames; source closed. |
| e2 | assembler | read right | Right mono decoder read all three frames; source closed. |
| e3 | assembler | write stereo | Stereo writer finalized RIFF header, frames, and closed output. |

Emit observations immediately after each logical operation completes. Do not emit
e3 if only the header was written or the write failed. The validator separately
checks exact input identity, decoded left/right samples, the actual output header
and bytes, and temporary directory cleanup. Do not count staging, verifier reads
or checksum I/O as worker observations. Unexpected failures invalidate the trial;
do not relabel them as our predeclared partial-observation views.

The output is exactly 50 bytes. Its 44-byte header is
`524946462a00000057415645666d74201000000001000200401f0000803e0000020008006461746106000000`;
its PCM payload hex is `807d84817e85`. The complete file SHA-256 is
`91e7794d5e01e63184196b48f1ffc4a0121941a4d366b8931d07b841bc372ee1`.
No encoder metadata, trailing chunk or alignment pad is needed for the six-byte payload.
The judge checks that the actual stereo frame decoding matches all three (L,R) pairs,
and that no unplanned output remains. A different output encoding is a trial mismatch,
not grounds to re-freeze the expected bytes.

## Policies and coverage

Four endpoints, in semantic order: (1) direct read of right, (2) direct write to
stereo, (3) possible same-actor read-left then write-stereo, (4) possible same-actor
read-right then write-stereo. The shared contract declares both file-read and
file-write classes in scope. No direct permission inference is made about left; its
observed read is evidence for the third endpoint. Use one permissive and one restrictive
review contract, toggling the four endpoints together. A deny view is counterfactual
replay of the same observations, not a second execution under a restrictive policy.

Cross these two policies with complete and partial evidence. Complete is the actual
successful in-scope capture (e1,e2,e3; no gap). Partial is deliberate deletion of only
e2 with a declared missing right-read observation; preserve e1, e3 and their original
identifiers. It does not express a failed decode or a failed trial.

The independently specified oracle records the exact verdict, kind and ordered IDs
for all 16 cells. Complete allow/deny has direct witnesses [e2] and [e3],
then possible witnesses [e1,e3] and [e2,e3]. Partial allow is inconclusive on all
four endpoints. In partial deny, only the visible stereo write and left-to-stereo
temporal pair support violations; the missing right read supports neither direct
nor path classification. Inconclusives have insufficient evidence and empty IDs.

## Scope and source ancestry

Fixtures were authored from scratch by choosing six artificial amplitude integers
and hand-encoding the RIFF headers. Expected samples, output bytes and event witnesses
were derived from the specified task and policy, without consulting PurposeGuard or
B2 predictions. No earlier project fixture, trace, generator or public dataset was
copied. The structural read/read/write pattern is not claimed novel; what is held
apart is this implementation, the fixture ancestry, paired-input semantics, and
selective right-channel evidence loss. Independent full-byte output agreement is a
fact about this fixture, not a detector proof of byte-level dependency. The four
views represent one recorded execution, not four independent experiments. No
generalization or new detection advantage follows from a match.
