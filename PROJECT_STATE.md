# PurposeGuard project state

Read this file first after any pause or handoff. Update it before closing a checkpoint.

## Current snapshot
- Completed: [offline replay](checkpoints/PG-0004.md), [provenance smoke comparison](checkpoints/PG-0005.md), and [HTML export](checkpoints/PG-UI-0001.md).
- [Application-level pilots](checkpoints/PG-REAL-0003.md) use reviewed CSV and document workloads, not third-party collection. The CSV trials exercise public data; the document trial exercises original samples. A [pinned USGS factual GeoJSON projection](checkpoints/PG-REAL-0004.md) also runs locally with an equal-input policy comparison.
- [Grouped benchmark comparisons](checkpoints/PG-EVAL-0002.md) distinguish authorization from possible dependency and do not infer exact byte flow. Small synthetic results do not establish a general advantage. [Controlled archive and image metadata trials](checkpoints/PG-REAL-0005.md) also passed equal-input comparison; their shared read/write shapes do not establish generalization.
- [Controlled CPython attempt sidecar](checkpoints/PG-OBS-0001.md) now validates attempts versus explicit outcomes on Windows; it is not whole-system capture or a v1 verdict input. [Offline comparison dashboard](checkpoints/PG-UI-0002.md) and [version identity gate](checkpoints/PG-ID-0001.md) now work locally. [Assessment lifecycle](docs/10-assessment-lifecycle.md) describes purpose intake and future isolation. GitHub main is the published baseline; unpublished checkpoints must be imported and tested before any separate publication decision.
- Current verified offline prototype: [December 23 status](README.md#verified-status-december-23-2026) records 18/18 fixed gates on Windows and ordinary Linux at 2f672d1; the historical 114-test static-intake result remains in the [reproducibility record](docs/11-reproducibility-record.md). [Dedicated local VM host preparation](checkpoints/PG-VM-0001.md) and [offline Debian base installation](checkpoints/PG-VM-0002.md) are verified; powered-off baseline snapshot saved. [First disposable clone and read-only input pilot](checkpoints/PG-VM-0003.md) verified one manual checksum receipt and clone teardown without altering the baseline. A later fixed guest probe observed process-limit readbacks (not enforcement); general safe trace export remains pending. The local VM is the chosen plan; never treat host-side settings alone as authorization to run unknown software.
- [Bounded fixed local resource probe](checkpoints/PG-VM-0004.md) is independently reviewed and passed all 127 tests and 18 existing offline checks on ordinary cloud Linux. Windows regression verification passed after the documented verification timeout correction; the later guest pilot observed positive resource readbacks only. This positive probe alone did not verify enforcement; the later fixed file-size negative control is separate. No execution authorization is implied.
- [Offline fixed receipt validator and qualification protocol](checkpoints/PG-VM-0005.md) independently reviewed and verified with 135 unit tests and 18 existing gates on ordinary cloud Linux. A valid checksum and consistent receipt are review-only, not authorization or guest isolation. The later fixed guest pilot returned a review-only receipt; full qualification remained pending. The later single file-size denial is separately recorded.
- [Windows verification deadline correction](checkpoints/PG-VERIFY-0002.md): exact fixed unit suite receives a bounded extended deadline; all 18 Windows and Linux offline gates passed. Actual guest qualification remains pending.
- [Second guest trial preparation and safe stop](checkpoints/PG-VM-0006.md): exact read-only media and disposable clone preflight independently reviewed; memory fell below the floor just before boot, so only the never-started clone was removed. Baseline and static input unchanged. No guest result claimed.
- [Fixed benign guest probe](checkpoints/PG-VM-0007.md): fresh disposable Debian clone, separately reviewed scope and guest boundary observations, 37-byte round trip and four process-limit readbacks, manually transcribed receipt independently validated by two reviewers, and verified teardown with unchanged checked artifacts. Negative controls were not observed in this positive trial. Authenticated transport, general trace export and full PG-0006 closure remain open.
- [Fixed file-size negative control](checkpoints/PG-VM-0008.md): the exact reviewed 4,096-byte regular-file boundary and one-byte `EFBIG` denial were observed in a new disposable Debian guest; independently checked file integrity, cleanup and manual receipt, with unchanged checked base and optical inputs after teardown. Focused tests 11/11 on Windows and Linux; full 18/18 offline gates on Windows and ordinary Linux. Other resource enforcement, authenticated receipt delivery, general trace export and PG-0006 closure remain open.
- [Staged SQLite development workflow](checkpoints/PG-REAL-0006.md): independently reviewed frozen source/oracle, three actual preview/relay/direct executions and four replay-only projections. Ordinary Linux and Windows each passed 12/12 focused tests and 18/18 fixed gates; fresh actual comparisons on each matched all 42 verdict/evidence endpoints for both methods. The cross-actor source-to-final path remained inconclusive. Independent holdout and broader qualification remain open.
- Open project decisions: semester deadlines, ownership, reviewer availability, live isolation qualification and institutional ethics or artifact requirements. Keep these as TBD, not guessed.

## Canonical context
- [V1 schema interfaces](schemas/README.md)
- [Proposal and presentation brief](docs/00-proposal-brief.md)
- [Research claim and prior art](docs/01-research-gap.md)
- [System interfaces and evidence model](docs/02-architecture.md)
- [Evaluation and publication](docs/03-evaluation-publication.md)
- [Development and stage gates](docs/04-build-plan.md)
- [Schema and fixture examples](docs/05-specification-examples.md)
- [Git, checkpoints and parallel work](docs/06-checkpoints-and-git.md)
- [Checkpoint index](checkpoints/README.md)
- [Decision records](docs/decisions/README.md)

Do not store credentials, private identities, or raw user conversations in the repository. Record decisions, rationale, unresolved questions and project-relevant source references instead.
