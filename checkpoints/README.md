# Checkpoints

Use a stable PG identifier from the table. A checkpoint is not locked until its stated validation is done, it is committed, and the working tree is clean. Use `git log --grep=PG-0001` or the analogous task ID to locate the closing commit; do not put a commit's own hash inside the files it commits.

| ID | Scope | Owner | State at planning baseline | Gate |
| --- | --- | --- | --- | --- |
| PG-0001 | Research, architecture, agent workflows and repository baseline | Integrator | Baseline | Documents verified; initial commit; no source code |
| [PG-0002](PG-0002.md) | Contract, event and report schemas | Integrator | Locked | Schema and example tests passed |
| [PG-0003](PG-0003.md) | Synthetic fixtures and separate oracle | Integrator | Locked | Preview/export, matched metadata, partial and failed traces |
| [PG-0004](PG-0004.md) | Deterministic offline CLI and evidence report | Integrator | Locked | Unit/integration/golden tests via CLI |
| [PG-0005](PG-0005.md) | Provenance and benchmark smoke check | Integrator | Locked | Repeatable direct comparison and separate path tests |
| PG-0006 | Controlled benign Linux collector | Unassigned | Planned | Isolation, normalized output, incomplete-coverage tests |
| PG-0007 | Holdout experiment and major demo | Unassigned | Planned | Split frozen, metrics reproducible, negative findings retained |
| PG-0008 | Manuscript and reproducibility artifact | Unassigned | Planned | Claims mapped to evidence and release scope approved |

Application-level validation: [Iris](PG-REAL-0001.md), [Wine and Abalone](PG-REAL-0002.md), [local document workflows](PG-REAL-0003.md), and [USGS projection workflow](PG-REAL-0004.md), and [controlled metadata workloads](PG-REAL-0005.md). Evaluation support: [declared split guard](PG-EVAL-0001.md) and [grouped synthetic comparisons](PG-EVAL-0002.md). [Controlled observer pilot](PG-OBS-0001.md) distinguishes open attempts from completed operations. These do not close PG-0006 or PG-0007.

PG-0002 is a dependency for PG-0003 and PG-0004. That pair may then proceed in parallel with separate file ownership. PG-0005 integrates both; PG-0006 must not change offline benchmark inputs without a versioned decision. PG-0007 depends on a frozen protocol and stable inputs.

[Dedicated local VM host preparation](PG-VM-0001.md): installed hypervisor and powered-off settings verified; guest installation and actual isolation qualification remain open. This does not close PG-0006.

[Verified offline Debian base installation](PG-VM-0002.md): guest login, loopback-only baseline, clean disk boot and powered-off snapshot verified. PG-0006 still open.

[Disposable clone and read-only input pilot](PG-VM-0003.md): verified static media, checksum receipt, teardown and unchanged baseline; resource and general export gates remain open.

[Bounded fixed local resource probe](PG-VM-0004.md): independently reviewed and development-tested on ordinary cloud Linux; Windows and guest qualification were pending at that checkpoint; Windows later passed the offline gate in PG-VERIFY-0002, actual guest qualification remains open.

[Bounded offline receipt validation and qualification plan](PG-VM-0005.md): validates the fixed probe's receipt without authenticating source or authorizing execution; ordinary Linux 135 unit tests; Windows and guest were pending at that checkpoint. Windows later passed the offline gate in PG-VERIFY-0002, actual guest qualification remains open.

[Bounded full-suite verification deadline](PG-VERIFY-0002.md): exact unit-suite-only timeout corrected; full Windows and Linux offline checks passed; actual guest pending.

[Fixed-probe second trial preflight and safe stop](PG-VM-0006.md): exact static input and separate clone verified, memory guard prevented launch, clone removed and base/ISO unchanged; actual guest probe pending at that checkpoint.

[Fixed benign guest probe and manual receipt](PG-VM-0007.md): fresh disposable clone completed the exact reviewed positive probe; independently observed guest boundaries and receipt, with verified teardown and unchanged checked artifacts. Enforcement and negative controls were not observed in that trial; general export and PG-0006 closure remain open.

[Fixed file-size negative control](PG-VM-0008.md): observed one bounded write denial at the exact 4,096-byte file limit on ordinary non-root Linux and a fresh disposable Debian guest, with exact file verification, manually matched receipt and verified teardown. Focused 11/11 and full 18/18 fixed gates passed on Windows and ordinary Linux. Other resource enforcement and broader qualification remain open.

[Staged SQLite development workload and comparison](PG-REAL-0006.md): three actual one-/two-worker executions, four replays, 42/42 verdicts and evidence for both methods in separate actual Linux and Windows runs. Both platforms passed 12/12 focused tests and 18/18 full fixed gates. No independent holdout or PG-0006/0007 closure.

[Journal fixed-output control](PG-REAL-0007.md): two actual executions and three replays, identical output under different inputs, 25/25 verdicts and evidence for both methods on ordinary cloud Linux. Not independent holdout or system-wide validation.

[XML/PCM holdout preregistration](PG-EVAL-0004.md): two source families, 26
independently checked expected cells, and explicit known overlap with old
operation shapes. This is a freeze, not a held-out detection result.

[Measured H1 held-out comparison](PG-EVAL-0005.md): two new source families, 26/26 exact for both methods. New source lineage, not unseen operation order; Linux and separate Windows reproduction verified (PG-VERIFY-0003).

[One-export evidence walkthrough](PG-DEMO-0002.md): a fixed benign Linux demonstration, its two replay-only views, and a local artifact parity check. The separately quoted H1 results are not additional executions.

[Independent final-candidate hard testing](PG-QA-0001.md): fixes for ambiguous review, identity, readiness, replay and output options; the legacy replay diagnostic limitation is documented separately.

[Paired offline audit-cost pilot](PG-PERF-0001.md): one frozen shared-host Linux batch, 42 pairs, independently verified medians and quartiles; independent hard-test pass and 232/232 units, 20/20 fixed gates. The release check validates functionality only and never reruns the timing experiment; Windows correctness-only verification passed in PG-VERIFY-0003; no Windows timing run.

[Fixed per-process descriptor control](PG-VM-0010.md): preregistered refusal and slot recovery for one bounded Linux child, with a distinct receipt selector. Not a VM-wide limit or sandbox qualification.

[Fixed wall-timeout control](PG-VM-0011.md): one non-root Linux child, observed ready before its timed exit wait, was reaped without completing. A distinct offline receipt type records that limited observation; guest-wide guarantees remain untested.

[Windows reproduction and release checks](PG-VERIFY-0003.md): 20/20 offline gates, independent hard test, H1/journal reproduction, and two actual offline browser viewports. The original Linux research and timing records remain separate. No new guest qualification.

[Disposable guest descriptor control and watchdog failure](PG-VM-0012.md): one scoped ordinary-user Debian FD observation and independently confirmed cleanup. Continuing watchdog gate failed; overall qualification remains not ready.

[Offline watchdog observation-model correction](PG-VM-0013.md): strict epoch, freshness, identity and deadline logic; narrow real VirtualBox recording-format compatibility; 19 focused tests, 20/20 Windows release gates, and independent final hard retest. No live supervisor or guest qualification.

[Actual powered-off producer-exit rehearsal](PG-VM-0014.md): fixed read-only producer and independently timed guardian, two real off observations, one intentional producer exit and clean reaping; final off and exact clone removal verified. 20/20 Windows gates; running-state watchdog and shutdown remain unverified.

[Offline running-state and shutdown review](PG-VM-0015.md): separate pure running trigger and independent shutdown evidence, exact read-only observation extension; Linux 353/353 units, 20/20 gates, independent hard test. Windows and running guest safety gates remain open.

[Fixed synthetic watchdog handoff](PG-VM-0016.md): actual deterministic offline CLI with two simulated trial types and three fail-closed paths, 368/368 Linux units, 20/20 gates and independent hard test; Windows and live running VM unverified.

[Actual fixed owned-process supervision rehearsal](PG-VM-0017.md): two actual ordinary-Linux benign process trials, observed producer exit and short reserve, exact owned target termination and both reaps; 387/387 Linux units, 20/20 release gates and independent hard-test pass. No VM qualification.

[Windows verification of three watchdog checkpoints](PG-VERIFY-0004.md): 12 restored commits, full 20/20 Windows offline gates, 80 focused, 86 independent boundary and 13 actual CLI checks; no VM qualification.

[Reserve-dispatch deadline evidence](PG-VM-0018.md): 10/10 focused, 226/226 independent QA, 369/369 security, 608/608 hard cases and 20/20 offline Windows gates. No live qualification or authority.

[Independent emergency guardian sibling rehearsal](PG-VM-0019.md): actual Linux owned-process exit witness and fresh post-reap response; 410/410 tests, 20/20 fixed gates, 433/433 hard cases. Synthetic off only; Windows and real VM qualification pending.

[Offline evidence receipt](PG-RECEIPT-0001.md): deterministic exact-byte input and canonical report commitments with local recomputation; 421/421 Linux tests, 20/20 gates and 233/233 independent hard checks. No authentication or safety verdict.

[Actual pinned JSON Schema development workflow](PG-REAL-0008.md): four real executions and two counterfactual replay views; exact summaries, P/B2 tied 18/18 rule results each, 431/431 Linux tests and 20/20 gates. No holdout, internal-library capture or VM claim.

[Offline real-dependency reviewer report](PG-UI-0004.md): fresh demo HTML and pure evidence rendering, 439 Linux tests, 20/20 gates, 2,095 hard checks. DOM and CSS reviewed; Windows headless Edge viewport and keyboard checks subsequently passed in [PG-VERIFY-0005](PG-VERIFY-0005.md).

[Offline reproducibility source kit](PG-PACK-0001.md): 288 reviewed source files in deterministic ZIP, independent audit and unpacked-source release gates 20/20, 453 Linux units, 266 hard tests. No publisher authentication, dependency lock or production deployment.

[Same-contract recorded-run comparison](PG-COMPARE-0001.md): two local replay reports with exact input digests and side-local witness IDs; 462 Linux tests, 20/20 gates and 175 hard cases. No authentication or equivalent coverage claim.

[Side-by-side recorded-run review](PG-UI-0005.md): actual offline HTML report, 476 Linux tests, 20/20 gates, 179 independent hard checks. Windows headless Edge viewport and keyboard checks subsequently passed in [PG-VERIFY-0005](PG-VERIFY-0005.md).

[Measured local file identity](PG-ID-0002.md): actual selected bytes, explicit declared dependency names, one-byte substitution demonstration. 486 Linux tests, 20/20 gates, 224 hard cases; no authentication or runtime binding.

[Integrated offline assessment record](PG-ASSESS-0001.md): measured file check plus same-contract replay receipt; 494 Linux units, 20/20 gates and 283 independent hard cases. Windows regression subsequently passed in [PG-VERIFY-0005](PG-VERIFY-0005.md); authenticated runtime binding remains open.

[Original Windows restoration and regression](PG-VERIFY-0005.md): 30 restored commits, 20/20 Windows release checks, 494 discovered with two known platform skips, 34 independent public invocations, 313-file Windows kit check and four actual Edge viewport checks. No live VM qualification.

[Windows owned-process guardian survival](PG-VM-0020.md): one actual fixed sibling-kernel witness and fresh post-exit challenge, 20/20 Windows gates, 508 applicable tests plus two expected platform skips. No actual VM observation, shutdown or isolation qualification.

[Staged audit-cost experiment](PG-PERF-0002.md): four cells, 96 blocks/384 measured arms, 521 Linux tests, 21/21 release checks, 2,842 independent hard assertions. Signed within-block differences retained; no new holdout, isolated stage cost or comparative speed claim. Windows correctness-only verification passed (519 applicable tests, two expected skips, 21/21 gates).

[External cohort declaration intake](PG-EVAL-0006.md): pinned synthetic structure-only verification with 8 fictional cases and exact direct/unified receipt; 534 Linux tests, 22/22 gates, 867 independent hard assertions. No actual external data or license/independence qualification. Windows pending.

[Offline query-ownership prerequisite](PG-VM-0021A.md): fixed typed transcript review, Linux 544 unit tests, 22/22 gates and 2,352 distinct independent hard evaluations per Linux interpreter. No native Windows process/job binding, controller or VM action; actual benign-child rehearsal remains a separate prerequisite.

[Mock-only at-creation job-binding prerequisite](PG-VM-0021B.md): fixed x64 layout and symbolic resource/call plan, 555 Linux unit tests, 22/22 gates and 3,970 independent hard evaluations per Linux interpreter after correction of an unavailable-actor cleanup issue. No native implementation, Windows measurement or controller/VM action; the 329-file distribution remains pinned to the earlier checkpoint.

[Disabled native source preparation](PG-VM-0021C.md): reviewed native ABI/source-pin/ownership helpers with all actual execution disabled; 570 Linux tests, 22/22 offline gates and 1,961 independent inert hard evaluations on each Linux interpreter. The live IPC/QPC/job/process driver, Windows verification and separately authorized benign rehearsal remain open. Prior 329-file kit remains the earlier snapshot.
