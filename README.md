# PurposeGuard
**Submitted title:** PurposeGuard: Purpose-Aware Runtime Security Analysis of Third-Party Software Using Execution Provenance and Behavioral Contracts.

PurposeGuard is a defensive research prototype for checking whether a Python component's observed behavior conforms to a developer-declared task. It should help a reviewer see the relevant rule, evidence and uncertainty before deciding whether to integrate the component. A scoped finding does not establish that a package is safe or malicious.

## Start with one export

From the repository root, using Python and the pinned development requirement, run:

```shell
python -B -m purposeguard compare --walkthrough --out walkthrough.html
```

Open the new file in your browser. Without Python, open `demo/PurposeGuard-Comparison-Dashboard.html` from a local checkout. GitHub's [file view](demo/PurposeGuard-Comparison-Dashboard.html) shows the source, not the rendered dashboard. Choose a fresh output name on each run; the command never replaces an existing report.

Follow the **write** across the three panels:

| Panel | What changed? | What the reviewer learns |
| --- | --- | --- |
| Recorded export | A fixed benign image task actually reads the image and writes its dimensions. | **Conforms:** the recorded write was allowed for export. |
| Change the policy | The same recorded events are replayed against a deny rule. No second export runs. | **Violation:** the report points to the disallowed write. |
| Remove an observation | A partial replay omits the write, retaining the original allow rule. | **Inconclusive:** an unobserved write is not proof that no write happened. |

Compare the [blocked guided export](demo/PurposeGuard-Guided-Blocked.html): the guided demo refuses to start its own task when a required write is denied. Unlike the deny replay, it has **no execution and no findings**. The dashboard's research panel quotes a separate frozen comparison; it does not rerun it. See the [demo guide](docs/13-demo-walkthrough.md) for how to present the evidence.

## Verified checkpoint: December 26, 2026

[PG-VERIFY-0005](checkpoints/PG-VERIFY-0005.md) records **20/20 offline release checks** on the original Windows checkout for the restored candidate `8e3242b`. Discovery found 494 tests: **492 applicable tests passed**, with two expected Linux-only skips. Independent checks included 34 public CLI invocations, 313 source-kit files checked byte for byte against the checkout, and four offline browser viewport checks. No VM was started or changed. These regression results do not qualify live runtime containment; independent running-VM supervision and shutdown remain open. For subsequent work, use the [project state](PROJECT_STATE.md) and [checkpoint index](checkpoints/README.md).

### Earlier verification: December 25, 2026

[PG-VERIFY-0004](checkpoints/PG-VERIFY-0004.md) records 20/20 offline checks on Windows for the restored candidate `1935a3d`. Discovery found 387 tests; two Linux-only tests are skipped on Windows. The [ordinary-Linux checkpoint](checkpoints/PG-VM-0017.md) recorded 387/387 passing there. The fixed Linux process rehearsal was **not** a running-VM test. Live supervision and shutdown of a disposable VM must be verified before any further guest workload. For subsequent work, use the [project state](PROJECT_STATE.md) and [checkpoint index](checkpoints/README.md).

### Earlier verification: December 24, 2026

- **20/20 fixed offline verification checks passed on Windows** at the exact cloud candidate also verified on Linux. The Windows H1 and journal reproductions returned 26/26 and 25/25 exact results per method; final Windows hard testing and both offline viewport sizes passed. See [the Windows verification record](checkpoints/PG-VERIFY-0003.md). The prior Linux timing/guest results retain their limited scope.

### Earlier verification: December 23, 2026

- **18/18 fixed offline verification checks** passed on Windows and ordinary development Linux at [2f672d1](https://github.com/Priyanshugoyal2301/PurposeGuard/commit/2f672d12725f757e76bede6ec7452732d23dbe58). The separate Windows unit run logged **135/135** before one timeout regression was added; the corrected full gate includes the unit suite. [Exact verification record](checkpoints/PG-VERIFY-0002.md).
- The [historical 55-test checkpoint](checkpoints/PG-REAL-0005.md) at [b3856c1](https://github.com/Priyanshugoyal2301/PurposeGuard/commit/b3856c15352aff7b0fdaefdb15e9bbaa2f76815c) was a collection of automated regression checks, not 55 applications or independent workloads. For example, [ZIP tests](https://github.com/Priyanshugoyal2301/PurposeGuard/blob/b3856c15352aff7b0fdaefdb15e9bbaa2f76815c/tests/test_archive_trial.py) check actual preview/export, inventory-only behavior, and changed input rejection; [PGM tests](https://github.com/Priyanshugoyal2301/PurposeGuard/blob/b3856c15352aff7b0fdaefdb15e9bbaa2f76815c/tests/test_image_catalog_trial.py) check no output on preview, correct fixed dimensions on export, and no export on invalid headers. The same observed export is re-evaluated under deny without a second write. Both PurposeGuard and the contextual reference matched the 12 frozen metadata-pilot endpoints; no detection advantage was shown.
- The [first read-only guest pilot](checkpoints/PG-VM-0003.md) is separate from [resource probe](checkpoints/PG-VM-0004.md) and [receipt validator](checkpoints/PG-VM-0005.md) development checks. The [second trial preboot](checkpoints/PG-VM-0006.md) stopped safely before launch. The fresh [fixed benign guest trial](checkpoints/PG-VM-0007.md) then completed on a disposable Debian clone: read-only media, 37-byte fixture round trip, four process-limit readbacks, independently checked manual receipt and clone teardown. A separate [fixed file-size negative control](checkpoints/PG-VM-0008.md) subsequently observed the specific one-byte write denial at a 4,096-byte file boundary; exact fixture content and cleanup were verified independently of the child result. The new focused suite passed 11/11 on Windows and ordinary Linux, and all 18 fixed gates passed on Windows and ordinary Linux. Other resource-limit enforcement, general evidence export, broader isolation qualification and independent holdout remain open. No arbitrary packages or APKs have been executed; nothing here certifies safety.
- The [staged SQLite development workload](checkpoints/PG-REAL-0006.md) adds three actual one-/two-worker runs and four counterfactual policy/coverage replays. On ordinary Linux and in a fresh Windows run, both PurposeGuard and the contextual reference matched 42/42 verdicts and evidence IDs/kinds in each run, including an inconclusive original-to-final dependency across workers. The 12 focused tests and all 18 fixed gates passed on both platforms. This is one self-authored development family, not held-out evaluation or a detection advantage.

The [Linux XML/PCM holdout](checkpoints/PG-EVAL-0005.md) ran three actual fixed workflows from two new source families. Both methods matched all 26 preregistered verdict/evidence endpoints, including 11 expected abstentions. The operation patterns were not novel; no detection advantage is claimed. The separate [Windows reproduction](checkpoints/PG-VERIFY-0003.md) matched all 26 endpoints per method; it is not another holdout.

**December 24 Linux development pilot:** the [paired audit-cost study](checkpoints/PG-PERF-0001.md) measured one tiny fixed image task with and without the audit/report path. Median within-pair added wall time was 2.73 ms for preview and 2.90 ms for export (21 pairs each on one shared host). This is not general performance or detection evidence. Independent correctness-only QA and all 232 unit tests and 20 fixed release checks passed; Windows correctness-only verification passed, but the Linux timing batch was not repeated.

**Descriptor-limit development result:** In [one fixed trial on ordinary Linux](checkpoints/PG-VM-0010.md), a non-root process filled its five available file slots, saw the next open refused (`EMFILE`), then reopened and read the same fixture after releasing one slot. The Linux regression suite passed 252/252 unit tests and 20/20 fixed checks. No guest was started for that trial, and it does not establish sandbox containment. The later [disposable Debian trial](checkpoints/PG-VM-0012.md) observed the same narrow FD behavior, but its watchdog gate failed; overall guest qualification is not ready.

**Timeout control:** A [separate ordinary-Linux trial](checkpoints/PG-VM-0011.md) checked that the parent could stop and reap one specific sleeping child after observing it was ready. The child never wrote its completion marker. This tests one timeout path, not a time guarantee or containment for arbitrary software.

## Read in this order
1. [Research gap and prior art](docs/01-research-gap.md)
2. [System architecture and milestones](docs/02-architecture.md)
3. [Benchmark and publication plan](docs/03-evaluation-publication.md)
4. [Product and development plan](docs/04-build-plan.md)
5. [Contract and fixture examples](docs/05-specification-examples.md)
6. [Repository agent instructions](AGENTS.md) and reusable skills in `.agents/skills/`.

## Offline quickstart

Use Python 3.11 or 3.12 with the development requirement in `requirements-dev.txt`. From the repository root:

```shell
python -B -m unittest discover -s tests -v
python -B -m purposeguard replay --contract fixtures/synthetic/contracts/preview.json --manifest fixtures/synthetic/manifests/preview.json --trace fixtures/synthetic/traces/shared.jsonl
```

Exit 0 means the report was produced, not that the dependency passed. Exit 2 means invalid inputs; exit 1 means a file operation failed. Use `--out` to create a new report file without replacing an existing one.

**Status:** The prototype replays synthetic observations and evaluates direct rules locally. It also flags possible same-actor read/write dependencies under explicit path rules. Reviewed local pilot wrappers record explicit application-level read/write observations. It does not execute unreviewed packages, collect whole-system events, verify actual data flow, or deploy a service. This is not a production security decision tool.

Run the synthetic smoke benchmark with `python -B -m purposeguard.benchmark`. This is not a held-out research evaluation.

Use the public `python -m purposeguard replay` command for redacted argument errors and rejection of repeated single-value options. The historical `python -m purposeguard.replay` module is retained unchanged for the frozen H1 evaluation; its parser can echo an invalid argument to stderr and uses the last value if a selector is repeated. Do not pass private values to that legacy entry point.

Add `--format html --out report.html` to the replay command for a standalone browser report. The output is local and contains no scripts or external assets. Open the generated file in a browser; its coverage and findings describe only the supplied trace.

**Reproduce an evidence receipt:** `python -B -m purposeguard receipt --contract fixtures/synthetic/contracts/preview.json --manifest fixtures/synthetic/manifests/preview.json --trace fixtures/synthetic/traces/shared.jsonl --out preview.receipt.json`. Repeat with `--check preview.receipt.json` instead of `--out` to recompute and compare. It binds the exact input bytes and canonical replay report without including paths or raw trace in the receipt. A match is not authentication, containment, or a safety verdict; a matched report may contain a violation. See [the receipt guide](checkpoints/PG-RECEIPT-0001.md).

Run the pinned public-data projection experiment with `python -B -m purposeguard.geojson_benchmark`. See the [experiment checkpoint](checkpoints/PG-REAL-0004.md) for actual workload commands, source provenance and limitations. The contextual reference and PurposeGuard tie on this demonstration; it is not independent real-system validation.

For a real, fixed dependency demonstration, run `python -B -m purposeguard schema-demo invalid export` (or `valid preview`). It uses the existing pinned JSON Schema validator on original local fixtures. A deliberately invalid record yields the expected validation errors, not a failed security check; preview/export describe reviewed wrapper operations only. See [the schema-validation checkpoint](checkpoints/PG-REAL-0008.md). Generate a standalone reviewer view with `python -B -m purposeguard schema-report invalid export --out schema-review.html`, then open the new page locally. It separates the expected invalid data result from the actual recorded policy and the same-event deny replay. It does not replace the preserved research measurements. A checked-in [sample page](demo/PurposeGuard-Schema-Review.html) can be opened locally (GitHub shows the file source). See [the reviewer guide](checkpoints/PG-UI-0004.md).

Run the frozen staged SQLite comparison with `python -B -m purposeguard.sqlite_staged_benchmark`. It compares a real temporary two-worker relay and one-worker direct export, plus preview and policy/coverage projections. The [checkpoint](checkpoints/PG-REAL-0006.md) explains why a verified functional handoff still does not prove exact byte flow.

Run `python -B -m purposeguard.journal_benchmark` for a [fixed-output journal control](checkpoints/PG-REAL-0007.md): two different checklists produce identical journal bytes, even though their reads precede an append. The report marks that link as possible, not proven.

To check the same small image task with and without PurposeGuard, run `python -B -m purposeguard.audit_overhead --check-only`. Preview must leave no catalog file; both export paths must produce the expected catalog. The audited path also checks the observed operations and renders the evidence report. This command does **not** collect timings; see the [paired cost protocol](benchmark/overhead-v1/PROTOCOL.md) for what is measured separately. For the subsequent four-stage PGM/JSON Schema development study, use `python -B -m purposeguard.audit_stage_cost --check-only`. It verifies 16 fixed untimed arms, including independent P/B2 semantic parity, without rerunning the [measured study](checkpoints/PG-PERF-0002.md).

## Demonstration and thesis evidence

- For the earlier three-case dashboard (actual preview, actual export and policy-only replay), run `python -B -m purposeguard compare --out comparison.html`. The optional `--walkthrough` edition above instead follows a single export through two replays; neither mode certifies safety.
- [Explicit purpose intake](checkpoints/PG-PURPOSE-0001.md): choose the reviewed task and direct read/write effects; unknown or unreviewed choices do not compile a contract.
- [Version-aware assessment identity](checkpoints/PG-ID-0001.md): changed bytes or unknown dependency identity require reassessment; matching declared scope is not authentication or a safety verdict.
- [Controlled observer](checkpoints/PG-OBS-0001.md) and [Linux check](checkpoints/PG-OBS-0001-LINUX.md): diagnostic open attempts remain separate from completed wrapper observations.
- Review the [round-trip and file-size lab receipts](checkpoints/PG-VM-0009.md), the [file-descriptor receipt](checkpoints/PG-VM-0010.md), or the [fixed timeout receipt](checkpoints/PG-VM-0011.md) with `python -B -m purposeguard.lab_receipt_review`. It checks a supplied receipt against a separately supplied expected digest and trial type. A match does **not** identify a particular guest run; the same denial receipt was seen on both ordinary Linux and the disposable guest.
- [Simulated isolation readiness](checkpoints/PG-ISO-0001.md): offline record consistency check only; always denies launch authorization.
- [Thesis outline](docs/09-thesis-outline.md) and [assessment lifecycle](docs/10-assessment-lifecycle.md): design and research context, including the limits of the dedicated-guest experiments and the planned network and Android extensions.

Do not install or run arbitrary third-party software in this prototype. Real isolation and an independently verified broader workload evaluation remain separate gates.

**Try the end-to-end guided review:**

```shell
python -B -m purposeguard.review_demo --task preview --read allow --write deny --reviewed
python -B -m purposeguard.review_demo --task export --read allow --write allow --reviewed
python -B -m purposeguard.verify_release
```

The [guided demo](checkpoints/PG-DEMO-0001.md) uses only the pinned benign fixture. Denied required operations or incomplete review are not executed by this demo, which does not enforce another program. The full offline verification gate is a regression result, not release approval.

Open the generated [guided preview](demo/PurposeGuard-Guided-Preview.html), [guided export](demo/PurposeGuard-Guided-Export.html), or [blocked review](demo/PurposeGuard-Guided-Blocked.html). They illustrate actual scoped evidence versus a checklist that has no execution. See [guided report checkpoint](checkpoints/PG-UI-0003.md). To generate a new local HTML review, run `python -B -m purposeguard.review_report --task preview --read allow --write deny --reviewed --out new-review.html`.

**Offline reproducibility kit:** from a reviewed, stable checkout, run `python -B -m purposeguard source-kit --out purposeguard-source.zip`. The explicit inventory excludes local workspace and private artifacts. Use an independently trusted checkout to run `python -B -m purposeguard source-kit --check purposeguard-source.zip` (no extraction); a consistent kit does not authenticate its contents. See [reproduction guide](release/README.md).

The [working thesis manuscript](docs/12-thesis-draft.md) and [reproducibility record](docs/11-reproducibility-record.md) summarize the measured evidence and remaining qualification gates.

Run `python -m purposeguard --help` for the unified offline CLI. The fixed module commands used in older checkpoints remain available to reproduce those results.

Run "python -m purposeguard metadata" for the fixed installed-package [metadata-only candidate](checkpoints/PG-STATIC-0001.md). It reads declared metadata without importing the target and grants no permissions or contract. The historical static-intake checkpoint recorded 114 tests and 18/18 offline gates; see the dated verified status above for subsequent regression evidence. Neither result establishes isolation.

**Compare two recorded runs under the same contract:** use the offline `run-compare` command to distinguish changed rule verdicts from missing coverage. It preserves separate evidence witnesses for each recording and does not establish source identity, equivalent capture or software safety. See [comparison walkthrough](checkpoints/PG-COMPARE-0001.md) for a concrete example.

**Review recorded-run changes visually:** open the [offline side-by-side comparison](demo/PurposeGuard-Recorded-Run-Comparison.html). This historical example was generated by the `run-compare-report` command from two local recorded runs under one contract, not an authenticated software-update or security assessment. Newly generated reports also name replay-reported unobserved contract-required event classes for each side; the v1 JSON stays count-only. Even no named missing classes does not establish complete or equivalent capture. See [how to generate the report](checkpoints/PG-UI-0005.md).

**Verify selected bytes before assessment review:** `identity-files` checks actual selected local file SHA-256 values against a declared assessment identity without executing the files. Try the [one-byte substitution fixture](benchmark/identity-files-v1/README.md). A match verifies those bytes only, not provenance, dependency completeness or use during execution.

**Create a measured identity and replay record:** `assessment-record` combines selected-file hash checking with replay receipt generation under the same captured contract. A hash mismatch returns a review-only mismatch with no replay; matching files do not suppress violations or incomplete evidence. See the [integrated review walkthrough](checkpoints/PG-ASSESS-0001.md).

**Read the assessment as one local HTML report:** use `assessment-report` with the same explicit selectors as `assessment-record` and optionally `--out NEW.html` (no overwrite; otherwise HTML is written to stdout). The page presents checked identity fields, the same already-produced replay's coverage, rule findings with local event IDs, and evidence fingerprints without a second replay. Exit 0 means the report was emitted, not safety approval; exit 1 means an emitted identity mismatch with no recording examination or findings; exit 2 means the request did not complete. Generated reports are script-free and local, but logical IDs and digests may identify inputs. See the [report review checkpoint](checkpoints/PG-ASSESS-UI-0001.md); the current source-kit inventory includes this command, but the archived earlier 329-file snapshot remains unchanged.

For prospective research planning, `python -B -m purposeguard cohort-intake --manifest benchmark/cohort-intake-v1/rehearsal.json` verifies a [fictional cohort declaration](checkpoints/PG-EVAL-0006.md): balanced expected cells, declared split uniqueness and exact selected-manifest digest. It is structure-only; no referenced artifact, license, oracle, independence or execution qualification is established.
