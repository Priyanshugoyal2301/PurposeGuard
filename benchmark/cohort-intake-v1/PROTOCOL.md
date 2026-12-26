# PG-EVAL-0006: prospective external-cohort declaration intake

**Declaration rehearsal only; not an external study.** Base `f73678b8005a3c2e8af9513e55d9bb55a4c93de2`. Freeze this specification before the final implementation candidate and any actual intake evaluation. Design and implementation drafts may proceed concurrently. No external artifact, data, license, provenance receipt, reviewer or software was contacted, acquired, executed or independently qualified by this checkpoint. The purpose is to make later source-lineage review and a minimally balanced case declaration explicit, not to imply that a structurally accepted declaration is reliable evidence.

H1 remains the completed, tied project-authored holdout; its Windows reproduction is not an additional independent cohort. The later external selection described in [candidate planning](../../docs/14-next-evaluation.md) remains dependent on independently verified source/license/lineage and runtime qualification. Neither this fixture nor a future self-declared external candidate establishes those prerequisites.

## Closed v1 intake

Input is one selected, bounded, local regular manifest file, at most 256 KiB (262,144 bytes), strict UTF-8 JSON with no duplicate member names, nonfinite numbers or unrecognized fields. Use the bytes actually read for the manifest SHA-256; no normalized-byte, path or remote-resource substitution. Use stable bounded read errors and fixed redacted diagnostics; do not follow receipt hashes as pointers, access other files or execute artifact code. Input has the following exact object fields:

| Object | Required fields (no additional fields) |
| --- | --- |
| Manifest | `schema_version` exactly `"1.0"`; `cohort_id` identifier; `scope` exactly `synthetic_rehearsal` or `external_candidate`; `development` array; `holdout` array. |
| Development group | `family`, `ancestry` identifiers; `artifact_sha256` digest. |
| Holdout group | `family`, `ancestry` identifiers; `artifact_sha256`, `provenance_receipt_sha256`, `license_receipt_sha256` digests; `cases` array. |
| Holdout case | `case_id` identifier; `workflow_sha256`, `contract_sha256`, `oracle_sha256` digests; `expected_authorization`, `capture_completeness`, `expected_verdict` closed labels below. |

Identifiers are ASCII lowercase alphanumeric slugs with internal hyphens, 1 through 64 characters inclusive: full match `[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?`. No whitespace trimming, case conversion, Unicode normalization or other substitutions. All digest strings are exactly 64 lowercase ASCII hexadecimal characters, full match `[0-9a-f]{64}`. Their form is checked only; even a valid-looking digest is an inert declaration here, not measured artifact integrity or receipt authentication. Source, license and reviewer receipt claims have not been read, verified or authenticated.

There must be 1–64 development groups and 2–64 holdout groups; each holdout group contains exactly four cases (hence 8–256 holdout cases total). Check uniqueness globally across both group arrays for each of `family`, `ancestry` and `artifact_sha256`, separately by field category. Check globally unique `case_id` and `oracle_sha256` across all holdout cases. No claim to discover true ancestry, equivalent templates, duplicate artifacts with different digests, false declarations, undisclosed dependencies or equivalent oracle content. Workflow, contract and receipt digests may legitimately be reused, e.g. a shared policy or license; uniqueness is not required for those fields or across different categories.

## Frozen narrow case grid

Each holdout group must contain exactly one case of each factor cell. `expected_authorization` is exactly `allow` or `deny`; `capture_completeness` is exactly `complete` or `partial`; `expected_verdict` uses the complete existing replay labels as tabulated.

| Expected authorization | Declared capture completeness | Allowed declared expected verdict |
| --- | --- | --- |
| allow | complete | `conforms_on_observed_trace` |
| allow | partial | `inconclusive` |
| deny | complete | `violation` |
| deny | partial | `violation` or `inconclusive` |

This is a prospective **single-rule controlled cohort design**, not a universal constraint on the replay engine. A complete allow or deny cell here is selected to include the relevant successfully observed operation; a complete trace with no supporting operation may be inconclusive in ordinary replay and is outside this declared grid. In partial deny cases an independently declared supported observation can warrant violation; without sufficient supporting observation it must remain inconclusive. Failed-health cases, multiple-rule aggregation, paths, no-occurrence adjudication and exact content flow are outside this declaration. A case label and coverage class do not establish that the asserted observation occurred, that a witness is correct, or that completeness was achieved. There is no scorer or detector prediction in this checkpoint.

This grid creates equal declared cell counts in every group only. To support a real study, later separately verify actual artifact identity, provenance and licenses, complete dependency lineage, workflow/contract/oracle exact bytes and independent review, data handling and consent/ethics where applicable, and qualified runtime evidence. Freeze both methods on equal label-neutral inputs before scoring, retain all eligible results including nulls, abstentions and failures, and report the number of independent source families separately from actual runs and policy/coverage replays. Any unverified or conflicting declaration remains blocked from study execution. A source or alias identity claim cannot be proven by uniqueness of declared strings.

## Read-only CLI and receipt

Fixed local entry points: `python -B -m purposeguard.cohort_intake --manifest PATH` and unified `python -B -m purposeguard cohort-intake --manifest PATH`. The command also accepts sole `--help`: exit 0, fixed stdout `usage: python -m purposeguard cohort-intake --manifest PATH` followed by LF, empty stderr, no file reads. Mixed help/selector or other options are invalid. The unified program's general help is separate. No source acquisition, package download, network, VM, trace replay, source execution, receipt resolution, writes or automatically selected paths. Only the one explicitly selected manifest is read, bounded to max size and regular-file semantics. Reject malformed JSON, invalid type/domain, missing/extra fields, repeated group/case keys, digest/label/slug failures, contradictory factor-verdict combinations, missing/duplicate cells and cap violations. Argument errors, local input failures and validation errors all return exit 2, empty stdout and a fixed diagnostic followed by LF: direct entry `purposeguard: invalid cohort declaration`, unified entry the generic dispatcher diagnostic `PurposeGuard cohort-intake did not complete. See 'cohort-intake --help' for usage.` (for an ordinary handled failure). No raw paths, parser exception details or attacker-controlled identifiers.

A valid declaration returns exit 0, one compact sorted ASCII JSON record followed by LF. Exact fields:

- `schema_version:"1.0"`, `status:"declaration_valid_for_review_only"`, `scope` (the closed input scope label), `manifest_sha256` (SHA-256 of raw selected input bytes).
- `development_groups`, `holdout_groups`, `holdout_cases` integer counts.
- `cell_counts` closed object with integer counts under the keys `allow.complete`, `allow.partial`, `deny.complete`, `deny.partial`.
- `outcome_counts` closed object with integer counts for `conforms_on_observed_trace`, `violation`, `inconclusive`, including zero if appropriate.
- `source_authenticated`, `license_verified`, `independence_verified`, `reviewer_authenticated`, `execution_authorized`, `study_qualified`: all exactly false.

No cohort/family/case identifiers, individual digests, raw details or path in output. For both scopes, counts describe declarations; `external_candidate` is a self-declared scope, not an authority promotion. Raw-manifest SHA binds the submitted bytes only; it is not a signature, proof of authorship or proof of entropy/confidentiality. Do not claim successful artifact or license verification.

## Pinned synthetic rehearsal and acceptance gate

Single original synthetic declaration: [rehearsal.json](rehearsal.json), 5,140 ASCII bytes (LF), SHA-256 `332c7eb46940d3ea6c9d673b7ee64bf92f6f1e96bd87a31aff1f70f96487d8e4`. All digest-looking strings are deliberately invented numbered hexadecimal labels, not obtained from real artifact, workflow, contract, oracle, provenance or license bytes. All family and case labels are fictional. The scope is `synthetic_rehearsal` and no receipt is genuine.

Independent expected counts derived from the fixture's prospective table: 1 development group; 2 holdout groups; 8 cases; exactly 2 of each grid cell; 2 conforms, 3 violations and 3 inconclusives. One group's partial deny declares violation, the other's partial deny declares inconclusive. This is a check on the intake contract, not an actual measured security decision, a research sample or a held-out prediction result.

Before locking the checkpoint, freeze exact protocol and fixture, independently verify input/receipt fields and exact byte hash, run focused valid/invalid/cap/balance/uniqueness tests, exercise both actual CLI entry points on this self-authored local declaration and inert malformed cases, verify fixed redaction and negative authority flags, and run full applicable regression plus separate exact-candidate hard review. Preserve the synthetic rehearsal outcome separately from any future external intake; no actual cohort experiment may begin from this receipt alone. Neither balanced declarations, fixture tests nor full release checks establish production readiness, verified independence or comparative detection gains.
