# PG-EVAL-0006: external cohort declaration intake rehearsal

**Status: implemented and independently verified on ordinary Linux (December 26, 2026); Windows verification pending.** Base `f73678b`. The [cohort intake protocol](../benchmark/cohort-intake-v1/PROTOCOL.md) defines a bounded offline review of a declared evaluation cohort and its expected policy cells. It adds no externally sourced workload and does not rerun the existing H1 primary experiment.

The deliberately synthetic [rehearsal declaration](../benchmark/cohort-intake-v1/rehearsal.json) uses invented placeholder hashes, not evidence of actual artifacts, licenses, provenance, independence or qualified reviewers. Check the declared structure:

```sh
python -B -m purposeguard cohort-intake --manifest benchmark/cohort-intake-v1/rehearsal.json
```

The result must be review-only aggregate counts and an exact raw manifest fingerprint, with all authority flags false. Passing the structural check cannot qualify a cohort, approve execution, verify license rights, establish provenance or independently adjudicate expected outcomes.

## Exact verified result

Protocol/fixture frozen at `62026ac91f2c44ddf0f1c028c335ecd988e3c33b` before the final candidate. Exact candidate `f1a0ed73b9c7de79d7e13d00a493adde95673ac7`, source SHA-256 `58365eaad190e914808a264b8dedfefc4eee044eba3603bfa65adeb6acef628b`. Actual direct and unified invocations on the pinned 5,140-byte synthetic manifest (SHA-256 `332c7eb46940d3ea6c9d673b7ee64bf92f6f1e96bd87a31aff1f70f96487d8e4`) both exited 0 with byte-identical 582-byte canonical ASCII JSON plus LF (SHA-256 `0eac431a9b5e9d0e077f82a979dbb79990ed1c34c93c594a61781507c7f687f7`) and no stderr. Independent expected receipt: one development group, two fictional holdout groups, eight declared cases, exactly two per factor cell; expected labels two `conforms_on_observed_trace`, three `violation`, three `inconclusive`. All six source, license, independence, reviewer, execution and study-qualification flags were false. These are declared labels, not predictions or actual security findings.

Independent focused QA 12/12; methodology 263/263; independent protocol/security 256/256; separate final hard tester on a fresh exact clean extraction 867/867 assertions. Actual direct/unified CLI parity, help/no-read, fixed invalid diagnostics, cross-group identity/case/oracle collisions, factor/verdict bijection, strict duplicate-member JSON and domain boundaries, 64+64 group / 256 case cap, exact 256 KiB manifest bound, local symlink/hardlink/FIFO/directory/linked-parent rejection and false authority flags checked. The synthetic and self-declared external scopes do not promote any authority. Tests also check the declared digest strings are not opened or fetched. All 534 Linux unit tests and 22/22 fixed release checks passed on Python 3.12.16 (separate discovery zero loader errors); the cohort and verifier test files also passed 12/12 and 11/11 on Python 3.13.5. Candidate source kit create/check verified 326 reviewed paths (no raw private results). No external data/package, source acquisition, license verification, network or guest/VM action, trace evaluation, actual sample collection, statistical comparison or H1 repetition occurred.

## Next research gate

The structural declaration is one prerequisite only. A later external cohort needs independently reviewed actual sources and exact bytes, license and provenance records, dependency closure and source-lineage evidence; freeze functional and evidence oracles against actual reviewed workflow and contract versions. The single-rule four-cell grid is intended for controlled observable cases, not every proposed workload or a universal engine rule. Independently qualify runtime/capture boundaries before execution, collect and score equal-input evidence against P and B2, and report null/tied outcomes. None of these prerequisites is satisfied by this synthetic rehearsal. No generalization, detection superiority or publication acceptance is established.
