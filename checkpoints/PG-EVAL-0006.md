# PG-EVAL-0006: external cohort declaration intake rehearsal

**Status: prospective until independently verified.** Base `f73678b`. The [cohort intake protocol](../benchmark/cohort-intake-v1/PROTOCOL.md) defines a bounded offline review of a declared evaluation cohort and its expected policy cells. It adds no externally sourced workload and does not rerun the existing H1 primary experiment.

The deliberately synthetic [rehearsal declaration](../benchmark/cohort-intake-v1/rehearsal.json) uses invented placeholder hashes, not evidence of actual artifacts, licenses, provenance, independence or qualified reviewers. Check the declared structure:

```sh
python -B -m purposeguard cohort-intake --manifest benchmark/cohort-intake-v1/rehearsal.json
```

The result must be review-only aggregate counts and an exact raw manifest fingerprint, with all authority flags false. Passing the structural check cannot qualify a cohort, approve execution, verify license rights, establish provenance or independently adjudicate expected outcomes.
