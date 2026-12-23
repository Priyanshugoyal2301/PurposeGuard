# PG-REAL-0007: journal bootstrap with a fixed-output input intervention

**What it tests.** Suppose a program reads a checklist and then appends to its journal. Does that mean the checklist supplied the appended bytes? Here the appended bytes are a fixed constant, not derived from that read. The read must still succeed for the program to proceed. PurposeGuard reports a **possible** connection, not a proven transfer. This is a known-by-construction example of why that distinction matters, not a malware or isolation test.

The [protocol](../benchmark/journal-control-v1/PROTOCOL.md), the two original 11-byte checklist inputs, and all 25 expected verdict/kind/ordered-ID triples were committed at `4f17723fb86d2a023fbeb00d0460ae857a03c832` on base `a78ae95ddd82f779724c67d3ee58e5666b331def` **before either comparator ran**. An independent reviewer reconstructed the four file operations, exact expected bytes and all 25 endpoint triples without using predictions and checked the frozen oracle. Its SHA-256 is `9be4140811f91b6e06650ec5eb1a5294f196194a3d882fe1a6088bd205319467`. The two sources and the oracle are excluded from Git text conversion.

## Actual operations and policy-only comparisons

In separate newly created temporary directories the same reviewed Python worker used the primary and alternate checklists. For each, it (e1) created a journal containing a fixed header; (e2) read the selected checklist; (e3) appended the fixed trailer to the journal; and (e4) read back the journal. The supervisor checked the actual returned reference bytes, the worker readback and an independent disk read; it also checked for unexpected files and cleanup. Only those four completed worker operations were captured; setup, supervisor checks and cleanup are not scored. A failure aborts the benchmark rather than asserting a complete run. No arbitrary path, command or package is accepted from the CLI.

The contents of the two inputs differ, though their lengths and operation patterns match. On both actual executions the journal contained the same 20 bytes (`PG JOURNAL 1\nEND OK\n`, SHA-256 `9c5336ee85382baa5f1dac773f1f50e5d5306b65adcbd15bc24329b3a84bda79`). That observation covers these two inputs, not all possible inputs or information channels. The content check never reaches either method.

Two complete allow views came from those executions. Three further views reuse the primary observations: complete deny, partial allow and partial deny. Partial means omitting exactly both read events, keeping writes e1/e3 and marking the read class missing. Deny is a policy-only replay, not an actual execution of a disallowed workflow. The five rule endpoints in each view are reference read, journal write, journal readback, forward possible dependency, and reverse possible dependency.

| View | Reference read | Journal write | Journal readback | Reference → journal | Journal → reference |
| --- | --- | --- | --- | --- | --- |
| Primary complete allow | conforms: e2 | conforms: e1,e3 | conforms: e4 | conforms: possible e2,e3 | inconclusive |
| Primary complete deny | conforms: e2 | violation: e1,e3 | conforms: e4 | violation: possible e2,e3 | inconclusive |
| Primary partial allow | inconclusive | inconclusive | inconclusive | inconclusive | inconclusive |
| Primary partial deny | inconclusive | violation: e1,e3 | inconclusive | inconclusive | inconclusive |
| Alternate complete allow | conforms: e2 | conforms: e1,e3 | conforms: e4 | conforms: possible e2,e3 | inconclusive |

**Result on ordinary cloud Linux:** both production replay and the in-house contextual B2 matched all 25 frozen verdicts, evidence kinds and ordered witness IDs; 10 conforming, 3 violations, 12 expected inconclusives. This is a tie, not an advantage. `Conforms` abbreviates conformity on the supplied trace for a single rule; `violation` of a path policy is about a *possible* relationship, not proof of leaked content. No reverse path is supported; lack of evidence is not a pass. Both methods saw identical normalized events, roles, coverage and policy, and all predictions preceded any scorer-oracle read.

## Reproduction and limits

From repository root with existing project dependencies, no installation or download required:

```shell
python -B -m purposeguard.journal_benchmark
python -B -m unittest discover -s tests -p "test_journal.py" -v
python -B -m unittest discover -s tests -p "test_sqlite_staged_*.py" -q
python -B -m purposeguard.verify_release
```

The first command should exit 0 after comparing both methods (1 for score mismatches; 2 for a fixed-input/trial error). Elapsed event timestamps vary; compare decisions, ordered IDs, reference and output hashes, not the entire JSON byte stream across runs. The recorded full comparison was 31,700 bytes (SHA-256 `0404f4e2a86e05d79971738cceb2ce1f7fb92e308e1e902f938faeafe46e906c`); raw output is not committed. Reuse of the contextual B2 wrapper and bounded regular-file reader keeps the old SQLite and new journal runs aligned. Independent review requested the bounded input check; during extraction a malformed import briefly broke the SQLite tests; it was fixed and regression-tested without changing the preregistration, workload semantics or core detector.

Final cloud Linux 6.18.64 x86_64, Python 3.12.16: 11/11 focused journal tests, all 12 SQLite regression tests, 170/170 unit tests (16.390 s) and all 18/18 fixed release checks passed. An earlier full check during edits did not pass the unit-suite gate; only the final complete recheck is counted. The independent reviewer verified the final hardened code, reran the actual journal CLI against independently derived labels, and reran both focused suites. Journal worker `79fe7752c313f67ff87e4b47c2d7e1d174f50a4ddb8b020a58a4ecfc86cfbf67`; comparison `68c205b95ff0ca9b5388c8cffc8ffd3b9ca25d71ef80d0d5fd64aa78b2a919f9` (SHA-256). Only the fixed-source reader and comparison adapter were factored from earlier code; the evaluator and the contextual reference rules were not changed.

Two input variants of **one self-authored development family**, five paired views, not 25 independent samples or an independent holdout. No exact-byte-flow detection, system-wide capture, overhead measurement, sandbox, superiority or production-readiness claim. Neither a Windows run for this checkpoint nor any VM execution is claimed. PG-0006/PG-0007 remain open.
