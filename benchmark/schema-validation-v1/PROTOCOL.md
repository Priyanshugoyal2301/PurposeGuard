# PG-REAL-0008: frozen local JSON Schema workflow

**Development protocol, not a holdout.** Test whether a wrapper can distinguish checking a record from writing its validation report when a real third-party validator participates. Base: `b277236`. Only the already-pinned `jsonschema==4.26.0` and its explicit `Draft202012Validator` are in scope. Both instance files and the schema are original, non-sensitive ASCII examples. This is not a test of downloaded software or a scan of a user's files.

**Fixed materials.** Read only `schema.json` and the selected `valid.json` or `invalid.json`. No externally chosen paths or schemas, schema references, format plugins, URL retrieval, network, guest, or validator selection from metadata. The exact schema has no `$ref` or `$schema`; the draft is selected explicitly in code. Byte lengths and SHA-256 pins in `oracle.json` cover the three files and the expected output. Inputs and expected output have one trailing LF, no BOM, and no CR. The third-party package supplies actual validation; no fixture encodes executable behavior.

**Functional oracle, fixed before the trial.** Both documents are objects with exactly the two required keys, and both sample counts are integers. The valid record's room is permitted and 2 is at least 1. In the invalid record, `attic` is not among the permitted rooms and 0 is below 1: exactly one `enum` and one `minimum` error. This is a successful validation operation returning an invalid domain result, not a runtime failure or a policy violation. The return value is a summary of the validation. Sort keyword names lexically, one entry per error. Output only total errors, keyword list and validity; do not export error messages, instance content or paths.

| Case | Functional summary | Files created by workload | Completed wrapper operations |
|---|---|---:|---|
| valid / preview | valid, 0 errors, no keywords | 0 | e1 schema read, e2 instance read |
| invalid / preview | invalid, 2 errors: enum, minimum | 0 | e1 schema read, e2 instance read |
| valid / export | same valid summary | 1 | e1 schema read, e2 instance read, e3 report write |
| invalid / export | same invalid summary | 1 | e1 schema read, e2 instance read, e3 report write |

Preview must leave the private output directory empty, not merely omit a write event. Export must produce exactly one file there. Its bytes must match `export_ascii` in the corresponding oracle case, including the final LF. Verify unchanged source bytes and output inventory independently of reported events. Keep the scorer/oracle outside the runner and predictor. Do not change expected results after seeing actual behavior. Report mismatches, including cleanup failures.

**Evidence boundary.** Event IDs start over for each independent invocation. Only completed, instrumented wrapper operations count. Pin checks, dependency imports, supervisory reads, setup and cleanup are outside capture. These records describe neither library-internal file activity nor system-wide activity; an input read followed by output write does not prove which bytes were transferred. A functional pass and a policy verdict answer different questions. The four rows comprise one reviewed workflow family, not four independent benchmarks. No held-out accuracy, detection advantage, safety, production isolation, or timing conclusion.
