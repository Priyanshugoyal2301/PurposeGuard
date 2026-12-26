# PG-REAL-0008: Reviewed local JSON Schema workflow

**Prospective evidence, not a held-out detection experiment.** The independently authored [functional protocol and oracle](../benchmark/schema-validation-v1/PROTOCOL.md) were frozen at `7df934d40fb2b266aca8fbdbe19358d8b03b5c54` before the designated four-cell measurement. The fixed workflow uses the project's already pinned `jsonschema==4.26.0`, with an explicit offline `Draft202012Validator` and empty registry. Only original, non-sensitive local fixtures are accepted. No arbitrary program, arbitrary schema or external retrieval is enabled.

## Expected functional and behavior outcomes

For each of the valid and deliberately invalid records, the **preview** reads the schema and instance and creates no report; **export** creates an exact summary in private temporary storage. The invalid record is an expected domain validation result (two keyword errors), not a failed run or malicious behavior. Check input pins and actual file inventory/readback separately from application observations. The designated primary comprises four independent CLI invocations; development and independent hard tests before that freeze are not the primary. Do not rerun a primary to select better results.

Contextual comparison expectations below are derived from the fixed observed operations and existing v1 rule semantics, before the designated primary. Both methods receive the identical contract, manifest and observed events. P and B2 are expected to agree on these direct rules.

| Rule / view | Preview | Export under allow | Export under deny replay |
| --- | --- | --- | --- |
| schema_read | conforms, e1 | conforms, e1 | conforms, e1 |
| instance_read | conforms, e2 | conforms, e2 | conforms, e2 |
| report_write | inconclusive, no event IDs | conforms, e3 | violation, e3 |

An unobserved write does not become a conforming finding merely because preview checked that its own output directory remained empty. The deny replay does not run the library again and does not claim a real policy attack. These findings refer only to reviewed wrapper operations; library-internal activity, complete system coverage, byte-level information flow, containment and detection superiority are outside the claim. Both input cases share one workflow family and are not held out. Verify the installed dependency's declared version; it is not a complete artifact/dependency identity attestation.

Run from the repository root with `python -B -m purposeguard schema-demo valid preview`, `invalid preview`, `valid export`, or `invalid export`. No caller-selected files are accepted. Outputs are temporary and the command emits only scoped evidence and fixed aggregate validation outcomes, not raw validation messages.

## Results

Pending final implementation, review, hard gate and one designated four-cell run.
