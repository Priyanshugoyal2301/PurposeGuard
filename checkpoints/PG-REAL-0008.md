# PG-REAL-0008: Reviewed local JSON Schema workflow

**Verified ordinary-Linux development experiment, not a held-out detection experiment.** The independently authored [functional protocol and oracle](../benchmark/schema-validation-v1/PROTOCOL.md) were frozen at `7df934d40fb2b266aca8fbdbe19358d8b03b5c54` before the designated four-cell measurement. The fixed workflow uses the project's already pinned `jsonschema==4.26.0`, with an explicit offline `Draft202012Validator` and empty registry. Only original, non-sensitive local fixtures are accepted. No arbitrary program, arbitrary schema or external retrieval is enabled.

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

Exact integrated candidate `34d7247c1edf524439e00d0c45e8798feebfa14d`, source blob `9ec0f50d6e787de953d78a8bb54a7811affd2166`, tests `33adf614ad01c3306898e3c6ea85ab52e10e4a95`, and dispatcher `a503a70f3e143617673e738deb31063a5d6e53f7`. The policy expectations were committed separately at `33e6ec3` before the four designated runs. Verified existing `jsonschema` version 4.26.0 on ordinary Linux 6.18.64 x86_64 / Python 3.12.16. Development and hard testing used distinct self-authored fixtures or non-executing failure cases, not the designated cases.

| Verification | Observed outcome |
| --- | --- |
| `python -B -m unittest discover -s tests -p test_schema_validation_trial.py -q` | 10/10 |
| Independent normal QA | 46/46 developmental and refusal checks |
| Independent security review | 77/77 fault/dev and CLI checks plus 6 fixture/environment preflight checks |
| Independent exact-candidate hard QA | 68/68 scenarios including eight genuine separate-development validation runs |
| `python -B -m unittest discover -s tests -q` | 431/431 |
| `python -B -m purposeguard.verify_release` | 20/20, exit 0 |

The four designated `schema-demo` invocations were run exactly once after the frozen candidate passed those gates, all exit 0 and empty stderr. Separate independent review checked strict duplicate-free receipt syntax, all actual summaries, manifest scope, ten completed observed operations, exact input pins and oracle, output readbacks, and each method's evidence. Raw receipts retained privately.

| Actual case | Validity / keyword errors | Output |
| --- | --- | --- |
| valid preview | valid / 0 | no output |
| valid export | valid / 0 | 45-byte exact summary, SHA-256 `ef3e60ddec129f9cf07a8021b07e0adc99cbfc76f0b8cdf9d516427e1eb8de26` |
| invalid preview | invalid / enum, minimum (2) | no output |
| invalid export | invalid / enum, minimum (2) | 62-byte exact summary, SHA-256 `87e1b0d2771aa1b161c278bfdd848312776219d0fe6af822262d5894e1668dae` |

Both methods matched all 18 paired direct-rule results across six policy views (four actual workflow instances, two replay-only deny projections): 14 conforming, two inconclusive and two policy-only violations per method, with expected e1/e2/e3 or empty evidence references. This is a tie on the small, dependent development cases, not superior detection. Both previews were functionally successful while the absent report-write finding appropriately remained inconclusive. The designated raw JSON receipt digests (not authentication) are:

| Case | Bytes | SHA-256 |
| --- | ---: | --- |
| valid preview | 2775 | `5d91d8937003a3c9f66809a6db373d8b956724062d858b6a2846666b5e83b2f1` |
| valid export | 4580 | `a24c5ffc68658b8582b21c8aa88eedbe6652ba215889251f1037f23c006b1606` |
| invalid preview | 2801 | `79d16c13862eda2b36aac5df9c2abfd0fe6f382d49e3535cbe2e369ae774f1e7` |
| invalid export | 4609 | `3f7c310889e5e86035ef5cf48971ef741c7b3c894334d02793f858fe5620e1ed` |

The receipt includes wrapper-reported checks and scoped observations; it does not embed complete artifact/dependency identity, source authentication or authenticated transport. No Windows, VM, arbitrary software or real network execution occurred. Windows regression and broader runtime isolation remain separate gates.
