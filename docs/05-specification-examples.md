# Schema and fixture illustrations

This document illustrates planned fixture behavior. The versioned structural schemas and complete example documents are in [schemas](../schemas/README.md); runtime evaluation remains unimplemented.

## Contract example
```json
{
  "schema_version": "1.0",
  "contract_id": "formatter.preview",
  "contract_version": "0.1.0",
  "workflow_id": "preview",
  "resource_roles": ["fixture_input", "fixture_output"],
  "expected_event_classes": ["file_read", "file_write"],
  "direct_rules": [
    {"id": "read_input", "operation": "file_read", "role": "fixture_input", "result": "success", "effect": "allow"},
    {"id": "preview_no_output", "operation": "file_write", "role": "fixture_output", "result": "success", "effect": "deny"}
  ],
  "path_rules": []
}
```
The export counterpart uses a distinct workflow and allow clause for successful fixture output writes. Workflow is selected in the run manifest. Resource labels remain identical in a comparison.

## Positive finding example
```json
{
  "run_id": "preview-trace-01",
  "rule_id": "preview_no_output",
  "verdict": "violation",
  "scope": "observed successful local output write",
  "evidence_kind": "observed",
  "event_ids": ["evt-02"],
  "run_health": "complete",
  "limitation": "Does not establish which input bytes influenced the output."
}
```

## Golden cases
| Case | Observed input | Expected |
| --- | --- | --- |
| Preview | Read fixture input and successfully write local output | Direct violation, report link to write event |
| Export | Same operations and resource labels | Conforms on observed trace |
| Missing write observation class | Marked partial, no supported write result | Inconclusive for output clause |
| Failed write | Write event records failed result | Not a successful write violation; a separately declared attempt policy may differ |
| Matched events A/B | Same observable metadata, oracle differs on content dependency | Inconclusive exact dependency for both |
| Conflicting rules | Two overlapping direct clauses with opposing effects | Reject contract |
| Truncated report input | Dangling event or unsupported schema | Validation failure; no successful conformance outcome |
