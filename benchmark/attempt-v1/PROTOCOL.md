# Controlled CPython open-attempt sidecar pilot (predeclared)

Purpose: discriminate observed open attempts from explicit completed file operations. The experiment is restricted to a fresh child Python process executing reviewed self-authored code with fixed modes and a private temporary directory. It accepts no user-selected path, arbitrary command, or unreviewed package. No network, system-wide observation, sandbox or enforcement claim. CPython audit hooks report an open event, not the success of opening or subsequent reads/writes. See https://docs.python.org/3/library/audit_events.html and https://docs.python.org/3/library/sys.html#sys.addaudithook.

## Frozen expectations before measurement
- Success: scoped input and output open-attempt records, separate explicit completed read and write outcomes, expected benign artifact verified.
- Missing: scoped missing-input open attempt and a wrapper failure; no completed read or write or output.
- Open without read: input open attempt and explicit acknowledgment that open succeeded but read was not performed; no completed read or write or output.
- Coverage: use bounded alias-only records (no raw paths or args), registration/sanity checks and a dropped-record indicator. A dropped/ambiguous sidecar cannot support a complete sidecar claim. A child timeout, invalid result or setup error produces a sanitized failure, not a positive result. Ensure direct child is waited for and temporary storage cleaned.

The sidecar is separate from v1 authorization events. It is never normalized as successful file_read/file_write, and no audit-only record changes a detector verdict. The explicit wrapper outcome is scoped to the reviewed operation boundary. Counters describe the chosen aliases only. Match by mode/alias in the fixed workload, not general OS attribution. Record platform and Python version; report discrepancies without modifying expected categories afterward.
