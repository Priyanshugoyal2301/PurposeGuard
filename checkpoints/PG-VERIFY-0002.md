# PG-VERIFY-0002: bounded full-suite verification deadline

The two reviewed cloud checkpoints PG-VM-0004 and PG-VM-0005 were restored on the original Windows development laptop from a SHA-256-verified incremental Git bundle. Windows Python 3.11.9 direct unit discovery passed 135/135 in 262.439 seconds. The first combined verification returned 17/18, with only unit_suite false; its fixed 180-second deadline was shorter than the independently observed direct suite runtime. The other 17 gates passed. No source or safety checks were skipped.

Only the exact fixed unittest discovery command now receives a finite 600-second timeout. Every other fixed invocation retains 180 seconds. The child output bounds, expected exit and result checks, failure semantics, guest resource bounds and execution authorization remain unchanged. A new regression verifies the exact command, all other registered commands, and a near-miss tuple. Independent code review matched both file hashes and found no blockers.

Observed after the correction:
- Ordinary Linux 6.18.64 / Python 3.12.16: 5 focused tests, 17 smoke checks, all 18 full offline verification checks passed.
- Target Windows Python 3.11.9: 5 focused tests passed; actual `python -B -m purposeguard verify` passed all 18 full checks including unit_suite, exit 0. Prior direct 135 tests and the additional timeout regression are distinct recorded observations.
- No actual guest was accessed during these checks. The guest scope and isolation, resource enforcement and bounded evidence export qualification remain separate pending milestones. No broader execution or deployment is authorized.
