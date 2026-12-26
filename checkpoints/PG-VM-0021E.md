# PG-VM-0021E1: offline startup admission, synthetic evidence only

**Frozen prospective pure model.** Base 4415ec7ca29ec4c252cc3fbbe92a9707393b8924 (disabled D fixed native-marshaling source and mock handoff). This checkpoint validates one finite synthetic pre-arm startup/ready/arm evidence sequence. It is not native startup, IPC, a driver, a process/handle/target capability, source authentication, provenance or authorization. It imports no live binding, clock, observer or OS interface; no executable/path/PID/command, CLI, native API, controller, VM, files or network. D remains unchanged, activation pin absent and driver incomplete. E2 role supervision and any future actual native trial require separate review and authorization.

## Fixed evidence and time

One frozen binding carries distinct nonzero fixed-width synthetic trial, review, guardian, clock-domain, nonce and two endpoint identities. Endpoint direction is exact: recorder-to-guardian and guardian-to-recorder. Values are opaque synthetic labels, never addresses, handles or OS identities. All roles, ordinals, message sequences, integer ticks/frequency, endpoint directions and message fields are exact closed types. A positive startup witness is a typed supplied observation of the bound synthetic guardian by the recorder; it is not a caller ready Boolean, proof of actual process liveness or permission. Copy the canonical binding and accepted/pending data to immutable values; no caller mutation can rebase the model.

One original pre-arm origin and frequency in an exact clock domain; all supplied observation ticks are nonnegative, monotonic nondecreasing, at or after the origin and strictly earlier than origin + five times frequency. At the exact boundary or later fail closed. Ordinal and accepted-receipt links enforce causal ordering even when discrete supplied ticks are equal; equal ticks are not real-world ordering or clock synchronization proof. Reject overflow of the bounded signed tick domain, malformed or mismatching binding, clock/domain/frequency, rollback, future/incorrect message tick or wrong role/endpoint. Never rebase or extend a lifetime; the synthetic arm is once fixed at its assertion tick, only consistent after its exact acceptance. Its prospective ten-second review deadline remains within the outer original-origin fifteen-second bound. No actual clock sample or scheduling/return guarantee.

## One-use mutually witnessed sequence

The fixed order (seven observations) is:

1. Recorder records one supplied positive synthetic startup witness for the exact guardian.
2. Guardian asserts READY (message sequence 1, guardian-to-recorder endpoint).
3. Recorder accepts that exact asserted message as receipt 1, matching immutable binding, direction, nonce, sequence, sender and sender tick.
4. Recorder asserts READY (sequence 2, recorder-to-guardian), linked to the exact consumed receipt 1.
5. Guardian accepts it as receipt 2. The two distinct ready assertions and peer acceptances, not a ready flag or single sender assertion, are required for mutual readiness.
6. Recorder asserts ARM (sequence 3, recorder-to-guardian), linked to receipt 2 and only after both readiness receipts. The original proposed arm tick is fixed once, at this assertion.
7. Guardian accepts the exact ARM as receipt 3. Only then is the supplied synthetic arm data consistent.

Each message carries the exact trial/guardian/epoch/nonce, sequence, role/direction/endpoint, sender tick, and prior consumed receipt sequence/tick. The first READY links the synthetic witness receipt sequence 0 (observation ordinal 1) and its tick; next READY links accepted sequence 1, ARM links accepted sequence 2. Sender assertion alone is not receiver acceptance. There is exactly one pending assertion and one consumption per receipt; no replay, extra observation, second arm, retransmit, arbitrary payload or alternate route. Wrong/out-of-sequence/malformed/foreign/stale/repeated or missing evidence cannot imply completion. Separate typed unverified-delivery observation for an exact pending assertion preserves the original pending synthetic record and possible peer receipt, never promotes to success or proves nonreceipt. A supplied ambiguous startup/actor observation fails closed. Invalid/incomplete state remains not_ready; after any invalid/ambiguous observation, failure is sticky and further inputs never retry or recover it. No inference of actual admission, closure, teardown or liveness; no action/authority flags are ever true.

## Acceptance scope

Focused tests of fixed inert happy path, pre-arm deadline boundary ±1, rollback and clock-domain/frequency/origin changes, role/epoch/nonce/direction/endpoint/sequence/receipt mismatch, same endpoints, missing/reordered/duplicate/replayed/out-of-phase messages, unverified delivery and terminal negative/authority flags. Unit tests exercise only synthetic typed data; no actual IPC, native APIs, process creation, VM/controller or network work. Pure supplied evidence consistency is not a live or production qualification. Preserve frozen exact source/test hashes, existing benign offline gates and independent pure-model review before any later E2.

The internally accepted synthetic arm is stored as canonical immutable primitives; each report emits a separately detached value. Mutating a returned report or its detached arm cannot change the original accepted tick, deadline, outer bound or subsequent review state. This is a pure result-integrity property, not a security sandbox or source-authentication claim.
