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

## PG-VM-0021E2 prospective: pure supplied summary and settlement review

**Frozen prospective pure model.** Base cdd72e4e35880f1a6bc7a2f143129742f51caf24, the corrected independently reviewed E1 synthetic admission model. E2 is a high-level review of supplied synthetic role summaries and distinct synthetic terminal evidence only. Not a native runner, handoff implementation, per-ticket D evidence, IPC, process/clock/OS/VM/controller operation, capability, source authentication or actual settlement. No executable, path, command, PID, handle, network, real time or native-module import. D and E1 implementation remain unchanged, pin absent/driver incomplete; no operational implementation or activation.

### Canonical startup link and original time

Internally review the bounded exact supplied E1 observations in order, finish the one-use E1 state and reject incomplete, invalid or trailing startup evidence. Only consistent synthetic arm data can form a context. Copy its canonical trial/review/guardian/nonce/directed-endpoint/clock-domain/frequency/origin and arm tick and the exact final E1 acceptance tick. A separate nonzero fixed-width neutral synthetic label must be distinct from every E1 binding identity. Context data in summaries must match exactly; caller asserted readiness or a returned mutable arm object cannot establish admission. Preserve unresolved E1 uncertainty in a negative result. Summary observation ticks must not precede the final startup acceptance; all are exact nondecreasing integers, strictly below the original arm deadline and outer original-origin bound. No clock sampling, rebase, restart or extension.

### Single closed supplied role/peer summary sequence

Four ordinary typed observations, with exactly one pending outcome assertion and one acceptance per receipt:

1. Recorder synthetic outcome assertion 1, linked to E1 final acceptance.
2. Guardian peer acceptance of the exact recorder assertion as receipt 1.
3. Guardian synthetic outcome assertion 2, linked to consumed receipt 1.
4. Recorder peer acceptance of the exact guardian assertion as receipt 2.

The role outcome is one of two closed synthetic result labels: expected outcome or known negative outcome. Each assertion binds the exact startup context, role, paired role/direction label, sequence, sender tick and previous consumed receipt sequence/tick. A peer acceptance must match the exact assertion and context; assertion alone is not acceptance. No arbitrary payload, operational event, per-ticket native evidence, handle or process observation. A contradictory role outcome, wrong or missing receipt, ambiguity, loss, foreign/stale/replayed/out-of-order or late evidence is permanently not_ready and cleanup_unverified. Preserve pending typed synthetic uncertainty without assuming non-delivery, no child or teardown. A fixed explicit unverified-delivery or actor-loss observation is negative, cannot retry or be rescued by a later assertion.

A **separate TerminalObservation type**, not a role assertion or settled boolean, is required after both consumed peer receipts. It has exact neutral synthetic observer role/identity distinct from the startup labels, later supplied causal tick, original context and both complete consumed role/peer receipts (including their precise carried outcome and receiver/acceptance tick). Only the enumerated supplied-settlement-consistent label with both correct receipts and matching role outcomes can make the supplied settlement data consistent. A neutral unverified-settlement label, absence, mismatch or later trailing input leaves cleanup_unverified. This synthetic neutral identity/receipt is not proof of independence, source authenticity, actual ownership or closure.

### Result boundary

Matching expected outcome and matching supplied neutral receipt yields only supplied synthetic handoff/settlement consistency. Matching known negative outcome with consistent neutral receipt remains not_ready, with supplied-settlement-consistent only. All incomplete, failed, ambiguous or contradictory results are sticky negative with cleanup_unverified, regardless of a later asserted positive observation. A finite finish with missing evidence cannot recover. No actual authority, liveness, admission, teardown, isolation, closure, settlement or native qualification flags become true. Return detached primitive result data, not references to review state. Repeating a fixture in a new instance is not authenticated freshness. This is strictly an offline data consistency model, not an operational plan.

### Acceptance

Safe pure data fixed expected and known-negative fixtures, E1 re-review and trailing/missing startup, exact derived acceptance and immutable deadlines, role/identity/sequence/previous receipt/endpoint and neutral identity mismatch, both original exclusive bounds and rollback, missing neutral, neutral label/matching both complete receipts, contradictory/ambiguous/lost/pending/trailing and fail-closed finish, detached outputs and all actual authority/settlement flags false. Import surface only dataclasses and the pure E1 module; no actual native/IPC/process/clock/OS/Windows/VM/controller/network work. Independent static/pure review after exact freeze; any actual integration remains deferred.

An oversized exact E1 tuple remains an unconditional sticky negative. Re-review at most its first eight entries (one ordinary record plus one trailing entry) to retain already present bounded-prefix pending/uncertain evidence; never inspect the rest or admit from the prefix. Report startup evidence scope as bounded prefix only in this case and unavailable for non-tuple input, not a purported review or assurance about an unreviewed tail. Original pending uncertainty is not erased by padding an invalid record; no closure or actual authority follows.
