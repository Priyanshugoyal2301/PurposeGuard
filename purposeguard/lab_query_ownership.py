"""Pure, fail-closed review of the fixed PG-VM-0021A ownership transcript.

Event labels assert observations by trusted future collectors; they are not
authenticated facts, commands, process handles, or evidence of a live run.
"""
from dataclasses import dataclass

from .lab_watchdog import CloneIdentity, _tick_value, _uuid, parse_state

R, G = "recorder", "guardian"


@dataclass(frozen=True, slots=True)
class Binding:
    target: CloneIdentity
    run_epoch: str
    review_epoch: str
    qpc_hz: int
    arm: int


@dataclass(frozen=True, slots=True)
class Event:
    binding: Binding
    ordinal: int
    role: str
    kind: str
    ticket: int
    tick: int
    value: object = None


class _Invalid(ValueError):
    """Fixed, redacted evidence error."""


def _check(condition, reason):
    if not condition:
        raise _Invalid(reason)


def _key(b):
    _check(type(b) is Binding and type(b.target) is CloneIdentity, "invalid_binding")
    t = b.target
    _check(type(t.name) is str and len(t.name) == len("PurposeGuard-Qualification-0000")
           and all(_uuid(x) for x in (t.vm_uuid, t.disk_uuid, b.run_epoch, b.review_epoch))
           and len({t.vm_uuid, t.disk_uuid, b.run_epoch, b.review_epoch}) == 4,
           "invalid_binding")
    CloneIdentity(t.name, t.vm_uuid, t.disk_uuid)
    _check(_tick_value(b.arm) and _tick_value(b.qpc_hz) and b.qpc_hz > 0
           and _tick_value(b.arm + 10 * b.qpc_hz), "invalid_clock")
    return t.name, t.vm_uuid, t.disk_uuid, b.run_epoch, b.review_epoch, b.qpc_hz, b.arm


def _counts(value, total):
    _check(type(value) is tuple and len(value) == 2
           and all(type(n) is int for n in value) and value == (total, 0),
           "job_accounting_unverified")


class _Trace:
    def __init__(self, binding, events):
        self.key = _key(binding)
        _check(type(events) is tuple and 0 < len(events) <= 80, "invalid_length")
        self.b, self.events = binding, events
        self.i, self.tick, self.role = 0, binding.arm, G

    def next(self, role, kind, ticket=0, *, payload=False):
        _check(self.i < len(self.events), "incomplete_evidence")
        e = self.events[self.i]
        _check(type(e) is Event and _key(e.binding) == self.key, "wrong_binding")
        _check(type(e.ordinal) is int and e.ordinal == self.i + 1
               and type(e.role) is str and e.role == role
               and type(e.kind) is str and e.kind == kind
               and type(e.ticket) is int and e.ticket == ticket, "out_of_sequence")
        # The arm belongs to the guardian. Reject unresolved cross-actor edges,
        # and recorder observations whose upper uncertainty touches expiry.
        _check(_tick_value(e.tick) and e.tick >= self.tick
               and (role == self.role or e.tick - self.tick > 1)
               and e.tick - self.b.arm + int(role == R) < 10 * self.b.qpc_hz,
               "invalid_clock")
        _check(payload or e.value is None, "unexpected_payload")
        self.i, self.tick, self.role = self.i + 1, e.tick, role
        return e.value

    def code(self, role, kind, ticket=0):
        value = self.next(role, kind, ticket, payload=True)
        _check(type(value) is int and 0 <= value <= 0xFFFFFFFF, "invalid_exit_code")
        return value

    def ticket(self, n, prior_end):
        self.next(R, "grant", n)
        start = self.tick
        self.ticket_started = start
        if n == 2:
            _check(4 * (start - prior_end) >= self.b.qpc_hz, "unspaced")
        self.next(G, "create_pending", n)
        self.next(G, "created_in_job", n)
        self.next(R, "bound_duplicate_ack", n)
        raw = self.next(G, "stdout_complete", n, payload=True)
        _check(type(raw) is bytes and len(raw) <= 65536, "invalid_output")
        self.next(G, "pipes_eof_stderr_empty", n)
        code = self.code(G, "client_joined", n)
        _check(self.code(R, "client_joined", n) == code, "exit_disagreement")
        self.next(G, "assignment_sealed_handles_closed", n)
        self.next(R, "duplicate_closed", n)
        _counts(self.next(R, "job_settled", n, payload=True), 1)
        _check(self.tick - start < 2 * self.b.qpc_hz, "query_deadline")
        if code:
            return "client_nonzero"
        try:
            state = parse_state(raw, self.b.target)
        except ValueError:
            raise _Invalid("invalid_observation") from None
        return None if state == "poweroff" else "unexpected_vm_state"

    def token(self, role, kind, token=None):
        value = self.next(role, kind, 3, payload=True)
        _check(type(value) is bytes and len(value) == 16 and any(value)
               and (token is None or value == token), "invalid_challenge")
        return value

    def evaluate(self):
        for n in (1, 2, 3):
            _counts(self.next(R, "private_job_empty", n, payload=True), 0)
        self.next(G, "primary_unsignalled")
        end, primary_joined, token = None, False, None
        first_start = None
        for n in (1, 2, 3):
            if n == 3:
                self.next(G, "primary_still_unsignalled")
                self.next(R, "both_alive")
                self.next(R, "primary_exit_requested")
                _check(self.tick - first_start < 5 * self.b.qpc_hz, "stale_before_fault")
                self.next(G, "primary_signalled")
                _check(self.code(R, "primary_joined") == 0, "primary_loss_unverified")
                primary_joined = True
                token = self.token(R, "fresh_post_join_challenge")
                self.token(G, "challenge_accepted", token)
            failure = self.ticket(n, end)
            end = self.tick
            if n == 1:
                first_start = self.ticket_started
            if failure:
                break  # no further grant or positive reply after a known failure
        if not failure:
            self.token(G, "query_reply", token)
            self.token(R, "reply_received", token)
            _check(self.tick - self.ticket_started < 5 * self.b.qpc_hz, "stale_reply")
        self.next(R, "admissions_closed")
        self.next(G, "permanent_query_idle")
        if not primary_joined:
            # In a known early observational negative, the primary still needs
            # its distinct cooperative exit request and independent clean join.
            self.next(R, "primary_cleanup_requested")
            _check(self.code(R, "primary_cleanup_joined") == 0, "primary_loss_unverified")
        _check(self.code(R, "guardian_joined") == 0, "guardian_loss_unverified")
        for job in (1, 2, 3):
            _counts(self.next(R, "terminal_job_accounting", job, payload=True), int(job <= n))
        self.next(R, "owned_resources_closed")
        _check(self.i == len(self.events), "trailing_evidence")
        return failure


def review_query_ownership(binding, events):
    """Review one finite, supplied transcript. No clock, live state or authority.

    Wrong/incomplete ownership is never rescued by a later assertion. A known
    negative can have independently consistent cleanup without trial success.
    Whole-envelope replay is deterministic, not an additional observation.
    """
    cleanup = "cleanup_unverified"
    try:
        failure = _Trace(binding, events).evaluate()
        cleanup = "supplied_ownership_settled"
    except _Invalid as exc:
        failure = str(exc)
    except (AttributeError, ValueError):
        failure = "invalid_binding"
    return {"result": "not_ready" if failure else "supplied_evidence_consistent",
            "reason": failure, "cleanup": cleanup, "scope": "offline_query_ownership_v1",
            "vm_touched": False, "controller_invoked": False, "source_authenticated": False,
            "isolation_verified": False, "shutdown_confirmed": False, "launch_authorized": False,
            "stop_authorized": False, "qualification_ready": False}
