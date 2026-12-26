"""PG-VM-0021E1: one-use review of supplied synthetic pre-arm evidence only.

No live clock, IPC, path, executable, process, handle, VM or native interface.
The data labels are not abilities, authenticated identities or provenance.
"""
from dataclasses import dataclass

R, G = "recorder", "guardian"
_MAX_TICK = (1 << 63) - 1


@dataclass(frozen=True, slots=True)
class Endpoint:
    label: bytes
    sender: str
    receiver: str


@dataclass(frozen=True, slots=True)
class Binding:
    trial: bytes
    review: bytes
    guardian: bytes
    clock_domain: bytes
    nonce: bytes
    recorder_to_guardian: Endpoint
    guardian_to_recorder: Endpoint
    frequency: int
    origin: int


@dataclass(frozen=True, slots=True)
class Message:
    binding: Binding
    sequence: int
    kind: str
    sender: str
    receiver: str
    endpoint: bytes
    nonce: bytes
    sent_tick: int
    previous_receipt: tuple


@dataclass(frozen=True, slots=True)
class Observation:
    binding: Binding
    ordinal: int
    role: str
    kind: str
    tick: int
    message: Message | None = None


@dataclass(frozen=True, slots=True)
class SyntheticArm:
    """Immutable supplied-data result, never a launch/arm capability."""
    binding_key: tuple
    arm_tick: int
    deadline: int
    outer_deadline: int


class _Invalid(ValueError):
    pass


def _require(ok, reason):
    if not ok:
        raise _Invalid(reason)


def _id(value):
    return type(value) is bytes and len(value) == 16 and any(value)


def _tick(value):
    return type(value) is int and 0 <= value <= _MAX_TICK


def _role(value):
    return type(value) is str and value in (R, G)


def _endpoint(value, sender, receiver):
    _require(type(value) is Endpoint and _id(value.label) and _role(value.sender)
             and _role(value.receiver) and value.sender == sender and value.receiver == receiver,
             "invalid_endpoint")
    return value.label


def _binding_key(b):
    _require(type(b) is Binding, "invalid_binding")
    ids = (b.trial, b.review, b.guardian, b.clock_domain, b.nonce,
           _endpoint(b.recorder_to_guardian, R, G), _endpoint(b.guardian_to_recorder, G, R))
    _require(all(_id(x) for x in ids) and len(set(ids)) == len(ids), "invalid_binding")
    _require(_tick(b.frequency) and b.frequency > 0 and _tick(b.origin)
             and _tick(b.origin + 15 * b.frequency), "invalid_clock")
    return ids + (b.frequency, b.origin)


# Each ordinal has exactly one ordinary supplied event and role.
_STEPS = (("startup_positive", R, 0), ("asserted", G, 1), ("accepted", R, 1),
          ("asserted", R, 2), ("accepted", G, 2), ("asserted", R, 3), ("accepted", G, 3))


class StartupAdmission:
    """One bounded, mutable review state over immutable synthetic data.

    Complete or failed instances cannot admit a new sequence. Reconstructing
    the same fixture in a different instance is not a fresh observation.
    """
    def __init__(self, binding):
        self._key = None
        self._failure = None
        self._ordinal = self._sent = self._accepted = 0
        self._last = None
        self._receipt = self._pending = None
        self._proposed_arm = self._arm = None
        self._uncertain = False
        try:
            self._key = _binding_key(binding)
            self._last = self._key[-1]
        except _Invalid as exc:
            self._failure = str(exc)
        except (AttributeError, TypeError, ValueError):
            self._failure = "invalid_binding"

    def _same_binding(self, b):
        _require(_binding_key(b) == self._key, "wrong_binding")

    def _message(self, m, sequence):
        _require(type(m) is Message, "invalid_message")
        self._same_binding(m.binding)
        _require(type(m.sequence) is int and m.sequence == sequence and 1 <= sequence <= 3
                 and type(m.kind) is str and _role(m.sender) and _role(m.receiver)
                 and _id(m.endpoint) and _id(m.nonce) and _tick(m.sent_tick)
                 and type(m.previous_receipt) is tuple and len(m.previous_receipt) == 2
                 and type(m.previous_receipt[0]) is int and _tick(m.previous_receipt[1]),
                 "invalid_message")
        sender, receiver = (G, R) if sequence == 1 else (R, G)
        endpoint = self._key[6] if sequence == 1 else self._key[5]
        _require(m.sender == sender and m.receiver == receiver and m.endpoint == endpoint
                 and m.nonce == self._key[4] and m.kind == ("arm" if sequence == 3 else "ready"),
                 "wrong_message")
        return (m.sequence,m.kind,m.sender,m.receiver,m.endpoint,m.nonce,m.sent_tick,m.previous_receipt)

    def _observe(self, e):
        _require(self._arm is None and self._ordinal < len(_STEPS), "trailing_evidence")
        _require(type(e) is Observation, "invalid_observation")
        self._same_binding(e.binding)
        _require(type(e.ordinal) is int and e.ordinal == self._ordinal+1
                 and _role(e.role) and type(e.kind) is str, "out_of_sequence")
        hz,origin = self._key[-2:]
        _require(_tick(e.tick) and self._last <= e.tick and 0 <= e.tick-origin < 5*hz,
                 "invalid_clock")
        kind, role, seq = _STEPS[self._ordinal]

        if e.kind == "startup_unverified":
            _require(self._ordinal == 0 and e.role == R and e.message is None, "out_of_sequence")
            self._uncertain = True
            self._failure = "startup_unverified"
        elif e.kind == "actor_unverified":
            _require(e.message is None, "invalid_observation")
            self._uncertain = True
            self._failure = "actor_unverified"
        elif e.kind == "delivery_unverified":
            _require(kind == "accepted" and self._pending is not None
                     and e.role == self._pending[2]
                     and self._message(e.message,seq) == self._pending, "out_of_sequence")
            self._uncertain = True
            self._failure = "delivery_unverified"
            # Preserve the exact pending sender assertion. Nothing here
            # establishes non-delivery or peer state.
        else:
            _require(e.kind == kind and e.role == role, "out_of_sequence")
            if kind == "startup_positive":
                _require(e.message is None, "invalid_observation")
                self._receipt = (0,e.tick)
            elif kind == "asserted":
                m = self._message(e.message,seq)
                _require(self._pending is None and m[6] == e.tick and m[7] == self._receipt
                         and self._sent == self._accepted == seq-1, "receipt_unverified")
                if seq == 3:
                    _require(self._accepted == 2 and self._proposed_arm is None, "arm_unverified")
                    self._proposed_arm = e.tick
                self._pending = m
                self._sent += 1
            else:
                _require(self._pending is not None and self._message(e.message,seq) == self._pending
                         and self._sent == seq and self._accepted == seq-1, "receipt_unverified")
                arm_result = None
                if seq == 3:
                    arm = self._proposed_arm
                    _require(_tick(arm) and origin <= arm <= e.tick and arm+10*hz < origin+15*hz,
                             "arm_unverified")
                    # Store only canonical immutable primitives. Each result
                    # emits a detached value, not a reference to model state.
                    arm_result = (self._key,arm,arm+10*hz,origin+15*hz)
                self._receipt = (seq,e.tick)
                self._accepted += 1
                self._pending = None
                if arm_result is not None:
                    self._arm = arm_result
        self._ordinal, self._last = e.ordinal,e.tick

    def observe(self, observation):
        """Consume one supplied observation or latch a fixed negative result."""
        if self._failure is None:
            try:
                self._observe(observation)
            except _Invalid as exc:
                self._failure = str(exc)
            except (AttributeError, TypeError, ValueError):
                self._failure = "invalid_observation"
            if self._failure is not None and self._pending is not None:
                self._uncertain = True
        return self.snapshot()

    def finish(self):
        """Close this finite supplied record; missing evidence cannot recover."""
        if self._failure is None and self._arm is None:
            self._failure = "incomplete_evidence"
            if self._pending is not None:
                self._uncertain = True
        return self.snapshot()

    def snapshot(self):
        success = self._failure is None and self._arm is not None
        return {"scope":"synthetic_startup_admission_v1",
                "result":"synthetic_arm_consistent" if success else "not_ready",
                "reason":None if success else (self._failure or "incomplete_evidence"),
                "observations_consumed":self._ordinal,"sender_assertions":self._sent,
                "receiver_acceptances":self._accepted,"ready_receipts":min(self._accepted,2),
                "pending_sequence":None if self._pending is None else self._pending[0],
                "raw_uncertainty":self._uncertain,
                "unresolved_peer_receipt_possible":self._pending is not None,
                "proposed_arm_tick":self._proposed_arm,
                "synthetic_arm":SyntheticArm(*self._arm) if success else None,
                "synthetic_only":True,"source_authenticated":False,"provenance_verified":False,
                "startup_authorized":False,"launch_authorized":False,"stop_authorized":False,
                "closure_verified":False,"teardown_verified":False,"isolation_verified":False,
                "shutdown_confirmed":False,"qualification_ready":False,"native_called":False,
                "controller_invoked":False,"vm_touched":False,"activation_pin_present":False,
                "driver_complete":False}
