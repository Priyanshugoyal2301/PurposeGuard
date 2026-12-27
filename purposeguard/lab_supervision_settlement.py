"""PG-VM-0021E2: bounded review of supplied synthetic role/settlement summaries.

The reviewed labels are data, not proof of actual peer state, independent
observation, process ownership, closure, isolation or authority.
"""
from dataclasses import dataclass

from . import lab_startup_admission as e1

R, G, N = e1.R, e1.G, "neutral"
_EXPECTED = "expected_outcome"
_NEGATIVE = "known_negative_outcome"
_SETTLED = "supplied_settlement_consistent"
_UNVERIFIED = "settlement_unverified"


@dataclass(frozen=True, slots=True)
class Context:
    startup: e1.Binding
    neutral: bytes
    arm_tick: int
    startup_accepted_tick: int


@dataclass(frozen=True, slots=True)
class Outcome:
    context: Context
    sequence: int
    sender: str
    receiver: str
    endpoint: bytes
    nonce: bytes
    sent_tick: int
    previous_receipt: tuple
    label: str


@dataclass(frozen=True, slots=True)
class RoleObservation:
    context: Context
    ordinal: int
    role: str
    kind: str
    tick: int
    outcome: Outcome | None = None


@dataclass(frozen=True, slots=True)
class Receipt:
    outcome: Outcome
    receiver: str
    accepted_tick: int


@dataclass(frozen=True, slots=True)
class TerminalObservation:
    context: Context
    ordinal: int
    role: str
    neutral: bytes
    tick: int
    label: str
    receipts: tuple


class _Invalid(ValueError):
    pass


def _require(ok, reason):
    if not ok:
        raise _Invalid(reason)


_STEPS = (("outcome_asserted",R,1),("peer_accepted",G,1),
          ("outcome_asserted",G,2),("peer_accepted",R,2))


class SettlementReview:
    """Finite one-use review; repeating a fixture is not authenticated freshness."""

    def __init__(self, startup_binding, startup_observations, neutral):
        self._failure = None
        self._startup_reason = None
        self._startup_evidence_scope = "unavailable"
        self._startup_consistent = self._startup_uncertain = self._startup_peer_possible = False
        self._startup_pending = None
        self._key = self._neutral = None
        self._arm = self._startup_tick = self._deadline = self._outer = self._last = None
        self._ordinal = self._asserted = 0
        self._pending = self._last_receipt = self._terminal = None
        self._receipts = ()
        self._uncertain = False
        try:
            # Review at most one complete E1 record and one trailing
            # observation. An oversized exact tuple cannot admit, but the
            # bounded prefix must not erase existing unresolved evidence.
            # Never iterate the unreviewed tail or non-tuple input.
            _require(type(startup_observations) is tuple, "invalid_startup_length")
            oversized = len(startup_observations) > 8
            self._startup_evidence_scope = "bounded_prefix_only" if oversized else "bounded_record"
            gate = e1.StartupAdmission(startup_binding)
            for observation in startup_observations[:8]:
                gate.observe(observation)
            start = gate.finish()
            self._startup_reason = start["reason"]
            self._startup_uncertain = start["raw_uncertainty"]
            self._startup_peer_possible = start["unresolved_peer_receipt_possible"]
            self._startup_pending = start["pending_sequence"]
            _require(not oversized, "invalid_startup_length")
            _require(start["result"] == "synthetic_arm_consistent"
                     and start["observations_consumed"] == len(startup_observations) == 7,
                     "startup_unverified")
            arm = start["synthetic_arm"]
            key = arm.binding_key
            _require(e1._id(neutral) and neutral not in key[:7], "invalid_neutral_identity")
            # Replay succeeded with exactly seven typed observations; the
            # final accept tick belongs to that exact consumed observation.
            accepted = startup_observations[-1].tick
            hz,origin = key[-2:]
            _require(e1._tick(accepted) and origin <= arm.arm_tick <= accepted < origin+5*hz
                     and arm.deadline == arm.arm_tick+10*hz and arm.outer_deadline == origin+15*hz
                     and accepted < arm.deadline < arm.outer_deadline, "startup_unverified")
            self._key,self._neutral = key,neutral
            self._arm,self._startup_tick = arm.arm_tick,accepted
            self._deadline,self._outer,self._last = arm.deadline,arm.outer_deadline,accepted
            self._last_receipt = (0,accepted)
            self._startup_consistent = True
        except _Invalid as exc:
            self._failure = str(exc)
        except (AttributeError,TypeError,ValueError):
            self._failure = "startup_unverified"

    def _context(self, c):
        _require(type(c) is Context and e1._id(c.neutral) and c.neutral == self._neutral
                 and e1._tick(c.arm_tick) and c.arm_tick == self._arm
                 and e1._tick(c.startup_accepted_tick) and c.startup_accepted_tick == self._startup_tick,
                 "wrong_context")
        try:
            key = e1._binding_key(c.startup)
        except (AttributeError,TypeError,ValueError):
            raise _Invalid("wrong_context") from None
        _require(key == self._key, "wrong_context")

    def _tick(self, tick):
        _require(e1._tick(tick) and self._startup_tick <= self._last <= tick
                 and tick < self._deadline and tick < self._outer, "invalid_clock")

    def _outcome(self, o, seq):
        _require(type(o) is Outcome, "invalid_outcome")
        self._context(o.context)
        _require(type(o.sequence) is int and o.sequence == seq and seq in (1,2)
                 and e1._role(o.sender) and e1._role(o.receiver)
                 and e1._id(o.endpoint) and e1._id(o.nonce) and e1._tick(o.sent_tick)
                 and type(o.previous_receipt) is tuple and len(o.previous_receipt)==2
                 and type(o.previous_receipt[0]) is int and e1._tick(o.previous_receipt[1])
                 and type(o.label) is str and o.label in (_EXPECTED,_NEGATIVE), "invalid_outcome")
        sender,receiver = (R,G) if seq==1 else (G,R)
        endpoint = self._key[5] if seq==1 else self._key[6]
        _require(o.sender == sender and o.receiver == receiver and o.endpoint == endpoint
                 and o.nonce == self._key[4], "wrong_outcome")
        return (o.sequence,o.sender,o.receiver,o.endpoint,o.nonce,o.sent_tick,o.previous_receipt,o.label)

    def _receipt(self, r, seq):
        _require(type(r) is Receipt and e1._role(r.receiver) and e1._tick(r.accepted_tick),
                 "invalid_receipt")
        outcome = self._outcome(r.outcome,seq)
        _require(r.receiver == outcome[2] and outcome[5] <= r.accepted_tick, "invalid_receipt")
        return (outcome,r.receiver,r.accepted_tick)

    def _role_observation(self, e):
        self._context(e.context)
        _require(type(e.ordinal) is int and e.ordinal == self._ordinal+1
                 and e1._role(e.role) and type(e.kind) is str, "out_of_sequence")
        self._tick(e.tick)
        if e.kind == "actor_unverified":
            _require(e.outcome is None, "invalid_observation")
            self._failure,self._uncertain = "actor_unverified",True
        else:
            _require(self._ordinal < len(_STEPS), "neutral_receipt_required")
            kind,role,seq = _STEPS[self._ordinal]
            if e.kind == "delivery_unverified":
                _require(kind == "peer_accepted" and self._pending is not None
                         and e.role == self._pending[1]
                         and self._outcome(e.outcome,seq) == self._pending, "out_of_sequence")
                self._failure,self._uncertain = "delivery_unverified",True
            else:
                _require(e.kind == kind and e.role == role, "out_of_sequence")
                outcome = self._outcome(e.outcome,seq)
                if kind == "outcome_asserted":
                    _require(self._pending is None and outcome[5] == e.tick
                             and outcome[6] == self._last_receipt
                             and self._asserted == len(self._receipts) == seq-1, "receipt_unverified")
                    # Retain the supplied assertion before classifying any
                    # disagreement; there is no assertion of peer nonreceipt.
                    self._pending = outcome
                    self._asserted += 1
                    if seq==2 and self._receipts[0][0][-1] != outcome[-1]:
                        self._failure,self._uncertain = "outcome_disagreement",True
                else:
                    _require(self._pending is not None and outcome == self._pending
                             and self._asserted == seq and len(self._receipts) == seq-1,
                             "receipt_unverified")
                    self._receipts += ((outcome,e.role,e.tick),)
                    self._last_receipt = (seq,e.tick)
                    self._pending = None
        self._ordinal,self._last = e.ordinal,e.tick

    def _terminal_observation(self, e):
        self._context(e.context)
        _require(self._ordinal==4 and type(e.ordinal) is int and e.ordinal==5
                 and type(e.role) is str and e.role==N and e1._id(e.neutral)
                 and e.neutral==self._neutral and type(e.label) is str
                 and e.label in (_SETTLED,_UNVERIFIED)
                 and self._pending is None and self._asserted==len(self._receipts)==2,
                 "invalid_terminal_observation")
        self._tick(e.tick)
        _require(e.tick > self._last, "invalid_clock")
        _require(type(e.receipts) is tuple and len(e.receipts)==2
                 and tuple(self._receipt(r,i) for i,r in enumerate(e.receipts,1))==self._receipts,
                 "terminal_receipts_unverified")
        _require(self._receipts[0][0][-1]==self._receipts[1][0][-1], "outcome_disagreement")
        if e.label == _UNVERIFIED:
            self._failure,self._uncertain = "settlement_unverified",True
        else:
            # Canonical primitives only, never caller-owned data structures.
            self._terminal = (e.tick,e.label)
        self._ordinal,self._last = e.ordinal,e.tick

    def observe(self, observation):
        if self._failure is None:
            try:
                _require(self._terminal is None, "trailing_evidence")
                if type(observation) is RoleObservation:
                    self._role_observation(observation)
                elif type(observation) is TerminalObservation:
                    self._terminal_observation(observation)
                else:
                    raise _Invalid("invalid_observation")
            except _Invalid as exc:
                self._failure = str(exc)
            except (AttributeError,TypeError,ValueError):
                self._failure = "invalid_observation"
            if self._failure is not None and self._pending is not None:
                self._uncertain = True
        return self.snapshot()

    def finish(self):
        if self._failure is None and self._terminal is None:
            self._failure = "incomplete_evidence"
            if self._pending is not None:
                self._uncertain = True
        return self.snapshot()

    def snapshot(self):
        settled = self._failure is None and self._terminal is not None
        agreed = (self._receipts[0][0][-1] if len(self._receipts)==2
                  and self._receipts[0][0][-1]==self._receipts[1][0][-1] else None)
        success = settled and agreed == _EXPECTED
        reason = None if success else (self._failure or
                  ("supplied_negative_outcome" if settled else "incomplete_evidence"))
        return {"scope":"synthetic_supplied_settlement_v1","synthetic_only":True,
                "result":"supplied_handoff_evidence_consistent" if success else "not_ready",
                "reason":reason,"cleanup":"supplied_settlement_consistent" if settled else "cleanup_unverified",
                "startup_consistent":self._startup_consistent,"startup_reason":self._startup_reason,
                "startup_evidence_scope":self._startup_evidence_scope,
                "startup_pending_sequence":self._startup_pending,
                "original_origin":None if self._key is None else self._key[-1],
                "original_arm_tick":self._arm,"startup_accepted_tick":self._startup_tick,
                "original_deadline":self._deadline,"outer_deadline":self._outer,
                "observations_consumed":self._ordinal,"role_assertions":self._asserted,
                "peer_acceptances":len(self._receipts),"supplied_agreed_outcome":agreed,
                "neutral_receipt_consistent":settled,
                "pending_sequence":None if self._pending is None else self._pending[0],
                "raw_uncertainty":self._startup_uncertain or self._uncertain,
                "unresolved_peer_receipt_possible":self._startup_peer_possible or self._pending is not None,
                "source_authenticated":False,"provenance_verified":False,
                "startup_authorized":False,"launch_authorized":False,"stop_authorized":False,
                "actual_startup_verified":False,"actual_handoff_verified":False,
                "actual_settlement_verified":False,"closure_verified":False,"teardown_verified":False,
                "isolation_verified":False,"shutdown_confirmed":False,"qualification_ready":False,
                "native_called":False,"controller_invoked":False,"vm_touched":False,
                "activation_pin_present":False,"driver_complete":False}
