"""Synthetic, inert transcript tests; no OS handles, clocks or controller."""
from dataclasses import replace
import unittest

from purposeguard.lab_query_ownership import Binding, Event, review_query_ownership
from purposeguard.lab_watchdog import CloneIdentity


def uid(n):
    return f"10000000-0000-0000-0000-{n:012x}"


TARGET = CloneIdentity("PurposeGuard-Qualification-0042", uid(1), uid(2))
BOUND = Binding(TARGET, uid(3), uid(4), 1_000_000, 100_000)
TOKEN = b"A" * 16
R, G = "recorder", "guardian"


def raw(state="poweroff"):
    return (f'name="{TARGET.name}"\nUUID="{TARGET.vm_uuid}"\n'
            f'VMState="{state}"\nstoragecontrollername0="SATA"\n'
            f'"SATA-ImageUUID-0-0"="{TARGET.disk_uuid}"\n').encode()


def trace(negative=0, state="running", code=0):
    rows = []
    tick = BOUND.arm
    def add(role, kind, n=0, value=None):
        nonlocal tick
        tick += 1000
        rows.append(Event(BOUND, len(rows)+1, role, kind, n, tick, value))
    for i in (1, 2, 3):
        add(R, "private_job_empty", i, (0, 0))
    add(G, "primary_unsignalled")
    for n in (1, 2, 3):
        if n == 2:
            tick += 250_000
        if n == 3:
            add(G, "primary_still_unsignalled")
            add(R, "both_alive")
            add(R, "primary_exit_requested")
            add(G, "primary_signalled")
            add(R, "primary_joined", value=0)
            add(R, "fresh_post_join_challenge", 3, TOKEN)
            add(G, "challenge_accepted", 3, TOKEN)
        add(R, "grant", n)
        add(G, "create_pending", n)
        add(G, "created_in_job", n)
        add(R, "bound_duplicate_ack", n)
        add(G, "stdout_complete", n, raw(state if n == negative else "poweroff"))
        add(G, "pipes_eof_stderr_empty", n)
        add(G, "client_joined", n, code if n == negative else 0)
        add(R, "client_joined", n, code if n == negative else 0)
        add(G, "assignment_sealed_handles_closed", n)
        add(R, "duplicate_closed", n)
        add(R, "job_settled", n, (1, 0))
        if n == negative:
            break
    if not negative:
        add(G, "query_reply", 3, TOKEN)
        add(R, "reply_received", 3, TOKEN)
    add(R, "admissions_closed")
    add(G, "permanent_query_idle")
    if negative in (1, 2):
        add(R, "primary_cleanup_requested")
        add(R, "primary_cleanup_joined", value=0)
    add(R, "guardian_joined", value=0)
    for i in (1, 2, 3):
        add(R, "terminal_job_accounting", i, (int(i <= n), 0))
    add(R, "owned_resources_closed")
    return tuple(rows)


def idx(events, kind, n=None, role=None):
    return next(i for i, e in enumerate(events) if e.kind == kind
                and (n is None or e.ticket == n) and (role is None or e.role == role))


def mutate(events, index, **changes):
    return events[:index] + (replace(events[index], **changes),) + events[index+1:]


def reindex(rows):
    return tuple(replace(e, ordinal=i+1) for i, e in enumerate(rows))


def shift(rows, at, delta):
    return rows[:at] + tuple(replace(e, tick=e.tick+delta) for e in rows[at:])


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.rows = trace()

    def rejects(self, rows, reason=None, binding=BOUND):
        result = review_query_ownership(binding, rows)
        self.assertEqual((result["result"], result["cleanup"]), ("not_ready", "cleanup_unverified"))
        if reason:
            self.assertEqual(result["reason"], reason)

    def test_fixed_complete_and_scope(self):
        result = review_query_ownership(BOUND, self.rows)
        self.assertEqual(result["result"], "supplied_evidence_consistent")
        self.assertEqual(result["cleanup"], "supplied_ownership_settled")
        self.assertEqual(result, review_query_ownership(BOUND, self.rows))
        for name in ("vm_touched", "controller_invoked", "source_authenticated",
                     "isolation_verified", "shutdown_confirmed", "launch_authorized",
                     "stop_authorized", "qualification_ready"):
            self.assertIs(result[name], False)
        self.assertNotIn("PurposeGuard-Qualification", str(result))
        self.assertNotIn("AAAAAAAA", str(result))

    def test_every_single_stage_is_required_and_cannot_repeat_or_move(self):
        for i, event in enumerate(self.rows):
            with self.subTest(i=i, name=event.kind):
                self.rejects(reindex(self.rows[:i] + self.rows[i+1:]))
                self.rejects(reindex(self.rows[:i] + (event,) + self.rows[i:]))
                if i:
                    self.rejects(reindex(self.rows[:i-1] + (event, self.rows[i-1]) + self.rows[i+1:]))

    def test_partial_start_stall_guardian_loss_and_missing_exit_never_settle(self):
        for i in range(len(self.rows)):
            self.rejects(self.rows[:i])
        for n in (1, 2, 3):
            for kind in ("create_pending", "created_in_job", "bound_duplicate_ack",
                         "pipes_eof_stderr_empty", "assignment_sealed_handles_closed"):
                i = idx(self.rows, kind, n)
                self.rejects(mutate(self.rows, i, kind="guardian_lost"))
        self.rejects(mutate(self.rows, idx(self.rows, "guardian_joined"), value=3))

    def test_original_binding_changes_rejected_at_every_stage(self):
        for i in range(len(self.rows)):
            for b in (replace(BOUND, arm=BOUND.arm+1), replace(BOUND, qpc_hz=BOUND.qpc_hz+1),
                      replace(BOUND, run_epoch=uid(5)), replace(BOUND, review_epoch=uid(6)),
                      replace(BOUND, target=replace(TARGET, disk_uuid=uid(7)))):
                self.rejects(mutate(self.rows, i, binding=b))
            self.rejects(mutate(self.rows, i, ticket=self.rows[i].ticket+1))
            self.rejects(mutate(self.rows, i, ordinal=1+self.rows[i].ordinal))
            self.rejects(mutate(self.rows, i, role="primary"))

    def test_no_adversarial_python_dispatch_or_invalid_domain(self):
        class Unexpected:
            def __eq__(self, other):
                raise AssertionError("untrusted equality called")
        for b in (None, replace(BOUND, run_epoch=BOUND.review_epoch),
                  replace(BOUND, review_epoch=TARGET.disk_uuid), replace(BOUND, arm=True),
                  replace(BOUND, arm=2**63-1), replace(BOUND, qpc_hz=0),
                  replace(BOUND, qpc_hz=True), replace(BOUND, target=Unexpected())):
            self.rejects(self.rows, binding=b)
        for field in ("binding", "ordinal", "role", "kind", "ticket", "tick", "value"):
            self.rejects(mutate(self.rows, 0, **{field: Unexpected()}))
        for value in (True, -1, 2**63, 1.0):
            self.rejects(mutate(self.rows, 0, tick=value))
        self.rejects(list(self.rows))
        self.rejects(tuple(self.rows) * 2)

    def test_counter_must_follow_seal_and_be_exact(self):
        for kind, wanted in (("private_job_empty", 0), ("job_settled", 1),
                             ("terminal_job_accounting", 1)):
            for n in (1, 2, 3):
                i = idx(self.rows, kind, n)
                for fake in ((wanted, 1), (wanted+1, 0), (True, 0), (wanted, False),
                             [wanted, 0], (wanted, 0, 0)):
                    self.rejects(mutate(self.rows, i, value=fake))
        for n in (1, 2, 3):
            a = idx(self.rows, "assignment_sealed_handles_closed", n)
            b = idx(self.rows, "job_settled", n)
            self.rejects(reindex(self.rows[:a] + (self.rows[b],) + self.rows[a:b] + self.rows[b+1:]))

    def test_primary_join_before_token_and_exact_three_messages(self):
        for name in ("fresh_post_join_challenge", "challenge_accepted", "query_reply", "reply_received"):
            i = idx(self.rows, name)
            for bad in (bytes(16), b"", bytes(17), bytearray(TOKEN)):
                self.rejects(mutate(self.rows, i, value=bad))
            self.rejects(mutate(self.rows, i, value=b"B"*16))
        i = idx(self.rows, "primary_joined")
        for bad in (False, -1, 1, 2**32, "0"):
            self.rejects(mutate(self.rows, i, value=bad))
        prefetch = idx(self.rows, "grant", 3)
        self.rejects(reindex(self.rows[:i] + (self.rows[prefetch],) + self.rows[i:prefetch]
                             + self.rows[prefetch+1:]))

    def test_strict_source_payload_and_observation(self):
        for n in (1, 2, 3):
            j = idx(self.rows, "stdout_complete", n)
            for bad in (b"", b"x"*65537, raw().replace(uid(2).encode(), uid(9).encode()),
                        raw()+b'VMState="poweroff"\n', raw("saved"), bytearray(raw())):
                self.rejects(mutate(self.rows, j, value=bad))
            self.rejects(mutate(self.rows, idx(self.rows, "client_joined", n, R), value=1))
        self.rejects(mutate(self.rows, idx(self.rows, "grant"), value=0))

    def test_explicit_early_and_late_settled_negatives_sticky(self):
        for n in (1, 2, 3):
            for code, reason in ((0, "unexpected_vm_state"), (9, "client_nonzero")):
                rows = trace(n, code=code)
                result = review_query_ownership(BOUND, rows)
                self.assertEqual((result["result"], result["reason"], result["cleanup"]),
                                 ("not_ready", reason, "supplied_ownership_settled"))
                self.rejects(rows[:-1])
                old = idx(self.rows, "stdout_complete", n)
                self.rejects(mutate(self.rows, old, value=raw("running")))
                if n < 3:
                    i = idx(rows, "terminal_job_accounting", n+1)
                    self.rejects(mutate(rows, i, value=(1, 0)))

    def test_clock_gap_spacing_deadline_and_freshness_boundaries(self):
        t = self.rows
        a = idx(t, "grant", 2)
        gap = t[a].tick - t[idx(t, "job_settled", 1)].tick
        self.assertIsNone(review_query_ownership(BOUND, shift(t, a, 250000-gap))["reason"])
        self.rejects(shift(t, a, 249999-gap), "unspaced")
        q = idx(t, "job_settled", 1)
        duration = t[q].tick - t[idx(t, "grant", 1)].tick
        self.rejects(shift(t, q, 2*BOUND.qpc_hz-duration), "query_deadline")
        for kind, prior, reason in (("primary_exit_requested", "grant", "stale_before_fault"),
                                    ("reply_received", "grant", "stale_reply")):
            i = idx(t, kind)
            old = idx(t, prior, 1 if kind == "primary_exit_requested" else 3)
            self.rejects(shift(t, i, 5*BOUND.qpc_hz - (t[i].tick-t[old].tick)), reason)
        end = BOUND.arm + 10*BOUND.qpc_hz
        for tick in (end-1, end, end+1):
            self.rejects(mutate(t, len(t)-1, tick=tick), "invalid_clock")
        self.assertIsNone(review_query_ownership(BOUND, mutate(t, len(t)-1, tick=end-2))["reason"])
        i = idx(t, "create_pending", 1)
        for delta in (-1, 0, 1):
            self.rejects(mutate(t, i, tick=t[i-1].tick+delta), "invalid_clock")
