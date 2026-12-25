"""Synthetic reserve-segment evidence. No host, clocks, VM or controller."""
import unittest
from dataclasses import replace

from purposeguard.lab_dispatch_evidence import Event, review_dispatch
from purposeguard.lab_watchdog import CloneIdentity


NS = 1_000_000_000
ARM = 113
VM = "11111111-1111-4111-8111-111111111111"
DISK = "22222222-2222-4222-8222-222222222222"
RUN = "33333333-3333-4333-8333-333333333333"
REVIEW = "44444444-4444-4444-8444-444444444444"
TARGET = CloneIdentity("PurposeGuard-Qualification-0018", VM, DISK)
FLAGS = ("vm_touched", "source_authenticated", "shutdown_confirmed", "launch_authorized",
         "stop_authorized", "qualification_ready")


def raw(state, target=TARGET):
    return (f'name="{target.name}"\nUUID="{target.vm_uuid}"\nVMState="{state}"\n'
            f'storagecontrollername0="SATA"\n"SATA-ImageUUID-0-0"="{target.disk_uuid}"\n').encode()


def sample(arm=ARM):
    def event(kind, source, seq, lo, hi, value=None):
        return Event(kind, source, TARGET, (RUN, REVIEW), seq, arm + lo, arm + hi, value,
                     armed_ns=arm)
    return (
        event("reserve_tick", "guardian", 1, 237*NS, 237*NS),
        event("running_query", "dispatcher", 2, 238*NS, 239*NS, raw("running")),
        event("graceful_dispatch", "dispatcher", 3, 239*NS + 1, 243*NS, (arm + 240*NS, 0)),
        event("off_query", "observer", 4, 298*NS, 300*NS - 1, raw("poweroff")),
    )


def change(events, i, **kw):
    return events[:i] + (replace(events[i], **kw),) + events[i+1:]


def review(events, *, target=TARGET, run=RUN, epoch=REVIEW, arm=ARM, now=None):
    if now is None:
        now = arm + 300*NS - 1
    return review_dispatch(target, run, epoch, arm, events, now)


class ReserveDispatchTests(unittest.TestCase):
    def assert_rejected(self, report):
        self.assertEqual("not_ready", report["disposition"])
        self.assertIsNotNone(report["reason"])
        for key in FLAGS:
            self.assertIs(report[key], False)
        for key in ("dispatch_upper_bound_elapsed_ns", "controller_return_elapsed_ns",
                    "off_observed_elapsed_ns"):
            self.assertIsNone(report[key])

    def test_skip_exact_timer_tick_later_return_and_separate_off(self):
        events = sample()
        r = review(events)
        self.assertEqual("within_bounds_for_review", r["disposition"])
        self.assertIsNone(r["reason"])
        self.assertEqual((240*NS, 243*NS, 300*NS-1), tuple(r[k] for k in (
            "dispatch_upper_bound_elapsed_ns", "controller_return_elapsed_ns",
            "off_observed_elapsed_ns")))
        self.assertEqual(r, review(events))  # same historical review, not another trial
        for key in FLAGS:
            self.assertIs(r[key], False)

    def test_one_nanosecond_late_even_when_pre_call_sample_was_early(self):
        e = sample()
        for stamp, rc in ((ARM + 240*NS + 1, 0), (None, 0), (False, 0),
                          (e[2].begin_ns, 0), (e[2].end_ns + 1, 0),
                          (ARM + 240*NS, False), (ARM + 240*NS, 1)):
            with self.subTest(stamp=stamp, rc=rc):
                self.assert_rejected(review(change(e, 2, value=(stamp, rc))))

    def test_cutoff_exclusive_even_if_off_state_or_handoff_one_ns_late(self):
        e = sample()
        self.assert_rejected(review(e, now=ARM+300*NS))
        self.assert_rejected(review(change(e, 3, end_ns=ARM+300*NS), now=ARM+300*NS))
        self.assert_rejected(review(e, now=e[3].end_ns-1))

    def test_prospective_lead_has_real_width_but_cannot_start_early_or_late(self):
        e = sample()
        def with_tick(ns):
            return change(e, 0, begin_ns=ARM+ns, end_ns=ARM+ns)
        for ns in (230*NS-1, 240*NS, 240*NS+1):
            self.assert_rejected(review(with_tick(ns)))
        early = change(with_tick(230*NS), 1, begin_ns=ARM+230*NS, end_ns=ARM+231*NS)
        early = change(early, 2, begin_ns=ARM+231*NS+1, value=(ARM+231*NS+2, 0))
        self.assertEqual("within_bounds_for_review", review(early)["disposition"])

    def test_no_backdating_wrong_order_overlap_or_renewing_freshness_by_return(self):
        e = sample()
        for i, kw in ((0, {"end_ns":e[0].end_ns+1}), (1, {"begin_ns":e[0].end_ns-1}),
                      (1, {"end_ns":e[1].begin_ns}), (2, {"begin_ns":e[1].end_ns}),
                      (3, {"begin_ns":e[2].end_ns}), (3, {"end_ns":e[3].begin_ns})):
            self.assert_rejected(review(change(e, i, **kw)))
        # Revalidating too early remains stale even when submission meets the deadline.
        stale = change(e, 0, begin_ns=ARM+234*NS, end_ns=ARM+234*NS)
        stale = change(stale, 1, begin_ns=ARM+235*NS, end_ns=ARM+235*NS+1)
        self.assert_rejected(review(stale))
        # Clock is sampled at handoff; age is from start, not completion of the final query.
        stale = change(e, 3, begin_ns=ARM+294*NS, end_ns=ARM+294*NS+1)
        self.assert_rejected(review(stale, now=ARM+299*NS))

    def test_each_query_must_be_fast_exact_target_and_expected_state(self):
        e = sample()
        other = CloneIdentity(TARGET.name, DISK, VM)
        for i, state in ((1, "running"), (3, "poweroff")):
            for val in (raw(state, other), raw("stopping"), b"private-value", b"", None,
                        raw(state) + b'VMState="running"\n'):
                r = review(change(e, i, value=val))
                self.assert_rejected(r)
                self.assertNotIn("private-value", str(r))
            self.assert_rejected(review(change(e, i, end_ns=e[i].begin_ns+2*NS)))
        self.assert_rejected(review(change(e, 1, value=raw("poweroff"))))
        self.assert_rejected(review(change(e, 3, value=raw("running"))))

    def test_sources_sequences_epoch_and_original_arm_never_rebind(self):
        e = sample()
        for i in range(4):
            for kw in ({"source":"sender"}, {"kind":"missing"}, {"seq":True}, {"seq":0},
                       {"epochs":(REVIEW, RUN)}, {"armed_ns":ARM-1}, {"target":None}):
                self.assert_rejected(review(change(e, i, **kw)))
        for kw in ({"arm":ARM+1}, {"run":REVIEW, "epoch":RUN}, {"epoch":RUN},
                   {"run":DISK}, {"target":"unbound"}):
            self.assert_rejected(review(e, **kw))

    def test_missing_duplicate_and_unexplained_records_reject(self):
        e = sample()
        for value in (None, list(e), e[:3], (e[0], e[1], e[1], e[3]), e+e[:1],
                      (e[0], e[1], None, e[3]), (e[1], e[0], e[2], e[3])):
            self.assert_rejected(review(value))

    def test_clock_types_limits_and_translated_origin(self):
        start = 2**63-1-300*NS
        self.assertEqual("within_bounds_for_review", review(sample(start), arm=start)["disposition"])
        for arm in (start+1, -1, False, 0.0):
            self.assert_rejected(review_dispatch(TARGET, RUN, REVIEW, arm, sample(), ARM+299*NS))
        for i in range(4):
            for attr in ("begin_ns", "end_ns", "armed_ns"):
                for v in (True, 1.0, -1, 2**63):
                    self.assert_rejected(review(change(sample(), i, **{attr:v})))

    def test_clipped_report_only_never_identity_or_inputs(self):
        r = review(sample())
        for secret in (TARGET.name, VM, DISK, RUN, REVIEW):
            self.assertNotIn(secret, repr(r))
