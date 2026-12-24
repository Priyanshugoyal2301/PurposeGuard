"""Independent in-memory stopwatch and machine-readable fixtures. No VM or IO."""
import unittest

from purposeguard.lab_shutdown_review import ShutdownReview
from purposeguard.lab_watchdog import CloneIdentity


VM = "11111111-1111-4111-8111-111111111111"
DISK = "22222222-2222-4222-8222-222222222222"
RUN = "33333333-3333-4333-8333-333333333333"
REVIEW = "44444444-4444-4444-8444-444444444444"
EPOCHS = (RUN, REVIEW)
TARGET = CloneIdentity("PurposeGuard-Qualification-1234", VM, DISK)


def record(state, target=TARGET):
    return (f'name="{target.name}"\nUUID="{target.vm_uuid}"\nVMState="{state}"\n'
            f'storagecontrollername0="SATA"\n"SATA-ImageUUID-0-0"="{target.disk_uuid}"\n').encode()


def review(arm=0, trigger=1000):
    return ShutdownReview(TARGET, RUN, REVIEW, arm, trigger)


class ShutdownReviewTests(unittest.TestCase):
    def requested(self, reviewer, trigger=1000):
        self.assertEqual(reviewer.revalidate(EPOCHS, 1, record("running"), trigger, trigger + 10),
                         "running_revalidated")
        self.assertEqual(reviewer.note_stop_issued(EPOCHS, 2, trigger + 20, observed_target=TARGET),
                         "stop_recorded_unverified")

    def test_external_issued_then_distinct_exact_off_no_authority(self):
        r = review()
        self.requested(r)
        self.assertEqual(r.status(1255), "stop_recorded_unverified")
        self.assertEqual(r.observe_poweroff(EPOCHS, 3, record("poweroff"), 1250, 1260),
                         "poweroff_after_stop_for_review")
        self.assertEqual(r.report(1260), {
            "disposition": "poweroff_after_stop_for_review", "reason": None,
            "launch_authorized": False, "stop_authorized": False, "qualification_ready": False,
        })

    def test_already_off_is_not_observed_shutdown(self):
        r = review()
        self.assertEqual(r.revalidate(EPOCHS, 1, record("poweroff"), 1000, 1001),
                         "already_off_for_review")
        self.assertEqual(r.note_stop_issued(EPOCHS, 2, 1002, observed_target=TARGET), "not_ready")
        self.assertEqual(r.status(1003), "not_ready")

    def test_external_stop_without_fresh_identity_never_counts(self):
        wrong = CloneIdentity(TARGET.name, REVIEW, DISK)
        for target in (wrong, "exact_clone", None):
            with self.subTest(target=target):
                r = review()
                r.revalidate(EPOCHS, 1, record("running"), 1000, 1010)
                self.assertEqual(r.note_stop_issued(EPOCHS, 2, 1011, observed_target=target),
                                 "not_ready")
                self.assertEqual(r.observe_poweroff(EPOCHS, 3, record("poweroff"), 1250, 1260),
                                 "not_ready")

    def test_bindings_bad_types_and_trigger_window(self):
        for target, a, b, arm, trigger in (
                (None, RUN, REVIEW, 0, 0), (TARGET, VM, REVIEW, 0, 0),
                (TARGET, RUN, RUN, 0, 0), (TARGET, RUN, DISK, 0, 0),
                (TARGET, None, REVIEW, 0, 0), (TARGET, RUN, "", 0, 0),
                (TARGET, RUN, REVIEW, 0, True), (TARGET, RUN, REVIEW, True, 1),
                (TARGET, RUN, REVIEW, -1, 0), (TARGET, RUN, REVIEW, 20, 19),
                (TARGET, RUN, REVIEW, 50, 240051), (TARGET, RUN, REVIEW, 0, 2**63),
                (TARGET, RUN, REVIEW, 2**63 - 300000, 2**63 - 300000)):
            with self.subTest(a=a, b=b, trigger=trigger), self.assertRaises(ValueError):
                ShutdownReview(target, a, b, arm, trigger)
        last_arm = 2**63 - 300001
        self.assertEqual(review(last_arm, last_arm).status(last_arm), "awaiting_revalidation")
        self.assertEqual(review(50, 240050).status(240050), "awaiting_revalidation")

    def test_observation_headers_sequence_replay_and_reordering(self):
        for epoch, seq in ((RUN, 1), (REVIEW, 1), ((VM, REVIEW), 1), ((RUN, VM), 1),
                           ((REVIEW, RUN), 1), ((RUN, REVIEW, REVIEW), 1), ([RUN, REVIEW], 1),
                           ((RUN, True), 1), (EPOCHS, True), (EPOCHS, 0), (EPOCHS, 2), (None, 1)):
            r = review()
            self.assertEqual(r.revalidate(epoch, seq, record("running"), 1000, 1010), "not_ready")
        r = review()
        r.revalidate(EPOCHS, 1, record("running"), 1000, 1010)
        self.assertEqual(r.note_stop_issued(EPOCHS, 1, 1020, observed_target=TARGET), "not_ready")
        r = review()
        self.requested(r)
        self.assertEqual(r.observe_poweroff((VM, REVIEW), 3, record("poweroff"), 1250, 1260), "not_ready")

    def test_asserted_epochs_cannot_cross_runs_or_reviews_at_stop_boundary(self):
        for epoch in ((VM, REVIEW), (RUN, DISK), REVIEW):
            r = review()
            r.revalidate(EPOCHS, 1, record("running"), 1000, 1010)
            self.assertEqual(r.note_stop_issued(epoch, 2, 1020, observed_target=TARGET), "not_ready")

    def test_each_branch_needs_its_distinct_observation_in_order(self):
        r = review()
        self.assertEqual(r.note_stop_issued(EPOCHS, 1, 1001, observed_target=TARGET), "not_ready")
        r = review()
        r.revalidate(EPOCHS, 1, record("running"), 1000, 1010)
        self.assertEqual(r.observe_poweroff(EPOCHS, 2, record("poweroff"), 1250, 1260), "not_ready")
        r = review()
        self.requested(r)
        self.assertEqual(r.observe_poweroff(EPOCHS, 3, record("poweroff"), 1012, 1270), "not_ready")
        r = review()
        self.requested(r)
        self.assertEqual(r.revalidate(EPOCHS, 3, record("poweroff"), 1250, 1260), "not_ready")

    def test_no_freshness_renewal_by_issued_or_status(self):
        r = review()
        r.revalidate(EPOCHS, 1, record("running"), 1000, 1050)
        self.assertEqual(r.status(5950), "running_revalidated")
        self.assertEqual(r.note_stop_issued(EPOCHS, 2, 5999, observed_target=TARGET),
                         "stop_recorded_unverified")
        self.assertEqual(r.report(6000)["disposition"], "not_ready")
        self.assertEqual(r.observe_poweroff(EPOCHS, 3, record("poweroff"), 6049, 6050), "not_ready")
        r = review()
        r.revalidate(EPOCHS, 1, record("running"), 1000, 1050)
        self.assertEqual(r.note_stop_issued(EPOCHS, 2, 6000, observed_target=TARGET), "not_ready")

    def test_identity_mismatch_missing_or_malformed_produce_redacted_terminal_failure(self):
        sensitive = b'private-local-path-secret'
        for raw in (None, b"", b'poweroff', record("poweroff") + sensitive, b"x" * 65537,
                    record("running").replace(VM.encode(), DISK.encode()),
                    record("poweroff").replace(TARGET.name.encode(), sensitive)):
            r = review()
            self.requested(r)
            self.assertEqual(r.observe_poweroff(EPOCHS, 3, raw, 1250, 1260), "not_ready")
            self.assertEqual(r.report(1260)["reason"], "invalid_observation")
            self.assertNotIn(sensitive.decode(), str(r.report(1260)))
            self.assertEqual(r.observe_poweroff(EPOCHS, 3, record("poweroff"), 1500, 1510),
                             "not_ready")
            self.assertEqual(r.report(1510)["reason"], "invalid_observation")

    def test_initial_transition_unknown_and_post_stop_rebound(self):
        for state in ("starting", "stopping", "saved", "aborted"):
            self.assertEqual(review().revalidate(EPOCHS, 1, record(state), 1000, 1001), "not_ready")
        r = review()
        self.requested(r)
        for seq, state in enumerate(("running", "stopping", "stopping"), 3):
            start = seq * 250 + 1000
            self.assertEqual(r.observe_poweroff(EPOCHS, seq, record(state), start, start + 1),
                             "stop_recorded_unverified")
        self.assertEqual(r.observe_poweroff(EPOCHS, 6, record("running"), 2500, 2501), "not_ready")

    def test_exact_arm_deadline_cannot_slide_during_fresh_shutdown_wait(self):
        arm, trigger = 20, 240020
        for finish, expected in ((300019, "poweroff_after_stop_for_review"), (300020, "not_ready")):
            with self.subTest(finish=finish):
                r = review(arm, trigger)
                self.requested(r, trigger)
                for seq, start in enumerate(range(trigger + 4000, arm + 300000, 4000), 3):
                    self.assertEqual(r.observe_poweroff(EPOCHS, seq, record("stopping"), start,
                                                        start + 10), "stop_recorded_unverified")
                self.assertEqual(r.observe_poweroff(EPOCHS, seq + 1, record("poweroff"),
                                                    finish - 10, finish), expected)
                self.assertEqual(r.report(arm + 300000)["disposition"], "not_ready")
                self.assertEqual(r.report(arm + 300000)["reason"], "deadline")

    def test_query_strict_boundaries_and_clock(self):
        for start, finish, expected in ((1000, 1000, "not_ready"), (999, 1000, "not_ready"),
                                        (1000, 2999, "running_revalidated"),
                                        (1000, 3000, "not_ready"), (1000, 2**63, "not_ready"),
                                        (True, 1000, "not_ready"), (1000, 1001.0, "not_ready"),
                                        (5999, 6000, "not_ready")):
            self.assertEqual(review().revalidate(EPOCHS, 1, record("running"), start, finish), expected)
        for now in (1010, 1009, False):
            r = review()
            r.revalidate(EPOCHS, 1, record("running"), 1000, 1010)
            self.assertEqual(r.note_stop_issued(EPOCHS, 2, now, observed_target=TARGET), "not_ready")
        r = review()
        r.status(1200)
        self.assertEqual(r.revalidate(EPOCHS, 1, record("running"), 1000, 1199), "not_ready")

    def test_distinct_queries_spacing_and_loss_of_freshness_after_off(self):
        for start, expected in ((1249, "not_ready"), (1250, "poweroff_after_stop_for_review")):
            r = review()
            self.requested(r)
            self.assertEqual(r.observe_poweroff(EPOCHS, 3, record("poweroff"), start, start + 1),
                             expected)
        self.assertEqual(r.status(6249), "poweroff_after_stop_for_review")
        self.assertEqual(r.status(6250), "not_ready")
        self.assertEqual(r.report(6250)["reason"], "stale")

    def test_status_cannot_overwrite_the_first_failure(self):
        r = review()
        self.assertEqual(r.status(6000), "not_ready")
        self.assertEqual(r.report(-1)["reason"], "stale")
        self.assertEqual(r.revalidate(EPOCHS, 1, record("poweroff"), 1000, 1001), "not_ready")
        self.assertEqual(r.report(300000)["reason"], "stale")


if __name__ == "__main__":
    unittest.main()
