"""Review-only integration tests using inert synthetic observation records."""
import unittest

from purposeguard.lab_watchdog import CloneIdentity
from purposeguard.lab_watchdog_handoff import WatchdogHandoff


ID = CloneIdentity("PurposeGuard-Qualification-0024",
                   "11111111-1111-4111-8111-111111111111",
                   "22222222-2222-4222-8222-222222222222")
RUN = "33333333-3333-4333-8333-333333333333"
REVIEW = "44444444-4444-4444-8444-444444444444"
PAIR = (RUN, REVIEW)
OTHER = CloneIdentity("PurposeGuard-Qualification-0025", ID.vm_uuid, ID.disk_uuid)


def output(state, target=ID):
    return (f'name="{target.name}"\nUUID="{target.vm_uuid}"\nVMState="{state}"\n'
            f'storagecontrollername0="SATA"\n"SATA-ImageUUID-0-0"="{target.disk_uuid}"\n').encode()


class WatchdogHandoffTests(unittest.TestCase):
    def start(self, trial="producer_loss", arm=0, count=5):
        instance = WatchdogHandoff(ID, RUN, REVIEW, arm, trial)
        events = [
            (instance.sample, (RUN, 1, output("poweroff"), arm, arm + 10), "awaiting_preboot"),
            (instance.sample, (RUN, 2, output("poweroff"), arm + 250, arm + 260), "preboot_observed"),
            (instance.note_boot, (arm + 270,), "awaiting_running"),
            (instance.sample, (RUN, 3, output("running"), arm + 500, arm + 510), "awaiting_running"),
            (instance.sample, (RUN, 4, output("running"), arm + 750, arm + 760), "running_observed"),
        ]
        for method, args, expect in events[:count]:
            self.assertEqual(method(*args), expect)
        return instance

    def reserve(self, arm=0, trigger=True):
        instance = self.start("stop_reserve", arm)
        for seq, start in enumerate(range(2750, 238751, 2000), 5):
            self.assertEqual(instance.sample(RUN, seq, output("running"), arm + start,
                                             arm + start + 10), "running_observed")
        if trigger:
            self.assertEqual(instance.status(arm + 240000), "stop_reserve_review")
        return instance

    def loss(self, arm=0):
        instance = self.start(arm=arm)
        self.assertEqual(instance.producer_lost(arm + 765), "producer_loss_review")
        return instance

    def after_stop(self, instance, trigger):
        self.assertEqual(instance.revalidate(PAIR, 1, output("running"), trigger + 1,
                                             trigger + 11), "running_revalidated")
        self.assertEqual(instance.note_stop_issued(PAIR, 2, trigger + 12, observed_target=ID),
                         "stop_recorded_unverified")

    def assert_report(self, instance, time, disposition, elapsed, reason=None):
        report = instance.report(time)
        self.assertEqual(report, {"disposition": disposition, "reason": reason,
                                  "trigger_elapsed_ms": elapsed, "simulated_only": True,
                                  "source_authenticated": False, "launch_authorized": False,
                                  "stop_authorized": False, "shutdown_confirmed": False,
                                  "qualification_ready": False})
        return report

    def test_combined_positive_loss_and_reserve_same_original_arm(self):
        arm = 9000
        for instance, elapsed in [(self.loss(arm), 765), (self.reserve(arm), 240000)]:
            trigger = arm + elapsed
            self.assertEqual(instance.status(trigger), "awaiting_revalidation")
            self.assert_report(instance, trigger, "awaiting_revalidation", elapsed)
            self.after_stop(instance, trigger)
            self.assert_report(instance, trigger + 13, "stop_recorded_unverified", elapsed)
            self.assertEqual(instance.observe_poweroff(PAIR, 3, output("stopping"), trigger + 300,
                                                        trigger + 310), "stop_recorded_unverified")
            self.assertEqual(instance.observe_poweroff(PAIR, 4, output("poweroff"), trigger + 600,
                                                        trigger + 610), "poweroff_after_stop_for_review")
            self.assert_report(instance, trigger + 611, "poweroff_after_stop_for_review", elapsed)
            self.assert_report(instance, trigger + 5600, "not_ready", elapsed, "stale")

    def test_already_off_is_separate_from_stop_observation(self):
        instance = self.loss()
        self.assertEqual(instance.revalidate(PAIR, 1, output("poweroff"), 766, 776),
                         "already_off_for_review")
        self.assert_report(instance, 777, "already_off_for_review", 765)
        self.assertEqual(instance.note_stop_issued(PAIR, 2, 778, observed_target=ID), "not_ready")
        self.assert_report(instance, 779, "not_ready", 765, "unexpected_phase")

    def test_running_evidence_cannot_be_credited_by_report_or_late_clock(self):
        instance = self.reserve(trigger=False)
        self.assert_report(instance, 239999, "in_progress", None)
        self.assert_report(instance, 240000, "not_ready", None, "reserve_not_witnessed")
        self.assertEqual(instance.status(240000), "not_ready")
        late = self.reserve(trigger=False)
        self.assertEqual(late.status(240001), "not_ready")
        self.assertEqual(late.status(240000), "not_ready")
        self.assert_report(late, 240000, "not_ready", None, "reserve_not_witnessed")
        for count in range(5):
            instance = self.start(count=count)
            self.assertEqual(instance.producer_lost(765), "not_ready")
            self.assert_report(instance, 765, "not_ready", None, "unexpected_producer_loss")

    def test_handoff_does_not_extend_original_deadline(self):
        for at_deadline in (False, True):
            arm = 101
            instance = self.reserve(arm)
            self.after_stop(instance, arm + 240000)
            seq = 3
            for start in range(240300, 298301, 2000):
                self.assertEqual(instance.observe_poweroff(PAIR, seq, output("running"), arm + start,
                                                            arm + start + 1), "stop_recorded_unverified")
                seq += 1
            finish = arm + 299999 + at_deadline
            self.assertEqual(instance.observe_poweroff(PAIR, seq, output("poweroff"),
                                                        arm + 299900, finish),
                             "not_ready" if at_deadline else "poweroff_after_stop_for_review")
            self.assert_report(instance, arm + 300000, "not_ready", 240000, "deadline")

    def test_guardian_loss_in_either_phase_latches_and_never_counts_as_producer_loss(self):
        for stage in range(5):
            instance = self.start() if stage == 0 else self.loss()
            if stage >= 2:
                instance.revalidate(PAIR, 1, output("running"), 766, 776)
            if stage >= 3:
                instance.note_stop_issued(PAIR, 2, 777, observed_target=ID)
            if stage >= 4:
                instance.observe_poweroff(PAIR, 3, output("poweroff"), 1100, 1110)
            self.assertEqual(instance.guardian_lost(), "not_ready")
            self.assertEqual(instance.producer_lost(1111), "not_ready")
            self.assertEqual(instance.revalidate(PAIR, 1, output("poweroff"), 1200, 1210), "not_ready")
            self.assert_report(instance, 1211, "not_ready", None if stage == 0 else 765, "guardian_lost")

    def test_wrong_phase_in_either_direction_fails_closed(self):
        first = self.start()
        self.assertEqual(first.revalidate(PAIR, 1, output("running"), 761, 771), "not_ready")
        self.assertEqual(first.producer_lost(772), "not_ready")
        for method, args in (("sample", (RUN, 5, output("running"), 1000, 1010)),
                             ("note_boot", (766,)), ("producer_lost", (766,))):
            instance = self.loss()
            self.assertEqual(getattr(instance, method)(*args), "not_ready")
            self.assert_report(instance, 1100, "not_ready", 765, "unexpected_phase")
        instance = self.loss()
        self.assertEqual(instance.observe_poweroff(PAIR, 1, output("poweroff"), 766, 776), "not_ready")
        self.assert_report(instance, 777, "not_ready", 765, "unexpected_phase")

    def test_wrong_or_replayed_epoch_and_identity_is_never_shutdown_evidence(self):
        for pair in ((REVIEW, RUN), (RUN, RUN), [RUN, REVIEW], RUN):
            instance = self.loss()
            self.assertEqual(instance.revalidate(pair, 1, output("poweroff"), 766, 776), "not_ready")
        instance = self.loss()
        self.assertEqual(instance.revalidate(PAIR, 1, output("running", OTHER), 766, 776), "not_ready")
        self.assert_report(instance, 800, "not_ready", 765, "invalid_observation")
        instance = self.loss()
        instance.revalidate(PAIR, 1, output("running"), 766, 776)
        self.assertEqual(instance.note_stop_issued(PAIR, 2, 777, observed_target=OTHER), "not_ready")
        self.assert_report(instance, 800, "not_ready", 765, "stop_target_mismatch")
        instance = self.loss()
        self.after_stop(instance, 765)
        self.assertEqual(instance.observe_poweroff(PAIR, 2, output("poweroff"), 1100, 1110), "not_ready")

    def test_shutdown_queries_use_derived_trigger_and_current_clock(self):
        for start, end, reason in [(764, 770, "invalid_clock"), (766, 766, "invalid_clock"),
                                   (766, 2766, "query_timeout"), (5764, 5765, "stale")]:
            instance = self.loss()
            self.assertEqual(instance.revalidate(PAIR, 1, output("running"), start, end), "not_ready")
            self.assert_report(instance, 5766, "not_ready", 765, reason)
        instance = self.loss()
        self.assert_report(instance, 800, "awaiting_revalidation", 765)
        self.assertEqual(instance.revalidate(PAIR, 1, output("poweroff"), 766, 799), "not_ready")
        self.assert_report(instance, 801, "not_ready", 765, "invalid_clock")

    def test_missing_or_stale_off_evidence_does_not_confirm_actions(self):
        for raw, reason in [(None, "invalid_observation"), (output("starting"), "unexpected_state")]:
            instance = self.loss()
            self.after_stop(instance, 765)
            self.assertEqual(instance.observe_poweroff(PAIR, 3, raw, 1100, 1110), "not_ready")
            self.assert_report(instance, 1111, "not_ready", 765, reason)
        instance = self.loss()
        self.after_stop(instance, 765)
        self.assert_report(instance, 5766, "not_ready", 765, "stale")

    def test_frozen_binding_and_redacted_report(self):
        for run, review, arm, trial in [(RUN, RUN, 0, "producer_loss"), (RUN, ID.vm_uuid, 0, "stop_reserve"),
                                       (REVIEW, [], 0, "producer_loss"), (RUN, REVIEW, False, "stop_reserve"),
                                       (RUN, REVIEW, 0, "unfrozen")]:
            with self.assertRaises(ValueError):
                WatchdogHandoff(ID, run, review, arm, trial)
        target = CloneIdentity(ID.name, ID.vm_uuid, ID.disk_uuid)
        instance = WatchdogHandoff(target, RUN, REVIEW, 0, "producer_loss")
        object.__setattr__(target, "name", OTHER.name)
        self.assertEqual(instance.sample(RUN, 1, output("poweroff"), 0, 10), "awaiting_preboot")
        report = self.assert_report(instance, 11, "in_progress", None)
        report["launch_authorized"] = True
        self.assertFalse(instance.report(12)["launch_authorized"])
        self.assertEqual(instance.sample(RUN, 2, b"opaque_data_to_never_echo", 250, 260), "not_ready")
        for marker in (ID.name, ID.vm_uuid, ID.disk_uuid, RUN, REVIEW, "opaque_data_to_never_echo"):
            self.assertNotIn(marker, str(instance.report(261)))


if __name__ == "__main__":
    unittest.main()
