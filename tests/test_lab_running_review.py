"""Deterministic inert observations; no runtime, clock, guest or controller."""
import unittest

from purposeguard.lab_running_review import RunningReview
from purposeguard.lab_watchdog import CloneIdentity


VM = "11111111-1111-4111-8111-111111111111"
DISK = "22222222-2222-4222-8222-222222222222"
EPOCH = "33333333-3333-4333-8333-333333333333"
TARGET = CloneIdentity("PurposeGuard-Qualification-0091", VM, DISK)


def raw(state):
    return (f'name="{TARGET.name}"\nUUID="{VM}"\nVMState="{state}"\n'
            f'storagecontrollername0="SATA"\n"SATA-ImageUUID-0-0"="{DISK}"\n').encode()


class RunningReviewTests(unittest.TestCase):
    def advance(self, mode="producer_loss", offset=0, steps=5):
        review = RunningReview(TARGET, EPOCH, offset, mode)
        events = [
            (review.sample, (EPOCH, 1, raw("poweroff"), offset, offset + 10), "awaiting_preboot"),
            (review.sample, (EPOCH, 2, raw("poweroff"), offset + 250, offset + 260), "preboot_observed"),
            (review.note_boot, (offset + 270,), "awaiting_running"),
            (review.sample, (EPOCH, 3, raw("running"), offset + 500, offset + 510), "awaiting_running"),
            (review.sample, (EPOCH, 4, raw("running"), offset + 750, offset + 760), "running_observed"),
        ]
        for method, args, expected in events[:steps]:
            self.assertEqual(method(*args), expected)
        return review

    def near_reserve(self, mode="stop_reserve", offset=0, last=238_750):
        review = self.advance(mode, offset)
        seq = 4
        for start in range(2750, last + 1, 2000):
            seq += 1
            self.assertEqual(review.sample(EPOCH, seq, raw("running"),
                                           offset + start, offset + start + 10), "running_observed")
        return review, seq + 1

    def test_loss_requires_both_running_observations_after_boot(self):
        for steps in range(5):
            with self.subTest(steps=steps):
                review = self.advance(steps=steps)
                self.assertEqual(review.producer_lost(765), "not_ready")
                self.assertEqual(review.report()["reason"], "unexpected_producer_loss")
                self.assertFalse(review.report()["shutdown_confirmed"])
        review = self.advance()
        self.assertEqual(review.producer_lost(765), "producer_loss_review")
        self.assertEqual(review.sample(EPOCH, 5, raw("running"), 1000, 1010), "producer_loss_review")
        self.assertEqual(review.status(300_001), "producer_loss_review")  # historical only
        self.assertFalse(review.report()["qualified"])
        self.assertEqual(review.report()["trigger_elapsed_ms"], 765)

    def test_guardian_loss_never_scores_or_revives_with_fresh_samples(self):
        for step in (0, 2, 3, 4, 5):
            review = self.advance(steps=step)
            self.assertEqual(review.guardian_lost(), "not_ready")
            self.assertEqual(review.producer_lost(765), "not_ready")
            self.assertEqual(review.sample(EPOCH, 5, raw("running"), 1000, 1010), "not_ready")
            self.assertEqual(review.report()["reason"], "guardian_lost")
            self.assertIsNone(review.report()["trigger_elapsed_ms"])
            for flag in ("launch_authorized", "stop_authorized", "qualified",
                         "source_authenticated", "shutdown_confirmed"):
                self.assertIs(review.report()[flag], False)
        review = self.advance(offset=200)
        self.assertEqual(review.producer_lost(965), "producer_loss_review")
        self.assertEqual(review.guardian_lost(), "producer_loss_review")  # historical
        self.assertEqual(review.report()["trigger_elapsed_ms"], 765)

    def test_loss_and_reserve_are_separately_declared(self):
        self.assertEqual(self.advance("stop_reserve").producer_lost(765), "not_ready")
        loss, _ = self.near_reserve("producer_loss")
        self.assertEqual(loss.status(240_000), "not_ready")
        self.assertEqual(loss.producer_lost(239_999), "not_ready")

    def test_exact_relative_reserve_only(self):
        # Nonzero original arm anchors reserve; neither boot nor running resets it.
        base = 41_500
        review, _ = self.near_reserve(offset=base)
        self.assertEqual(review.status(base + 239_999), "running_observed")
        self.assertEqual(review.status(base + 240_000), "stop_reserve_review")
        self.assertEqual(review.report()["reason"], "original_reserve_reached")
        self.assertEqual(review.report()["trigger_elapsed_ms"], 240_000)
        self.assertFalse(review.report()["stop_authorized"])

    def test_late_tick_or_stale_at_cutoff_cannot_be_backdated(self):
        review, _ = self.near_reserve()
        self.assertEqual(review.status(240_001), "not_ready")
        self.assertEqual(review.status(240_000), "not_ready")
        self.assertEqual(review.report()["reason"], "reserve_not_witnessed")
        stale, _ = self.near_reserve(last=234_750)
        self.assertEqual(stale.status(240_000), "not_ready")
        self.assertEqual(stale.report()["reason"], "stale")

    def test_query_at_or_over_reserve_is_not_a_guardian_tick(self):
        for finish in (240_000, 240_001):
            review, seq = self.near_reserve()
            self.assertEqual(review.sample(EPOCH, seq, raw("running"), 239_900, finish), "not_ready")
            self.assertEqual(review.status(240_000), "not_ready")
        review, _ = self.near_reserve("producer_loss")
        self.assertEqual(review.producer_lost(240_000), "not_ready")

    def test_only_fresh_loss_or_running_answers(self):
        for delay, expected in [(4999, "producer_loss_review"), (5000, "not_ready")]:
            self.assertEqual(self.advance().producer_lost(750 + delay), expected)
        review = self.advance()
        self.assertEqual(review.status(5750), "not_ready")
        self.assertEqual(review.producer_lost(5749), "not_ready")
        self.assertEqual(review.report()["reason"], "stale")

    def test_distinct_identity_epoch_sequence_and_query_times(self):
        for epoch, seq, data, start, end, reason in [
                (VM, 5, raw("running"), 1000, 1010, "wrong_epoch_or_sequence"),
                (EPOCH, 4, raw("running"), 1000, 1010, "wrong_epoch_or_sequence"),
                (EPOCH, 5, raw("running").replace(DISK.encode(), VM.encode()), 1000, 1010, "identity_mismatch"),
                (EPOCH, 5, raw("running"), 759, 1000, "overlap_or_spacing"),
                (EPOCH, 5, raw("running"), 1000, 3000, "query_timeout"),
                (EPOCH, 5, None, 1000, 1010, "query_failed"),
                (EPOCH, 5, raw("poweroff"), 1000, 1010, "unexpected_state")]:
            with self.subTest(reason=reason):
                review = self.advance()
                self.assertEqual(review.sample(epoch, seq, data, start, end), "not_ready")
                self.assertEqual(review.report()["reason"], reason)
                self.assertEqual(review.producer_lost(3020), "not_ready")

    def test_running_samples_require_recorded_boot_and_new_interval(self):
        early = self.advance(steps=2)
        self.assertEqual(early.sample(EPOCH, 3, raw("running"), 500, 510), "not_ready")
        pending = self.advance(steps=2)
        self.assertEqual(pending.note_boot(600), "awaiting_running")
        self.assertEqual(pending.sample(EPOCH, 3, raw("running"), 590, 610), "not_ready")
        self.assertEqual(self.advance(steps=1).note_boot(50), "not_ready")

    def test_invalid_and_regressing_independent_clock(self):
        for value in (-1, True, 761.0, 759, 2**63, None):
            self.assertEqual(self.advance().producer_lost(value), "not_ready")
        review = self.advance()
        self.assertEqual(review.status(850), "running_observed")
        self.assertEqual(review.producer_lost(849), "not_ready")
        closed = self.advance()
        self.assertEqual(closed.status(300_000), "not_ready")
        self.assertEqual(closed.report()["reason"], "deadline")

    def test_constructor_binding_and_invalid_arms(self):
        for args in [(TARGET, EPOCH, False, "producer_loss"), (object(), EPOCH, 0, "stop_reserve"),
                     (TARGET, VM, 0, "producer_loss"), (TARGET, EPOCH, 0, []),
                     (TARGET, EPOCH, 2**63 - 1000, "stop_reserve")]:
            with self.assertRaises(ValueError):
                RunningReview(*args)
        original = CloneIdentity(TARGET.name, VM, DISK)
        review = RunningReview(original, EPOCH, 0, "stop_reserve")
        object.__setattr__(original, "name", "wrong")
        self.assertEqual(review.sample(EPOCH, 1, raw("poweroff"), 0, 10), "awaiting_preboot")
        with self.assertRaises(ValueError):
            RunningReview(original, EPOCH, 0, "stop_reserve")

    def test_report_not_live_not_authority_not_raw_data(self):
        review = self.advance()
        self.assertEqual(review.report()["state"], "in_progress")
        review.report()["state"] = "other"
        self.assertEqual(review.status(900), "running_observed")
        self.assertEqual(review.sample(EPOCH, 5, b'private input marker', 1000, 1010), "not_ready")
        report = review.report()
        for item in (TARGET.name, VM, DISK, EPOCH, "private input marker"):
            self.assertNotIn(item, str(report))
        for key in ("launch_authorized", "stop_authorized", "qualified", "source_authenticated",
                    "shutdown_confirmed"):
            self.assertIs(report[key], False)


if __name__ == "__main__":
    unittest.main()
