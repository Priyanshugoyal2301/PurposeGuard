"""Self-authored controller observations; no subprocess, VM or external IO."""
import unittest

from purposeguard.lab_watchdog import CloneIdentity, Watchdog, parse_state


VM = "11111111-1111-4111-8111-111111111111"
DISK = "22222222-2222-4222-8222-222222222222"
EPOCH = "33333333-3333-4333-8333-333333333333"
TARGET = CloneIdentity("PurposeGuard-Qualification-1234", VM, DISK)


def output(state):
    return (f'name="{TARGET.name}"\nUUID="{VM}"\nVMState="{state}"\n'
            f'storagecontrollername0="SATA"\n"SATA-ImageUUID-0-0"="{DISK}"\n'
            'unrelated="opaque field"\n').encode()


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.watch = Watchdog(TARGET, EPOCH, 0)

    def emit(self, seq, state, start):
        return self.watch.sample(EPOCH, seq, output(state), start, start + 10)

    def boot(self):
        self.assertEqual(self.emit(1, "poweroff", 0), "awaiting_preboot")
        self.assertEqual(self.emit(2, "poweroff", 250), "preboot_observed")
        self.assertEqual(self.watch.note_boot(260), "awaiting_running")

    def test_exact_observations_through_teardown(self):
        self.boot()
        self.assertEqual(self.emit(3, "starting", 500), "awaiting_running")
        self.assertEqual(self.emit(4, "running", 750), "awaiting_running")
        self.assertEqual(self.emit(5, "running", 1000), "running_observed")
        self.assertEqual(self.watch.note_shutdown(1010), "awaiting_poweroff")
        self.assertEqual(self.emit(6, "running", 1250), "awaiting_poweroff")
        self.assertEqual(self.emit(7, "stopping", 1500), "awaiting_poweroff")
        self.assertEqual(self.emit(8, "poweroff", 1750), "poweroff_observed")

    def test_no_observation_after_arm_expires(self):
        self.assertEqual(self.watch.status(4999), "awaiting_preboot")
        self.assertEqual(self.watch.status(5000), "not_ready")
        self.assertEqual(self.watch.reason, "stale")
        self.assertEqual(self.emit(1, "poweroff", 5001), "not_ready")

    def test_status_cannot_renew_or_resurrect_running(self):
        self.boot()
        self.emit(3, "running", 500)
        self.emit(4, "running", 750)
        self.assertEqual(self.watch.status(5749), "running_observed")
        self.assertEqual(self.watch.status(5750), "not_ready")
        self.assertEqual(self.emit(5, "running", 6000), "not_ready")

    def test_absolute_deadline_does_not_slide(self):
        for number, tick in enumerate(range(0, 300000, 4000), 1):
            self.assertNotEqual(self.emit(number, "poweroff", tick), "not_ready")
        self.assertEqual(self.watch.status(299999), "preboot_observed")
        self.assertEqual(self.watch.status(300000), "not_ready")
        self.assertEqual(self.watch.reason, "deadline")

    def test_sample_cannot_bridge_gap_or_deadline(self):
        self.emit(1, "poweroff", 0)
        self.assertEqual(self.watch.sample(EPOCH, 2, output("poweroff"), 4999, 5000), "not_ready")

    def test_consumer_can_check_while_query_is_in_flight(self):
        self.boot()
        self.assertEqual(self.watch.status(501), "awaiting_running")
        self.assertEqual(self.watch.sample(EPOCH, 3, output("running"), 500, 510),
                         "awaiting_running")
        self.assertEqual(self.watch.status(751), "awaiting_running")
        self.assertEqual(self.watch.sample(EPOCH, 4, output("running"), 750, 760),
                         "running_observed")

    def test_samples_started_before_phase_change_do_not_count(self):
        self.emit(1, "poweroff", 0)
        self.emit(2, "poweroff", 250)
        self.watch.note_boot(700)
        self.assertEqual(self.watch.sample(EPOCH, 3, output("running"), 600, 710), "not_ready")

    def test_query_failure_and_time_limit(self):
        self.assertEqual(self.watch.sample(EPOCH, 1, None, 0, 100), "not_ready")
        self.assertEqual(self.watch.reason, "query_failed")
        for elapsed, expected in [(1999, "awaiting_preboot"), (2000, "not_ready")]:
            watch = Watchdog(TARGET, EPOCH, 0)
            self.assertEqual(watch.sample(EPOCH, 1, output("poweroff"), 0, elapsed), expected)

    def test_poll_overlap_and_spacing(self):
        for first_end, next_start in ((100, 249), (300, 300), (300, 299)):
            with self.subTest(first_end=first_end, next_start=next_start):
                watch = Watchdog(TARGET, EPOCH, 0)
                watch.sample(EPOCH, 1, output("poweroff"), 0, first_end)
                self.assertEqual(watch.sample(EPOCH, 2, output("poweroff"), next_start,
                                              next_start + 10), "not_ready")

    def test_sequence_and_epoch_binding(self):
        for epoch, seq in [(EPOCH, 1), (EPOCH, 3), (VM, 2), (EPOCH, True)]:
            with self.subTest(epoch=epoch, seq=seq):
                watch = Watchdog(TARGET, EPOCH, 0)
                watch.sample(EPOCH, 1, output("poweroff"), 0, 10)
                self.assertEqual(watch.sample(epoch, seq, output("poweroff"), 250, 260),
                                 "not_ready")

    def test_session_loss_requires_rearm_outside_model(self):
        self.boot()
        self.assertEqual(self.watch.session_lost(), "not_ready")
        self.assertEqual(self.watch.status(261), "not_ready")
        self.assertEqual(self.watch.note_boot(262), "not_ready")
        self.assertEqual(self.watch.reason, "session_lost")

    def test_invalid_clock(self):
        for value in (True, -1, float("nan"), float("inf"), 1.25, "1", 2**63):
            watch = Watchdog(TARGET, EPOCH, 0)
            self.assertEqual(watch.status(value), "not_ready")
        self.emit(1, "poweroff", 350)
        self.assertEqual(self.watch.status(359), "not_ready")

    def test_phase_order_never_inferred(self):
        self.assertEqual(self.watch.note_boot(0), "not_ready")
        self.setUp()
        self.assertEqual(self.emit(1, "running", 0), "not_ready")
        self.setUp()
        self.boot()
        self.assertEqual(self.emit(3, "running", 500), "awaiting_running")
        self.assertEqual(self.emit(4, "starting", 750), "not_ready")

    def test_transitional_limit(self):
        self.boot()
        for seq in (3, 4):
            self.assertEqual(self.emit(seq, "starting", (seq-1)*250), "awaiting_running")
        self.assertEqual(self.emit(5, "starting", 1000), "not_ready")

    def test_new_arm_identity(self):
        for epoch in (DISK, VM, None, "not-a-uuid", "0"*8 + "-0000-0000-0000-000000000000"):
            with self.assertRaises(ValueError):
                Watchdog(TARGET, epoch, 0)
        for fields in (("PurposeGuard-Lab", VM, DISK), (TARGET.name, VM, VM),
                       (TARGET.name, VM, "other")):
            with self.assertRaises(ValueError):
                CloneIdentity(*fields)

    def test_lf_and_crlf_and_unrelated_metadata(self):
        for raw in (output("poweroff"), output("poweroff").replace(b"\n", b"\r\n"),
                    output("poweroff").rstrip(b"\n")):
            self.assertEqual(parse_state(raw, TARGET), "poweroff")

    def test_vbox_single_recording_heading(self):
        base = output("poweroff")
        section = b'recording_screens=1\n rec_screen0\nrec_screen_enabled="off"\n'
        for raw in (base + section, section + base,
                    (base + section).replace(b"\n", b"\r\n")):
            self.assertEqual(parse_state(raw, TARGET), "poweroff")
        malformed = (
            b" rec_screen0\n", b"recording_screens=1\n",
            section.replace(b" rec_screen0\n", b""),
            section.replace(b"rec_screen_enabled", b"VMState"),
            section.replace(b" rec_screen0", b"  rec_screen0"),
            section.replace(b" rec_screen0", b" rec_screen1"),
            section.replace(b"recording_screens=1", b"recording_screens=2"),
            section.replace(b"rec_screen_enabled=", b" rec_screen_enabled="),
            section.replace(b" rec_screen0\n", b" rec_screen0\n rec_screen0\n"),
            section.replace(b" rec_screen0\n", b' UUID="bogus"\n'),
            section + b" rec_screen0\n", section + section,
        )
        for raw in malformed:
            with self.assertRaises(ValueError):
                parse_state(base + raw, TARGET)

    def test_required_keys_unique_and_exact(self):
        base = output("poweroff")
        for line in base.splitlines()[:-1]:
            with self.subTest(line=line):
                for invalid in (base + line + b"\n", base.replace(line+b"\n", b"")):
                    with self.assertRaises(ValueError):
                        parse_state(invalid, TARGET)
        invalids = (base.replace(b"UUID=", b"uuid="), base+b'storagecontrollername1="SATA"\n',
                    base.replace(b"ImageUUID-0-0", b"ImageUUID-1-0"),
                    base.replace(DISK.encode(), VM.encode()), base.replace(b"1234", b"5678"),
                    base.replace(VM.encode(), DISK.encode()), base.replace(b"poweroff", b"paused"))
        for raw in invalids:
            with self.assertRaises(ValueError):
                parse_state(raw, TARGET)

    def test_malformed_query_invalidates_preboot(self):
        for invalid in (b"", b"\xff", b"x"*65537, output("poweroff") + b"junk",
                        output("poweroff") + b"\x00", output("poweroff").replace(b'"SATA"', b'SATA')):
            watch = Watchdog(TARGET, EPOCH, 0)
            watch.sample(EPOCH, 1, output("poweroff"), 0, 10)
            self.assertEqual(watch.sample(EPOCH, 2, invalid, 250, 260), "not_ready")
            self.assertEqual(watch.note_boot(261), "not_ready")


if __name__ == "__main__":
    unittest.main()
