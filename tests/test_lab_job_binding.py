"""Independent mock script for the fixed native-call plan. No OS launches."""
import ctypes
from dataclasses import replace
import unittest
from unittest.mock import patch

from purposeguard import lab_job_binding as m


A = "20300000-0000-0000-0000-000000000001"
B = "20300000-0000-0000-0000-000000000002"
BOUND = m.Binding(A, B, 1_000_000, 100_000)
# Independent semantic identities/access masks; do not generate from module table.
SPEC = {
    "R.guardian": ("guardian", 0x101040, False),
    "R.job_setup": ("job", None, False), "R.job_query": ("job", 4, False),
    "G.job_assign": ("job", 1, False), "G.stdin": ("null_input", None, True),
    "G.stdout_read": ("stdout_pipe", None, True), "G.stdout_write": ("stdout_pipe", None, True),
    "G.stderr_read": ("stderr_pipe", None, True), "G.stderr_write": ("stderr_pipe", None, True),
    "G.process": ("child", None, False), "G.thread": ("child_thread", None, False),
    "R.process": ("child", 0x101000, False),
}


def ref(slot):
    return m.Symbol(A, B, 1, slot, *SPEC[slot])


def script():
    rows = []
    def add(op, value=True):
        tick = BOUND.arm + (len(rows)+1)*1000
        if any(r.operation == "G.capture" for r in rows) or op == "G.capture":
            tick += 500_000
        rows.append(m.MockReturn(A, B, len(rows)+1, op, tick, "returned", value))
    add("R.retain_guardian", ref("R.guardian"))
    add("R.guardian_initial_wait", 258)
    add("R.create_job", ref("R.job_setup"))
    add("R.set_limits")
    add("R.duplicate_query", (True, ref("R.job_query")))
    add("R.query_limits", (True, 144, (8, 1)))
    add("R.initial_accounting", (True, 48, (0, 0)))
    add("R.transfer_assignment", (True, ref("G.job_assign")))
    add("R.close_job_setup")
    add("R.grant")
    add("G.accept_assignment")
    add("G.open_null_input", ref("G.stdin"))
    for side in ("stdout", "stderr"):
        add("G.create_" + side + "_pipe", (True, ref("G." + side + "_read"), ref("G." + side + "_write")))
        add("G.private_" + side + "_read")
    for name, flags in (("stdin",1), ("stdout_write",1), ("stderr_write",1),
                        ("stdout_read",0), ("stderr_read",0)):
        add("G.verify_flags_"+name, (True,flags))
    add("G.probe_attributes", (False, 122, 256))
    add("G.initialize_attributes")
    add("G.update_job_list")
    add("G.update_handle_list")
    add("G.publish_create_pending")
    add("G.create_process", (True, ref("G.process"), ref("G.thread")))
    add("G.publish_process")
    add("R.pull_process", (True, ref("R.process")))
    add("R.is_member", (True, True))
    add("R.child_initial_wait", 258)
    add("R.publish_ack", (ref("G.process"), ref("R.process")))
    add("G.accept_ack", (ref("G.process"), ref("R.process")))
    add("G.delete_attributes", None)
    add("G.close_stdin")
    add("G.close_stdout_write")
    add("G.close_stderr_write")
    add("G.capture", (b"PG_JOB_CHILD_V1\n", b"", True, True))
    add("G.child_wait", 0)
    add("G.child_exit", (True, 0))
    add("R.child_wait", 0)
    add("R.child_exit", (True, 0))
    for role, name in (("G", "process"), ("G", "thread"), ("G", "stdout_read"),
                       ("G", "stderr_read"), ("G", "job_assign")):
        add(role + ".close_" + name)
    add("G.seal")
    add("R.close_process")
    add("R.settlement_accounting", (True, 48, (1, 0)))
    add("R.request_finish")
    add("R.guardian_wait", 0)
    add("R.guardian_exit", (True, 0))
    add("R.final_accounting", (True, 48, (1, 0)))
    add("R.close_job_query")
    add("R.close_guardian")
    return tuple(rows)


def index(rows, name):
    return next(i for i, e in enumerate(rows) if e.operation == name)


def alter(rows, name, **changes):
    i = index(rows, name)
    return rows[:i] + (replace(rows[i], **changes),) + rows[i+1:]


def reindex(rows):
    return tuple(replace(x, ordinal=i+1) for i, x in enumerate(rows))


def names(report):
    return [op for op, args in report["calls"]]


class JobBindingTests(unittest.TestCase):
    def setUp(self):
        self.rows = script()

    def check_bad(self, rows, why=None, binding=BOUND):
        r = m.simulate(binding, rows)
        self.assertEqual(r["result"], "mock_not_ready")
        self.assertEqual(r["cleanup"], "cleanup_unverified")
        self.assertTrue(r["new_admissions_blocked"])
        self.assertLessEqual(names(r).count("R.grant"), 1)
        self.assertLessEqual(names(r).count("G.create_process"), 1)
        if why:
            self.assertEqual(r["reason"], why)
        return r

    def test_abi_exact_x64_field_types_offsets(self):
        self.assertTrue(m.abi_layouts_match())
        sizes = {"SECURITY_ATTRIBUTES": 24, "STARTUPINFOW": 104, "STARTUPINFOEXW": 112,
                 "PROCESS_INFORMATION": 24, "BASIC_LIMIT": 64, "IO_COUNTERS": 48,
                 "EXTENDED_LIMIT": 144, "BASIC_ACCOUNTING": 48}
        for name, size in sizes.items():
            self.assertEqual(ctypes.sizeof(getattr(m, name)), size)
        self.assertEqual(ctypes.sizeof(m.DWORD), 4)
        self.assertEqual(ctypes.sizeof(m.BOOL), 4)
        self.assertEqual(ctypes.sizeof(m.WCHAR), 2)
        self.assertEqual(ctypes.sizeof(m.PTR), 8)
        self.assertEqual(ctypes.sizeof(m.SIZE_T), 8)
        self.assertEqual(m.STARTUPINFOW.dwFlags.offset, 60)
        self.assertEqual((m.STARTUPINFOW.hStdInput.offset, m.STARTUPINFOW.hStdOutput.offset,
                          m.STARTUPINFOW.hStdError.offset), (80, 88, 96))
        self.assertEqual(m.STARTUPINFOEXW.lpAttributeList.offset, 104)
        self.assertEqual(m.BASIC_LIMIT.ActiveProcessLimit.offset, 40)
        self.assertEqual(m.BASIC_ACCOUNTING.TotalProcesses.offset, 36)
        self.assertEqual(m.BASIC_ACCOUNTING.ActiveProcesses.offset, 40)
        self.assertEqual(m.PROCESS_INFORMATION.dwProcessId.offset, 16)

    def test_complete_exact_operation_plan_and_no_real_api(self):
        with patch("subprocess.Popen", side_effect=AssertionError), patch("os.system", side_effect=AssertionError), \
             patch("os.kill", side_effect=AssertionError), patch("time.perf_counter_ns", side_effect=AssertionError), \
             patch.object(ctypes, "WinDLL", side_effect=AssertionError, create=True):
            r = m.simulate(BOUND, self.rows)
        self.assertEqual((r["result"], r["cleanup"]), ("mock_sequence_complete", "mock_settled"))
        self.assertIsNone(r["reason"])
        self.assertTrue(r["sealed"])
        self.assertFalse(r["attribute_list_retained"])
        self.assertFalse(r["create_pending"])
        self.assertEqual(r["retained_symbolic_handles"], 0)
        self.assertEqual(names(r), [x.operation for x in self.rows])
        c = dict(r["calls"])
        self.assertEqual(c["R.create_job"], (None, False))
        self.assertEqual(c["R.set_limits"], ("R.job_setup", 9, 8, 1, 144))
        self.assertEqual(c["R.duplicate_query"], ("R.job_setup", 4, False, 0))
        self.assertEqual(c["R.query_limits"], ("R.job_query", 9, 144))
        self.assertEqual(c["R.final_accounting"], ("R.job_query", 1, 48))
        self.assertEqual(c["G.initialize_attributes"], (2,0,256,8))
        self.assertEqual(c["R.transfer_assignment"], ("R.job_setup", "R.guardian", 1, False, 0))
        self.assertEqual(c["G.update_job_list"], (0x2000d, ("G.job_assign",), 8, 0, None, None))
        self.assertEqual(c["G.update_handle_list"], (0x20002, ("G.stdin","G.stdout_write","G.stderr_write"), 24, 0, None, None))
        self.assertEqual(c["G.create_process"][0], "independently_pinned_python_image")
        self.assertEqual(c["G.create_process"][1][:4], ("-I", "-S", "-B", "-c"))
        self.assertEqual(c["G.create_process"][2:7],
                         (0x08080400, True, 112, 0x100, ("G.stdin","G.stdout_write","G.stderr_write")))
        self.assertEqual(c["G.private_stdout_read"], ("G.stdout_read", 1, 0))
        self.assertEqual(c["G.private_stderr_read"], ("G.stderr_read", 1, 0))
        self.assertEqual(c["R.pull_process"], ("R.guardian", "G.process", 0x101000, False, 0))
        self.assertEqual(c["R.is_member"], ("R.process", "R.job_query"))
        self.assertEqual(c["R.child_initial_wait"], ("R.process", 0))
        self.assertEqual(c["R.guardian_initial_wait"], ("R.guardian", 0))
        self.assertTrue(all(0 <= c[op][1] <= 1000 for op in ("G.child_wait", "R.child_wait", "R.guardian_wait")))
        self.assertEqual(r, m.simulate(BOUND, self.rows))
        for key in ("source_authenticated", "native_called", "vm_touched", "controller_invoked",
                    "isolation_verified", "shutdown_confirmed", "launch_authorized", "stop_authorized",
                    "qualification_ready"):
            self.assertIs(r[key], False)
        self.assertIs(r["simulated_only"], True)
        self.assertNotIn(A, str(r))
        self.assertNotIn(B, str(r))

    def test_every_call_can_fail_or_be_lost_without_promotion(self):
        for e in self.rows:
            for status in ("interrupted", "guardian_lost", "timeout"):
                with self.subTest(op=e.operation, status=status):
                    r = self.check_bad(alter(self.rows, e.operation, status=status), status)
                    self.assertEqual(names(r).count("G.create_process"), int(index(self.rows, e.operation)
                                         >= index(self.rows, "G.create_process")))
                    self.assertFalse(any("terminate" in op or "kill" in op for op in names(r)))
                    position = names(r).index(e.operation)
                    self.assertNotIn(e.operation[0], {op[0] for op in names(r)[position+1:]})
                    self.assertIn(e.operation[0], r["unavailable_roles"])
                    if status == "guardian_lost":
                        self.assertIn("G", r["unavailable_roles"])
                        self.assertNotIn("G", {op[0] for op in names(r)[position+1:]})
            self.check_bad(alter(self.rows, e.operation, value=object()))
        for i in range(len(self.rows)):
            self.check_bad(self.rows[:i])
            self.check_bad(reindex(self.rows[:i] + self.rows[i+1:]))

    def test_wrong_epoch_ordinal_or_operation_never_advances(self):
        for e in self.rows:
            for changes in ({"run_epoch": B}, {"review_epoch": A}, {"ordinal": 2**63},
                            {"operation": "R.forbidden"}, {"status": "success"}):
                self.check_bad(alter(self.rows, e.operation, **changes))
        self.check_bad(list(self.rows))
        self.check_bad(self.rows + self.rows, "invalid_returns")
        for b in (None, replace(BOUND, run_epoch=B), replace(BOUND, frequency=False),
                  replace(BOUND, frequency=0), replace(BOUND, arm=2**63-1)):
            self.check_bad(self.rows, binding=b)

    def test_strict_handle_generation_owner_access_inheritance_and_duplicate(self):
        base = ref("R.process")
        for changed in (replace(base, run_epoch=B), replace(base, review_epoch=A),
                        replace(base, generation=2), replace(base, generation=True),
                        replace(base, slot="G.process"), replace(base, object_kind="guardian"),
                        replace(base, access=0x1fffff), replace(base, inheritable=True)):
            self.check_bad(alter(self.rows, "R.pull_process", value=(True, changed)), "handle_unverified")
            self.check_bad(alter(self.rows, "G.accept_ack", value=(ref("G.process"), changed)), "ack_unverified")
        self.check_bad(alter(self.rows, "R.pull_process", value=(False, base)))
        self.check_bad(alter(self.rows, "R.pull_process", value=(True, base, base)))
        self.check_bad(alter(self.rows, "R.transfer_assignment", value=(True, ref("R.job_query"))))
        self.check_bad(alter(self.rows, "G.create_stdout_pipe",
                             value=(True, ref("G.stdout_read"), ref("G.stderr_write"))))
        self.check_bad(alter(self.rows, "G.create_stdout_pipe", value=(True, ref("G.stdout_read"))))

    def test_partial_create_retained_before_clock_and_never_invent_close(self):
        fault = self.check_bad(alter(self.rows, "G.create_process", status="interrupted"))
        self.assertTrue(fault["create_pending"])
        self.assertTrue(fault["attribute_list_retained"])
        partial = self.check_bad(alter(self.rows, "G.create_process", value=(True, ref("G.process"), None)))
        self.assertTrue(partial["create_pending"])
        self.assertEqual(partial["retained_symbolic_handles"], fault["retained_symbolic_handles"]+1)
        failed = self.check_bad(alter(self.rows, "G.create_process",
                                      value=(False, ref("G.process"), ref("G.thread"))))
        self.assertTrue(failed["create_pending"])
        self.assertEqual(failed["retained_symbolic_handles"], fault["retained_symbolic_handles"])
        late = self.check_bad(alter(self.rows, "G.create_process", tick=BOUND.arm+10*BOUND.frequency))
        self.assertFalse(late["create_pending"])
        self.assertEqual(late["retained_symbolic_handles"], fault["retained_symbolic_handles"]+2)
        lost = self.check_bad(alter(self.rows, "R.pull_process", status="guardian_lost"))
        self.assertFalse(lost["create_pending"])
        self.assertEqual(lost["retained_symbolic_handles"], late["retained_symbolic_handles"])
        for r in (partial, failed, late, lost):
            self.assertNotIn("G.seal", names(r))
            self.assertNotIn("R.close_job_query", names(r))
            self.assertFalse(any(op in ("G.close_process", "R.close_process") for op in names(r)))

    def test_actual_bool_results_counts_waits_and_caps(self):
        for name in ("R.initial_accounting", "R.settlement_accounting", "R.final_accounting"):
            wanted = 0 if name == "R.initial_accounting" else 1
            for bad in ((False,48,(wanted,0)), (True,47,(wanted,0)), (True,48,(True,0)),
                        (True,48,(wanted+1,0)), (True,48,(wanted,1)), (wanted,0)):
                self.check_bad(alter(self.rows, name, value=bad))
        for bad in ((False,True), (True,False), (1,1), True, (True,True,True)):
            self.check_bad(alter(self.rows, "R.is_member", value=bad), "membership_unverified")
        for bad in ((False,122,0), (False,122,65537), (True,122,256), (False,0,256), (False,122,True)):
            self.check_bad(alter(self.rows, "G.probe_attributes", value=bad), "attribute_size_unverified")
        for op in ("G.child_wait","R.child_wait","R.guardian_wait"):
            for bad in (False, 258, 0xffffffff):
                self.check_bad(alter(self.rows, op, value=bad), "wait_unverified")
        for bad in ((False,0), (True,False), (True,-1), (True,2**32), 0):
            self.check_bad(alter(self.rows, "R.child_exit", value=bad), "exit_unverified")
        self.check_bad(alter(self.rows, "R.child_initial_wait", value=0), "wait_unverified")
        for name, val in (("stdin",1),("stdout_write",1),("stderr_write",1),("stdout_read",0),("stderr_read",0)):
            for bad in ((False,val),(True,1-val),(True,True),(True,val|2)):
                self.check_bad(alter(self.rows,"G.verify_flags_"+name,value=bad),"stdio_flags_unverified")
        for bad in ((b"x"*65,b"",True,True),(b"ok",b"",True,False),
                    (b"ok", b"",1,True), (bytearray(b"ok"),b"",True,True)):
            self.check_bad(alter(self.rows, "G.capture", value=bad), "capture_unverified")

    def test_no_preseal_accounting_and_independent_close_attempts(self):
        i = index(self.rows, "G.seal")
        j = index(self.rows, "R.settlement_accounting")
        self.check_bad(reindex(self.rows[:i]+(self.rows[j],)+self.rows[i:j]+self.rows[j+1:]))
        for first, later in (("G.close_stdin","G.close_stderr_write"),
                             ("G.close_process","G.close_job_assign"),
                             ("R.close_job_query","R.close_guardian")):
            r = self.check_bad(alter(self.rows, first, value=False), "close_unverified")
            self.assertIn(later, names(r))
            self.assertGreater(r["retained_symbolic_handles"], 0)
        r = self.check_bad(alter(self.rows, "G.delete_attributes", value=False), "attribute_delete_unverified")
        self.assertIn("G.close_stderr_write", names(r))
        self.assertTrue(r["attribute_list_retained"])
        r = self.check_bad(alter(self.rows, "G.close_job_assign", value=False))
        self.assertNotIn("R.close_process",names(r))
        self.assertFalse(r["sealed"])

    def test_unresolved_cleanup_never_credits_impossible_same_actor_closes(self):
        for i, event in enumerate(self.rows):
            if ".close_" not in event.operation and event.operation != "G.delete_attributes":
                continue
            for status in ("guardian_lost", "timeout", "interrupted"):
                fault = alter(self.rows, event.operation, status=status)
                full = self.check_bad(fault, status)
                stopped = self.check_bad(fault[:i+1], status)
                self.assertEqual(full["retained_symbolic_handles"], stopped["retained_symbolic_handles"])
                self.assertEqual(full["attribute_list_retained"], stopped["attribute_list_retained"])
                self.assertEqual(full["unavailable_roles"], stopped["unavailable_roles"])
                self.assertEqual(names(full), names(stopped))
                self.assertNotIn("G.seal", names(full)[i+1:])
        # An actual returned CLOSE failure does not make the trusted actor
        # unavailable, so other separately owned safe close attempts continue.
        for op, later in (("G.delete_attributes", "G.close_stdout_write"),
                          ("G.close_process", "G.close_job_assign"),
                          ("R.close_job_query", "R.close_guardian")):
            returned = self.check_bad(alter(self.rows, op, value=False))
            lost = self.check_bad(alter(self.rows, op, status="guardian_lost"))
            self.assertIn(later, names(returned))
            self.assertNotIn(later, names(lost))
            self.assertGreater(lost["retained_symbolic_handles"], returned["retained_symbolic_handles"])
            self.assertNotIn(op[0], returned["unavailable_roles"])

    def test_known_negatives_can_settle_but_never_promote(self):
        bad = alter(self.rows, "G.capture", value=(b"wrong", b"", True, True))
        for rows, reason in ((bad,"output_mismatch"),
                             (alter(alter(self.rows, "G.child_exit", value=(True,259)),
                                    "R.child_exit", value=(True,259)), "child_nonzero")):
            r = m.simulate(BOUND, rows)
            self.assertEqual((r["result"],r["reason"],r["cleanup"]),
                             ("mock_not_ready",reason,"mock_settled"))
            self.assertEqual(r["retained_symbolic_handles"],0)
            self.check_bad(rows[:-1])
        self.check_bad(alter(self.rows, "R.child_exit", value=(True,7)), "exit_disagreement")

    def test_exclusive_clock_deadlines_and_no_more_admissions(self):
        end = BOUND.arm + 10 * BOUND.frequency
        for tick in (end-1, end, end+1, True, -1):
            self.check_bad(alter(self.rows, "R.close_guardian", tick=tick))
        good = m.simulate(BOUND, alter(self.rows, "R.close_guardian", tick=end-2))
        self.assertEqual(good["result"], "mock_sequence_complete")
        grant_prior = self.rows[index(self.rows,"R.grant")-1].tick
        for name in ("G.create_process","R.settlement_accounting"):
            r = self.check_bad(alter(self.rows, name, tick=grant_prior+2*BOUND.frequency), "ticket_deadline")
            self.assertEqual(names(r).count("R.grant"),1)
            self.assertNotIn("R.request_finish",names(r))
        i = index(self.rows, "G.accept_assignment")
        for tick in (self.rows[i-1].tick-1, self.rows[i-1].tick, self.rows[i-1].tick+1):
            self.check_bad(alter(self.rows, "G.accept_assignment", tick=tick), "invalid_clock")
