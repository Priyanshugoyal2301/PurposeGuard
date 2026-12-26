"""PG-VM-0021B: representation-only x64 ABI and one fixed mock call sequence.

There is deliberately no native resolver, process creation, clock, executable
path, callable backend or CLI. Symbolic handles cannot be used by Windows.
"""
import ctypes as c
from dataclasses import dataclass

from .lab_watchdog import _tick_value, _uuid

DWORD = c.c_uint32
BOOL = c.c_int32
WORD = WCHAR = c.c_uint16
PTR = SIZE_T = ULONG_PTR = c.c_uint64  # wire/layout only, not dereferenceable pointers
LARGE_INTEGER = c.c_int64


class SECURITY_ATTRIBUTES(c.Structure):
    _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", PTR), ("bInheritHandle", BOOL)]


class STARTUPINFOW(c.Structure):
    _fields_ = [("cb", DWORD), ("lpReserved", PTR), ("lpDesktop", PTR), ("lpTitle", PTR),
                *((name, DWORD) for name in ("dwX", "dwY", "dwXSize", "dwYSize",
                   "dwXCountChars", "dwYCountChars", "dwFillAttribute", "dwFlags")),
                ("wShowWindow", WORD), ("cbReserved2", WORD), ("lpReserved2", PTR),
                ("hStdInput", PTR), ("hStdOutput", PTR), ("hStdError", PTR)]


class STARTUPINFOEXW(c.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", PTR)]


class PROCESS_INFORMATION(c.Structure):
    _fields_ = [("hProcess", PTR), ("hThread", PTR), ("dwProcessId", DWORD), ("dwThreadId", DWORD)]


class BASIC_LIMIT(c.Structure):
    _fields_ = [("PerProcessUserTimeLimit", LARGE_INTEGER), ("PerJobUserTimeLimit", LARGE_INTEGER),
                ("LimitFlags", DWORD), ("MinimumWorkingSetSize", SIZE_T),
                ("MaximumWorkingSetSize", SIZE_T), ("ActiveProcessLimit", DWORD),
                ("Affinity", ULONG_PTR), ("PriorityClass", DWORD), ("SchedulingClass", DWORD)]


class IO_COUNTERS(c.Structure):
    _fields_ = [(name, c.c_uint64) for name in ("ReadOperationCount", "WriteOperationCount",
                "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class EXTENDED_LIMIT(c.Structure):
    _fields_ = [("BasicLimitInformation", BASIC_LIMIT), ("IoInfo", IO_COUNTERS),
                *((name, SIZE_T) for name in ("ProcessMemoryLimit", "JobMemoryLimit",
                  "PeakProcessMemoryUsed", "PeakJobMemoryUsed"))]


class BASIC_ACCOUNTING(c.Structure):
    _fields_ = [*((name, LARGE_INTEGER) for name in ("TotalUserTime", "TotalKernelTime",
                  "ThisPeriodTotalUserTime", "ThisPeriodTotalKernelTime")),
                *((name, DWORD) for name in ("TotalPageFaultCount", "TotalProcesses",
                  "ActiveProcesses", "TotalTerminatedProcesses"))]


_LAYOUTS = ((SECURITY_ATTRIBUTES, 24, (0, 8, 16)),
            (STARTUPINFOW, 104, (0, 8, 16, 24, 32, 36, 40, 44, 48, 52, 56, 60, 64, 66, 72, 80, 88, 96)),
            (STARTUPINFOEXW, 112, (0, 104)), (PROCESS_INFORMATION, 24, (0, 8, 16, 20)),
            (BASIC_LIMIT, 64, (0, 8, 16, 24, 32, 40, 48, 56, 60)),
            (IO_COUNTERS, 48, (0, 8, 16, 24, 32, 40)),
            (EXTENDED_LIMIT, 144, (0, 64, 112, 120, 128, 136)),
            (BASIC_ACCOUNTING, 48, (0, 8, 16, 24, 32, 36, 40, 44)))

ACTIVE_LIMIT = 0x8
ACCOUNTING_CLASS, EXTENDED_LIMIT_CLASS = 1, 9
JOB_QUERY, JOB_ASSIGN = 0x4, 0x1
SYNC_QUERY = 0x00100000 | 0x1000
JOB_LIST, HANDLE_LIST = 0x0002000D, 0x00020002
CREATE_FLAGS = 0x00080000 | 0x08000000 | 0x400
STARTF_USESTDHANDLES = 0x100
WAIT_OBJECT_0, WAIT_TIMEOUT = 0, 258
MARKER = b"PG_JOB_CHILD_V1\n"
# This is a fixed future command specification, never executed by this module.
CHILD_ARGS = ("-I", "-S", "-B", "-c",
              "import sys,time;time.sleep(0.5);sys.stdout.buffer.write(b'PG_JOB_CHILD_V1\\n');sys.stdout.buffer.flush()")
_IMAGE = "independently_pinned_python_image"  # symbolic only

# Rights for ordinary created/returned handles are not represented by zero.
# Limited duplicated handles do carry their exact requested rights.
_HANDLES = {
    "R.guardian": ("guardian", SYNC_QUERY | 0x40, False),
    "R.job_setup": ("job", None, False), "R.job_query": ("job", JOB_QUERY, False),
    "G.job_assign": ("job", JOB_ASSIGN, False),
    "G.stdin": ("null_input", None, True),
    "G.stdout_read": ("stdout_pipe", None, True), "G.stdout_write": ("stdout_pipe", None, True),
    "G.stderr_read": ("stderr_pipe", None, True), "G.stderr_write": ("stderr_pipe", None, True),
    "G.process": ("child", None, False), "G.thread": ("child_thread", None, False),
    "R.process": ("child", SYNC_QUERY, False),
}
_STDIO = ("G.stdin", "G.stdout_write", "G.stderr_write")


def abi_layouts_match():
    return all(c.sizeof(cls) == size and c.alignment(cls) == 8
               and tuple(getattr(cls, name).offset for name, _ in cls._fields_) == offsets
               for cls, size, offsets in _LAYOUTS)


@dataclass(frozen=True, slots=True)
class Binding:
    run_epoch: str
    review_epoch: str
    frequency: int
    arm: int


@dataclass(frozen=True, slots=True)
class Symbol:
    run_epoch: str
    review_epoch: str
    generation: int
    slot: str
    object_kind: str
    access: object
    inheritable: bool


@dataclass(frozen=True, slots=True)
class MockReturn:
    run_epoch: str
    review_epoch: str
    ordinal: int
    operation: str
    tick: int
    status: str
    value: object = None


class _Failure(ValueError):
    pass


def _require(ok, reason):
    if not ok:
        raise _Failure(reason)


def _int_tuple(value, expected):
    return (type(value) is tuple and len(value) == len(expected)
            and all(type(x) is int for x in value) and value == expected)


class _Mock:
    def __init__(self, b, returns):
        _require(type(b) is Binding and _uuid(b.run_epoch) and _uuid(b.review_epoch)
                 and b.run_epoch != b.review_epoch and _tick_value(b.frequency)
                 and b.frequency > 0 and _tick_value(b.arm)
                 and _tick_value(b.arm + 10 * b.frequency), "invalid_binding")
        _require(type(returns) is tuple and 0 < len(returns) <= 80, "invalid_returns")
        self.b, self.returns = b, returns
        self.calls, self.owned, self.unavailable = [], set(), set()
        self.attrs = self.create_pending = self.sealed = False
        self.i, self.last, self.role = 0, b.arm, "R"
        self.grant_tick = None
        self.ticket_complete = False

    def _symbol(self, value, slot):
        expected = _HANDLES[slot]
        return (type(value) is Symbol and type(value.run_epoch) is str
                and value.run_epoch == self.b.run_epoch and type(value.review_epoch) is str
                and value.review_epoch == self.b.review_epoch and type(value.generation) is int
                and value.generation == 1 and type(value.slot) is str and value.slot == slot
                and type(value.object_kind) is str and value.object_kind == expected[0]
                and type(value.access) is type(expected[1]) and value.access == expected[1]
                and type(value.inheritable) is bool and value.inheritable is expected[2])

    def _call(self, op, *args):
        role = op[0]
        _require(role not in self.unavailable, "actor_unavailable")
        self.calls.append((op, args))
        try:
            _require(self.i < len(self.returns), "missing_mock_return")
            e = self.returns[self.i]
            self.i += 1
            _require(type(e) is MockReturn and type(e.ordinal) is int and e.ordinal == self.i
                     and type(e.operation) is str and e.operation == op
                     and type(e.run_epoch) is str and e.run_epoch == self.b.run_epoch
                     and type(e.review_epoch) is str and e.review_epoch == self.b.review_epoch,
                     "wrong_mock_return")
            _require(type(e.status) is str and e.status in ("returned", "interrupted", "guardian_lost", "timeout"),
                     "invalid_mock_status")
            if e.status == "guardian_lost":
                self.unavailable.add("G")
            _require(e.status == "returned", e.status if e.status != "returned" else "mock_failed")
        except (_Failure, AttributeError):
            # No proven return: this role might still be blocked in its call.
            # A returned BOOL failure is handled later and does not set this.
            self.unavailable.add(role)
            raise
        return e

    def _clock(self, e):
        role = e.operation[0]
        _require(_tick_value(e.tick) and e.tick >= self.last
                 and (role == self.role or e.tick - self.last > 1)
                 and e.tick - self.b.arm + int(role == "R") < 10 * self.b.frequency,
                 "invalid_clock")
        self.last, self.role = e.tick, role
        if self.grant_tick is not None and not self.ticket_complete:
            _require(e.tick - self.grant_tick + int(role == "G") < 2 * self.b.frequency, "ticket_deadline")

    def _value(self, op, *args):
        e = self._call(op, *args)
        self._clock(e)
        return e.value

    def _ok(self, op, *args):
        _require(self._value(op, *args) is True, "operation_failed")

    def _acquire(self, slots, op, *args, bool_result=False):
        e = self._call(op, *args)
        if bool_result:
            returned = type(e.value) is tuple and len(e.value) >= 1 and e.value[0] is True
            vals = tuple(e.value[i] for i in range(1, min(len(e.value), len(slots)+1))) if returned else ()
            good = returned and len(e.value) == len(slots)+1
        else:
            good = len(slots) == 1 and type(e.value) is Symbol
            vals = (e.value,) if good else ()
        for slot, value in zip(slots, vals):
            valid = slot not in self.owned and self._symbol(value, slot)
            if valid:
                # A known returned handle survives a bad post-call clock.
                self.owned.add(slot)
            good = good and valid
        self._clock(e)
        _require(good, "handle_unverified")

    def _close(self, slot):
        _require(slot in self.owned, "handle_unverified")
        e = self._call(slot[0] + ".close_" + slot[2:], slot)
        if e.value is True:
            self.owned.remove(slot)
        self._clock(e)
        _require(e.value is True, "close_unverified")

    def _close_many(self, slots):
        first = None
        for slot in slots:
            try:
                self._close(slot)
            except _Failure as exc:
                first = first or exc
        if first:
            raise first

    def _count(self, op, wanted):
        value = self._value(op, "R.job_query", ACCOUNTING_CLASS, c.sizeof(BASIC_ACCOUNTING))
        _require(self._info(value, c.sizeof(BASIC_ACCOUNTING), (wanted, 0)), "accounting_unverified")

    @staticmethod
    def _info(value, size, wanted):
        return (type(value) is tuple and len(value) == 3 and value[0] is True
                and type(value[1]) is int and value[1] == size and _int_tuple(value[2], wanted))

    def _wait(self, op, slot, wanted, *, initial=False):
        remaining = self.b.arm + 10 * self.b.frequency - self.last
        if self.grant_tick is not None and not self.ticket_complete:
            remaining = min(remaining, self.grant_tick + 2 * self.b.frequency - self.last)
        # A bounded wait is not the desired status. Floor, with a fresh
        # post-return clock sample; do not round up across the exclusive bound.
        _require(remaining > 1, "wait_deadline")
        ms = 0 if initial else min(1000, (remaining - 1) * 1000 // self.b.frequency)
        val = self._value(op, slot, ms)
        _require(type(val) is int and val == wanted, "wait_unverified")

    def _exit_code(self, op, slot):
        val = self._value(op, slot)
        _require(type(val) is tuple and len(val) == 2 and val[0] is True
                 and type(val[1]) is int and 0 <= val[1] <= 0xFFFFFFFF, "exit_unverified")
        return val[1]

    def _create(self):
        self._acquire(("G.stdin",), "G.open_null_input", True)
        for side in ("stdout", "stderr"):
            self._acquire(("G." + side + "_read", "G." + side + "_write"),
                          "G.create_" + side + "_pipe", c.sizeof(SECURITY_ATTRIBUTES), True, bool_result=True)
            self._ok("G.private_" + side + "_read", "G." + side + "_read", 1, 0)
        for slot in (*_STDIO, "G.stdout_read", "G.stderr_read"):
            flags = self._value("G.verify_flags_" + slot[2:], slot)
            _require(type(flags) is tuple and len(flags) == 2 and flags[0] is True
                     and type(flags[1]) is int and flags[1] == int(slot in _STDIO), "stdio_flags_unverified")
        probe = self._value("G.probe_attributes", 2, 0)
        _require(type(probe) is tuple and len(probe) == 3 and probe[0] is False
                 and type(probe[1]) is int and probe[1] == 122 and type(probe[2]) is int
                 and 0 < probe[2] <= 65536, "attribute_size_unverified")
        e = self._call("G.initialize_attributes", 2, 0, probe[2], 8)
        if e.value is True:
            self.attrs = True
        self._clock(e)
        _require(self.attrs, "attribute_init_failed")
        self._ok("G.update_job_list", JOB_LIST, ("G.job_assign",), c.sizeof(PTR), 0, None, None)
        self._ok("G.update_handle_list", HANDLE_LIST, _STDIO, 3 * c.sizeof(PTR), 0, None, None)
        self._ok("G.publish_create_pending", 1)
        self.create_pending = True
        e = self._call("G.create_process", _IMAGE, CHILD_ARGS, CREATE_FLAGS, True,
                       c.sizeof(STARTUPINFOEXW), STARTF_USESTDHANDLES, _STDIO, None, None,
                       "independently_pinned_working_directory", "restricted_environment_block")
        # A failed native create can leave ambiguous ownership, even if a
        # partially filled output appears to contain something handle-shaped.
        success = False
        if type(e.value) is tuple and len(e.value) >= 1 and e.value[0] is True:
            success = len(e.value) == 3
            for i, slot in enumerate(("G.process", "G.thread"), 1):
                good = i < len(e.value) and self._symbol(e.value[i], slot)
                if good:
                    self.owned.add(slot)
                success = success and good
            if success:
                self.create_pending = False
        self._clock(e)
        _require(success, "create_unverified")
        self._ok("G.publish_process", "G.process", 1)
        self._acquire(("R.process",), "R.pull_process", "R.guardian", "G.process",
                      SYNC_QUERY, False, 0, bool_result=True)
        member = self._value("R.is_member", "R.process", "R.job_query")
        _require(type(member) is tuple and len(member) == 2
                 and member[0] is True and member[1] is True, "membership_unverified")
        self._wait("R.child_initial_wait", "R.process", WAIT_TIMEOUT, initial=True)
        ack = ("G.process", "R.process")
        for op in ("R.publish_ack", "G.accept_ack"):
            pair = self._value(op, ack, 1)
            _require(type(pair) is tuple and len(pair) == 2
                     and self._symbol(pair[0], ack[0]) and self._symbol(pair[1], ack[1]), "ack_unverified")

    def _postcreate_close(self):
        # Delete has void return in the native API: None here means a returned
        # mock call, not a BOOL failure. Attempt separate inherited-copy closes.
        first = None
        try:
            e = self._call("G.delete_attributes")
            if e.value is None:
                self.attrs = False
            self._clock(e)
            _require(not self.attrs, "attribute_delete_unverified")
        except _Failure as exc:
            first = exc
        try:
            self._close_many(_STDIO)
        except _Failure as exc:
            first = first or exc
        if first:
            raise first

    def run(self):
        self._acquire(("R.guardian",), "R.retain_guardian")
        self._wait("R.guardian_initial_wait", "R.guardian", WAIT_TIMEOUT, initial=True)
        self._acquire(("R.job_setup",), "R.create_job", None, False)
        self._ok("R.set_limits", "R.job_setup", EXTENDED_LIMIT_CLASS, ACTIVE_LIMIT, 1, c.sizeof(EXTENDED_LIMIT))
        self._acquire(("R.job_query",), "R.duplicate_query", "R.job_setup", JOB_QUERY, False, 0, bool_result=True)
        _require(self._info(self._value("R.query_limits", "R.job_query", EXTENDED_LIMIT_CLASS, c.sizeof(EXTENDED_LIMIT)),
                            c.sizeof(EXTENDED_LIMIT), (ACTIVE_LIMIT, 1)), "limits_unverified")
        self._count("R.initial_accounting", 0)
        self._acquire(("G.job_assign",), "R.transfer_assignment", "R.job_setup", "R.guardian",
                      JOB_ASSIGN, False, 0, bool_result=True)
        self._close("R.job_setup")
        self.grant_tick = self.last
        self._ok("R.grant", "G.job_assign", 1)
        self._ok("G.accept_assignment", "G.job_assign", 1)
        self._create()
        self._postcreate_close()
        output = self._value("G.capture", "G.stdout_read", "G.stderr_read", 64, 64)
        _require(type(output) is tuple and len(output) == 4
                 and all(type(v) is bytes and len(v) <= 64 for v in output[:2])
                 and output[2] is True and output[3] is True, "capture_unverified")
        self._wait("G.child_wait", "G.process", WAIT_OBJECT_0)
        code = self._exit_code("G.child_exit", "G.process")
        self._wait("R.child_wait", "R.process", WAIT_OBJECT_0)
        _require(self._exit_code("R.child_exit", "R.process") == code, "exit_disagreement")
        negative = "child_nonzero" if code else ("output_mismatch" if output[:2] != (MARKER, b"") else None)
        self._close_many(("G.process", "G.thread", "G.stdout_read", "G.stderr_read", "G.job_assign"))
        _require(not self.attrs and not self.create_pending
                 and self.owned == {"R.guardian", "R.job_query", "R.process"},
                 "seal_unverified")
        self._ok("G.seal", 1)
        self.sealed = True
        self._close("R.process")
        self._count("R.settlement_accounting", 1)
        self.ticket_complete = True
        self._ok("R.request_finish", "R.guardian")
        self._wait("R.guardian_wait", "R.guardian", WAIT_OBJECT_0)
        _require(self._exit_code("R.guardian_exit", "R.guardian") == 0, "guardian_exit_unverified")
        self._count("R.final_accounting", 1)
        self._close_many(("R.job_query", "R.guardian"))
        _require(not self.owned and self.i == len(self.returns), "cleanup_unverified")
        return negative


def simulate(binding, returns):
    """Drive only the fixed in-memory mock caller; never invoke native functions."""
    mock = None
    try:
        _require(abi_layouts_match(), "unsupported_layout")
        mock = _Mock(binding, returns)
        reason = mock.run()
        settled = True
    except _Failure as exc:
        reason, settled = str(exc), False
    except (AttributeError, ValueError):
        reason, settled = "invalid_mock", False
    return dict(result="mock_not_ready" if reason else "mock_sequence_complete", reason=reason,
                cleanup="mock_settled" if settled else "cleanup_unverified",
                retained_symbolic_handles=len(mock.owned) if mock else 0,
                unavailable_roles=tuple(sorted(mock.unavailable)) if mock else (),
                attribute_list_retained=mock.attrs if mock else False,
                create_pending=mock.create_pending if mock else False,
                sealed=mock.sealed if mock else False, new_admissions_blocked=True,
                calls=tuple(mock.calls) if mock else (),
                simulated_only=True, source_authenticated=False, native_called=False,
                vm_touched=False, controller_invoked=False, isolation_verified=False,
                shutdown_confirmed=False, launch_authorized=False, stop_authorized=False,
                qualification_ready=False)
