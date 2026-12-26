"""Source-only preparation of fixed Windows native bindings (PG-VM-0021C).

The activation pin is absent and the native driver is deliberately incomplete.
Import and main never resolve a DLL, spawn a process, or inspect another host.
Private helpers prepare exact ABI/ownership boundaries for a later reviewed
driver. No public generic native function, process, path or command interface.
"""
import ctypes as c
from dataclasses import dataclass
import hashlib
import json
import ntpath
import re
import struct
import sys

# These are Windows ABI scalar/pointer types, not Linux c_long/c_wchar sizes.
DWORD = c.c_uint32
BOOL = c.c_int32
WORD = c.c_uint16
H = P = c.c_void_p
SIZE_T = ULONG_PTR = c.c_size_t
LI = c.c_int64
LPCWSTR = c.c_wchar_p
LPWSTR = c.POINTER(c.c_wchar)
PDWORD = c.POINTER(DWORD)
PH = c.POINTER(H)
PL = c.POINTER(LI)
PSIZE = c.POINTER(SIZE_T)


class SECURITY_ATTRIBUTES(c.Structure):
    _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", P), ("bInheritHandle", BOOL)]


class STARTUPINFOW(c.Structure):
    _fields_ = [("cb", DWORD), ("lpReserved", P), ("lpDesktop", P), ("lpTitle", P),
                *((name, DWORD) for name in ("dwX", "dwY", "dwXSize", "dwYSize",
                   "dwXCountChars", "dwYCountChars", "dwFillAttribute", "dwFlags")),
                ("wShowWindow", WORD), ("cbReserved2", WORD), ("lpReserved2", P),
                ("hStdInput", H), ("hStdOutput", H), ("hStdError", H)]


class STARTUPINFOEXW(c.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", P)]


class PROCESS_INFORMATION(c.Structure):
    _fields_ = [("hProcess", H), ("hThread", H), ("dwProcessId", DWORD), ("dwThreadId", DWORD)]


class BASIC_LIMIT(c.Structure):
    _fields_ = [("PerProcessUserTimeLimit", LI), ("PerJobUserTimeLimit", LI),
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
    _fields_ = [*((name, LI) for name in ("TotalUserTime", "TotalKernelTime",
                  "ThisPeriodTotalUserTime", "ThisPeriodTotalKernelTime")),
                *((name, DWORD) for name in ("TotalPageFaultCount", "TotalProcesses",
                  "ActiveProcesses", "TotalTerminatedProcesses"))]


class FILETIME(c.Structure):
    _fields_ = [("dwLowDateTime", DWORD), ("dwHighDateTime", DWORD)]


class FILE_INFORMATION(c.Structure):
    _fields_ = [("dwFileAttributes", DWORD), ("ftCreationTime", FILETIME),
                ("ftLastAccessTime", FILETIME), ("ftLastWriteTime", FILETIME),
                *((name, DWORD) for name in ("dwVolumeSerialNumber", "nFileSizeHigh", "nFileSizeLow",
                  "nNumberOfLinks", "nFileIndexHigh", "nFileIndexLow"))]


class TOKEN_ELEVATION(c.Structure):
    _fields_ = [("TokenIsElevated", DWORD)]


_LAYOUT = ((SECURITY_ATTRIBUTES, 24, (0, 8, 16)),
           (STARTUPINFOW, 104, (0, 8, 16, 24, 32, 36, 40, 44, 48, 52, 56, 60, 64, 66, 72, 80, 88, 96)),
           (STARTUPINFOEXW, 112, (0, 104)), (PROCESS_INFORMATION, 24, (0, 8, 16, 20)),
           (BASIC_LIMIT, 64, (0, 8, 16, 24, 32, 40, 48, 56, 60)),
           (IO_COUNTERS, 48, (0, 8, 16, 24, 32, 40)),
           (EXTENDED_LIMIT, 144, (0, 64, 112, 120, 128, 136)),
           (BASIC_ACCOUNTING, 48, (0, 8, 16, 24, 32, 36, 40, 44)),
           (FILETIME, 8, (0, 4)), (FILE_INFORMATION, 52, (0, 4, 12, 20, 28, 32, 36, 40, 44, 48)),
           (TOKEN_ELEVATION, 4, (0,)))

# Fixed declarations from Windows SDK. No dynamic/caller-specified API name.
_KERNEL = (
    ("GetCurrentProcess", H, ()),
    ("IsWow64Process2", BOOL, (H, c.POINTER(WORD), c.POINTER(WORD))),
    ("GetModuleHandleW", H, (LPCWSTR,)),
    ("GetModuleFileNameW", DWORD, (H, LPWSTR, DWORD)),
    ("GetSystemWindowsDirectoryW", DWORD, (LPWSTR, DWORD)),
    ("GetDriveTypeW", DWORD, (LPCWSTR,)),
    ("CreateFileW", H, (LPCWSTR, DWORD, DWORD, c.POINTER(SECURITY_ATTRIBUTES), DWORD, DWORD, H)),
    ("GetFileInformationByHandle", BOOL, (H, c.POINTER(FILE_INFORMATION))),
    ("GetFinalPathNameByHandleW", DWORD, (H, LPWSTR, DWORD, DWORD)),
    ("ReadFile", BOOL, (H, P, DWORD, PDWORD, P)),
    ("WriteFile", BOOL, (H, P, DWORD, PDWORD, P)),
    ("CloseHandle", BOOL, (H,)),
    ("GetHandleInformation", BOOL, (H, PDWORD)),
    ("SetHandleInformation", BOOL, (H, DWORD, DWORD)),
    ("CreatePipe", BOOL, (PH, PH, c.POINTER(SECURITY_ATTRIBUTES), DWORD)),
    ("PeekNamedPipe", BOOL, (H, P, DWORD, PDWORD, PDWORD, PDWORD)),
    ("CreateJobObjectW", H, (c.POINTER(SECURITY_ATTRIBUTES), LPCWSTR)),
    ("SetInformationJobObject", BOOL, (H, c.c_int32, P, DWORD)),
    ("QueryInformationJobObject", BOOL, (H, c.c_int32, P, DWORD, PDWORD)),
    ("DuplicateHandle", BOOL, (H, H, H, PH, DWORD, BOOL, DWORD)),
    ("IsProcessInJob", BOOL, (H, H, c.POINTER(BOOL))),
    ("InitializeProcThreadAttributeList", BOOL, (P, DWORD, DWORD, PSIZE)),
    ("UpdateProcThreadAttribute", BOOL, (P, DWORD, ULONG_PTR, P, SIZE_T, P, PSIZE)),
    ("DeleteProcThreadAttributeList", None, (P,)),
    ("CreateProcessW", BOOL, (LPCWSTR, LPWSTR, c.POINTER(SECURITY_ATTRIBUTES),
                              c.POINTER(SECURITY_ATTRIBUTES), BOOL, DWORD, P, LPCWSTR,
                              c.POINTER(STARTUPINFOW), c.POINTER(PROCESS_INFORMATION))),
    ("WaitForSingleObject", DWORD, (H, DWORD)),
    ("GetExitCodeProcess", BOOL, (H, PDWORD)),
    ("QueryPerformanceCounter", BOOL, (PL,)),
    ("QueryPerformanceFrequency", BOOL, (PL,)),
)
_ADVAPI = (
    ("OpenProcessToken", BOOL, (H, DWORD, PH)),
    ("GetTokenInformation", BOOL, (H, c.c_int32, P, DWORD, PDWORD)),
)
_LOAD_SYSTEM32 = 0x800
JOB_ASSIGN, JOB_QUERY, SYNC_QUERY = 1, 4, 0x101000
ACTIVE_LIMIT, EXTENDED_LIMIT_CLASS, BASIC_ACCOUNTING_CLASS = 8, 9, 1
JOB_LIST, HANDLE_LIST = 0x2000D, 0x20002
CREATE_FLAGS, STARTF_USESTDHANDLES = 0x08080400, 0x100
MARKER = b"PG_JOB_CHILD_V1\n"
_CHILD = "import sys,time;time.sleep(0.5);sys.stdout.buffer.write(b'PG_JOB_CHILD_V1\\n');sys.stdout.buffer.flush()"

# This committed source is NOT an activation candidate. Pin alone cannot enable it.
_ACTIVATION_PIN = None
_DRIVER_COMPLETE = False


@dataclass(frozen=True, slots=True)
class _Pin:
    exe_sha256: str
    exe_bytes: int
    dll_sha256: str
    dll_bytes: int


class _Failure(ValueError):
    """Only fixed, redacted reasons."""


def _require(ok, reason):
    if not ok:
        raise _Failure(reason)


def _pin_valid(pin):
    return (type(pin) is _Pin
            and all(type(d) is str and len(d) == 64 and re.fullmatch("[0-9a-f]{64}", d)
                    for d in (pin.exe_sha256, pin.dll_sha256))
            and all(type(n) is int and 0 < n <= 128 * 1024 * 1024
                    for n in (pin.exe_bytes, pin.dll_bytes)))


def _layout_ok():
    return all(c.sizeof(t) == size and tuple(getattr(t, n).offset for n, _ in t._fields_) == offsets
               for t, size, offsets in _LAYOUT)


def _host_supported():
    return (sys.platform == "win32" and sys.implementation.name == "cpython"
            and tuple(sys.version_info[:3]) == (3, 11, 9)
            and "64 bit (AMD64)" in sys.version
            and c.sizeof(c.c_void_p) == 8 and c.sizeof(c.c_wchar) == 2 and _layout_ok())


def _gate(args):
    if (type(args) is not tuple or len(args) > 1
            or (args and (type(args[0]) is not str or args[0] != "--_guardian"))):
        return "invalid_invocation"
    if not _pin_valid(_ACTIVATION_PIN):
        return "activation_pin_absent"
    if not _DRIVER_COMPLETE:
        return "driver_incomplete"
    if not _host_supported():
        return "unsupported_host"
    return None


class _Bindings:
    """Fixed signature table only. Tests inject inert fake exports here."""

    def __init__(self, kernel, advapi):
        try:
            for library, signatures in ((kernel, _KERNEL), (advapi, _ADVAPI)):
                for name, result, args in signatures:
                    fn = getattr(library, name)
                    fn.restype = result
                    fn.argtypes = args
                    setattr(self, name, fn)
        except (Exception, KeyboardInterrupt):
            raise _Failure("native_binding_unverified") from None

    @staticmethod
    def last_error():
        # use_last_error was set at fixed DLL load. Read immediately after a
        # failed native return, before QPC or another API can change it.
        return c.get_last_error()


def _load_native():
    reason = _gate(())
    _require(reason is None, reason)
    # This remains unreachable in this commit even with a forged CLI role.
    try:
        return _Bindings(c.WinDLL("kernel32.dll", use_last_error=True, winmode=_LOAD_SYSTEM32),
                         c.WinDLL("advapi32.dll", use_last_error=True, winmode=_LOAD_SYSTEM32))
    except (Exception, KeyboardInterrupt):
        raise _Failure("native_binding_unverified") from None


def _bool(value):
    return type(value) is int and -(2**31) <= value < 2**31 and value != 0


def _handle(value):
    return type(value) is int and 0 < value < 2**63


class _Owned:
    """One known local HANDLE. Unknown close return is never retried."""
    __slots__ = ("value", "kind", "close_pending", "origin", "closed")

    def __init__(self, value, kind):
        _require(_handle(value) and type(kind) is str and bool(kind), "handle_unverified")
        self.value, self.kind, self.close_pending = value, kind, False
        self.origin, self.closed = (kind, value), False

    def identity_ok(self):
        return (type(self.kind) is str and self.kind == self.origin[0]
                and type(self.closed) is bool and (self.value is None if self.closed else
                _handle(self.value) and self.value == self.origin[1]))

    def close(self, api):
        _require(self.identity_ok() and not self.closed and not self.close_pending, "close_unverified")
        self.close_pending = True
        try:
            result = api.CloseHandle(self.value)
        except (Exception, KeyboardInterrupt):
            # The call/return relationship is unproven. Preserve the handle
            # and close_pending, and never propagate raw native diagnostics.
            raise _Failure("native_return_unverified") from None
        # Only a correctly typed native return resolves close_pending.
        # Known returned FALSE preserves the local handle; ambiguous return
        # must not lead to a second close of a possibly reused handle.
        _require(type(result) is int and -(2**31) <= result < 2**31, "close_unverified")
        self.close_pending = False
        if _bool(result):
            self.value, self.closed = None, True
        else:
            raise _Failure("close_unverified")


class _Ledger:
    """Retain known local owners and unresolved acquisition across failures.

    The future recorder/guardian must hold this ledger until local recovery;
    this helper does not claim actor survival or actual closure on process exit.
    """
    def __init__(self):
        self.owners = []
        self.pending = self.pending_origin = None
        self.pending_buffers = self.pending_returns = ()
        self.unavailable = False
        self.clock_started = self.handoff_claimed = self.job_setup_attempted = False
        self.inflight = None
        self.native_active = False
        # Bounded one-client lifetime state, strongly held even after an
        # unresolved native call (no destructor claims actual closure).
        self.attributes = None
        self.process_info = None
        self.launch_buffers = None
        self.create_attempted = False
        self.foreign_assignment = None

    @staticmethod
    def owner_state(o):
        return (o,o.origin,o.value,o.kind,o.closed,o.close_pending)

    def begin(self, kind, backing=()):
        _require(not self.unavailable and self.pending is self.pending_origin is None
                 and self.pending_returns == () and type(kind) is str and bool(kind)
                 and type(backing) is tuple
                 and all(type(o) is _Owned and o.identity_ok() and not o.close_pending for o in self.owners),
                 "acquisition_unverified")
        self.pending = kind
        self.pending_buffers = backing
        self.pending_origin = (kind,tuple(self.owner_state(o) for o in self.owners),backing)

    def record_returns(self, outputs):
        """Retain typed raw positive observations before any custody validation.

        A pending raw value is evidence of a returned value, never an owned
        handle or permission to close it. No raw value is published.
        """
        _require(self.pending_returns == () and type(outputs) is tuple and 0 < len(outputs) <= 2
                 and all(type(pair) is tuple and len(pair)==2 and type(pair[0]) is str
                         for pair in outputs), "acquisition_unverified")
        self.pending_returns = tuple((kind,value) for kind,value in outputs if _handle(value))

    def pending_ready(self):
        _require(not self.unavailable and type(self.pending_origin) is tuple and len(self.pending_origin)==3
                 and type(self.pending_origin[0]) is str and type(self.pending_origin[1]) is tuple
                 and self.pending is self.pending_origin[0] and self.pending_buffers is self.pending_origin[2]
                 and all(type(o) is _Owned and o.identity_ok() and not o.close_pending for o in self.owners),
                 "acquisition_unverified")
        # A returned value must not acquire authority from a corrupted or
        # missing pre-call owner, even if the current table looks plausible.
        current = tuple(self.owner_state(o) for o in self.owners)
        _require(all(any(now[0] is state[0] and now[1] is state[1] and now[2:] == state[2:]
                         for now in current) for state in self.pending_origin[1]), "acquisition_unverified")
        return {state[2] for state in self.pending_origin[1]+current if state[2] is not None}

    def complete_pending(self):
        self.pending = self.pending_origin = None
        self.pending_buffers = self.pending_returns = ()

    def adopt(self, value):
        kind = (self.pending_origin[0] if type(self.pending_origin) is tuple and len(self.pending_origin)==3
                and type(self.pending_origin[0]) is str else "unverified")
        self.record_returns(((kind,value),))
        try:
            prior = self.pending_ready()
            _require(_handle(value) and value not in prior, "acquisition_unverified")
            owner = _Owned(value,kind)
            self.owners.append(owner)
        except _Failure:
            if self.pending_returns:
                self.unavailable = True
            raise
        self.complete_pending()
        return owner

    def adopt_group(self, outputs):
        """Retain raw positives; adopt only verified distinct local returns."""
        self.record_returns(outputs)
        try:
            prior = self.pending_ready()
            values = tuple(value for _,value in self.pending_returns)
            _require(len(set(values)) == len(values) and not set(values).intersection(prior),
                     "acquisition_unverified")
            result = []
            for kind,value in self.pending_returns:
                result.append(_Owned(value,kind))
                self.owners.append(result[-1])
            _require(len(result)==len(outputs), "acquisition_unverified")
        except _Failure:
            if self.pending_returns:
                self.unavailable = True
            raise
        self.complete_pending()
        return tuple(result)

    def local(self, owner, kind):
        _require(not self.unavailable and type(owner) is _Owned and owner.kind == kind and owner.identity_ok()
                 and not owner.closed and not owner.close_pending and _handle(owner.value)
                 and any(x is owner for x in self.owners), "owner_unverified")
        return owner.value

    def call(self, fn, *args):
        _require(not self.unavailable and not self.native_active, "actor_unavailable")
        self.native_active = True
        try:
            return fn(*args)
        except (Exception, KeyboardInterrupt):
            self.unavailable = True
            raise _Failure("native_return_unverified") from None
        finally:
            self.native_active = False

    def close_known(self, api, owners):
        failure = False
        for owner in owners:
            if owner is not None:
                _require(type(owner) is _Owned and any(x is owner for x in self.owners), "owner_unverified")
            if self.unavailable:
                failure = True
                break
            if owner is None:
                continue
            try:
                _require(owner.identity_ok(), "owner_unverified")
                if not owner.closed:
                    _require(not self.native_active, "actor_unavailable")
                    self.native_active = True
                    try:
                        owner.close(api)
                    finally:
                        self.native_active = False
            except _Failure:
                failure = True
                if owner.close_pending:
                    self.unavailable = True
            except (Exception, KeyboardInterrupt):
                failure = True
                self.unavailable = True
        if failure:
            raise _Failure("cleanup_unverified")


_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    prefix + digit for prefix in ("COM", "LPT") for digit in "123456789¹²³"}


def _local_path(value, basename):
    """Lexical local absolute path guard only; handle identity is separate."""
    _require(type(value) is str and 3 < len(value) < 32767
             and re.match(r"^[A-Za-z]:\\", value) and "/" not in value
             and not value.startswith("\\\\") and ntpath.normpath(value) == value,
             "image_path_unverified")
    parts = value[3:].split("\\")
    _require(all(part and part not in (".", "..") and not part.endswith((".", " "))
                 and part.split(".")[0].upper().rstrip(" ") not in _RESERVED
                 and not any(ch in '<>:"|?*' or ord(ch) < 32 or ord(ch) == 127
                             or 0xD800 <= ord(ch) <= 0xDFFF for ch in part)
                 for part in parts) and parts[-1].lower() == basename, "image_path_unverified")
    return value


def _module_path(api, ledger, module, basename):
    buffer = c.create_unicode_buffer(32768)
    count = ledger.call(api.GetModuleFileNameW, module, buffer, len(buffer))
    _require(type(count) is int and 0 < count < len(buffer) and len(buffer.value) == count,
             "module_path_unverified")
    return _local_path(buffer.value, basename)


def _final_path(api, ledger, handle, basename):
    buffer = c.create_unicode_buffer(32768)
    count = ledger.call(api.GetFinalPathNameByHandleW, handle, buffer, len(buffer), 0)
    _require(type(count) is int and 0 < count < len(buffer) and len(buffer.value) == count
             and buffer.value.startswith("\\\\?\\"), "image_path_unverified")
    return _local_path(buffer.value[4:], basename)


_DWORD_CANARY = 0xFFFFFFFF


def _info(api, ledger, h):
    info = FILE_INFORMATION()
    # Some filesystems return partial information. No unwritten zero/default
    # buffer is evidence of identity or unchanged file metadata.
    c.memset(c.byref(info), 0xFF, c.sizeof(info))
    _require(_bool(ledger.call(api.GetFileInformationByHandle, h, c.byref(info))),
             "image_identity_unverified")
    parts = (info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow,
             info.nFileSizeHigh, info.nFileSizeLow,
             info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime,
             info.dwFileAttributes, info.nNumberOfLinks)
    _require(all(n != _DWORD_CANARY for n in parts)
             and info.dwVolumeSerialNumber != 0
             and (info.nFileIndexHigh or info.nFileIndexLow)
             and (info.ftLastWriteTime.dwHighDateTime or info.ftLastWriteTime.dwLowDateTime)
             and info.dwFileAttributes != 0
             and not info.dwFileAttributes & (0x10 | 0x40 | 0x400 | 0x1000 | 0x40000 | 0x400000)
             and info.nNumberOfLinks == 1, "image_identity_unverified")
    size = (info.nFileSizeHigh << 32) + info.nFileSizeLow
    return (info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow, size,
            info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime,
            info.dwFileAttributes)


def _hash_pinned(api, ledger, h, expected_size):
    digest, remaining = hashlib.sha256(), expected_size
    buffer = c.create_string_buffer(65536)
    while remaining:
        request = min(remaining, len(buffer))
        count = DWORD(_DWORD_CANARY)
        _require(_bool(ledger.call(api.ReadFile, h, buffer, request, c.byref(count), None))
                 and count.value == request, "image_read_unverified")
        digest.update(buffer.raw[:count.value])
        remaining -= count.value
    end = DWORD(_DWORD_CANARY)
    _require(_bool(ledger.call(api.ReadFile, h, buffer, 1, c.byref(end), None)) and end.value == 0,
             "image_size_unverified")
    return digest.hexdigest()


def _open_image(api, ledger, path, basename, expected_size, expected_hash):
    # GENERIC_READ, FILE_SHARE_READ only, OPEN_EXISTING, OPEN_REPARSE_POINT.
    # A known positive handle is retained across hash and final identity checks.
    _require(type(basename) is str and basename in ("python.exe", "python311.dll")
             and type(expected_size) is int and 0 < expected_size <= 128 * 1024 * 1024
             and type(expected_hash) is str and len(expected_hash) == 64
             and re.fullmatch("[0-9a-f]{64}", expected_hash),
             "image_pin_unverified")
    _local_path(path, basename)
    # Coarse locality check of only the independently derived image drive
    # root. DRIVE_FIXED is not physical backing/filesystem authentication.
    drive = ledger.call(api.GetDriveTypeW, path[:3])
    _require(type(drive) is int and drive == 3, "image_drive_unverified")
    ledger.begin("pinned_image")
    raw = ledger.call(api.CreateFileW, path, 0x80000000, 1, None, 3, 0x00200000, None)
    owner = ledger.adopt(raw)
    try:
        flags = DWORD(_DWORD_CANARY)
        _require(_bool(ledger.call(api.GetHandleInformation, owner.value, c.byref(flags))) and flags.value == 0,
                 "image_handle_unverified")
        _require(ntpath.normcase(_final_path(api, ledger, owner.value, basename)) == ntpath.normcase(path),
                 "image_path_unverified")
        before = _info(api, ledger, owner.value)
        _require(before[3] == expected_size and _hash_pinned(api, ledger, owner.value, expected_size) == expected_hash
                 and _info(api, ledger, owner.value) == before, "image_pin_mismatch")
    except (_Failure, OSError, RuntimeError, ValueError):
        ledger.close_known(api, (owner,))
        raise
    return owner


def _current_process(api, ledger):
    current = ledger.call(api.GetCurrentProcess)
    # The documented current pseudo-handle is (HANDLE)-1. For the exact x64
    # ABI c_void_p returns its unsigned value. Validate the returned value;
    # never synthesize a handle to use in place of the kernel return.
    _require(type(current) is int and current == 2**64 - 1, "current_process_unverified")
    return current


def _native_architecture(api, ledger):
    process, native = WORD(0xFFFF), WORD(0xFFFF)
    _require(_bool(ledger.call(api.IsWow64Process2, _current_process(api, ledger),
                              c.byref(process), c.byref(native)))
             and process.value == 0 and native.value == 0x8664, "architecture_unverified")


def _non_elevated(api, ledger):
    token = H()
    current = _current_process(api, ledger)
    ledger.begin("token", (token,))
    _require(_bool(ledger.call(api.OpenProcessToken, current, 8, c.byref(token))),
             "token_unverified")
    owner = ledger.adopt(token.value)
    try:
        elevation, returned = TOKEN_ELEVATION(_DWORD_CANARY), DWORD(_DWORD_CANARY)
        _require(_bool(ledger.call(api.GetTokenInformation, owner.value, 20, c.byref(elevation),
                                               c.sizeof(elevation), c.byref(returned)))
                 and returned.value == c.sizeof(elevation) and elevation.TokenIsElevated == 0,
                 "token_unverified")
    finally:
        ledger.close_known(api, (owner,))


def _outside_parent_job(api, ledger):
    member = BOOL(-(2**31))
    _require(_bool(ledger.call(api.IsProcessInJob, _current_process(api, ledger), None, c.byref(member)))
             and member.value == 0, "parent_job_unverified")


@dataclass(frozen=True, slots=True)
class _ImageLease:
    path: str
    executable: _Owned
    dll: _Owned

    def close(self, api, ledger):
        ledger.close_known(api, (self.dll, self.executable))


def _verify_pin(api, pin, ledger):
    """Exact current process image/DLL only; no caller-selected file paths."""
    _require(_pin_valid(pin), "activation_pin_absent")
    _require(type(ledger) is _Ledger and not ledger.owners and ledger.pending is None
             and not ledger.unavailable, "acquisition_unverified")
    try:
        return _verify_pin_owned(api, pin, ledger)
    except _Failure:
        raise
    except (Exception, KeyboardInterrupt):
        ledger.unavailable = True
        raise _Failure("native_return_unverified") from None


def _verify_pin_owned(api, pin, ledger):
    _native_architecture(api, ledger)
    _non_elevated(api, ledger)
    _outside_parent_job(api, ledger)
    exe = _module_path(api, ledger, None, "python.exe")
    _require(ntpath.normcase(_local_path(sys.executable, "python.exe")) == ntpath.normcase(exe),
             "image_path_unverified")
    dll_module = ledger.call(api.GetModuleHandleW, "python311.dll")
    _require(_handle(dll_module), "dll_unverified")
    dll = _module_path(api, ledger, dll_module, "python311.dll")
    _require(ntpath.normcase(ntpath.dirname(exe)) == ntpath.normcase(ntpath.dirname(dll)),
             "dll_path_unverified")
    a = _open_image(api, ledger, exe, "python.exe", pin.exe_bytes, pin.exe_sha256)
    try:
        b = _open_image(api, ledger, dll, "python311.dll", pin.dll_bytes, pin.dll_sha256)
    except (_Failure, OSError, RuntimeError, ValueError):
        ledger.close_known(api, (a,))
        raise
    return _ImageLease(exe, a, b)


def _verified_executable(lease):
    _require(type(lease) is _ImageLease and type(lease.executable) is _Owned
             and type(lease.dll) is _Owned and lease.executable.kind == "pinned_image"
             and lease.dll.kind == "pinned_image" and lease.executable.value != lease.dll.value
             and _handle(lease.executable.value) and _handle(lease.dll.value) and lease.executable.identity_ok() and lease.dll.identity_ok()
             and not lease.executable.close_pending and not lease.dll.close_pending, "image_pin_unverified")
    return _local_path(lease.path, "python.exe")


def _child_command(lease):
    """Fixed command specification only; this source never invokes it."""
    return '"' + _verified_executable(lease) + '" -I -S -B -c "' + _CHILD + '"'


def _guardian_command(lease):
    """Fixed internal role specification, never run; source pin is a later gate."""
    script = _local_path(__file__, "lab_job_windows.py")
    return '"' + _verified_executable(lease) + '" -I -S -B "' + script + '" --_guardian'


class _Creation:
    """Immediate local PI adoption. No native creation is exposed or called."""
    __slots__ = ("pending", "process", "thread", "attempted")

    def __init__(self):
        self.pending, self.process, self.thread, self.attempted = False, None, None, False

    def begin(self):
        _require(not self.pending and not self.attempted
                 and self.process is None and self.thread is None, "create_unverified")
        self.pending = True

    def adopt(self, result, info):
        _require(self.pending and not self.attempted, "create_unverified")
        self.attempted = True
        _require(type(info) is PROCESS_INFORMATION, "create_unverified")
        if not _bool(result):
            # Outputs of a failed or unreturned call are not trusted handles.
            raise _Failure("create_unverified")
        if _handle(info.hProcess):
            self.process = _Owned(info.hProcess, "child_process")
        if _handle(info.hThread) and info.hThread != info.hProcess:
            self.thread = _Owned(info.hThread, "child_thread")
        _require(self.process is not None and self.thread is not None, "create_unverified")
        self.pending = False


# PG-VM-0021D: fixed private native-marshaling building blocks. Nothing below
# is reachable from the disabled committed entry point. Tests use fake exports.
_R, _G = 1, 2
_GRANT, _OFFER, _ACK, _SEALED, _FINISH = range(1, 6)
_SENDER = {_GRANT: _R, _OFFER: _G, _ACK: _R, _SEALED: _G, _FINISH: _R}
_FRAME = struct.Struct("<4sBBBB16s16s16sQQQQII")
_CAPS = {"frame": _FRAME.size, "stdout": 64, "stderr": 64}
_BROKEN_PIPE, _INSUFFICIENT_BUFFER = 109, 122
_WAIT_OBJECT_0, _WAIT_TIMEOUT = 0, 258
_MAX_TICK = (1 << 63) - 1


def _tick(v):
    return type(v) is int and 0 <= v <= _MAX_TICK


@dataclass(frozen=True, slots=True)
class _Trial:
    run: bytes
    review: bytes
    token: bytes
    frequency: int
    arm: int


def _trial_ok(b):
    return (type(b) is _Trial and all(type(x) is bytes and len(x) == 16 and any(x)
            for x in (b.run, b.review, b.token)) and len({b.run, b.review, b.token}) == 3
            and _tick(b.frequency) and b.frequency > 0 and _tick(b.arm)
            and _tick(b.arm + b.frequency * 10))


class _Frames:
    """Fixed one-use role-local codec; not an authentication mechanism."""
    def __init__(self, binding, role):
        _require(_trial_ok(binding) and type(role) is int and role in (_R, _G), "frame_binding")
        self.binding, self.role = binding, role
        self.next = _GRANT
        self.last = self.local = binding.arm
        self.grant = self.offer = None
        self.failed = False
        self.last_sent = None
        self.write_claimed = False
        self.written = False
        self.handoff = None

    def _check(self, ordinal, sender, tick, handle, code, flags, observed):
        b = self.binding
        _require(not self.failed and ordinal == self.next and _SENDER.get(ordinal) == sender
                 and _tick(tick) and b.arm <= tick
                 and tick-b.arm+int(sender == _G) < b.frequency*10
                 and (tick >= self.last if ordinal == _GRANT else tick-self.last > 1),
                 "frame_sequence")
        _require(type(handle) is int and type(code) is int and type(flags) is int
                 and 0 <= code <= _DWORD_CANARY and flags in (0, 1), "frame_value")
        if ordinal in (_GRANT, _OFFER, _ACK):
            _require(_handle(handle) and code == flags == 0, "frame_value")
        elif ordinal == _SEALED:
            _require(handle == 0, "frame_value")
        else:
            _require(handle == code == flags == 0, "frame_value")
        if observed is None:
            _require(sender == self.role and tick >= self.local, "frame_clock")
        else:
            _require(sender != self.role and _tick(observed) and observed >= self.local
                     and observed-tick > 1 and observed-b.arm+int(self.role == _G) < b.frequency*10, "frame_clock")
        now = tick if observed is None else observed
        if ordinal == _GRANT:
            _require(now-b.arm+int(self.role == _G) < b.frequency*6, "grant_deadline")
        elif ordinal != _FINISH:
            _require(self.grant is not None and now-self.grant+int(self.role == _G) < b.frequency*2, "ticket_deadline")
        if ordinal == _ACK:
            _require(handle == self.offer, "ack_unverified")
        if ordinal == _GRANT:
            self.grant = tick
        if ordinal == _OFFER:
            self.offer = handle
        self.last, self.local, self.next = tick, now, ordinal+1

    def send(self, tick, handle=0, code=0, flags=0):
        b, ordinal = self.binding, self.next
        try:
            self._check(ordinal, self.role, tick, handle, code, flags, None)
            self.last_sent = _FRAME.pack(b"PJG1", 1, ordinal, self.role, 1, b.run, b.review, b.token,
                                         b.frequency, b.arm, tick, handle, code, flags)
            self.write_claimed = False
            self.written = False
            return self.last_sent
        except (_Failure, struct.error):
            self.failed = True
            raise _Failure("frame_unverified") from None

    def receive(self, raw, observed):
        b = self.binding
        try:
            _require(type(raw) is bytes and len(raw) == _FRAME.size and _tick(observed), "frame_length")
            magic, version, ordinal, sender, generation, run, review, token, freq, arm, tick, handle, code, flags = _FRAME.unpack(raw)
            _require((magic, version, generation, run, review, token, freq, arm)
                     == (b"PJG1", 1, 1, b.run, b.review, b.token, b.frequency, b.arm), "frame_binding")
            self._check(ordinal, sender, tick, handle, code, flags, observed)
            return (tick, handle, code, flags)
        except (_Failure, struct.error):
            self.failed = True
            raise _Failure("frame_unverified") from None


_CAPTURE_CONTEXT = object()


class _Clock:
    """One original raw QPC domain, exclusively bounded accepted operations."""
    def __init__(self, api, ledger, binding, role):
        _require(_trial_ok(binding) and type(ledger) is _Ledger and type(role) is int
                 and role in (_R, _G) and not ledger.clock_started and not ledger.unavailable
                 and ledger.pending is None, "clock_binding")
        ledger.clock_started = True
        self.api, self.ledger, self.binding, self.role = api, ledger, binding, role
        self._origin = (api,ledger,binding,role)
        self._bound_handoff = None
        self.last, self.grant, self.failed, self.ticket_closed = binding.arm, None, False, False
        self.signalled, self.exit_attempted, self.exit_codes = [], [], []
        self._signalled_context = []
        self.handoff = self.inflight = None
        self.seal_observed, self.account_stage = False, 0
        frequency = LI(-1)
        try:
            ctx = self.check_context(None)
            custody = self._custody()
            ok = ledger.call(api.QueryPerformanceFrequency, c.byref(frequency))
            self.check_context(ctx,custody)
            _require(_bool(ok) and frequency.value == binding.frequency, "clock_frequency")
            self.sample(ctx)
        except _Failure:
            self.failed = True
            raise
        except (Exception, KeyboardInterrupt):
            self.failed = ledger.unavailable = True
            raise _Failure("clock_unverified") from None

    def _custody(self):
        return tuple((o,o.origin,o.value,o.kind,o.closed,o.close_pending) for o in self._origin[1].owners)

    def acquired(self, ctx, custody, owners):
        """Check only after the positive handles have been retained in the ledger."""
        self.check_context(ctx,custody+tuple((o,o.origin,o.value,o.kind,o.closed,o.close_pending)
                                             for o in owners))

    def check_context(self, expected=_CAPTURE_CONTEXT, custody=_CAPTURE_CONTEXT):
        """Pure identity check; None is an exact neutral context, not a wildcard."""
        api,ledger,binding,role = self._origin
        h,ctx = self._bound_handoff,self.inflight
        try:
            _require(self.api is api and self.ledger is ledger and self.binding is binding
                     and type(role) is int and self.role is role and self.handoff is h and not self.failed
                     and not ledger.unavailable and not ledger.native_active and ledger.pending is ledger.pending_origin is None
                     and ledger.pending_buffers == ledger.pending_returns == () and ledger.inflight is ctx
                     and (expected is _CAPTURE_CONTEXT or ctx is expected)
                     and all(type(o) is _Owned and o.identity_ok() and not o.close_pending
                             for o in ledger.owners)
                     and (custody is _CAPTURE_CONTEXT or self._custody() == custody),
                     "clock_context_unverified")
            if h is None:
                _require(ctx is None and not ledger.handoff_claimed, "clock_context_unverified")
            else:
                h.assert_originals()
                _require(h._active is ctx and not h.failed and not h.frames.failed,
                         "clock_context_unverified")
                if ctx is not None:
                    _require(type(ctx) is _Action and ctx.owner is h, "clock_context_unverified")
                    h.require_action(ctx.name)
            return ctx
        except _Failure:
            self.failed = True
            raise
        except (Exception, KeyboardInterrupt):
            self.failed = True
            raise _Failure("clock_context_unverified") from None

    def sample(self, expected=_CAPTURE_CONTEXT):
        api,ledger,binding,role = self._origin
        result = LI(-1)
        try:
            ctx = self.check_context(expected)
            custody = self._custody()
            ok = ledger.call(api.QueryPerformanceCounter, c.byref(result))
            self.check_context(ctx,custody)
            _require(_bool(ok) and _tick(result.value) and self.last <= result.value
                     and result.value-binding.arm+int(role == _G) < binding.frequency*10,
                     "clock_unverified")
            if self.grant is not None and not self.ticket_closed:
                _require(self.grant <= result.value
                         and result.value-self.grant+int(role == _G) < binding.frequency*2, "ticket_deadline")
            self.last = result.value
            return self.last
        except _Failure:
            self.failed = True
            raise
        except (Exception, KeyboardInterrupt):
            self.failed = ledger.unavailable = True
            raise _Failure("clock_unverified") from None

    def grant_at(self, tick):
        try:
            self.check_context()
            _require(not self.failed and self.grant is None and not self.ticket_closed and _tick(tick)
                     and self.binding.arm <= tick <= self.last
                     and tick-self.binding.arm < self.binding.frequency*6
                     and self.last-tick+int(self.role == _G) < self.binding.frequency*2, "grant_deadline")
            self.grant = tick
        except _Failure:
            self.failed = True
            raise

    def _read_slot(self, slot, args, ctx):
        """Closed read/probe argument construction; no caller-selected export."""
        self.check_context(ctx)
        h = self._bound_handoff
        _require(type(ctx) is _Action and ctx.owner is h and type(slot) is str,
                 "native_slot_unverified")
        api,ledger,_,role = self._origin
        action = ctx.name
        # Each read uses only the original latched owners and the exact
        # phase-specific fixed operation. No raw pointer/command/handle input.
        if slot in ("setup_current","query_current","observation_current"):
            _require(args == () and role == _R, "native_slot_unverified")
            if slot == "observation_current":
                _require(action == "_accept_offer" and "observation_duplicate" in h._claimed
                         and h.child is None and h.received(_OFFER)[1] == h.accepted_offer.value,
                         "native_slot_unverified")
                h._expect("job")
            else:
                _require(action == "_grant" and h.query is None and h.setup is not None
                         and "job_limit_set" in h._claimed and "read:flags:job_setup" in h._claimed
                         and (slot != "query_current" or {"query_duplicate","read:setup_current"} <= h._claimed),
                         "native_slot_unverified")
                _exact_live(ledger,h.deferred+(h.guardian,h.setup))
            return api.GetCurrentProcess, (), lambda ok,err: self._current_result(ok)
        flags = {"job_setup":("_grant","setup",0),"job_query":("_grant","query",0),
                 "child_observation":("_accept_offer","child",0),"job_assign":("_accept_grant","assignment",0),
                 "stdin":("_create_offer",0,1),"stdout_read":("_create_offer",1,0),
                 "stdout_write":("_create_offer",2,1),"stderr_read":("_create_offer",3,0),
                 "stderr_write":("_create_offer",4,1),"child_process":("_create_offer","process",0),
                 "child_thread":("_create_offer","thread",0)}
        if slot.startswith("flags:") and slot[6:] in flags:
            kind = slot[6:]
            expected_action,ref,wanted = flags[kind]
            _require(action == expected_action and len(args)==1, "native_slot_unverified")
            if role == _R and kind in ("job_setup","job_query","child_observation"):
                owner = getattr(h,ref)
            elif role == _G and kind == "job_assign":
                owner = h.assignment
            elif role == _G and type(ref) is int and len(h.prepared)>ref:
                owner = h.prepared[ref]
            elif role == _G and kind in ("child_process","child_thread") and h.client is not None:
                owner = getattr(h.client,ref)
            else:
                raise _Failure("native_slot_unverified")
            _require(args[0] is owner, "native_slot_unverified")
            value = ledger.local(owner,kind)
            out = DWORD(_DWORD_CANARY)
            def checked(ok,err):
                _require(_bool(ok) and out.value == wanted, "inheritance_unverified")
            return api.GetHandleInformation,(value,c.byref(out)),checked
        _require(args == (), "native_slot_unverified")
        if slot == "job_limits":
            _require(role == _R and action == "_grant" and "read:flags:job_query" in h._claimed
                     and self.account_stage == 0, "native_slot_unverified")
            info,size = EXTENDED_LIMIT(),DWORD(_DWORD_CANARY)
            info.BasicLimitInformation.LimitFlags = info.BasicLimitInformation.ActiveProcessLimit = _DWORD_CANARY
            def checked(ok,err):
                _require(_bool(ok) and size.value == c.sizeof(info)
                         and info.BasicLimitInformation.LimitFlags == ACTIVE_LIMIT
                         and info.BasicLimitInformation.ActiveProcessLimit == 1,"job_limit_unverified")
            return api.QueryInformationJobObject,(ledger.local(h.query,"job_query"),EXTENDED_LIMIT_CLASS,
                                                  c.byref(info),c.sizeof(info),c.byref(size)),checked
        if slot in ("account_initial","account_first","account_final"):
            expected_action,stage,total = {"account_initial":("_grant",1,0),
                "account_first":("_settle",2,1),"account_final":("_finish_guardian",3,1)}[slot]
            _require(role == _R and action == expected_action and "job_accounting" in h._claimed
                     and self.account_stage == stage, "native_slot_unverified")
            info,size = BASIC_ACCOUNTING(),DWORD(_DWORD_CANARY)
            info.TotalProcesses = info.ActiveProcesses = _DWORD_CANARY
            def checked(ok,err):
                _require(_bool(ok) and size.value == c.sizeof(info)
                         and info.TotalProcesses == total and info.ActiveProcesses == 0,"job_accounting_unverified")
            return api.QueryInformationJobObject,(ledger.local(h.query,"job_query"),BASIC_ACCOUNTING_CLASS,
                                                  c.byref(info),c.sizeof(info),c.byref(size)),checked
        if slot == "membership":
            _require(role == _R and action == "_accept_offer" and "read:flags:child_observation" in h._claimed
                     and h.received(_OFFER)[1] == h.accepted_offer.value, "native_slot_unverified")
            h._expect("observation")
            member = BOOL(-(2**31))
            def checked(ok,err):
                _require(_bool(ok) and member.value == 1, "membership_unverified")
            return api.IsProcessInJob,(ledger.local(h.child,"child_observation"),
                                       ledger.local(h.query,"job_query"),c.byref(member)),checked
        _require(role == _G and action == "_create_offer", "native_slot_unverified")
        h.client_preparing()
        _exact_live(ledger,h.deferred+(h.assignment,)+h.prepared)
        if slot == "attribute_probe":
            _require("attributes" in h._claimed and len(h.prepared)==5 and ledger.attributes is None
                     and {"read:flags:"+kind for kind in ("stdin","stdout_read","stdout_write",
                          "stderr_read","stderr_write")} <= h._claimed, "native_slot_unverified")
            size = SIZE_T(2**64-1)
            def checked(ok,err):
                _require(type(ok) is int and ok == 0 and type(err) is int and err == _INSUFFICIENT_BUFFER
                         and 0 < size.value <= 65536,"attribute_probe_unverified")
                return size.value
            return api.InitializeProcThreadAttributeList,(None,2,0,c.byref(size)),checked
        if slot == "windows_root":
            _require(ledger.attributes is not None and ledger.attributes.initialized
                     and {"attribute_update:job","attribute_update:handle"} <= h._claimed
                     and ledger.attributes.identity_ok(h.assignment.value,
                         tuple(h.prepared[i].value for i in (0,2,4))), "native_slot_unverified")
            buf = c.create_unicode_buffer(32768)
            def checked(count,err):
                _require(type(count) is int and 0 < count < len(buf) and len(buf.value)==count,
                         "environment_unverified")
                return buf.value
            return api.GetSystemWindowsDirectoryW,(buf,len(buf)),checked
        raise _Failure("native_slot_unverified")

    @staticmethod
    def _current_result(ok):
        _require(type(ok) is int and ok == 2**64-1,"current_process_unverified")
        return ok

    def call(self, slot=None, *args):
        """One fixed private read slot; never accepts an arbitrary callable."""
        ctx = self.check_context()
        _require(type(slot) is str and type(ctx) is _Action, "native_slot_unverified")
        # Validate before QPC. Rebuild closed arguments only after the final
        # pre-native sample with unchanged action, slot claim and custody.
        self._read_slot(slot,args,ctx)
        ctx.owner.claim("read:"+slot)
        api,ledger,_,_ = self._origin
        claims,custody = ctx.owner._claimed,self._custody()
        claimed = frozenset(claims)

        def check_slot():
            self.check_context(ctx,custody)
            _require(ctx.owner._claimed is claims and frozenset(claims) == claimed,
                     "native_slot_unverified")

        self.sample(ctx)
        check_slot()
        fn,closed_args,checked = self._read_slot(slot,args,ctx)
        result = ledger.call(fn,*closed_args)
        check_slot()
        err = ledger.call(api.last_error) if slot == "attribute_probe" and type(result) is int and result == 0 else None
        check_slot()
        self.sample(ctx)
        check_slot()
        return checked(result,err)

    def error_call(self, slot=None, *args):
        self.check_context()
        _require(type(slot) is str and slot == "attribute_probe" and args == (), "native_slot_unverified")
        return self.call(slot)

    def close_many(self, owners):
        ctx = self.check_context()
        api,ledger,_,_ = self._origin
        _require(type(self.handoff) in (_RecorderHandoff,_GuardianHandoff)
                 and type(owners) is tuple and bool(owners) and not self.failed
                 and self.ledger.pending is None and not self.ledger.unavailable, "cleanup_unverified")
        self.handoff.validate_closes(owners)
        action = self.handoff._active.name
        # Entire role-owned group and exit proof are checked BEFORE closing
        # anything. A malformed mixed group must not release an earlier
        # independent witness while discovering a later bad owner.
        for owner in owners:
            self._close_ready(owner)
        first = None
        for owner in owners:
            if self.failed or self.ledger.unavailable:
                first = first or "cleanup_unverified"
                break
            # Only positively returned FALSE permits other already validated,
            # separately owned safe attempts. Identity/clock ambiguity does not.
            self.handoff.require_action(action)
            self._close_ready(owner)
            self.sample(ctx)
            self.handoff.require_action(action)
            self._close_ready(owner)
            custody = self._custody()
            returned_closed = False
            try:
                ledger.close_known(api, (owner,))
                returned_closed = True
            except _Failure:
                first = first or "cleanup_unverified"
            if ledger.unavailable or owner.close_pending:
                break
            # Positive known close already updated ownership before this guard.
            expected = tuple((o,origin,None,kind,True,False)
                if o is owner and returned_closed else (o,origin,value,kind,closed,pending)
                for o,origin,value,kind,closed,pending in custody)
            self.check_context(ctx,expected)
            self.handoff.require_action(action)
            self.sample(ctx)
        _require(first is None, "cleanup_unverified")

    def _close_ready(self, owner):
        _require(type(owner) is _Owned and owner.identity_ok() and not owner.closed and not owner.close_pending
                 and any(x is owner for x in self.ledger.owners), "owner_unverified")
        if owner.kind in ("child_process", "child_observation", "guardian_process"):
            _require(any(x is owner for x, _ in self.exit_codes), "exit_unverified")

    def _wait_owner(self, ctx, owner, kind, initial):
        self.check_context(ctx)
        h = self._bound_handoff
        _require(type(ctx) is _Action and ctx.owner is h and type(initial) is bool,
                 "wait_unverified")
        if self.role == _R:
            if ctx.name == "_grant":
                _require(initial and owner is h.guardian and kind == "guardian_process",
                         "wait_unverified")
                h._expect("base")
            elif ctx.name == "_accept_offer":
                _require(initial and owner is h.child is h.membership_witness and kind == "child_observation"
                         and h.received(_OFFER)[1] == h.accepted_offer.value, "wait_unverified")
                h._expect("observation")
            elif ctx.name == "_settle":
                _require(not initial and owner is h.child is h.membership_witness and kind == "child_observation"
                         and h.frames.written and h.received(_SEALED)[1] == 0, "wait_unverified")
                h._expect("observation")
            elif ctx.name == "_finish_guardian":
                _require(not initial and owner is h.guardian and kind == "guardian_process"
                         and h.frames.written and self.ticket_closed and self.account_stage == 2,
                         "wait_unverified")
                h._expect("after_child")
            else:
                raise _Failure("wait_unverified")
        else:
            _require(ctx.name == "_seal" and not initial and owner is h.client.process
                     and kind == "child_process" and h.received(_ACK)[1] == owner.value
                     and h.stdout.eof and h.stderr.eof and not h.stdout.failed and not h.stderr.failed,
                     "wait_unverified")
            h._expect("capturing")
        return self._origin[1].local(owner,kind)

    def wait(self, owner, kind, initial=False):
        ctx = self.check_context()
        api,ledger,binding,role = self._origin
        value = self._wait_owner(ctx,owner,kind,initial)
        ctx.owner.claim("wait")
        _require(kind in ("child_process", "child_observation", "guardian_process")
                 and not any(x is owner for x in self.signalled), "wait_unverified")
        # Compute the requested timeout from the final QPC sample before
        # invoking the wait itself, not an earlier sample followed by a second
        # pre-call sample that could make the old timeout stale.
        self.sample(ctx)
        end = binding.arm + 10*binding.frequency
        if self.grant is not None and not self.ticket_closed:
            end = min(end, self.grant + 2*binding.frequency)
        uncertainty = 1 + int(role == _G)
        _require(end-self.last > uncertainty, "wait_deadline")
        ms = 0 if initial else min(1000, (end-self.last-uncertainty)*1000//binding.frequency)
        _require(self._wait_owner(ctx,owner,kind,initial) == value, "wait_unverified")
        result = ledger.call(api.WaitForSingleObject, value, ms)
        _require(self._wait_owner(ctx,owner,kind,initial) == value, "wait_unverified")
        self.sample(ctx)
        _require(self._wait_owner(ctx,owner,kind,initial) == value, "wait_unverified")
        expected = _WAIT_TIMEOUT if initial else _WAIT_OBJECT_0
        _require(type(result) is int and result == expected, "wait_unverified")
        if not initial:
            self.signalled.append(owner)
            self._signalled_context.append((owner,ctx))

    def exit_code(self, owner, kind):
        ctx = self.check_context()
        _require(any(x is owner for x in self.signalled)
                 and any(x is owner and action is ctx for x,action in self._signalled_context)
                 and not any(x is owner for x in self.exit_attempted), "exit_unverified")
        api,ledger,_,_ = self._origin
        value = self._wait_owner(ctx,owner,kind,False)
        ctx.owner.claim("exit_code")
        self.exit_attempted.append(owner)
        result = DWORD(_DWORD_CANARY)
        self.sample(ctx)
        _require(self._wait_owner(ctx,owner,kind,False) == value, "exit_unverified")
        ok = ledger.call(api.GetExitCodeProcess,value,c.byref(result))
        _require(self._wait_owner(ctx,owner,kind,False) == value, "exit_unverified")
        self.sample(ctx)
        _require(self._wait_owner(ctx,owner,kind,False) == value, "exit_unverified")
        _require(_bool(ok) and result.value != _DWORD_CANARY, "exit_unverified")
        self.exit_codes.append((owner, result.value))
        return result.value


class _Reader:
    """One exact owned endpoint and role/clock/ledger for its entire lifetime."""
    def __init__(self, purpose, clock, owner):
        _require(type(purpose) is str and purpose in _CAPS and type(clock) is _Clock
                 and type(clock.handoff) in (_RecorderHandoff, _GuardianHandoff), "pipe_purpose")
        self.purpose, self.data, self.eof, self.failed = purpose, bytearray(), False, False
        self.taken = self.consumed = False
        self.receipt = self.pending_buffer = None
        self.kind = "control_read" if purpose == "frame" else purpose+"_read"
        self.clock, self.ledger, self.owner, self.handoff = clock, clock.ledger, owner, clock.handoff
        self.ordinal = self.handoff.frames.next if purpose == "frame" else None
        try:
            ctx = clock.check_context()
            if purpose == "frame":
                _require(ctx is None, "pipe_owner_unverified")
                _require(owner is self.handoff.control_read and self.handoff.inbound_expected(),
                         "pipe_owner_unverified")
                prior = self.handoff.control_reader
                _require(prior is None or (prior.consumed and prior.pending_buffer is None),
                         "pipe_owner_unverified")
                self.handoff.expect_inbound()
                self.handoff.control_reader = self
            else:
                _require(type(self.handoff) is _GuardianHandoff and self.handoff.client is not None
                         and type(ctx) is _Action and ctx.name == "_create_offer"
                         and owner is getattr(self.handoff.client, self.kind), "pipe_owner_unverified")
            self.handle = self.ledger.local(owner, self.kind)
        except _Failure:
            self._fail()
            raise

    def _identity(self, clock, owner):
        _require(clock is self.clock and clock.ledger is self.ledger and clock.handoff is self.handoff
                 and owner is self.owner and not self.handoff.failed and not self.handoff.frames.failed
                 and self.ledger.local(owner, self.kind) == self.handle, "pipe_owner_unverified")
        if self.purpose == "frame":
            _require(self.handoff.control_reader is self and self.handoff.frames.next == self.ordinal
                     and self.handoff.inbound_expected(), "pipe_owner_unverified")
            self.handoff.expect_inbound()
        else:
            self.handoff.require_action("_poll_capture")
            _require(self.handoff.phase == "capture" and getattr(self.handoff, self.purpose) is self,
                     "pipe_owner_unverified")
            self.handoff._expect("capturing")

    def _fail(self):
        self.failed = self.handoff.failed = self.handoff.frames.failed = True

    def poll(self, clock, owner):
        try:
            _require(not self.eof and not self.failed and not self.taken, "pipe_unavailable")
            self._identity(clock, owner)
            ctx = clock.check_context()
            _require(self.purpose != "frame" or ctx is None, "pipe_owner_unverified")
            api = clock._origin[0]
            custody = clock._custody()
            h = self.handle
            available = DWORD(_DWORD_CANARY)
            self.pending_buffer = (available,)
            clock.sample(ctx)
            self._identity(clock, owner)
            ok = self.ledger.call(api.PeekNamedPipe, h, None, 0, None, c.byref(available), None)
            clock.check_context(ctx,custody)
            self._identity(clock, owner)  # pure guards before native last-error
            err = self.ledger.call(api.last_error) if type(ok) is int and ok == 0 else None
            clock.check_context(ctx,custody)
            self._identity(clock, owner)
            clock.sample(ctx)
            self._identity(clock, owner)
            if type(ok) is int and ok == 0 and type(err) is int and err == _BROKEN_PIPE:
                _require(self.purpose != "frame" or len(self.data) == _CAPS["frame"], "frame_eof")
                self.eof = True
                self.pending_buffer = None
                return
            _require(_bool(ok) and available.value != _DWORD_CANARY, "pipe_peek_unverified")
            n = available.value
            self.pending_buffer = None
            _require(n <= _CAPS[self.purpose]-len(self.data), "pipe_overflow")
            if not n:
                return
            buf, count = c.create_string_buffer(n), DWORD(_DWORD_CANARY)
            self.pending_buffer = (buf, count)
            clock.sample(ctx)
            self._identity(clock, owner)
            result = self.ledger.call(api.ReadFile, h, buf, n, c.byref(count), None)
            clock.check_context(ctx,custody)
            self._identity(clock, owner)
            clock.sample(ctx)
            self._identity(clock, owner)
            _require(_bool(result) and 0 < count.value <= n, "pipe_read_unverified")
            self.data.extend(buf.raw[:count.value])
            self.pending_buffer = None
        except _Failure:
            self._fail()
            raise
        except (Exception, KeyboardInterrupt):
            self._fail()
            self.ledger.unavailable = True
            raise _Failure("pipe_unverified") from None

    def frame(self):
        try:
            self.clock.check_context(None)
            self._identity(self.clock, self.owner)
        except _Failure:
            self._fail()
            raise
        _require(self.purpose == "frame" and not self.failed and not self.taken and len(self.data) == _FRAME.size,
                 "frame_incomplete")
        self.taken = True
        self.receipt = bytes(self.data)
        return self.receipt


class _FrameWrite:
    """One-shot write of the exact handoff-generated role-local frame."""
    def __init__(self, frames, raw):
        _require(type(frames) is _Frames and type(frames.handoff) in (_RecorderHandoff, _GuardianHandoff)
                 and frames.handoff.frames is frames, "frame_write_unverified")
        self.frames, self.handoff = frames, frames.handoff
        self.clock, self.ledger, self.owner = self.handoff.clock, self.handoff.clock.ledger, self.handoff.control_write
        self.raw, self.attempted = raw, False
        self.pending_buffer = None
        try:
            self.clock.check_context(None)
            _require(not frames.failed and not frames.write_claimed
                     and type(raw) is bytes and raw == frames.last_sent, "frame_write_unverified")
            self.handoff.validate_outbound(raw)
            prior = self.handoff.writer
            _require(prior is None or (prior.attempted and prior.pending_buffer is None
                                      and prior.frames is frames), "frame_write_unverified")
            self.handle = self.ledger.local(self.owner, "control_write")
            frames.write_claimed = True
            self.handoff.writer = self
        except _Failure:
            self._fail()
            raise

    def _fail(self):
        self.frames.failed = self.handoff.failed = True

    def write(self, clock, owner):
        grant_attempt = False
        try:
            _require(clock is self.clock and clock.ledger is self.ledger and clock.handoff is self.handoff
                     and owner is self.owner and self.handoff.writer is self
                     and not self.attempted and not self.frames.failed and not self.frames.written
                     and self.ledger.local(owner, "control_write") == self.handle, "frame_write_unverified")
            ctx = clock.check_context(None)
            api = clock._origin[0]
            custody = clock._custody()
            self.attempted = True
            ordinal, sender_tick = self.handoff.validate_outbound(self.raw)
            buf, count = c.create_string_buffer(self.raw, len(self.raw)), DWORD(_DWORD_CANARY)
            self.pending_buffer = (buf, count)
            # Claimed timestamp must be no later than our actual native QPC
            # sample. In-flight WriteFile can still deliver bytes before a
            # later return/clock failure is observed, not a non-delivery proof.
            clock.sample(ctx)
            _require(self.handoff.validate_outbound(self.raw) == (ordinal, sender_tick)
                     and self.ledger.local(owner, "control_write") == self.handle
                     and sender_tick <= clock.last and self.frames.grant == clock.grant, "frame_clock")
            if ordinal == _GRANT:
                _require(sender_tick == clock.grant and clock.last-clock.binding.arm < 6*clock.binding.frequency,
                         "grant_deadline")
                self.handoff.remote_admission_possible = grant_attempt = True
            ok = self.ledger.call(api.WriteFile, self.handle, buf, len(self.raw), c.byref(count), None)
            clock.check_context(ctx,custody)
            _require(self.handoff.validate_outbound(self.raw) == (ordinal, sender_tick)
                     and self.ledger.local(owner, "control_write") == self.handle, "frame_write_unverified")
            clock.sample(ctx)
            _require(self.handoff.validate_outbound(self.raw) == (ordinal, sender_tick)
                     and self.ledger.local(owner, "control_write") == self.handle, "frame_write_unverified")
            if ordinal == _GRANT:
                _require(clock.last-clock.binding.arm < 6*clock.binding.frequency, "grant_deadline")
            _require(_bool(ok) and count.value == len(self.raw), "frame_write_unverified")
            self.pending_buffer = None
            self.frames.written = True
            if ordinal == _SEALED:
                # Local guardian ticket ends only on the positively completed,
                # timely publication. The recorder still must independently
                # settle its own ticket and guardian/outstanding resources.
                clock.ticket_closed = True
        except _Failure:
            if grant_attempt:
                self.handoff.grant_delivery_uncertain = True
            self._fail()
            raise
        except (Exception, KeyboardInterrupt):
            if grant_attempt:
                self.handoff.grant_delivery_uncertain = True
            self._fail()
            self.ledger.unavailable = True
            raise _Failure("frame_write_unverified") from None


def _flags(clock, owner, kind, expected):
    _require(type(kind) is str and expected == int(kind in ("stdin","stdout_write","stderr_write")),
             "inheritance_unverified")
    clock.call("flags:"+kind,owner)


@dataclass(frozen=True, slots=True)
class _Offer:
    binding: _Trial
    value: int


def _active_role(clock, role, action, claim=None):
    """Private fixed action guard, not a new general native execution API."""
    _require(type(clock) is _Clock and type(role) is int and clock.role is role
             and type(clock.handoff) is (_RecorderHandoff if role == _R else _GuardianHandoff),
             "native_phase_unverified")
    handoff = clock.handoff
    _require(handoff.clock is clock, "native_phase_unverified")
    handoff.require_action(action)
    if claim is not None:
        handoff.claim(claim)
    return handoff


def _duplicate_local(clock, owner, offer=None):
    action = "_grant" if offer is None else "_accept_offer"
    h = _active_role(clock, _R, action, "query_duplicate" if offer is None else "observation_duplicate")
    api, ledger = clock.api, clock.ledger

    def expected():
        _active_role(clock, _R, action)
        if offer is None:
            _require(clock.last-clock.binding.arm < 6*clock.binding.frequency, "grant_deadline")
            _require(h.setup is owner and h.query is None and ledger.job_setup_attempted
                     and clock.grant is None and clock.account_stage == 0
                     and not clock.ticket_closed, "owner_unverified")
            _exact_live(ledger, h.deferred+(h.guardian, owner))
        else:
            _require(h.guardian is owner and h.child is None and h.accepted_offer is offer
                     and type(offer) is _Offer and offer.binding is clock.binding
                     and h.received(_OFFER)[1] == offer.value
                     and h.frames.offer == offer.value and h.frames.written
                     and clock.grant == h.frames.grant and not clock.ticket_closed,
                     "offer_unverified")
            h._expect("job")

    expected()
    target = clock.call("query_current" if offer is None else "observation_current")
    if offer is None:
        source_process, source = target, ledger.local(owner, "job_setup")
        rights, kind = JOB_QUERY, "job_query"
    else:
        source_process, source = ledger.local(owner, "guardian_process"), offer.value
        rights, kind = SYNC_QUERY, "child_observation"
    value = H()
    clock.sample()
    expected()
    ctx,custody = clock.check_context(),clock._custody()
    ledger.begin(kind, (value,))
    ok = ledger.call(api.DuplicateHandle, source_process, source, target, c.byref(value), rights, 0, 0)
    _require(_bool(ok), "duplicate_unverified")
    owner = ledger.adopt(value.value)
    slot = "query" if offer is None else "child"
    setattr(h,slot,owner)
    h.remember(slot,owner)
    clock.acquired(ctx,custody,(owner,))
    _active_role(clock, _R, action)
    clock.sample(ctx)
    _active_role(clock, _R, action)
    _flags(clock, owner, kind, 0)
    return owner


def _query_job(clock, query, initial=False):
    """Exact returned byte count + canaries; require (0,0) or postseal (1,0)."""
    _require(type(clock) is _Clock and clock.role == _R and type(initial) is bool, "job_accounting_unverified")
    action = "_grant" if initial else ("_finish_guardian" if clock.ticket_closed else "_settle")
    h = _active_role(clock, _R, action, "job_accounting")
    _require(h.query is query, "job_accounting_unverified")
    if initial:
        _require(clock.account_stage == 0 and clock.grant is None, "job_accounting_unverified")
    elif not clock.ticket_closed:
        _require(clock.account_stage == 1 and clock.seal_observed
                 and any(x.kind == "child_observation" and x.value is None for x, _ in clock.exit_codes),
                 "job_accounting_unverified")
    else:
        _require(clock.account_stage == 2 and clock.seal_observed
                 and any(x.kind == "guardian_process" and code == 0 for x, code in clock.exit_codes),
                 "job_accounting_unverified")
    # A failed accounting call is not an invitation to sample again.
    clock.account_stage += 1
    clock.call("account_initial" if initial else ("account_final" if clock.ticket_closed else "account_first"))


def _job_setup(clock, guardian):
    h = _active_role(clock, _R, "_grant", "job_setup")
    api, ledger = clock.api, clock.ledger
    guardian_h = ledger.local(guardian, "guardian_process")
    _require(h.guardian is guardian and not ledger.job_setup_attempted and h.setup is h.query is None
             and clock.grant is None and h.frames.next == _GRANT and clock.account_stage == 0,
             "job_setup_unverified")
    h._expect("base")
    ledger.job_setup_attempted = True
    clock.sample()
    _active_role(clock, _R, "_grant")
    h._expect("base")
    _require(clock.last-clock.binding.arm < 6*clock.binding.frequency and h.frames.next == _GRANT
             and h.setup is h.query is None and clock.account_stage == 0
             and ledger.foreign_assignment is None, "grant_deadline")
    ctx,custody = clock.check_context(),clock._custody()
    ledger.begin("job_setup")
    setup = ledger.adopt(ledger.call(api.CreateJobObjectW, None, None))
    h.setup = setup
    h.remember("setup", setup)
    clock.acquired(ctx,custody,(setup,))
    _active_role(clock, _R, "_grant")
    clock.sample(ctx)
    _active_role(clock, _R, "_grant")
    _flags(clock, setup, "job_setup", 0)
    limits = EXTENDED_LIMIT()
    limits.BasicLimitInformation.LimitFlags = ACTIVE_LIMIT
    limits.BasicLimitInformation.ActiveProcessLimit = 1
    clock.sample()
    _active_role(clock, _R, "_grant")
    _require(clock.grant is None and not clock.ticket_closed and h.frames.next == _GRANT
             and clock.last-clock.binding.arm < 6*clock.binding.frequency, "grant_deadline")
    _exact_live(ledger, h.deferred+(guardian,setup))
    ctx,custody = clock.check_context(),clock._custody()
    _require(_bool(ledger.call(api.SetInformationJobObject, setup.value, EXTENDED_LIMIT_CLASS,
                              c.byref(limits), c.sizeof(limits))), "job_limit_unverified")
    clock.check_context(ctx,custody)
    h.claim("job_limit_set")
    _active_role(clock, _R, "_grant")
    clock.sample(ctx)
    _active_role(clock, _R, "_grant")
    current = clock.call("setup_current")
    query = _duplicate_local(clock, setup)
    _active_role(clock, _R, "_grant")
    clock.call("job_limits")
    _query_job(clock, query, initial=True)
    clock.sample()
    _active_role(clock, _R, "_grant")
    _exact_live(ledger, h.deferred+(guardian,setup,query))
    _require(clock.last-clock.binding.arm < 6*clock.binding.frequency and clock.account_stage == 1
             and h.frames.next == _GRANT and not clock.ticket_closed and ledger.foreign_assignment is None
             and guardian_h == ledger.local(guardian,"guardian_process"), "grant_deadline")
    value = H()
    ctx,custody = clock.check_context(),clock._custody()
    ledger.begin("foreign_assignment", (value,))
    ok = ledger.call(api.DuplicateHandle, current, setup.value, guardian_h, c.byref(value), JOB_ASSIGN, 0, 0)
    _require(_bool(ok), "assignment_unverified")
    ledger.record_returns((("foreign_assignment",value.value),))
    try:
        # This value is from the other table, so local alias comparison is
        # deliberately not an ownership test for it.
        ledger.pending_ready()
        _require(_handle(value.value), "assignment_unverified")
    except _Failure:
        if ledger.pending_returns:
            ledger.unavailable = True
        raise
    ledger.foreign_assignment = value.value
    ledger.complete_pending()
    clock.check_context(ctx,custody)
    _active_role(clock, _R, "_grant")
    clock.sample(ctx)
    clock.close_many((setup,))
    return query, value.value


def _pipe(clock, purpose):
    _require(type(purpose) is str and purpose in ("stdout", "stderr"), "pipe_purpose")
    h = _active_role(clock, _G, "_create_offer", purpose+"_pipe")
    api, ledger = clock.api, clock.ledger

    def expected():
        h.client_preparing()
        _require(ledger.create_attempted and len(h.prepared) == (1 if purpose == "stdout" else 3),
                 "pipe_purpose")
        _exact_live(ledger, h.deferred+(h.assignment,)+h.prepared)

    expected()
    attrs = SECURITY_ATTRIBUTES(c.sizeof(SECURITY_ATTRIBUTES), None, 1)
    rd, wr = H(), H()
    clock.sample()
    expected()
    ctx,custody = clock.check_context(),clock._custody()
    ledger.begin(purpose+"_pipe", (attrs, rd, wr))
    ok = ledger.call(api.CreatePipe, c.byref(rd), c.byref(wr), c.byref(attrs), 4096)
    _require(_bool(ok), "pipe_create_unverified")
    read, write = ledger.adopt_group(((purpose+"_read", rd.value), (purpose+"_write", wr.value)))
    # Retain every positive acquisition before validation/next clock sample.
    h.prepared += (read,write)
    clock.acquired(ctx,custody,(read,write))
    h.client_preparing()
    clock.sample(ctx)
    h.client_preparing()
    _exact_live(ledger, h.deferred+(h.assignment,)+h.prepared)
    ctx,custody = clock.check_context(),clock._custody()
    _require(_bool(ledger.call(api.SetHandleInformation, ledger.local(read,purpose+"_read"), 1, 0)),
             "inheritance_unverified")
    clock.check_context(ctx,custody)
    h.client_preparing()
    clock.sample(ctx)
    h.client_preparing()
    _flags(clock, read, purpose+"_read", 0)
    h.client_preparing()
    _flags(clock, write, purpose+"_write", 1)
    return read, write


class _Attributes:
    """Strongly retained list/handle-array storage across native create."""
    def __init__(self, size, assignment, stdio):
        self.memory = (c.c_uint64 * ((size+7)//8))()
        self.pointer = c.cast(self.memory, P)
        self.jobs = (H*1)(assignment)
        self.stdio = (H*3)(*stdio)
        self._origin = (self.memory,self.pointer,self.jobs,self.stdio,assignment,stdio)
        self.initialized = False
        self.delete_pending = False

    def identity_ok(self, assignment, stdio):
        memory,pointer,jobs,handles,original_job,original_stdio = self._origin
        return (self.memory is memory and self.pointer is pointer and self.jobs is jobs
                and self.stdio is handles and pointer.value == c.addressof(memory)
                and assignment == original_job and stdio == original_stdio
                and tuple(jobs) == (assignment,) and tuple(handles) == stdio)

    def delete(self, clock):
        h = _active_role(clock, _G, "_accept_ack", "attribute_delete")

        def expected():
            _active_role(clock, _G, "_accept_ack")
            h._expect("created")
            _require(h.client.attributes is self and self.initialized and not self.delete_pending
                     and clock.ledger.pending is None and clock.ledger.attributes is self
                     and h.frames.written and h.received(_ACK)[1] == h.client.process.value
                     and h.frames.offer == h.client.process.value
                     and self.identity_ok(h.assignment.value,(h.client.stdin.value,
                         h.client.stdout_write.value,h.client.stderr_write.value))
                     and clock.grant == h.frames.grant and not clock.ticket_closed,
                     "attribute_unverified")

        expected()
        clock.sample()
        expected()
        ctx,custody = clock.check_context(),clock._custody()
        self.delete_pending = True
        value = clock.ledger.call(clock.api.DeleteProcThreadAttributeList, self.pointer)
        if value is not None:
            clock.ledger.unavailable = True
            raise _Failure("attribute_delete_unverified")
        self.initialized = self.delete_pending = False
        clock.check_context(ctx,custody)
        _active_role(clock, _G, "_accept_ack")
        clock.sample(ctx)


def _attributes(clock, assignment, stdio):
    h = _active_role(clock, _G, "_create_offer", "attributes")

    def expected():
        h.client_preparing()
        _require(clock.ledger.create_attempted and len(h.prepared) == 5 and _handle(assignment)
                 and type(stdio) is tuple and len(stdio) == 3 and all(_handle(x) for x in stdio)
                 and len(set(stdio+(assignment,))) == 4
                 and assignment == clock.ledger.local(h.assignment,"job_assign")
                 and stdio == tuple(clock.ledger.local(h.prepared[i],kind)
                     for i,kind in ((0,"stdin"),(2,"stdout_write"),(4,"stderr_write"))),
                 "attribute_unverified")
        _exact_live(clock.ledger, h.deferred+(h.assignment,)+h.prepared)

    expected()
    required = clock.error_call("attribute_probe")
    size = SIZE_T(required)
    attrs = _Attributes(required, assignment, stdio)
    _require(c.addressof(attrs.memory) % 8 == 0 and c.sizeof(attrs.memory) >= required
             and clock.ledger.attributes is None, "attribute_unverified")
    clock.ledger.attributes = attrs
    clock.sample()
    expected()
    _require(clock.ledger.attributes is attrs and attrs.identity_ok(assignment,stdio),
             "attribute_unverified")
    ctx,custody = clock.check_context(),clock._custody()
    clock.ledger.begin("attribute_init", (attrs, size))
    ok = clock.ledger.call(clock.api.InitializeProcThreadAttributeList, attrs.pointer, 2, 0, c.byref(size))
    _require(_bool(ok), "attribute_init_unverified")
    attrs.initialized = True
    clock.ledger.complete_pending()
    clock.check_context(ctx,custody)
    h.client_preparing()
    clock.sample(ctx)
    h.client_preparing()
    _require(size.value == required, "attribute_init_unverified")
    for key, array in ((JOB_LIST, attrs.jobs), (HANDLE_LIST, attrs.stdio)):
        clock.sample()
        expected()
        _require(clock.ledger.attributes is attrs and attrs.initialized
                 and attrs.identity_ok(assignment,stdio), "attribute_unverified")
        ctx,custody = clock.check_context(),clock._custody()
        _require(_bool(clock.ledger.call(clock.api.UpdateProcThreadAttribute, attrs.pointer, 0, key,
                                   c.cast(array, P), c.sizeof(array), None, None)), "attribute_update_unverified")
        clock.check_context(ctx,custody)
        _require(attrs.identity_ok(assignment,stdio) and attrs.initialized, "attribute_unverified")
        h.claim("attribute_update:"+("job" if key==JOB_LIST else "handle"))
        h.client_preparing()
        clock.sample(ctx)
        h.client_preparing()
    return attrs


@dataclass(frozen=True, slots=True)
class _Client:
    process: _Owned
    thread: _Owned
    stdin: _Owned
    stdout_read: _Owned
    stdout_write: _Owned
    stderr_read: _Owned
    stderr_write: _Owned
    attributes: _Attributes


def _client_create(clock, lease, assignment, deferred):
    h = _active_role(clock, _G, "_create_offer", "client_create")
    api, ledger = clock.api, clock.ledger

    def expected():
        h.client_preparing()
        _require(lease is h.image and assignment is h.assignment and deferred is h.deferred,
                 "create_unverified")
        _exact_live(ledger, deferred+(assignment,)+h.prepared)

    expected()
    _require(h.prepared == (), "create_unverified")
    assignment_h = ledger.local(assignment, "job_assign")
    exe = _verified_executable(lease)
    ledger.local(lease.executable, "pinned_image")
    ledger.local(lease.dll, "pinned_image")
    command_text = _child_command(lease)
    _require(len(command_text.encode("utf-16-le"))//2 + 1 <= 32767, "command_unverified")
    clock.sample()
    _require(not ledger.create_attempted and ledger.process_info is None and ledger.attributes is None
             and ledger.pending is None and clock.grant is not None and not clock.ticket_closed, "create_unverified")
    expected()
    ledger.create_attempted = True  # one admission even if preparation fails
    attrs = SECURITY_ATTRIBUTES(c.sizeof(SECURITY_ATTRIBUTES), None, 1)
    ctx,custody = clock.check_context(),clock._custody()
    ledger.begin("stdin", (attrs,))
    stdin = ledger.adopt(ledger.call(api.CreateFileW, "NUL", 0x80000000, 3, c.byref(attrs), 3, 0x80, None))
    h.prepared = (stdin,)
    clock.acquired(ctx,custody,(stdin,))
    h.client_preparing()
    clock.sample(ctx)
    h.client_preparing()
    _flags(clock, stdin, "stdin", 1)
    stdout_read, stdout_write = _pipe(clock, "stdout")
    stderr_read, stderr_write = _pipe(clock, "stderr")
    stdio = (stdin.value, stdout_write.value, stderr_write.value)
    attributes = _attributes(clock, assignment_h, stdio)
    expected()
    _require(exe == _verified_executable(lease), "image_pin_unverified")
    # Fixed system directory only, never an environment-supplied path.
    root = clock.call("windows_root")
    _require(len(root)>3 and ntpath.isabs(root) and ntpath.normpath(root)==root
             and not root.endswith("\\") and all(ord(ch)<=0xFFFF for ch in root), "environment_unverified")
    _local_path(root+"\\python.exe", "python.exe")  # same conservative lexical directory rules
    env = "SystemRoot="+root+"\0WINDIR="+root+"\0\0"
    env_buf = c.create_unicode_buffer(env, len(env))
    command = c.create_unicode_buffer(command_text)
    app_buf, cwd_buf = c.create_unicode_buffer(exe), c.create_unicode_buffer(ntpath.dirname(exe))
    si, pi = STARTUPINFOEXW(), PROCESS_INFORMATION()
    si.StartupInfo.cb = c.sizeof(si)
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
    si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError = stdio
    si.lpAttributeList = attributes.pointer
    clock.sample()
    expected()
    _require(exe == _verified_executable(h.image) and ledger.attributes is attributes
             and h.prepared == (stdin,stdout_read,stdout_write,stderr_read,stderr_write)
             and assignment_h == ledger.local(h.assignment,"job_assign")
             and attributes.initialized and attributes.identity_ok(assignment_h,stdio), "attribute_unverified")
    ledger.process_info = pi
    ledger.launch_buffers = (app_buf, command, env_buf, cwd_buf, si, pi, attributes)
    ctx,custody = clock.check_context(),clock._custody()
    ledger.begin("client_create", ledger.launch_buffers)
    # This exact fixed child call site is reachable only from the disabled
    # private role preparation helpers with injected fakes in tests.
    ok = ledger.call(api.CreateProcessW, app_buf, command, None, None, 1, CREATE_FLAGS,
                     c.cast(env_buf, P), cwd_buf,
                     c.cast(c.byref(si), c.POINTER(STARTUPINFOW)), c.byref(pi))
    _require(_bool(ok), "create_unverified")
    process, thread = ledger.adopt_group((("child_process", pi.hProcess), ("child_thread", pi.hThread)))
    client = _Client(process, thread, stdin, stdout_read, stdout_write, stderr_read, stderr_write, attributes)
    h.client = client
    h.remember("client",client)
    clock.acquired(ctx,custody,(process,thread))
    _active_role(clock, _G, "_create_offer")
    clock.sample(ctx)
    _active_role(clock, _G, "_create_offer")
    _flags(clock, process, "child_process", 0)
    _active_role(clock, _G, "_create_offer")
    _flags(clock, thread, "child_thread", 0)
    return client


def _exact_live(ledger, expected):
    """Identity, not kind-count matching. Closed historical entries may remain."""
    _require(type(expected) is tuple and ledger.pending is ledger.pending_origin is None
             and ledger.pending_buffers == ledger.pending_returns == () and not ledger.unavailable and all(type(o) is _Owned and o.identity_ok() and not o.close_pending
                 for o in ledger.owners),
             "owner_inventory_unverified")
    live = tuple(o for o in ledger.owners if o.value is not None)
    _require(len({id(o) for o in ledger.owners}) == len(ledger.owners)
             and len({o.value for o in live}) == len(live)
             and len(live) == len(expected) == len({id(o) for o in expected})
             and all(any(o is x for x in live) for o in expected), "owner_inventory_unverified")


@dataclass(frozen=True, slots=True)
class _Action:
    owner: object
    name: str
    before: str
    after: str


class _Handoff:
    """Role-specific fixed state machine; explicit deferred control/pin owners."""
    def __init__(self, clock, frames, role, control_read, control_write, image=None, extra=()):
        _require(type(clock) is _Clock and type(frames) is _Frames and type(role) is int and frames.role is role
                 and frames.binding == clock.binding and clock.role is role and frames.next == _GRANT
                 and not clock.failed and not clock.ledger.unavailable
                 and not clock.ledger.handoff_claimed and frames.handoff is None
                 and clock.handoff is None, "handoff_binding")
        clock.check_context(None)
        clock.ledger.handoff_claimed = True
        self.clock, self.frames = clock, frames
        self._bound_clock = (clock, frames, clock.api, clock.ledger, clock.binding, frames.binding, role)
        self._active = None
        self._claimed = set()
        self._received = self._grant_tick = None
        self.phase, self.failed = "ready", False
        self.control_read, self.control_write = control_read, control_write
        self.image = image
        self._originals = (("control_read",control_read),("control_write",control_write),("image",image))
        self._bound_image = None
        self.control_reader = self.writer = self.outbound = None
        ledger = clock.ledger
        ledger.local(control_read, "control_read")
        ledger.local(control_write, "control_write")
        self.deferred = (control_read, control_write)
        if image is not None:
            _verified_executable(image)
            ledger.local(image.executable, "pinned_image")
            ledger.local(image.dll, "pinned_image")
            self.deferred += (image.executable, image.dll)
            self._bound_image = (image, image.path, image.executable, image.dll)
        self.remember("deferred", self.deferred)
        _require(ledger.attributes is None and ledger.process_info is None and ledger.launch_buffers is None
                 and not ledger.create_attempted and not ledger.job_setup_attempted
                 and ledger.foreign_assignment is None, "owner_inventory_unverified")
        _exact_live(ledger, self.deferred + extra)
        frames.handoff = clock.handoff = clock._bound_handoff = self

    def remember(self, name, value):
        _require(not any(n == name for n, _ in self._originals), "owner_binding_unverified")
        self._originals += ((name, value),)

    def assert_originals(self):
        clock,frames,api,ledger,binding,frame_binding,role = self._bound_clock
        _require(self.clock is clock and self.frames is frames and clock.api is api
                 and clock.ledger is ledger and clock.binding is binding and frames.binding is frame_binding
                 and clock.handoff is self and frames.handoff is self
                 and type(role) is int and clock.role is frames.role is role
                 and all(getattr(self, name, None) is value for name,value in self._originals),
                 "owner_binding_unverified")
        if self._bound_image is not None:
            image,path,exe,dll = self._bound_image
            _require(self.image is image and _verified_executable(image) == path
                     and image.executable is exe and image.dll is dll, "image_lease_unverified")
            self.clock.ledger.local(exe,"pinned_image")
            self.clock.ledger.local(dll,"pinned_image")

    def validate_closes(self, owners):
        _require(not self.failed and not self.frames.failed and not self.clock.failed
                 and not self.clock.ledger.unavailable, "cleanup_unverified")
        self.assert_originals()
        action = {"ready":"_grant","ack":"_settle","finish":"_finish_guardian",
                  "offer":"_accept_ack","capture":"_seal"}.get(self.phase)
        self.require_action(action)
        self.claim("close_group")
        expected = self.close_group()
        _require(len(owners) == len(expected) and all(x is y for x,y in zip(owners,expected)),
                 "cleanup_group_unverified")

    def require_action(self, name):
        self.assert_originals()
        ctx = self._active
        _require(type(ctx) is _Action and ctx.owner is self and ctx.name == name
                 and self.clock.inflight is ctx and self.clock.ledger.inflight is ctx
                 and name in self.steps and (ctx.before,ctx.after) == self.steps[name]
                 and self.phase == ctx.before
                 and not self.failed and not self.frames.failed and not self.clock.failed
                 and not self.clock.ledger.unavailable and self.clock.ledger.pending is None
                 and self.clock.grant == self._grant_tick
                 and (self._grant_tick is None or self.frames.grant == self._grant_tick),
                 "native_phase_unverified")

    def claim(self, name):
        _require(name not in self._claimed, "native_phase_unverified")
        self._claimed.add(name)

    def _step(self, before, after, action, *args):
        ctx = None
        clock,frames,_,ledger,_,_,_ = self._bound_clock
        try:
            self.assert_originals()
            name = getattr(action,"__name__",None)
            _require(self._active is clock.inflight is ledger.inflight is None
                     and name in self.steps and self.steps[name] == (before,after)
                     and getattr(action,"__self__",None) is self
                     and getattr(action,"__func__",None) is getattr(type(self),name)
                     and not self.failed and not self.frames.failed and not self.clock.failed
                     and not self.clock.ledger.unavailable and self.phase == before, "handoff_phase")
            ctx = _Action(self,name,before,after)
            self._active = clock.inflight = ledger.inflight = ctx
            self._claimed = set()
            result = action(*args)
            self.require_action(name)
            self.phase = after
            if type(result) is bytes:
                self.outbound = result
            return result
        except _Failure:
            self.failed = frames.failed = True
            raise
        except (Exception, KeyboardInterrupt):
            self.failed = frames.failed = ledger.unavailable = True
            raise _Failure("handoff_unverified") from None
        finally:
            if ctx is not None:
                if self._active is ctx:
                    self._active = None
                if clock.inflight is ctx:
                    clock.inflight = None
                if ledger.inflight is ctx:
                    ledger.inflight = None

    def _written(self):
        _require(self.frames.written, "frame_write_unverified")

    def inbound_expected(self):
        return (not self.failed and not self.frames.failed
                and (self.frames.next, self.phase) in self.inbound_stages)

    def expect_inbound(self):
        _require(self.inbound_expected(), "frame_owner_unverified")
        self._expect(self.inbound_inventory[self.frames.next])

    def receive_owned(self, raw):
        name = {_GRANT:"_accept_grant",_OFFER:"_accept_offer",_ACK:"_accept_ack",
                _SEALED:"_settle",_FINISH:"_accept_finish"}.get(self.frames.next)
        self.require_action(name)
        self.claim("receive_owned")
        reader = self.control_reader
        _require(type(reader) is _Reader and reader.taken and not reader.consumed and not reader.failed
                 and reader.pending_buffer is None and type(raw) is bytes and raw == reader.receipt,
                 "frame_owner_unverified")
        reader._identity(self.clock, self.control_read)
        reader.consumed = True
        now = self.clock.sample()
        self.require_action(name)
        reader._identity(self.clock, self.control_read)
        parsed = self.frames.receive(raw, now)
        self._received = (reader, raw, parsed)
        return parsed

    def received(self, ordinal):
        _require(type(self._received) is tuple and len(self._received)==3, "frame_owner_unverified")
        reader,raw,parsed = self._received
        _require(reader is self.control_reader and reader.consumed and reader.taken and not reader.failed
                 and reader.ordinal == ordinal and reader.receipt == raw
                 and reader.clock is self.clock and reader.ledger is self.clock.ledger
                 and reader.owner is self.control_read and reader.handoff is self
                 and self.frames.next == ordinal+1 and _FRAME.unpack(raw)[2] == ordinal
                 and tuple(_FRAME.unpack(raw)[-4:]) == parsed, "frame_owner_unverified")
        return parsed

    def validate_outbound(self, raw):
        _require(not self.failed and not self.frames.failed and type(raw) is bytes
                 and len(raw) == _FRAME.size and raw == self.outbound == self.frames.last_sent,
                 "frame_write_unverified")
        magic, version, ordinal, role, generation, run, review, token, freq, arm, tick, handle, code, flags = _FRAME.unpack(raw)
        b = self.clock.binding
        _require((magic,version,role,generation,run,review,token,freq,arm)
                 == (b"PJG1",1,self.frames.role,1,b.run,b.review,b.token,b.frequency,b.arm)
                 and self.frames.next == ordinal+1 and self.clock.grant == self.frames.grant == self._grant_tick
                 and _tick(self.clock.grant) and _tick(tick), "frame_write_unverified")
        if ordinal in (_GRANT, _OFFER, _ACK):
            _require(_handle(handle) and code == flags == 0, "frame_write_unverified")
        elif ordinal == _SEALED:
            _require(handle == 0 and flags in (0,1), "frame_write_unverified")
        else:
            _require(ordinal == _FINISH and handle == code == flags == 0, "frame_write_unverified")
        self._check_outbound(ordinal, tick, handle, code, flags)
        return ordinal, tick


class _RecorderHandoff(_Handoff):
    """Already-owned guardian witness required; no guardian start here."""
    steps = {"_grant":("ready","grant"), "_accept_offer":("grant","ack"),
             "_settle":("ack","finish"), "_finish_guardian":("finish","handoff_complete")}
    inbound_stages = ((_OFFER, "grant"), (_SEALED, "ack"))
    inbound_inventory = {_OFFER: "job", _SEALED: "observation"}

    def __init__(self, clock, frames, guardian, control_read, control_write, image=None):
        clock.ledger.local(guardian, "guardian_process")
        super().__init__(clock, frames, _R, control_read, control_write, image, (guardian,))
        self.guardian, self.setup, self.query, self.child = guardian, None, None, None
        self.accepted_offer = self.membership_witness = None
        self.remember("guardian", guardian)
        self.negative = None
        self.remote_admission_possible = self.grant_delivery_uncertain = False

    def _expect(self, stage):
        self.assert_originals()
        if stage in ("base","job","observation"):
            _require(not self.clock.ticket_closed, "ticket_unverified")
        expected = self.deferred
        if stage != "terminal":
            expected += (self.guardian,)
        if stage in ("job","observation","after_child"):
            expected += (self.query,)
        if stage == "observation":
            expected += (self.child,)
        if stage in ("after_child", "terminal"):
            _require(self.child is not None and self.child.value is None, "owner_inventory_unverified")
        if stage == "terminal":
            _require(self.query.value is self.guardian.value is None, "owner_inventory_unverified")
        _exact_live(self.clock.ledger, expected)

    def close_group(self):
        c0 = self.clock
        if self.phase == "ready":
            _require(self.setup is not None and self.query is not None and not c0.ticket_closed
                     and c0.account_stage == 1 and _handle(c0.ledger.foreign_assignment),
                     "cleanup_group_unverified")
            _exact_live(c0.ledger,self.deferred+(self.guardian,self.setup,self.query))
            return (self.setup,)
        if self.phase == "ack":
            _require(self.frames.next == _FINISH and type(self.control_reader) is _Reader
                     and self.control_reader.consumed and self.control_reader.ordinal == _SEALED,
                     "cleanup_group_unverified")
            self._expect("observation")
            return (self.child,)
        if self.phase == "finish":
            _require(c0.ticket_closed and c0.account_stage == 3, "cleanup_group_unverified")
            self._expect("after_child")
            return (self.query,self.guardian)
        raise _Failure("cleanup_group_unverified")

    def _check_outbound(self, ordinal, tick, handle, code, flags):
        c0 = self.clock
        if ordinal == _GRANT:
            _require(self.phase == "grant" and not c0.ticket_closed and tick == c0.grant
                     and handle == c0.ledger.foreign_assignment, "frame_write_unverified")
            self._expect("job")
        elif ordinal == _ACK:
            _require(self.phase == "ack" and handle == self.frames.offer
                     and not c0.ticket_closed, "frame_write_unverified")
            self._expect("observation")
        elif ordinal == _FINISH:
            _require(self.phase == "finish" and c0.ticket_closed and c0.account_stage == 2,
                     "frame_write_unverified")
            self._expect("after_child")
        else:
            raise _Failure("frame_write_unverified")

    def grant(self):
        return self._step("ready", "grant", self._grant)

    def _grant(self):
        self.require_action("_grant")
        c0 = self.clock
        self._expect("base")
        c0.sample()
        _require(c0.last-c0.binding.arm < 6*c0.binding.frequency, "grant_deadline")
        c0.wait(self.guardian, "guardian_process", initial=True)
        self.query, foreign = _job_setup(c0, self.guardian)
        self._expect("job")
        c0.sample()
        c0.grant_at(c0.last)
        self._grant_tick = c0.grant
        return self.frames.send(c0.last, handle=foreign)

    def accept_offer(self, raw):
        return self._step("grant", "ack", self._accept_offer, raw)

    def _accept_offer(self, raw):
        self.require_action("_accept_offer")
        self._written()
        self._expect("job")
        c0 = self.clock
        _, foreign, _, _ = self.receive_owned(raw)
        offered = _Offer(c0.binding, foreign)
        self.accepted_offer = offered
        self.remember("accepted_offer",offered)
        self.child = _duplicate_local(c0, self.guardian, offered)
        c0.call("membership")
        self.membership_witness = self.child
        self.remember("membership_witness",self.child)
        c0.wait(self.child, "child_observation", initial=True)
        self._expect("observation")
        return self.frames.send(c0.last, handle=foreign)

    def settle(self, raw):
        return self._step("ack", "finish", self._settle, raw)

    def _settle(self, raw):
        self.require_action("_settle")
        self._written()
        self._expect("observation")
        c0 = self.clock
        _, _, foreign_code, flags = self.receive_owned(raw)
        c0.wait(self.child, "child_observation")
        code = c0.exit_code(self.child, "child_observation")
        _require(code == foreign_code, "exit_disagreement")
        self.negative = "child_nonzero" if code else ("output_mismatch" if flags else None)
        c0.close_many((self.child,))
        self._expect("after_child")
        _require(c0.ledger.pending is None and not c0.ledger.unavailable, "cleanup_unverified")
        c0.seal_observed = True
        _query_job(c0, self.query)
        # Only after receiving the exact sealed grant and independent first
        # accounting does the recorder leave its two-second ticket window.
        c0.ticket_closed = True
        self._expect("after_child")
        return self.frames.send(c0.sample())

    def finish_guardian(self):
        """Terminal job/witness subset; E still owns control and pin lifetimes."""
        return self._step("finish", "handoff_complete", self._finish_guardian)

    def _finish_guardian(self):
        self.require_action("_finish_guardian")
        self._written()
        self._expect("after_child")
        c0 = self.clock
        c0.wait(self.guardian, "guardian_process")
        _require(c0.exit_code(self.guardian, "guardian_process") == 0, "guardian_exit_unverified")
        _query_job(c0, self.query)
        c0.close_many((self.query, self.guardian))
        self._expect("terminal")
        _require(c0.ledger.pending is None and not c0.ledger.unavailable
                 and self.child.value is self.query.value is self.guardian.value is None,
                 "cleanup_unverified")
        # No claim of complete terminal driver cleanup or native qualification.
        return self.negative


class _GuardianHandoff(_Handoff):
    """Single fixed grant/client; actual guardian startup remains disabled."""
    steps = {"_accept_grant":("ready","granted"), "_create_offer":("granted","offer"),
             "_accept_ack":("offer","capture"), "_poll_capture":("capture","capture"),
             "_seal":("capture","sealed"), "_accept_finish":("sealed","finish_received")}
    inbound_stages = ((_GRANT, "ready"), (_ACK, "offer"), (_FINISH, "sealed"))
    inbound_inventory = {_GRANT: "base", _ACK: "created", _FINISH: "sealed"}

    def __init__(self, clock, frames, image, control_read, control_write):
        _verified_executable(image)
        super().__init__(clock, frames, _G, control_read, control_write, image)
        self.image, self.assignment, self.client = image, None, None
        self.stdout = self.stderr = None
        self.prepared = ()

    def client_preparing(self):
        self.require_action("_create_offer")
        tick,handle,_,_ = self.received(_GRANT)
        c0 = self.clock
        _require(self.client is None and c0.grant == self.frames.grant == tick
                 and not c0.ticket_closed and c0.binding.arm <= tick <= c0.last
                 and c0.last-tick+1 < c0.binding.frequency*2
                 and c0.ledger.local(self.assignment,"job_assign") == handle,
                 "create_unverified")

    def _expect(self, stage):
        self.assert_originals()
        if stage in ("base","assignment","created","capturing"):
            _require(not self.clock.ticket_closed, "ticket_unverified")
        expected = self.deferred
        if stage in ("assignment","created","capturing"):
            expected += (self.assignment,)
        if stage in ("created","capturing"):
            child = self.client
            expected += (child.process, child.thread, child.stdout_read, child.stderr_read)
            if stage == "created":
                expected += (child.stdin, child.stdout_write, child.stderr_write)
            else:
                _require(all(x.value is None for x in (child.stdin,child.stdout_write,child.stderr_write))
                         and not child.attributes.initialized and not child.attributes.delete_pending,
                         "owner_inventory_unverified")
        if stage == "sealed":
            child = self.client
            _require(all(x.value is None for x in (self.assignment,child.process,child.thread,child.stdin,
                         child.stdout_read,child.stdout_write,child.stderr_read,child.stderr_write))
                     and not child.attributes.initialized and not child.attributes.delete_pending,
                     "owner_inventory_unverified")
        _exact_live(self.clock.ledger, expected)

    def close_group(self):
        if self.phase == "offer":
            self._expect("created")
            _require(self.frames.next == _SEALED and not self.client.attributes.initialized
                     and not self.client.attributes.delete_pending, "cleanup_group_unverified")
            return (self.client.stdin,self.client.stdout_write,self.client.stderr_write)
        if self.phase == "capture":
            self._expect("capturing")
            _require(self.stdout.eof and self.stderr.eof and not self.stdout.failed
                     and not self.stderr.failed, "cleanup_group_unverified")
            return (self.client.process,self.client.thread,self.client.stdout_read,
                    self.client.stderr_read,self.assignment)
        raise _Failure("cleanup_group_unverified")

    def _check_outbound(self, ordinal, tick, handle, code, flags):
        if ordinal == _OFFER:
            _require(self.phase == "offer" and handle == self.client.process.value
                     and not self.clock.ticket_closed, "frame_write_unverified")
            self._expect("created")
        elif ordinal == _SEALED:
            _require(self.phase == "sealed" and not self.clock.ticket_closed
                     and any(o is self.client.process and c0 == code
                     for o,c0 in self.clock.exit_codes) and self.stdout.eof and self.stderr.eof
                     and flags == int((bytes(self.stdout.data),bytes(self.stderr.data)) != (MARKER,b"")),
                     "frame_write_unverified")
            self._expect("sealed")
        else:
            raise _Failure("frame_write_unverified")

    def accept_grant(self, raw):
        return self._step("ready", "granted", self._accept_grant, raw)

    def _accept_grant(self, raw):
        self.require_action("_accept_grant")
        self._expect("base")
        c0 = self.clock
        tick, handle, _, _ = self.receive_owned(raw)
        c0.grant_at(tick)
        self._grant_tick = tick
        c0.ledger.begin("job_assign")
        self.assignment = c0.ledger.adopt(handle)
        self.remember("assignment",self.assignment)
        _flags(c0, self.assignment, "job_assign", 0)
        self._expect("assignment")

    def create_offer(self):
        return self._step("granted", "offer", self._create_offer)

    def _create_offer(self):
        self.require_action("_create_offer")
        self._expect("assignment")
        c0 = self.clock
        self.client = _client_create(c0, self.image, self.assignment, self.deferred)
        self._expect("created")
        self.stdout = _Reader("stdout",c0,self.client.stdout_read)
        self.stderr = _Reader("stderr",c0,self.client.stderr_read)
        return self.frames.send(c0.last, handle=self.client.process.value)

    def accept_ack(self, raw):
        return self._step("offer", "capture", self._accept_ack, raw)

    def _accept_ack(self, raw):
        self.require_action("_accept_ack")
        self._written()
        self._expect("created")
        c0, child = self.clock, self.client
        _, echo, _, _ = self.receive_owned(raw)
        _require(echo == c0.ledger.local(child.process, "child_process"), "ack_unverified")
        first = None
        try:
            child.attributes.delete(c0)
        except _Failure:
            first = "cleanup_unverified"
        if not c0.ledger.unavailable and not c0.failed:
            try:
                c0.close_many((child.stdin, child.stdout_write, child.stderr_write))
            except _Failure:
                first = "cleanup_unverified"
        _require(first is None, "cleanup_unverified")
        self._expect("capturing")

    def poll_capture(self):
        return self._step("capture", "capture", self._poll_capture)

    def _poll_capture(self):
        self.require_action("_poll_capture")
        self._expect("capturing")
        c0, child = self.clock, self.client
        if not self.stdout.eof:
            self.stdout.poll(c0, child.stdout_read)
        if not self.stderr.eof:
            self.stderr.poll(c0, child.stderr_read)
        self._expect("capturing")
        return self.stdout.eof and self.stderr.eof

    def seal(self):
        return self._step("capture", "sealed", self._seal)

    def _seal(self):
        self.require_action("_seal")
        self._expect("capturing")
        c0, child = self.clock, self.client
        _require(self.stdout.eof and self.stderr.eof and not self.stdout.failed
                 and not self.stderr.failed, "capture_unverified")
        c0.wait(child.process, "child_process")
        code = c0.exit_code(child.process, "child_process")
        mismatch = int((bytes(self.stdout.data), bytes(self.stderr.data)) != (MARKER, b""))
        c0.close_many((child.process, child.thread, child.stdout_read, child.stderr_read, self.assignment))
        _require(c0.ledger.pending is None and not c0.ledger.unavailable
                 and not child.attributes.initialized and not child.attributes.delete_pending
                 and all(x.value is None for x in (child.process, child.thread, child.stdin,
                         child.stdout_read, child.stdout_write, child.stderr_read, child.stderr_write,
                         self.assignment)), "seal_unverified")
        self._expect("sealed")
        return self.frames.send(c0.sample(), code=code, flags=mismatch)

    def accept_finish(self, raw):
        """Guardian would cooperatively return only after E closes control/pins."""
        return self._step("sealed", "finish_received", self._accept_finish, raw)

    def _accept_finish(self, raw):
        self.require_action("_accept_finish")
        self._written()
        self._expect("sealed")
        c0 = self.clock
        # The local ticket ended on confirmed timely SEALED write; only the
        # recorder independently verifies postseal empty accounting. FINISH
        # can be observed later within the original overall trial bound.
        _require(c0.ticket_closed, "seal_unverified")
        self.receive_owned(raw)
        self._expect("sealed")


def main(argv=None):
    """Fixed redacted disabled entry; no native binding or worker launch."""
    args = tuple(sys.argv[1:]) if argv is None else argv
    reason = _gate(args)
    # The real driver is not implemented. Even if an activation pin were
    # subsequently changed, this entry must be separately reviewed to run.
    report = dict(result="not_ready", reason=reason or "driver_incomplete",
                  scope="native_binding_source_preparation", native_called=False,
                  controller_invoked=False, vm_touched=False, source_authenticated=False,
                  isolation_verified=False, shutdown_confirmed=False, launch_authorized=False,
                  stop_authorized=False, qualification_ready=False)
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 2 if reason == "invalid_invocation" else 1


if __name__ == "__main__":
    raise SystemExit(main())
