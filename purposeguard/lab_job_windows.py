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
    __slots__ = ("value", "kind", "close_pending")

    def __init__(self, value, kind):
        _require(_handle(value), "handle_unverified")
        self.value, self.kind, self.close_pending = value, kind, False

    def close(self, api):
        _require(_handle(self.value) and not self.close_pending, "close_unverified")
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
            self.value = None
        else:
            raise _Failure("close_unverified")


class _Ledger:
    """Retain known local owners and unresolved acquisition across failures.

    The future recorder/guardian must hold this ledger until local recovery;
    this helper does not claim actor survival or actual closure on process exit.
    """
    def __init__(self):
        self.owners = []
        self.pending = None
        self.unavailable = False

    def begin(self, kind):
        _require(not self.unavailable and self.pending is None, "acquisition_unverified")
        self.pending = kind

    def adopt(self, value):
        _require(not self.unavailable and self.pending is not None, "acquisition_unverified")
        _require(_handle(value) and not any(o.value is not None and o.value == value for o in self.owners),
                 "acquisition_unverified")
        owner = _Owned(value, self.pending)
        self.owners.append(owner)
        self.pending = None
        return owner

    def call(self, fn, *args):
        _require(not self.unavailable, "actor_unavailable")
        try:
            return fn(*args)
        except (Exception, KeyboardInterrupt):
            self.unavailable = True
            raise _Failure("native_return_unverified") from None

    def close_known(self, api, owners):
        failure = False
        for owner in owners:
            if self.unavailable:
                failure = True
                break
            if owner is None:
                continue
            _require(type(owner) is _Owned and any(x is owner for x in self.owners), "owner_unverified")
            try:
                if owner.value is not None:
                    owner.close(api)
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
    ledger.begin("token")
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


@dataclass(slots=True)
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
             and _handle(lease.executable.value) and _handle(lease.dll.value) and not lease.executable.close_pending
             and not lease.dll.close_pending, "image_pin_unverified")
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
