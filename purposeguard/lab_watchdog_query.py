"""Read-only Windows adapter for observing one exact clone.

The operator separately verifies the installed controller binary and target.
Only its fixed showvminfo invocation is supported. No guest lifecycle actions,
raw logging or file capture. A separate guardian must time the entire call:
OS process creation and termination cannot provide a hard real-time guarantee.
"""
import os
import subprocess
import time

from .lab_watchdog import CloneIdentity, parse_state

_CONTROLLER = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
_DIRECTORY = r"C:\Program Files\Oracle\VirtualBox"
_STDOUT_CAP = 65536
_STDERR_CAP = 1024
_BUDGET_NS = 1_750_000_000
_REAP_SECONDS = 0.2
_POLL_SECONDS = 0.005


class QueryError(ValueError):
    """A fixed failure category; never includes controller output or a path."""


def _spawn(vm_uuid):
    if os.name != "nt":
        raise QueryError("unsupported_platform")
    env = {key: os.environ[key] for key in (
        "SystemRoot", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
        "ProgramData", "TEMP", "TMP") if key in os.environ}
    return subprocess.Popen(
        [_CONTROLLER, "showvminfo", vm_uuid, "--machinereadable"],
        executable=_CONTROLLER, cwd=_DIRECTORY, env=env, shell=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        bufsize=0, close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW,
    )


def _available(stream):
    # A single reader owns this unbuffered anonymous pipe. Read only bytes
    # already reported available; require actual EOF, not merely zero available.
    import _winapi
    import msvcrt
    try:
        return _winapi.PeekNamedPipe(msvcrt.get_osfhandle(stream.fileno()))[0]
    except OSError as exc:
        if exc.winerror == 109:  # ERROR_BROKEN_PIPE: write end is closed
            return None
        raise


def _check_time(end_ns):
    if time.monotonic_ns() >= end_ns:
        raise QueryError("query_timeout")


def _capture(proc, end_ns):
    data = bytearray()
    eof_out = eof_err = False
    while True:
        _check_time(end_ns)
        code = proc.poll()
        if code is not None and code != 0:
            raise QueryError("controller_failed")
        if not eof_err:
            n = _available(proc.stderr)
            eof_err = n is None
            if n:
                # No diagnostic bytes are accepted or copied into Python.
                raise QueryError("stderr_overflow" if n > _STDERR_CAP else "controller_stderr")
        n = None if eof_out else _available(proc.stdout)
        eof_out = n is None
        if n:
            if n > _STDOUT_CAP - len(data):
                raise QueryError("stdout_overflow")
            chunk = proc.stdout.read(min(n, 4096))
            if not chunk or len(chunk) > min(n, 4096):
                raise QueryError("pipe_failed")
            data.extend(chunk)
            continue
        if eof_out and eof_err and code == 0:
            return bytes(data)
        time.sleep(_POLL_SECONDS)


def _close(proc):
    # Kill/wait only on the Popen handle we created, never a PID or process tree.
    failed = False
    try:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass  # may have exited after poll; bounded wait must still confirm
            proc.wait(timeout=_REAP_SECONDS)
    except (OSError, subprocess.SubprocessError):
        failed = True
    finally:
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                failed = True
    if failed:
        raise QueryError("cleanup_unverified")


def _query(target: CloneIdentity, *, poweroff_only: bool) -> bytes:
    if type(target) is not CloneIdentity:
        raise QueryError("invalid_target")
    try:
        target = CloneIdentity(target.name, target.vm_uuid, target.disk_uuid)
    except (AttributeError, ValueError):
        raise QueryError("invalid_target") from None
    end_ns = time.monotonic_ns() + _BUDGET_NS
    try:
        proc = _spawn(target.vm_uuid)
        try:
            raw = _capture(proc, end_ns)
            try:
                state = parse_state(raw, target)
            except ValueError:
                raise QueryError("invalid_observation") from None
            if poweroff_only and state != "poweroff":
                raise QueryError("not_powered_off")
        finally:
            _close(proc)
        _check_time(end_ns)
        return raw
    except (OSError, subprocess.SubprocessError):
        raise QueryError("controller_unavailable") from None


def query_poweroff(target: CloneIdentity) -> bytes:
    """Return one exact powered-off observation in memory, or raise QueryError.

    A successful call does not imply live supervision or launch authorization.
    The caller must not log the returned bytes. The external guardian must also
    check its own monotonic deadline and continued producer liveness.
    """
    return _query(target, poweroff_only=True)


def query_observation(target: CloneIdentity) -> bytes:
    """Return one identity-checked in-memory observation; never log these bytes.

    The parser accepts poweroff, starting, running and stopping. Acceptance
    means only that this state was reported, not that a transition completed,
    a deadline was independently met, or any lifecycle action is authorized.
    """
    return _query(target, poweroff_only=False)
