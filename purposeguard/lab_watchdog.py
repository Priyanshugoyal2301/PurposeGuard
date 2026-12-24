"""Inert watchdog decision model for one preregistered, disposable lab clone.

The trusted caller supplies serialized query intervals from one monotonic clock
(milliseconds), fresh sequence numbers and an out-of-band arming epoch. This
module cannot authenticate those assertions, run a clock, query a controller,
stop a VM or authorize a workload. Terminal failure requires separate operator
supervision; a previously returned status is not a continuing heartbeat.
"""
from dataclasses import dataclass
import re

_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_NAME = re.compile(r"PurposeGuard-Qualification-[0-9]{4}")
_KEY = re.compile(r'(?:"([A-Za-z0-9_ .:/-]+)"|([A-Za-z0-9_.:/-]+))')
_SLOT = "SATA-ImageUUID-0-0"
_FIXED = {"name", "UUID", "VMState", _SLOT}
_FIXED_LOWER = {key.lower() for key in _FIXED}
MAX_QUERY_MS = 2000
FRESH_MS = 5000
DEADLINE_MS = 300000
MIN_SPACING_MS = 250


def _uuid(value):
    return (type(value) is str and _UUID.fullmatch(value)
            and value != "00000000-0000-0000-0000-000000000000")


def _tick_value(value):
    return type(value) is int and 0 <= value < 2**63


@dataclass(frozen=True)
class CloneIdentity:
    name: str
    vm_uuid: str
    disk_uuid: str

    def __post_init__(self):
        if not (type(self.name) is str and _NAME.fullmatch(self.name)
                and _uuid(self.vm_uuid) and _uuid(self.disk_uuid)
                and self.vm_uuid != self.disk_uuid):
            raise ValueError("invalid_identity")


def parse_state(raw, target):
    """Read only the selected identity, SATA slot and state. Never echo input."""
    if type(target) is not CloneIdentity:
        raise ValueError("invalid_identity")
    if type(raw) is not bytes or not 0 < len(raw) <= 65536:
        raise ValueError("invalid_output")
    try:
        data = raw.decode("utf-8")
    except UnicodeError:
        raise ValueError("invalid_output") from None
    data = data.replace("\r\n", "\n").removesuffix("\n")
    if any((ord(c) < 32 and c != "\n") or ord(c) == 127 for c in data):
        raise ValueError("invalid_output")
    fields, seen, sata_count = {}, set(), 0
    lines = data.split("\n")
    for index, line in enumerate(lines):
        # VBox 7.2.24 prints this one-screen recording heading without "=".
        # Accept exactly that known structure, not arbitrary continuation lines.
        if line == " rec_screen0":
            if index == 0 or lines[index - 1] != "recording_screens=1":
                raise ValueError("invalid_output")
            continue
        lhs, sep, value = line.partition("=")
        match = _KEY.fullmatch(lhs)
        if not sep or not match:
            raise ValueError("invalid_output")
        key = match.group(1) or match.group(2)
        if key.strip() != key or key.lower() in seen:
            raise ValueError("ambiguous_output")
        seen.add(key.lower())
        if key.lower() == "recording_screens":
            if (line != "recording_screens=1"
                    or lines[index + 1:index + 2] != [" rec_screen0"]
                    or index + 2 >= len(lines)
                    or not re.fullmatch(r'rec_screen_enabled="(?:on|off)"', lines[index + 2])):
                raise ValueError("invalid_output")
        is_controller = key.lower().startswith("storagecontrollername")
        if is_controller:
            if not re.fullmatch(r"storagecontrollername(?:0|[1-9][0-9]?)", key):
                raise ValueError("invalid_output")
        elif key.lower() not in _FIXED_LOWER:
            continue  # unrelated metadata is opaque and never retained
        elif key not in _FIXED:
            raise ValueError("invalid_output")
        if not re.fullmatch(r'"[^"\r\n]*"', value):
            raise ValueError("invalid_output")
        if is_controller:
            sata_count += value == '"SATA"'
        else:
            fields[key] = value[1:-1]
    if fields.keys() != _FIXED or sata_count != 1:
        raise ValueError("missing_or_ambiguous_identity")
    if (fields["name"], fields["UUID"], fields[_SLOT]) != (
            target.name, target.vm_uuid, target.disk_uuid):
        raise ValueError("identity_mismatch")
    if fields["VMState"] not in {"poweroff", "starting", "running", "stopping"}:
        raise ValueError("unrecognized_state")
    return fields["VMState"]


class Watchdog:
    """One single-threaded observation epoch. All operations are memory-only."""

    def __init__(self, target, epoch, armed_ms):
        if (type(target) is not CloneIdentity or not _uuid(epoch)
                or epoch in (target.vm_uuid, target.disk_uuid)
                or not _tick_value(armed_ms)):
            raise ValueError("invalid_arm")
        self._target, self._epoch, self._armed = target, epoch, armed_ms
        self._now = self._fresh_since = self._phase_since = armed_ms
        self._last_end = None
        self._seq = self._streak = self._transitions = 0
        self._phase = "awaiting_preboot"
        self.reason = None

    def _fail(self, reason):
        if self.reason is None:
            self.reason = reason
        self._phase = "not_ready"
        return self._phase

    def status(self, now_ms):
        """Check freshness even during an outstanding query; calls are serialized."""
        if self._phase == "not_ready":
            return self._phase
        if not _tick_value(now_ms) or now_ms < self._now:
            return self._fail("invalid_clock")
        self._now = now_ms
        if now_ms - self._armed >= DEADLINE_MS:
            return self._fail("deadline")
        if now_ms - self._fresh_since >= FRESH_MS:
            return self._fail("stale")
        return self._phase

    def session_lost(self):
        return self._fail("session_lost")

    def _request(self, now_ms, required, following):
        if self.status(now_ms) != required:
            return self._fail("unexpected_phase")
        self._phase, self._phase_since = following, now_ms
        self._streak = self._transitions = 0
        return self._phase

    def note_boot(self, now_ms):
        """Mark the external boot boundary, not a boot command."""
        return self._request(now_ms, "preboot_observed", "awaiting_running")

    def note_shutdown(self, now_ms):
        """Mark a separately supervised normal shutdown, not a stop command."""
        return self._request(now_ms, "running_observed", "awaiting_poweroff")

    def sample(self, epoch, seq, raw, started_ms, finished_ms):
        """Consume exactly the next serialized query, not a cached status file."""
        if self._phase == "not_ready":
            return self._phase
        if (type(epoch) is not str or epoch != self._epoch
                or type(seq) is not int or seq != self._seq + 1):
            return self._fail("wrong_epoch_or_sequence")
        if (not _tick_value(started_ms) or not _tick_value(finished_ms)
                or not self._phase_since <= started_ms <= finished_ms):
            return self._fail("invalid_clock")
        if self.status(finished_ms) == "not_ready":
            return self._phase
        if self._last_end is not None and (
                started_ms <= self._last_end
                or started_ms - self._fresh_since < MIN_SPACING_MS):
            return self._fail("overlap_or_spacing")
        if finished_ms - started_ms >= MAX_QUERY_MS:
            return self._fail("query_timeout")
        if raw is None:
            return self._fail("query_failed")
        try:
            state = parse_state(raw, self._target)
        except ValueError as error:
            return self._fail(str(error))
        self._seq, self._last_end, self._fresh_since = seq, finished_ms, started_ms
        if self._phase in ("awaiting_preboot", "preboot_observed"):
            expected, complete = "poweroff", "preboot_observed"
        elif self._phase in ("awaiting_running", "running_observed"):
            expected, complete = "running", "running_observed"
            if state == "starting" and not self._streak and self._transitions < 2:
                self._transitions += 1
                return self._phase
        else:
            if self._phase == "awaiting_poweroff":
                if state == "running" and not self._transitions:
                    return self._phase
                if state == "stopping" and self._transitions < 2:
                    self._transitions += 1
                    return self._phase
            if state == "poweroff":
                self._phase = "poweroff_observed"
                return self._phase
            return self._fail("unexpected_state")
        if state != expected:
            return self._fail("unexpected_state")
        self._streak += 1
        if self._streak >= 2:
            self._phase = complete
        return self._phase
