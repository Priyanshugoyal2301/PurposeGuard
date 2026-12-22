"""Record bounded local observations from a fixed benign Linux probe."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


MAX_OBSERVATION_BYTES = 32 * 1024
OUTPUT_PARSE_LIMIT = 1024
WALL_TIMEOUT_SECONDS = 5
SCRATCH_ROOT = Path("/tmp")  # Fixed local path; mount provenance is not established.
IPV4_HEADER = ["Iface", "Destination", "Gateway", "Flags", "RefCnt", "Use", "Metric",
               "Mask", "MTU", "Window", "IRTT"]
INTERFACE = re.compile(r"[A-Za-z0-9_.:@-]{1,15}")
COUNTER = re.compile(r"(?:0|[1-9][0-9]{0,19})")
MAX_COUNTER = (1 << 64) - 1
DECIMAL = re.compile(r"[0-9]{1,10}")
MOUNT_ID = re.compile(r"(?:0|[1-9][0-9]{0,9})")
INTERFACE_COLUMNS = [
    ["face"],
    "bytes packets errs drop fifo frame compressed multicast".split(),
    "bytes packets errs drop fifo colls carrier compressed".split(),
]
FIXTURE = b"PurposeGuard reviewed local fixture.\n"
LIMITS = {
    "cpu_seconds": ("RLIMIT_CPU", 2),
    "address_space_bytes": ("RLIMIT_AS", 128 * 1024 * 1024),
    "file_size_bytes": ("RLIMIT_FSIZE", 4096),
    "open_files": ("RLIMIT_NOFILE", 32),
}
SHARE_TYPES = {"9p", "cifs", "smb3", "nfs", "nfs4", "vboxsf", "virtiofs",
               "fuse.vmhgfs-fuse", "vmhgfs", "fuse.sshfs"}
UNAVAILABLE = "unavailable"

# This is a fixed child, never caller input. Its working directory is a new
# private temporary directory, and it has no argument or command interface.
CHILD = f"LIMITS = {LIMITS!r}\nFIXTURE = {FIXTURE!r}\n" + r"""
import json
import resource

effective = {}
for key, (name, requested) in LIMITS.items():
    kind = getattr(resource, name)
    old = resource.getrlimit(kind)
    # Do not raise either inherited bound.
    value = min([requested] + [n for n in old if n != resource.RLIM_INFINITY])
    if value <= 0:
        raise ValueError("fixture requires positive resource bounds")
    resource.setrlimit(kind, (value, value))
    soft, hard = resource.getrlimit(kind)
    if soft != value or hard != value:
        raise ValueError("limits could not be confirmed")
    effective[key] = value
with open("input.bin", "rb") as item:
    source = item.read(len(FIXTURE) + 1)
if source != FIXTURE:
    raise ValueError("fixture input differs")
with open("output.bin", "xb") as item:
    if item.write(source) != len(source):
        raise OSError("fixture write incomplete")
print(json.dumps({"effective_rlimits": effective}, sort_keys=True))
"""


def _interfaces(text):
    lines = text.splitlines()
    if (len(lines) < 3
            or [part.strip() for part in lines[0].split("|")] != ["Inter-", "Receive", "Transmit"]
            or [part.split() for part in lines[1].split("|")] != INTERFACE_COLUMNS):
        raise ValueError("unrecognized proc interface table")
    devices = set()
    for row in lines[2:]:
        name, separator, counts = row.rpartition(":")
        name, fields = name.strip(), counts.split()
        if (not separator or INTERFACE.fullmatch(name) is None or name in devices
                or name in (".", "..") or len(fields) != 16
                or any(COUNTER.fullmatch(value) is None or int(value) > MAX_COUNTER for value in fields)):
            raise ValueError("unrecognized proc interface row")
        devices.add(name)
    if "lo" not in devices:
        return "loopback_not_observed"
    return "loopback_only" if devices == {"lo"} else "nonloopback_observed"


def _route_categories(names):
    if not names:
        return "no_rows_observed"
    return "loopback_rows_only" if set(names) == {"lo"} else "nonloopback_rows_observed"


def _routes(text, *, ipv6=False):
    rows = [line.split() for line in text.splitlines() if line.strip()]
    if not ipv6:
        if not rows or rows.pop(0) != IPV4_HEADER:
            raise ValueError("unrecognized proc IPv4 route table")
    names = []
    for row in rows:
        if len(row) != (10 if ipv6 else 11):
            raise ValueError("unrecognized proc route row")
        if ipv6:
            for field, width in zip(row, (32, 2, 32, 2, 32, 8, 8, 8, 8)):
                if len(field) != width or any(ch not in "0123456789abcdefABCDEF" for ch in field):
                    raise ValueError("invalid proc IPv6 route field")
            if int(row[1], 16) > 128 or int(row[3], 16) > 128:
                raise ValueError("invalid proc IPv6 prefix length")
        else:
            if (any(re.fullmatch(r"[0-9a-fA-F]{8}", row[index]) is None for index in (1, 2, 7))
                    or re.fullmatch(r"[0-9a-fA-F]{4,8}", row[3]) is None
                    or any(DECIMAL.fullmatch(row[index]) is None for index in (4, 5, 6, 8, 9, 10))):
                raise ValueError("invalid proc IPv4 route field")
        interface = row[-1] if ipv6 else row[0]
        if INTERFACE.fullmatch(interface) is None:
            raise ValueError("unrecognized proc route interface")
        names.append(interface)
    return _route_categories(names)


def _mount_options(text):
    options = text.split(",")
    return options[0] in ("ro", "rw") and all(options)


def _mounts(text):
    seen, mount_ids = set(), set()
    for line in text.splitlines():
        start, separator, end = line.partition(" - ")
        left, right = start.split(), end.split()
        if (not separator or len(left) < 6 or len(right) != 3
                or any(not all("!" <= ch <= "~" for ch in token) for token in left + right)
                or MOUNT_ID.fullmatch(left[0]) is None or int(left[0]) == 0
                or MOUNT_ID.fullmatch(left[1]) is None
                or re.fullmatch(r"[0-9]{1,10}:[0-9]{1,10}", left[2]) is None
                or not all(part.startswith("/") for part in left[3:5])
                or not _mount_options(left[5]) or not _mount_options(right[2])
                or any(re.fullmatch(r"[a-z][a-z0-9_-]*(?::[0-9]+)?", tag) is None for tag in left[6:])
                or re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", right[0]) is None
                or int(left[0]) in mount_ids):
            raise ValueError("unrecognized mount record")
        mount_ids.add(int(left[0]))
        seen.add(right[0])
    if not seen:
        raise ValueError("mount records unavailable")
    return "selected_share_observed" if seen & SHARE_TYPES else "no_selected_share_observed"


def _observe(path, parser):
    try:
        with path.open("rb") as item:
            raw = item.read(MAX_OBSERVATION_BYTES + 1)
        if len(raw) > MAX_OBSERVATION_BYTES:
            return UNAVAILABLE
        text = raw.decode("ascii")
        if any(ch not in "\t\n" and not " " <= ch <= "~" for ch in text):
            return UNAVAILABLE
        return parser(text)
    except (OSError, ValueError):
        return UNAVAILABLE


def _null_device():
    try:
        item = Path("/dev/null").stat()
        matches = stat.S_ISCHR(item.st_mode) and (os.major(item.st_rdev), os.minor(item.st_rdev)) == (1, 3)
        return "expected_character_device" if matches else "unexpected"
    except OSError:
        return UNAVAILABLE


def _observations():
    return {
        "proc_interfaces": _observe(Path("/proc/net/dev"), _interfaces),
        "proc_ipv4_routes": _observe(Path("/proc/net/route"), _routes),
        "proc_ipv6_routes": _observe(Path("/proc/net/ipv6_route"), lambda text: _routes(text, ipv6=True)),
        "proc_selected_share_filesystems": _observe(Path("/proc/self/mountinfo"), _mounts),
        "fixed_null_device_metadata": _null_device(),
    }


def _child_result(status, effective=None, round_trip=None):
    return dict(status=status, effective_rlimits=effective, fixture_round_trip=round_trip,
                verified_fixture_bytes=len(FIXTURE) if round_trip is True else None)


def _unique_pairs(items):
    result = {}
    for key, item in items:
        if key in result:
            raise ValueError("duplicate child receipt field")
        result[key] = item
    return result


def _nonfinite(_):
    raise ValueError("nonfinite child receipt field")


def _run_fixed(scratch):
    (scratch / "input.bin").write_bytes(FIXTURE)
    with (scratch / "receipt.json").open("x+b") as capture:
        run = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", CHILD],
            cwd=scratch, env={}, stdin=subprocess.DEVNULL, stdout=capture,
            stderr=subprocess.DEVNULL, timeout=WALL_TIMEOUT_SECONDS, check=False,
        )
        capture.seek(0)
        raw = capture.read(OUTPUT_PARSE_LIMIT + 1)
    if run.returncode != 0 or len(raw) > OUTPUT_PARSE_LIMIT:
        return _child_result("failed")
    response = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_nonfinite)
    if (not isinstance(response, dict) or response.keys() != {"effective_rlimits"}
            or not isinstance(response["effective_rlimits"], dict)
            or response["effective_rlimits"].keys() != LIMITS.keys()):
        return _child_result("failed")
    effective = response["effective_rlimits"]
    if any(type(value) is not int or not 0 < value <= LIMITS[key][1]
           for key, value in effective.items()):
        return _child_result("failed")
    with (scratch / "output.bin").open("rb") as item:
        verified = item.read(len(FIXTURE) + 1) == FIXTURE
    return _child_result("completed" if verified else "failed", effective, verified)


def _cleanup_status(path):
    if path is None:
        return "not_started"
    try:
        path.stat()
    except FileNotFoundError:
        return "scratch_path_absent"
    except OSError:
        return UNAVAILABLE
    return "scratch_path_remains"


def _child_trial():
    path = None
    try:
        mode = SCRATCH_ROOT.lstat().st_mode
        if not stat.S_ISDIR(mode) or (
            os.name == "posix" and mode & (stat.S_IWGRP | stat.S_IWOTH) and not mode & stat.S_ISVTX
        ):
            raise OSError("unexpected fixed scratch root")
        with tempfile.TemporaryDirectory(prefix="purposeguard-lab-probe-", dir=SCRATCH_ROOT) as folder:
            path = Path(folder)
            result = _run_fixed(path)
    except subprocess.TimeoutExpired:
        result = _child_result("timeout")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        result = _child_result("failed")
    return dict(result, cleanup=_cleanup_status(path))


def _receipt(reason, observations=None, child=None):
    if child is None:
        child = dict(_child_result("not_started"), cleanup="not_started")
    return {
        "schema_version": "1.0",
        "status": "local_observations_complete_for_review" if reason == "complete_local_checks" else "not_ready",
        "reason": reason,
        "launch_authorized": False,
        "guest_isolation_verified": False,
        "local_observations": observations if observations is not None else {
            "proc_interfaces": UNAVAILABLE, "proc_ipv4_routes": UNAVAILABLE,
            "proc_ipv6_routes": UNAVAILABLE, "proc_selected_share_filesystems": UNAVAILABLE,
            "fixed_null_device_metadata": UNAVAILABLE,
        },
        "fixed_child": child,
        "configured_local_bounds": {
            "parent_wall_timeout_seconds": WALL_TIMEOUT_SECONDS,
            "parent_receipt_parse_bytes": OUTPUT_PARSE_LIMIT,
            "requested_child_rlimits": {key: value for key, (_, value) in LIMITS.items()},
        },
        "unverified": [
            "guest controller and external networking configuration", "unlisted mounts, credentials and device passthrough",
            "guest-local mount provenance of fixed scratch path", "guest resource enforcement and teardown",
            "one-way artifact export",
        ],
        "scope": (
            "Fixed reviewed benign Linux process only. Local /proc and /dev/null observations send no traffic "
            "and do not establish network or mount absence outside their scope. The child reads back its own "
            "process limits; the configured parse bound is not a transport quota. No containment, provenance, "
            "guest verification or execution authorization. Receipt digest is a checksum, not authentication."
        ),
    }


def probe():
    """Run the fixed local probe, or fail closed without probing on other platforms."""
    if sys.platform != "linux":
        return _receipt("unsupported_platform")
    observed = _observations()
    child = _child_trial()
    route_clear = {"no_rows_observed", "loopback_rows_only"}
    complete = (
        observed["proc_interfaces"] == "loopback_only"
        and observed["proc_ipv4_routes"] in route_clear and observed["proc_ipv6_routes"] in route_clear
        and observed["proc_selected_share_filesystems"] == "no_selected_share_observed"
        and observed["fixed_null_device_metadata"] == "expected_character_device"
        and child["status"] == "completed" and child["fixture_round_trip"] is True
        and child["effective_rlimits"] is not None
        and child["cleanup"] == "scratch_path_absent"
    )
    return _receipt("complete_local_checks" if complete else "local_checks_incomplete", observed, child)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    receipt = _receipt("unsupported_arguments") if args else probe()
    digest = hashlib.sha256(_canonical(receipt)).hexdigest()
    print(_canonical(dict(receipt=receipt, receipt_sha256=digest)).decode("ascii"))
    return 0 if receipt["status"] == "local_observations_complete_for_review" else 2


if __name__ == "__main__":
    raise SystemExit(main())
