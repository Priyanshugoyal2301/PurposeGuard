"""Create or check an offline replay receipt. Equality is not authentication or a safety verdict."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys
from tempfile import TemporaryDirectory

from purposeguard.cli_options import StoreOnce
from purposeguard.fixture_io import read_regular
from purposeguard.replay import InputError, MAX_DOC, MAX_TRACE, _decode, replay


CAPS = {"contract": MAX_DOC, "manifest": MAX_DOC, "trace": MAX_TRACE}
VERDICTS = ("conforms_on_observed_trace", "violation", "inconclusive")
MAX_RECEIPT = 8192
_RESERVED_DEVICES = (
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {prefix + digit for prefix in ("COM", "LPT") for digit in "123456789¹²³"}
)
FIXED = {
    "receipt_version": "1.0", "scope": "offline_replay_v1",
    "source_authenticated": False, "safety_certified": False,
}


def _reserved_component(part):
    # Stable across Python versions; pathlib.is_reserved is deprecated in 3.13.
    # All ordinary Windows names must avoid DOS devices and ambiguous suffixes.
    return ((part.endswith((".", " ")) and part not in (".", ".."))
            or any(char in part for char in '*?"<>|')
            or part.partition(".")[0].rstrip(" ").upper() in _RESERVED_DEVICES)


def _path(raw):
    # Only ordinary local path spellings; reject devices, ADS, and explicit UNCs
    # before normalization. Storage is supplied by the caller, not authenticated.
    win = PureWindowsPath(raw)
    components = win.parts[1:] if win.anchor else win.parts
    if (not raw or raw == "-" or raw.replace("\\", "/").startswith("//")
            or any(ord(char) < 32 for char in raw)
            or ":" in raw[(2 if os.name == "nt" and re.match(r"^[A-Za-z]:[/\\]", raw) else 0):]
            or any(_reserved_component(part) for part in components)):
        raise InputError("invalid file selection")
    path = Path(raw)
    # Refuse symlinked or Windows reparse-point parents rather than implicitly
    # following an indirect selection. The containing directory is caller-controlled.
    for parent in reversed(path.absolute().parents):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise InputError("indirect path")
    return path


def _read(path, cap):
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise InputError("indirect input")
    return read_regular(path, cap)


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _generate(selected):
    # Each role is read once. Different source files are not an atomic multi-file
    # transaction; the receipt identifies precisely the per-role bytes consumed.
    with TemporaryDirectory(prefix="purposeguard-receipt-") as directory:
        digests, snapshots = {}, []
        for role, cap in CAPS.items():
            data = _read(selected[role], cap)
            snapshot = Path(directory) / role
            snapshot.write_bytes(data)
            snapshots.append(snapshot)
            digests[role] = _digest(data)
        report = replay(*snapshots)
    counts = dict.fromkeys(VERDICTS, 0)
    for finding in report["findings"]:
        counts[finding["verdict"]] += 1
    return dict(FIXED, inputs_sha256=digests, report_sha256=_digest(_canonical(report)),
                run_health=report["run_health"], verdict_counts=counts)


def _receipt(path):
    item = _decode(_read(path, MAX_RECEIPT), "receipt")
    if (type(item) is not dict or item.keys() != FIXED.keys() | {
            "inputs_sha256", "report_sha256", "run_health", "verdict_counts"}
            or any(type(item[k]) is not type(v) or item[k] != v for k, v in FIXED.items())
            or item["run_health"] not in ("complete", "partial", "failed")):
        raise InputError("invalid receipt")
    inputs, counts = item["inputs_sha256"], item["verdict_counts"]
    if (type(inputs) is not dict or inputs.keys() != CAPS.keys()
            or any(type(v) is not str or not re.fullmatch("[0-9a-f]{64}", v)
                   for v in (*inputs.values(), item["report_sha256"]))
            or type(counts) is not dict or counts.keys() != set(VERDICTS)
            or any(type(v) is not int or not 0 <= v <= 256 for v in counts.values())
            or not 1 <= sum(counts.values()) <= 256):
        raise InputError("invalid receipt")
    return item


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InputError("invalid arguments")


def main(argv=None):
    parser = _Parser(prog="python -m purposeguard receipt", description=__doc__, allow_abbrev=False)
    for role in CAPS:
        parser.add_argument("--" + role, required=True, action=StoreOnce)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--out", action=StoreOnce, help="create a new receipt file; never overwrite")
    mode.add_argument("--check", action=StoreOnce, help="compare with a separately supplied receipt")
    try:
        argv = sys.argv[1:] if argv is None else argv
        if len(argv) > 1 and any(word in ("--help", "-h") for word in argv):
            raise InputError("invalid arguments")
        args = parser.parse_args(argv)
        selected = {role: _path(getattr(args, role)) for role in CAPS}
        output = _path(args.out) if args.out is not None else None
        expected = _receipt(_path(args.check)) if args.check is not None else None
        result = _generate(selected)
        if expected is not None:
            if expected != result:
                print("receipt mismatch", file=sys.stderr)
                return 1
            sys.stdout.buffer.write(b"receipt matches\n")
        elif output is not None:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(output, flags, 0o600), "wb") as stream:
                stream.write(_canonical(result) + b"\n")
        else:
            sys.stdout.buffer.write(_canonical(result) + b"\n")
    except (OSError, ValueError, TypeError, RecursionError):
        print("invalid evidence receipt request", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
