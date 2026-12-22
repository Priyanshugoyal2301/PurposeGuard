"""Separate observed CPython open attempts from confirmed fixture outcomes."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

MODES = ("read-write", "missing", "open-only")
EXPECTED_ATTEMPTS = {
    "read-write": ("input", "output"), "missing": ("missing",), "open-only": ("input",),
}
EXPECTED_OUTCOMES = {
    "read-write": (("file_read", "input", "success"), ("file_write", "output", "success")),
    "missing": (("open", "missing", "failure"), ("file_read", "missing", "not_performed")),
    "open-only": (("open", "input", "success"), ("file_read", "input", "not_performed")),
}
SCOPE = "Reviewed temporary fixture only; diagnostic sidecar, not a sandbox or v1 replay input"
CAP = 8
OUTPUT_LIMIT = 8192  # Parser cap, not a hard transport quota.
ROOT = Path(__file__).resolve().parents[1]


def _coverage(mode, attempts, truncated):
    if truncated:
        return "truncated"
    if tuple(item["alias"] for item in attempts) != EXPECTED_ATTEMPTS[mode]:
        return "uncertain"
    return "alias_attempts_only"


def _worker(mode):
    attempts, outcomes = [], []
    active = truncated = False

    with tempfile.TemporaryDirectory(prefix="purposeguard-attempt-") as folder:
        files = {alias: Path(folder) / f"{alias}.txt" for alias in ("input", "output", "missing")}
        files["input"].write_bytes(b"Reviewed PurposeGuard fixture.\n")
        lookup = {os.path.normcase(str(path)): alias for alias, path in files.items()}

        def hook(event, args):
            nonlocal truncated
            if not active or event != "open" or not isinstance(args[0], str):
                return
            alias = lookup.get(os.path.normcase(args[0]))
            if alias is None:
                return
            if len(attempts) == CAP:
                truncated = True
                return
            attempts.append({"event": "open_attempt", "alias": alias})

        def observed(operation, alias, result):
            outcomes.append({"operation": operation, "alias": alias, "result": result})

        sys.addaudithook(hook)
        active = True
        try:
            if mode == "missing":
                try:
                    stream = files["missing"].open("rb")
                except FileNotFoundError:
                    observed("open", "missing", "failure")
                    observed("file_read", "missing", "not_performed")
                else:
                    stream.close()
                    raise ValueError("missing-file fixture unexpectedly exists")
            elif mode == "open-only":
                with files["input"].open("rb"):
                    pass
                observed("open", "input", "success")
                observed("file_read", "input", "not_performed")
            else:
                with files["input"].open("rb") as stream:
                    contents = stream.read(128)
                observed("file_read", "input", "success")
                with files["output"].open("xb") as stream:
                    if stream.write(contents) != len(contents):
                        raise OSError("incomplete fixture write")
                observed("file_write", "output", "success")
        finally:
            active = False
        verified = (
            files["output"].read_bytes() == b"Reviewed PurposeGuard fixture.\n"
            if mode == "read-write" else not files["output"].exists()
        )
    return {
        "mode": mode, "audit_open_attempts": attempts,
        "explicit_wrapper_outcomes": outcomes, "audit_truncated": truncated,
        "audit_coverage": _coverage(mode, attempts, truncated),
        "fixture_check_passed": verified,
        "scope": SCOPE,
    }


def _validate_result(result, mode):
    keys = {"mode", "audit_open_attempts", "explicit_wrapper_outcomes", "audit_truncated",
            "audit_coverage", "fixture_check_passed", "scope"}
    if (not isinstance(result, dict) or result.keys() != keys or result["mode"] != mode
            or result["scope"] != SCOPE or type(result["fixture_check_passed"]) is not bool
            or type(result["audit_truncated"]) is not bool):
        raise ValueError("invalid worker response")
    attempts = result["audit_open_attempts"]
    if not isinstance(attempts, list) or len(attempts) > CAP or any(
        not isinstance(item, dict) or item.keys() != {"event", "alias"}
        or item["event"] != "open_attempt" or item["alias"] not in EXPECTED_ATTEMPTS[mode]
        for item in attempts
    ):
        raise ValueError("invalid attempt records")
    if result["audit_truncated"] and len(attempts) != CAP:
        raise ValueError("inconsistent attempt truncation")
    expected = [dict(zip(("operation", "alias", "result"), fields))
                for fields in EXPECTED_OUTCOMES[mode]]
    if (result["explicit_wrapper_outcomes"] != expected
            or result["audit_coverage"] != _coverage(mode, attempts, result["audit_truncated"])):
        raise ValueError("invalid outcome or coverage records")
    return result


def run_trial(mode):
    if mode not in MODES:
        raise ValueError("unsupported mode")
    # The parent owns the whole private tree and cleans it after child exit or timeout.
    with tempfile.TemporaryDirectory(prefix="purposeguard-attempt-parent-") as folder:
        env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR")
               if key in os.environ}
        env.update(TMPDIR=folder, TEMP=folder, TMP=folder)
        with tempfile.TemporaryFile(dir=folder) as capture:
            subprocess.run(
                [sys.executable, "-E", "-S", "-B", "-m", "purposeguard.attempt_trial", mode, "--worker"],
                cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=capture, stderr=subprocess.DEVNULL,
                timeout=10, check=True,
            )
            capture.seek(0)
            data = capture.read(OUTPUT_LIMIT + 1)
    if len(data) > OUTPUT_LIMIT:
        raise ValueError("worker response exceeded its bound")
    return _validate_result(json.loads(data), mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        result = _worker(args.mode) if args.worker else run_trial(args.mode)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print(json.dumps({"error": {"code": "attempt_trial_failed",
                                   "message": "The controlled observation trial could not complete."}}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["fixture_check_passed"] and result["audit_coverage"] == "alias_attempts_only" else 2


if __name__ == "__main__":
    raise SystemExit(main())
