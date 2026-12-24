"""Review declared simulated readiness records; never authorize or perform execution."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re

from purposeguard.cli_options import StoreOnce
from purposeguard.replay import InputError, _decode, _input


REQUIRED_CONTROLS = frozenset({
    "external_network_disabled", "host_shares_absent", "disposable_image_clean",
    "host_credentials_absent", "runtime_bounded", "cpu_bounded", "memory_bounded",
    "process_count_bounded", "storage_bounded", "output_bounded",
    "artifact_export_sanitized", "artifact_export_bounded", "artifact_export_one_way",
    "teardown_qualified",
})
IDENTITY_KEYS = {"guest_id", "image_id", "config_id", "run_id"}
RECORD_KEYS = {"schema_version", "simulated", "identity", "review_at", "controls"}
CONTROL_KEYS = {"control_id", "identity", "asserted", "asserted_by", "observation",
                "observer_id", "observed_at", "expires_at"}
OBSERVATIONS = {"verified", "failed", "unknown", "conflicting"}
TOKEN = re.compile(r"[a-z0-9][a-z0-9_.:-]{0,95}")
UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
MAX_BYTES = 32 * 1024
LIMITATION = (
    "Simulated supplied evidence only. No actual guest was checked; "
    "completeness is neither launch authorization nor proof of isolation."
)


def _object(value, keys):
    if not isinstance(value, dict) or value.keys() != keys:
        raise InputError("invalid record shape")
    return value


def _token(value):
    if not isinstance(value, str) or TOKEN.fullmatch(value) is None:
        raise InputError("invalid record identifier")
    return value


def _identity(value):
    return {key: _token(item) for key, item in _object(value, IDENTITY_KEYS).items()}


def _utc(value):
    if not isinstance(value, str) or UTC.fullmatch(value) is None:
        raise InputError("invalid UTC timestamp")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise InputError("invalid UTC timestamp") from exc


def _result(reason, issues=()):
    complete = reason == "complete_simulated_evidence"
    return dict(
        status="evidence_complete_for_review" if complete else "not_ready",
        reason=reason, simulated_only=True, launch_authorized=False,
        issues=[dict(control_id=control, code=code) for control, code in sorted(issues)],
        limitation=LIMITATION,
    )


def review(record):
    """Check simulated evidence consistency, not observer authenticity or capability."""
    try:
        return _review(record)
    except InputError:
        return _result("invalid_record")


def _review(record):
    data = _object(record, RECORD_KEYS)
    if data["schema_version"] != "1.0" or data["simulated"] is not True:
        raise InputError("only versioned simulated records are supported")
    target = _identity(data["identity"])
    review_at = _utc(data["review_at"])
    controls = data["controls"]
    if not isinstance(controls, list) or len(controls) > 2 * len(REQUIRED_CONTROLS):
        raise InputError("invalid control list")

    seen, issues = set(), set()
    for entry in controls:
        control = _object(entry, CONTROL_KEYS)
        control_id = _token(control["control_id"])
        binding = _identity(control["identity"])
        asserted_by = _token(control["asserted_by"])
        observer = _token(control["observer_id"])
        observed_at = _utc(control["observed_at"])
        expires_at = _utc(control["expires_at"])
        observation = _token(control["observation"])
        if type(control["asserted"]) is not bool or observation not in OBSERVATIONS:
            raise InputError("invalid assertion or observation")
        if control_id not in REQUIRED_CONTROLS:
            issues.add(("", "unknown_control"))  # Never echo unknown caller data.
            continue
        if control_id in seen:
            issues.add((control_id, "duplicate_control"))
        seen.add(control_id)
        if binding != target:
            issues.add((control_id, "identity_mismatch"))
        if not control["asserted"]:
            issues.add((control_id, "not_asserted"))
        if observer == asserted_by:
            issues.add((control_id, "observer_not_independent"))
        if observation != "verified":
            issues.add((control_id, "observation_" + observation))
        if expires_at < observed_at:
            issues.add((control_id, "invalid_observation_interval"))
        if observed_at > review_at:
            issues.add((control_id, "future_observation"))
        if expires_at < review_at:
            issues.add((control_id, "stale_observation"))

    issues.update((control, "missing_control") for control in REQUIRED_CONTROLS - seen)
    return _result("unverified_controls", issues) if issues else _result("complete_simulated_evidence")


def _read_record(path):
    with _input(path) as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise InputError("record exceeds size bound")
    return _decode(data, "simulated readiness record")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InputError("invalid arguments")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--record", type=Path, required=True, action=StoreOnce)
    try:
        args = parser.parse_args(argv)
        result = review(_read_record(args.record))
    except (InputError, OSError):
        result = _result("invalid_record")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "evidence_complete_for_review" else 2


if __name__ == "__main__":
    raise SystemExit(main())
