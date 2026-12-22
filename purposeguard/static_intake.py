"""Read allowlisted metadata for the one fixed reviewed installed dependency."""
from importlib import metadata
import json
import re
import sys


NAME = "jsonschema"
VERSION = "4.26.0"
SUMMARY = "An implementation of JSON Schema validation for Python"
BASE = (
    "attrs>=22.2.0", "jsonschema-specifications>=2023.03.6",
    "referencing>=0.28.4", "rpds-py>=0.25.0",
)
PURPOSE = "validate a supplied JSON instance against a supplied schema"
SCOPE = (
    "Fixed installed metadata claims only. This is not runtime evidence, source authentication, "
    "a complete dependency closure, permission, or a security verdict."
)
MAX_REQUIREMENTS = 64
BASE_RE = re.compile(r"([a-z0-9]+(?:-[a-z0-9]+)*) *>= *([0-9]+(?:\.[0-9]+){1,3})")
OPTIONAL_REQUIREMENT_RE = re.compile(
    r"[a-z0-9]+(?:-[a-z0-9]+)*(?: *(?:>=|<=|==|!=|~=|<|>) *[0-9]+(?:\.[0-9]+){0,3})?"
)
EXTRA_RE = re.compile(r"""extra *== *(['"])(?:format|format-nongpl)\1""")
PYTHON_RE = re.compile(r"""python_(?:full_)?version *(?:>=|<=|==|<|>) *(['"])[0-9]+(?:\.[0-9]+){1,2}\1""")


def _line(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 512
            or any(ch != "\t" and not " " <= ch <= "~" for ch in value)):
        raise ValueError("invalid metadata line")
    normalized = " ".join(value.split())
    if not normalized:
        raise ValueError("empty metadata line")
    return normalized


def _one(headers, field, expected):
    values = headers.get_all(field)
    if not isinstance(values, list) or len(values) != 1 or _line(values[0]) != expected:
        raise ValueError("unexpected fixed metadata field")


def _optional_marker(marker):
    if EXTRA_RE.fullmatch(marker):
        return True
    # Support only a known extra, optionally conjoined with a simple Python version
    # marker. Do not ignore an arbitrary conditional base requirement or disjunction.
    guard, conjunction, extra = marker.partition(" and ")
    if not conjunction:
        return False
    if EXTRA_RE.fullmatch(guard):
        guard, extra = extra, guard
    if guard.startswith("(") and guard.endswith(")"):
        guard = guard[1:-1].strip()
    return bool(EXTRA_RE.fullmatch(extra) and PYTHON_RE.fullmatch(guard))


def _requirements(headers):
    values = headers.get_all("Requires-Dist")
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_REQUIREMENTS:
        raise ValueError("unexpected requirement list")
    result = set()
    for value in values:
        requirement, separator, marker = _line(value).partition(";")
        if separator:
            if OPTIONAL_REQUIREMENT_RE.fullmatch(requirement.strip()) and _optional_marker(marker.strip()):
                continue
            raise ValueError("unsupported conditional requirement")
        match = BASE_RE.fullmatch(requirement)
        if not match:
            raise ValueError("unsupported base requirement")
        normalized = f"{match[1]}>={match[2]}"
        if normalized in result:
            raise ValueError("duplicate base requirement")
        result.add(normalized)
    if result != set(BASE):
        raise ValueError("unexpected base requirements")


def _result(available=False):
    return {
        "status": "candidate_for_review" if available else "unavailable",
        "declared_metadata": {
            "name": NAME, "version": VERSION, "summary": SUMMARY, "base_requires_dist": list(BASE),
        } if available else None,
        "candidate": {
            "task": PURPOSE, "permissions": {"read": "unknown", "write": "unknown", "network": "unknown"},
        } if available else None,
        "review_required": True,
        "contract": None,
        "scope": SCOPE,
    }


def inspect_installed():
    """Inspect only declared headers; never import the target or resolve dependencies."""
    try:
        headers = metadata.distribution(NAME).metadata
        for field, expected in (("Name", NAME), ("Version", VERSION), ("Summary", SUMMARY)):
            _one(headers, field, expected)
        _requirements(headers)
    except (metadata.PackageNotFoundError, OSError, ValueError, TypeError, AttributeError):
        return _result()
    return _result(available=True)


def main(argv=None):
    # No option exists to accept a package name, file path or external source.
    args = sys.argv[1:] if argv is None else argv
    result = _result() if args else inspect_installed()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "candidate_for_review" else 2


if __name__ == "__main__":
    raise SystemExit(main())
