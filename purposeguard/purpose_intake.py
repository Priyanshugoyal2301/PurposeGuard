"""Declare a reviewed fixture purpose and optionally compile a v1 contract."""

import argparse
import json
import sys

from purposeguard.cli_options import StoreOnce
from purposeguard.replay import InputError, _validate, _validator, _contract_semantics

TASKS = {
    "preview": ("Inspect the input without exporting an artifact.", "deny"),
    "export": ("Inspect the input and create a designated output artifact.", "allow"),
}
CHOICES = ("allow", "deny", "unknown")


def intake(task, read="unknown", write="unknown", *, reviewed=False):
    """Compile only explicit decisions after a declared review, never from suggestions."""
    if task not in TASKS or read not in CHOICES or write not in CHOICES or type(reviewed) is not bool:
        raise InputError("unsupported purpose intake choices")
    purpose, write_suggestion = TASKS[task]
    checklist = [
        {"operation": "file_read", "role": "fixture_input", "suggestion": "allow", "decision": read},
        {"operation": "file_write", "role": "fixture_output", "suggestion": write_suggestion, "decision": write},
    ]
    missing = []
    if not reviewed:
        missing.append("Reviewer confirmation has not been declared.")
    if "unknown" in (read, write):
        missing.append("Both operation decisions must be explicit.")
    contract = None
    if not missing:
        contract = {
            "schema_version": "1.0", "contract_id": f"intake.{task}", "contract_version": "0.1.0",
            "workflow_id": task, "resource_roles": ["fixture_input", "fixture_output"],
            "expected_event_classes": ["file_read", "file_write"], "path_rules": [],
            "direct_rules": [
                {"id": name, "operation": row["operation"], "role": row["role"],
                 "result": "success", "effect": row["decision"]}
                for name, row in zip(("read_input", "write_output"), checklist)
            ],
        }
        _validate(_validator("contract"), contract, "purpose intake contract")
        _contract_semantics(contract)
    return {
        "task": task, "purpose": purpose, "review_declared": reviewed,
        "checklist": checklist, "pending": missing, "contract": contract,
        "scope": "Fixed fixture choices. Suggestions do not authorize. Review is self-declared, not authenticated.",
        "unknown_meaning": "No reviewed decision; not a replay verdict or a permission.",
    }


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid arguments for the fixed purpose intake.\n")


def _review_parser(description):
    parser = _ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("--task", required=True, choices=TASKS, action=StoreOnce)
    parser.add_argument("--read", choices=CHOICES, default="unknown", action=StoreOnce)
    parser.add_argument("--write", choices=CHOICES, default="unknown", action=StoreOnce)
    parser.add_argument("--reviewed", action="store_true", help="declare human review for this local demonstration")
    return parser


def main():
    args = _review_parser(__doc__).parse_args()
    try:
        result = intake(args.task, args.read, args.write, reviewed=args.reviewed)
    except (InputError, OSError, ValueError):
        print(json.dumps({"error": {"code": "purpose_intake_failed",
                                   "message": "The reviewed purpose intake could not be produced."}}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
