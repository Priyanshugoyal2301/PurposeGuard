"""Demonstrate explicit purpose review, a fixed benign workload, and scoped replay."""

import json
from pathlib import Path
import tempfile

from purposeguard.image_catalog_trial import run_trial
from purposeguard.metadata_benchmark import DATA, PINS
from purposeguard.purpose_intake import CHOICES, TASKS, _ArgumentParser, intake
from purposeguard.replay import InputError, replay

SCOPE = (
    "One fixed, benign local image. This demo gate is not enforcement or sandboxing. "
    "The trace records reviewed application boundaries only, not complete program behavior."
)


def _replay_reviewed(contract, trial):
    with tempfile.TemporaryDirectory(prefix="purposeguard-reviewed-demo-") as folder:
        area = Path(folder)
        contract_path, manifest_path, trace_path = (
            area / name for name in ("contract.json", "manifest.json", "events.jsonl")
        )
        contract_path.write_text(json.dumps(contract), encoding="utf-8")
        manifest_path.write_text(json.dumps(trial["manifest"]), encoding="utf-8")
        trace_path.write_text("".join(json.dumps(e) + "\n" for e in trial["observations"]), encoding="utf-8")
        return replay(contract_path, manifest_path, trace_path)


def review_demo(task, read="unknown", write="unknown", *, reviewed=False):
    """Run only the fixed reviewed image workflow if the demo gate allows it."""
    decision = intake(task, read, write, reviewed=reviewed)
    result = {
        "intake": decision, "scope": SCOPE, "execution_attempted": False,
        "fixture_check_passed": None, "output_created_in_private_temp": None,
        "observations": [], "report": None,
    }
    if decision["contract"] is None:
        return {**result, "status": "review_incomplete", "reason": "Resolve checklist before execution."}

    denied = []
    if read != "allow":
        denied.append("input read is not allowed")
    if task == "export" and write != "allow":
        denied.append("export write is not allowed")
    if denied:
        return {**result, "status": "blocked_by_demo_gate", "reason": "; ".join(denied)}

    file, digest = PINS["image"]
    trial = run_trial(DATA / file, task, digest)
    report = _replay_reviewed(decision["contract"], trial)
    verified = trial["fixture_check_passed"] is True and report["run_health"] == "complete"
    return {
        **result, "status": "completed" if verified else "fixture_check_failed",
        "execution_attempted": True, "fixture_check_passed": verified,
        "metadata": trial["summary"], "output_created_in_private_temp": trial["output_created"],
        "observations": trial["observations"], "report": report,
    }


def main(argv=None):
    parser = _ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--task", required=True, choices=TASKS)
    parser.add_argument("--read", default="unknown", choices=CHOICES)
    parser.add_argument("--write", default="unknown", choices=CHOICES)
    parser.add_argument("--reviewed", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = review_demo(args.task, args.read, args.write, reviewed=args.reviewed)
    except (OSError, InputError, ValueError, KeyError, TypeError):
        result = {"status": "demo_error", "message": "The fixed local review demonstration could not complete."}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] in ("completed", "blocked_by_demo_gate", "review_incomplete") else 2


if __name__ == "__main__":
    raise SystemExit(main())
