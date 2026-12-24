"""Follow one fixed local image export through a policy change and a coverage gap."""

import json
import sys

from purposeguard.image_catalog_trial import run_trial
from purposeguard.metadata_benchmark import DATA, PINS
from purposeguard.purpose_intake import intake
from purposeguard.review_demo import _replay_reviewed


def _view(view_id, write_policy, manifest, events):
    contract = intake("export", "allow", write_policy, reviewed=True)["contract"]
    contract["contract_id"] = f"walkthrough.export.{write_policy}"
    report = _replay_reviewed(contract, {"manifest": manifest, "observations": events})
    finding, = (item for item in report["findings"] if item["rule_id"] == "write_output")
    return {
        "id": view_id, "write_policy": write_policy, "run_health": report["run_health"],
        "visible_event_ids": [event["event_id"] for event in events],
        "coverage_gaps": report["coverage_gaps"], "finding": finding,
    }


def build_walkthrough():
    """Execute only the built-in image fixture once; score other views by replay."""
    filename, digest = PINS["image"]
    run = run_trial(DATA / filename, "export", digest)
    manifest = run["manifest"]
    if run["fixture_check_passed"] is not True or manifest["run_health"] != "complete":
        raise ValueError("The fixed source run did not complete.")
    events = run["observations"]
    without_writes = [event for event in events if event["op"] != "file_write"]
    partial = {
        **manifest, "run_health": "partial", "coverage_gaps": ["file_write"],
        "observed_event_classes": [op for op in manifest["observed_event_classes"] if op != "file_write"],
        "event_count": len(without_writes),
    }
    return {
        "format_version": "1", "source_run_id": manifest["run_id"],
        "scope": ("One actual fixed image export, observed at the reviewed application boundaries. "
                  "The second view changes only the write policy; the third keeps the allow policy "
                  "but removes write observations. Neither replay executes another export. "
                  "These findings concern one rule, not the safety of the component."),
        "observations": [
            {key: event[key] for key in ("event_id", "op", "resource_id", "result")}
            for event in events
        ],
        "views": [
            _view("recorded_export", "allow", manifest, events),
            _view("deny_same_trace", "deny", manifest, events),
            _view("missing_write", "allow", partial, without_writes),
        ],
    }


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["-h"], ["--help"]):
        print(__doc__ + "\nTakes no arguments. The JSON report is written to stdout.")
        return 0
    if args:
        print("The fixed evidence walkthrough takes no arguments.", file=sys.stderr)
        return 2
    try:
        result = build_walkthrough()
    except (OSError, ValueError, KeyError, TypeError):
        print("The fixed evidence walkthrough could not complete.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
