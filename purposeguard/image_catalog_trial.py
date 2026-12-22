"""Catalog dimensions of a reviewed, pinned PGM image without decoding pixels."""
import argparse
import hashlib
import json
import re
from pathlib import Path
import tempfile
import time

from purposeguard.replay import InputError, _input, replay

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {"format": "P5", "height": 2, "maxval": 255, "width": 3}
HEADER = re.compile(rb"P5\n([1-9][0-9]?) ([1-9][0-9]?)\n255\n")


def run_trial(source, workflow, expected_sha256):
    """Observe the catalog wrapper only; output is temporary and never retained."""
    if workflow not in ("preview", "export") or not re.fullmatch("[0-9a-f]{64}", expected_sha256):
        raise InputError("invalid workflow or expected digest")
    run_id = f"image-{workflow}"
    events, gaps = [], []
    start = time.monotonic_ns()

    def observe(operation, resource, result):
        sequence = len(events) + 1
        events.append({
            "schema_version": "1.0", "run_id": run_id, "event_id": f"e{sequence}",
            "sequence": sequence, "elapsed_ns": time.monotonic_ns() - start,
            "actor_id": "image-wrapper", "op": operation, "resource_id": resource,
            "result": result, "observer": "application",
        })

    with tempfile.TemporaryDirectory(prefix="purposeguard-image-") as temp:
        folder = Path(temp)
        output = folder / "image-catalog.json"
        summary = None
        try:
            with _input(source) as stream:
                data = stream.read(129)
        except (OSError, InputError):
            observe("file_read", "image-input", "failure")
            gaps.append("The catalog could not read the reviewed input.")
        else:
            observe("file_read", "image-input", "success")
            header = HEADER.match(data)
            if len(data) > 128 or hashlib.sha256(data).hexdigest() != expected_sha256 or header is None:
                gaps.append("Image snapshot or fixed header check failed.")
            else:
                width, height = map(int, header.groups())
                candidate = {"format": "P5", "height": height, "maxval": 255, "width": width}
                if len(data) - header.end() != width * height or candidate != EXPECTED:
                    gaps.append("Image length or metadata did not match the fixed reference.")
                else:
                    summary = candidate
        if not gaps and workflow == "export":
            try:
                with output.open("x", encoding="utf-8") as stream:
                    json.dump(summary, stream, sort_keys=True)
            except OSError:
                observe("file_write", "image-catalog", "failure")
                gaps.append("The catalog wrapper could not finish the export.")
            else:
                observe("file_write", "image-catalog", "success")
        present = output.is_file()
        verified = False
        if not gaps:
            try:
                verified = summary == EXPECTED and (
                    not present if workflow == "preview"
                    else present and json.loads(output.read_text(encoding="utf-8")) == EXPECTED
                )
            except (OSError, ValueError):
                pass
            if not verified:
                gaps.append("The image catalog result did not pass its independent fixture check.")
        manifest = {
            "schema_version": "1.0", "run_id": run_id, "workflow_id": workflow,
            "run_health": "failed" if gaps else "complete", "coverage_gaps": gaps,
            "observed_event_classes": ["file_read", "file_write"], "event_count": len(events),
            "resource_roles": {"image-input": "fixture_input",
                               "image-catalog": "fixture_output"},
        }
        manifest_path, trace_path = folder / "manifest.json", folder / "events.jsonl"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        trace_path.write_text("".join(json.dumps(event) + "\n" for event in events),
                              encoding="utf-8")
        contract = ROOT / "fixtures" / "synthetic" / "contracts" / f"{workflow}.json"
        return {
            "summary": summary, "output_created": present, "fixture_check_passed": verified,
            "capture_scope": "Explicit application boundaries of the reviewed image catalog workload",
            "data_scope": "One original fixed PGM image; not externally sourced or held out",
            "observations": events, "manifest": manifest, "report": replay(contract, manifest_path, trace_path),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--workflow", required=True, choices=("preview", "export"))
    args = parser.parse_args()
    try:
        result = run_trial(args.input, args.workflow, args.sha256)
    except (OSError, InputError):
        print(json.dumps({"error": {"code": "image_catalog_trial_failed",
                                   "message": "The local image catalog trial could not complete."}},
                         sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["fixture_check_passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
