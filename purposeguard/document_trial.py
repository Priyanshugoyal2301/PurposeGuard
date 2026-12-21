"""Run a local document-manifest trial on bundled original, benign text."""
import argparse
import json
from pathlib import Path
import tempfile
import time

from purposeguard.replay import InputError, replay

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = {
    "garden": "Radishes are ready.\nWater the mint.\n",
    "reading": "Read a page.\nMark the place.\nChoose a bookmark.\n",
}
# Hand-counted oracle, not derived by the workload's summary logic.
EXPECTED = {
    "documents": [
        {"id": "garden", "lines": 2, "words": 6},
        {"id": "reading", "lines": 3, "words": 9},
    ]
}


def run_trial(workflow):
    """Collect only explicit application read and write boundaries.

    output_created records existence before temporary-directory cleanup;
    no export file is retained.
    """
    if workflow not in ("preview", "export"):
        raise ValueError("unsupported workflow")
    run_id = f"document-{workflow}"
    events, gaps = [], []
    start = time.monotonic_ns()

    def observe(operation, resource, result):
        sequence = len(events) + 1
        events.append({
            "schema_version": "1.0", "run_id": run_id, "event_id": f"e{sequence}",
            "sequence": sequence, "elapsed_ns": time.monotonic_ns() - start,
            "actor_id": "document-wrapper", "op": operation, "resource_id": resource,
            "result": result, "observer": "application",
        })

    with tempfile.TemporaryDirectory(prefix="purposeguard-document-") as temp:
        folder = Path(temp)
        # Fixture provisioning and oracle reads are not workload operations.
        for doc_id, sample in SAMPLES.items():
            (folder / f"{doc_id}.txt").write_bytes(sample.encode("utf-8"))
        output = folder / "document-manifest.json"
        entries = []
        for doc_id in sorted(SAMPLES):
            try:
                content = (folder / f"{doc_id}.txt").read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                observe("file_read", doc_id, "failure")
                gaps.append("The document wrapper could not read an input.")
                break
            observe("file_read", doc_id, "success")
            entries.append({"id": doc_id, "lines": len(content.splitlines()),
                            "words": len(content.split())})
        summary = {"documents": entries}
        if not gaps and workflow == "export":
            try:
                with output.open("x", encoding="utf-8") as stream:
                    json.dump(summary, stream, sort_keys=True)
            except OSError:
                observe("file_write", "document-manifest", "failure")
                gaps.append("The document wrapper could not finish the export.")
            else:
                observe("file_write", "document-manifest", "success")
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
                gaps.append("The document result did not pass its independent fixture check.")
        manifest = {
            "schema_version": "1.0", "run_id": run_id, "workflow_id": workflow,
            "run_health": "failed" if gaps else "complete", "coverage_gaps": gaps,
            "observed_event_classes": ["file_read", "file_write"], "event_count": len(events),
            "resource_roles": {**dict.fromkeys(SAMPLES, "fixture_input"),
                               "document-manifest": "fixture_output"},
        }
        manifest_path, trace_path = folder / "manifest.json", folder / "events.jsonl"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        trace_path.write_text("".join(json.dumps(event) + "\n" for event in events),
                              encoding="utf-8")
        contract = ROOT / "fixtures" / "synthetic" / "contracts" / f"{workflow}.json"
        return {
            "summary": summary, "output_created": present, "fixture_check_passed": verified,
            "capture_scope": "Explicit application boundaries of the reviewed document workload",
            "data_scope": "Original in-repository samples; not externally sourced or held out",
            "observations": events, "report": replay(contract, manifest_path, trace_path),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--workflow", required=True, choices=("preview", "export"))
    workflow = parser.parse_args().workflow
    try:
        result = run_trial(workflow)
    except (OSError, InputError):
        print(json.dumps({"error": {"code": "document_trial_failed",
                                   "message": "The local document trial could not complete."}},
                         sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["fixture_check_passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
