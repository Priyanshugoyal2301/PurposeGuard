"""Exercise PurposeGuard against genuinely executed, benign local CSV workflows."""
import argparse
import csv
import io
import json
from pathlib import Path
import tempfile
import time

from purposeguard.replay import InputError, _input, replay

LIMIT = 256 * 1024
MAX_ROWS = 20_000
ROOT = Path(__file__).resolve().parents[1]


def run_trial(source, workflow):
    """Run an instrumented CSV summary and return observations plus verified results.

    Only the reviewed wrapper's explicit read/write boundaries are observed.
    Neither dataset content nor a host path is included in the trace.
    """
    if workflow not in ("preview", "export"):
        raise ValueError("unsupported workflow")
    contract = ROOT / "fixtures" / "synthetic" / "contracts" / f"{workflow}.json"
    run_id = f"csv-{workflow}"
    events = []
    started = time.monotonic_ns()

    def observe(op, role, result):
        index = len(events) + 1
        events.append(dict(schema_version="1.0", run_id=run_id, event_id=f"e{index}",
                           sequence=index, elapsed_ns=time.monotonic_ns() - started,
                           actor_id="csv-wrapper", op=op, resource_id=role, result=result,
                           observer="application"))

    summary = None
    gaps = []
    with tempfile.TemporaryDirectory(prefix="purposeguard-csv-") as folder:
        folder = Path(folder)
        output = folder / "summary.json"
        try:
            with _input(source) as stream:
                raw = stream.read(LIMIT + 1)
        except (InputError, OSError):
            observe("file_read", "csv-input", "failure")
            gaps = ["The wrapper could not read the reviewed input."]
        else:
            observe("file_read", "csv-input", "success")
            try:
                if len(raw) > LIMIT:
                    raise ValueError("input exceeds size bound")
                widths = set()
                rows = 0
                for row in csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True):
                    if row:
                        rows += 1
                        if rows > MAX_ROWS:
                            raise ValueError("input exceeds record bound")
                        widths.add(len(row))
                summary = {"records": rows, "field_counts": sorted(widths)}
            except (UnicodeError, ValueError, csv.Error):
                gaps = ["CSV parsing did not complete."]
        if workflow == "export" and not gaps:
            try:
                with output.open("x", encoding="utf-8") as stream:
                    json.dump(summary, stream, sort_keys=True)
            except OSError:
                observe("file_write", "csv-output", "failure")
                gaps = ["The wrapper could not finish writing the summary."]
            else:
                observe("file_write", "csv-output", "success")
        output_verified = False
        if workflow == "export" and not gaps:
            try:
                output_verified = json.loads(output.read_text(encoding="utf-8")) == summary
            except (OSError, ValueError):
                gaps = ["The wrapper could not verify its written output."]
            else:
                if not output_verified:
                    gaps = ["The written summary did not match the computed summary."]
        if workflow == "preview" and output.exists():
            gaps = ["Preview unexpectedly created an output."]
        manifest = dict(schema_version="1.0", run_id=run_id, workflow_id=workflow,
                        run_health="failed" if gaps else "complete", coverage_gaps=gaps,
                        observed_event_classes=["file_read", "file_write"], event_count=len(events),
                        resource_roles={"csv-input": "fixture_input", "csv-output": "fixture_output"})
        manifest_path, trace_path = folder / "manifest.json", folder / "events.jsonl"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        trace_path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        return dict(summary=summary, output_created=output.exists(), output_verified=bool(output_verified),
                    capture_scope="Application-level instrumentation of the reviewed CSV workload only",
                    observations=events, report=replay(contract, manifest_path, trace_path))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", required=True, type=Path, help="small, reviewed local UTF-8 CSV")
    parser.add_argument("--workflow", required=True, choices=("preview", "export"))
    args = parser.parse_args()
    result = run_trial(args.input, args.workflow)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 2 if result["report"]["run_health"] == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
