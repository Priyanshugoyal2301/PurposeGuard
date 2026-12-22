"""Inventory the names and sizes of two entries in the frozen local ZIP fixture."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import stat
import tempfile
import time
import zipfile

from purposeguard.replay import InputError, _input, replay


ROOT = Path(__file__).resolve().parents[1]
PIN = "0bfd6cdbb0e68c71342c544cac468fbed3264d7fc7d5a2d960655831d45aa3fd"
SIZE = 217
EXPECTED = {
    "count": 2,
    "entries": [{"name": "alpha.txt", "size": 4}, {"name": "beta.txt", "size": 5}],
    "total_bytes": 9,
}


def _inventory(data):
    # The bounded container read is for integrity and central-directory parsing.
    # It does not open or decompress the contents of any member.
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != PIN:
        raise InputError("Archive bytes do not match the frozen fixture.")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        items = archive.infolist()
    if len(items) != 2 or {item.filename for item in items} != {"alpha.txt", "beta.txt"}:
        raise InputError("Unexpected archive catalogue.")
    if any(item.create_system != 3 or not stat.S_ISREG(item.external_attr >> 16)
           or item.compress_type != zipfile.ZIP_STORED or item.flag_bits != 0
           or item.compress_size != item.file_size for item in items):
        raise InputError("Unexpected archive entry metadata.")
    entries = [{"name": item.filename, "size": item.file_size}
               for item in sorted(items, key=lambda item: item.filename)]
    return {"count": len(entries), "entries": entries,
            "total_bytes": sum(item["size"] for item in entries)}


def run_trial(source, workflow, expected_sha256):
    """Inspect reviewed local metadata; optionally write a private temporary inventory."""
    if workflow not in ("preview", "export") or expected_sha256 != PIN:
        raise InputError("Unsupported workflow or archive pin.")
    run_id = f"archive-{workflow}"
    start = time.monotonic_ns()
    events, gaps = [], []

    def observe(op, resource_id, result):
        number = len(events) + 1
        events.append(dict(
            schema_version="1.0", run_id=run_id, event_id=f"e{number}", sequence=number,
            elapsed_ns=time.monotonic_ns() - start, actor_id="archive-wrapper",
            op=op, resource_id=resource_id, result=result, observer="application",
        ))

    with tempfile.TemporaryDirectory(prefix="purposeguard-archive-") as folder:
        folder = Path(folder)
        output = folder / "archive-inventory.json"
        summary = None
        try:
            with _input(source) as stream:
                data = stream.read(SIZE + 1)
        except (OSError, InputError):
            observe("file_read", "archive-input", "failure")
            gaps.append("The wrapper could not read the reviewed archive.")
        else:
            observe("file_read", "archive-input", "success")
            try:
                summary = _inventory(data)
                if summary != EXPECTED:
                    summary = None
                    raise InputError("Archive metadata differs from the fixed reference.")
            except (InputError, OSError, ValueError, zipfile.BadZipFile):
                gaps.append("The frozen archive or its metadata did not verify.")

        if workflow == "export" and not gaps:
            try:
                with output.open("x", encoding="utf-8") as stream:
                    json.dump(summary, stream, sort_keys=True)
            except OSError:
                observe("file_write", "archive-output", "failure")
                gaps.append("The wrapper could not finish the export.")
            else:
                observe("file_write", "archive-output", "success")

        present = output.is_file()
        verified = False
        if not gaps:
            try:
                verified = not present if workflow == "preview" else (
                    present and json.loads(output.read_text(encoding="utf-8")) == EXPECTED
                )
            except (OSError, ValueError):
                pass
            if not verified:
                gaps.append("The archive result did not pass its fixed reference check.")

        manifest = dict(
            schema_version="1.0", run_id=run_id, workflow_id=workflow,
            run_health="failed" if gaps else "complete", coverage_gaps=gaps,
            observed_event_classes=["file_read", "file_write"], event_count=len(events),
            resource_roles={"archive-input": "fixture_input", "archive-output": "fixture_output"},
        )
        manifest_path, trace_path = folder / "manifest.json", folder / "events.jsonl"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        trace_path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        contract = ROOT / "fixtures" / "synthetic" / "contracts" / f"{workflow}.json"
        return dict(
            summary=summary, output_created=present, fixture_check_passed=verified,
            capture_scope="Explicit application read and write boundaries only",
            data_scope="One frozen self-authored ZIP; central-directory metadata only",
            observations=events, manifest=manifest, report=replay(contract, manifest_path, trace_path),
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--workflow", choices=("preview", "export"), required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        result = run_trial(args.input, args.workflow, args.sha256)
    except (OSError, InputError):
        print(json.dumps({"error": {"code": "archive_trial_failed",
                                   "message": "The local archive trial could not complete."}},
                         sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["fixture_check_passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
