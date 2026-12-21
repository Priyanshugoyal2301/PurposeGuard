"""Reproduce development-only trials on the two pinned UCI CSV inputs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

from purposeguard.csv_trial import LIMIT, run_trial
from purposeguard.replay import _input

DATASETS = {
    "wine": (178, 14, "6be6b1203f3d51df0b553a70e57b8a723cd405683958204f96d23d7cd6aea659"),
    "abalone": (4177, 9, "de37cdcdcaaa50c309d514f248f7c2302a5f1f88c168905eba23fe2fbc78449f"),
}


def run_matrix(directory):
    results = []
    for name, (records, fields, digest) in sorted(DATASETS.items()):
        path = directory / f"{name}.csv"
        with _input(path) as stream:
            data = stream.read(LIMIT + 1)
        if len(data) > LIMIT or sha256(data).hexdigest() != digest:
            raise ValueError(f"{name}: local input does not match the pinned public snapshot")
        # Validate the same immutable bytes we checked rather than re-opening a changeable user path.
        with tempfile.TemporaryDirectory(prefix="purposeguard-csv-matrix-") as temp:
            snapshot = Path(temp) / "snapshot.csv"
            snapshot.write_bytes(data)
            for workflow in ("preview", "export"):
                result = run_trial(snapshot, workflow)
                exported = workflow == "export"
                pairs = [(item["op"], item["result"]) for item in result["observations"]]
                expected = [("file_read", "success")] + ([("file_write", "success")] if exported else [])
                findings = {row["rule_id"]: row["verdict"] for row in result["report"]["findings"]}
                expected_output = ("export_output", "conforms_on_observed_trace") if exported else (
                    "preview_no_output", "inconclusive")
                if (result["summary"] != {"records": records, "field_counts": [fields]}
                        or result["output_created"] != exported or result["output_verified"] != exported
                        or pairs != expected or result["report"]["run_health"] != "complete"
                        or findings.get("read_input") != "conforms_on_observed_trace"
                        or findings.get(expected_output[0]) != expected_output[1]):
                    raise RuntimeError(f"{name}/{workflow}: observable outcome differs from the pilot expectation")
                results.append(dict(dataset=name, workflow=workflow, records=records, fields=fields,
                                    output_verified=result["output_verified"], events=pairs, findings=findings))
    return dict(scope="development-only application-instrumented CSV workloads", results=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--data-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = run_matrix(args.data_dir)
    except (OSError, ValueError, RuntimeError):
        print("purposeguard: CSV matrix input or verification failed", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
