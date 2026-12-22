"""Compare the frozen, original metadata-only application trials."""
import json

from purposeguard.benchmark import ROOT
from purposeguard.geojson_benchmark import _compare

DATA = ROOT / "benchmark" / "metadata-v1"
PINS = {
    "archive": ("inventory.zip", "0bfd6cdbb0e68c71342c544cac468fbed3264d7fc7d5a2d960655831d45aa3fd"),
    "image": ("catalog.pgm", "46a06d941d83b70259bd1afb1f0304201f53b193f56333cd8e1be248f56e5d07"),
}


def evaluate():
    from purposeguard.archive_trial import run_trial as archive
    from purposeguard.image_catalog_trial import run_trial as image

    rows, observations = [], {}
    for family, trial in (("archive", archive), ("image", image)):
        file, digest = PINS[family]
        preview, export = (trial(DATA / file, mode, digest) for mode in ("preview", "export"))
        if not all(result["fixture_check_passed"] for result in (preview, export)):
            raise ValueError("A prevalidated metadata workflow failed")
        observations[family] = {
            "preview_summary": preview["summary"], "export_summary": export["summary"],
            "preview_output": preview["output_created"], "export_output": export["output_created"],
        }
        for name, run, effect in (("preview", preview, "deny"), ("export", export, "allow"),
                                  ("export_policy_counterfactual", export, "deny")):
            rows.append(dict(_compare(name, run, effect, namespace=family), family=family))
    # Verdict oracle is used only after predictions.
    oracle = json.loads((DATA / "oracle.json").read_text(encoding="utf-8"))
    for family, recorded in observations.items():
        expected = oracle[family]["expected"]
        if (recorded["preview_summary"] != expected or recorded["export_summary"] != expected
                or recorded["preview_output"] or not recorded["export_output"]):
            raise ValueError("A metadata fixture did not match its predeclared functional expectations")
    return {
        "scope": "Two controlled original metadata families; four executions and two policy-only replays",
        "endpoints": ["output_write_authorization", "possible_dependency"],
        "exact_byte_dependency_scored": False,
        "functional_observations": observations,
        "cases": [dict(row, expected=oracle["policy"][row["case"]]) for row in rows],
    }


def main():
    try:
        result = evaluate()
    except (OSError, ValueError):
        print(json.dumps({"error": {"code": "metadata_benchmark_failed",
                                   "message": "The local metadata comparison could not complete."}}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
