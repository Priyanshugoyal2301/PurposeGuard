"""Check declared split isolation before evaluating benchmark fixtures."""
import argparse
import json
from pathlib import Path

from purposeguard.replay import InputError, _document

FIELDS = {"case_id", "family", "ancestry", "trace_template", "split"}
SPLITS = {"development", "holdout"}
GROUP_FIELDS = ("family", "ancestry", "trace_template")


def check_split(cases):
    if not isinstance(cases, list) or not 1 <= len(cases) <= 2048:
        raise ValueError("expected a nonempty bounded list of cases")
    seen_ids = set()
    groups = {name: {} for name in GROUP_FIELDS}
    counts = {name: 0 for name in sorted(SPLITS)}
    for item in cases:
        if (not isinstance(item, dict) or set(item) != FIELDS
                or any(not isinstance(value, str) or not 1 <= len(value) <= 96
                       or value.strip() != value for value in item.values())):
            raise ValueError("case entries require bounded string identifiers and exact fields")
        split = item["split"]
        if split not in SPLITS:
            raise ValueError("unknown split")
        if item["case_id"] in seen_ids:
            raise ValueError("duplicate case ID")
        seen_ids.add(item["case_id"])
        counts[split] += 1
        for field in GROUP_FIELDS:
            previous = groups[field].setdefault(item[field], split)
            if previous != split:
                raise ValueError(f"declared {field} appears in both splits")
    families = {split: sum(value == split for value in groups["family"].values()) for split in counts}
    if not families["development"] or families["holdout"] < 2:
        raise ValueError("require development and at least two holdout families")
    return {"cases": counts, "families": families, "status": "declared split verified"}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        result = check_split(_document(args.manifest, "split manifest"))
    except OSError:
        parser.error("could not read the split manifest")
    except (InputError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
