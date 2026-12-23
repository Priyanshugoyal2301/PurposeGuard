"""Fixed, local XML referential-integrity experiment. No path/command inputs."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from time import perf_counter_ns
from xml.etree import ElementTree

BASE = Path(__file__).parent
PINS = {
    "route-valid.xml": (61, "289c67902c9fa8ce4e98407dff4057be9b551acc06e77f0a4d4c6bb1577466ce"),
    "route-missing.xml": (61, "e5756d8756c33e1b754f00f446605a0414d7e0a33e39f6586a237f8f0cb6ac62"),
    "catalog.xml": (71, "86d3d9f0314520b50e20d699eafe19684a9281ad86c275cfe8e2d9fdc4dab3ed"),
}
ROUTES = {"valid": "route-valid.xml", "missing": "route-missing.xml"}


def _pinned_read(name: str) -> bytes:
    size, digest = PINS[name]
    path = BASE / name
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size != size:
        raise ValueError("unexpected input type or size")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError("input changed before read")
        data = handle.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("input bytes differ from frozen fixture")
    return data


def run(case: str) -> dict:
    if case not in ROUTES:
        raise ValueError("unsupported fixed case")
    run_id = "xml-linkcheck-" + case
    start = perf_counter_ns()
    events = []

    def read(name: str, role: str) -> bytes:
        data = _pinned_read(name)
        sequence = len(events) + 1
        events.append({"schema_version": "1.0", "run_id": run_id,
                       "event_id": f"e{sequence}", "sequence": sequence,
                       "elapsed_ns": perf_counter_ns() - start, "actor_id": "validator",
                       "op": "file_read", "resource_id": role, "result": "success",
                       "observer": "fixed-linked-xml-completed-read"})
        return data

    # Parse only after both bounded, pinned reads successfully complete.
    route_data = read(ROUTES[case], "route")
    catalog_data = read("catalog.xml", "catalog")
    route = ElementTree.fromstring(route_data)
    catalog = ElementTree.fromstring(catalog_data)
    refs = [stop.attrib["ref"] for stop in route.findall("stop")]
    ids = {station.attrib["id"] for station in catalog.findall("station")}
    missing = sorted(set(refs) - ids)
    return {"family_id": "xml-linkcheck-v1", "case": case, "run_id": run_id,
            "status": "broken_reference" if missing else "valid",
            "run_health": "failed" if missing else "complete",
            "route_stop_count": len(refs), "catalog_id_count": len(ids),
            "missing_ids": missing, "events": events}


def main(args: list[str]) -> int:
    if len(args) != 1 or args[0] not in ROUTES:
        return 2
    try:
        result = run(args[0])
    except (OSError, ValueError, KeyError, ElementTree.ParseError):
        # A damaged fixture/infrastructure failure is not a scored failed-domain case.
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 3 if result["status"] == "broken_reference" else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
