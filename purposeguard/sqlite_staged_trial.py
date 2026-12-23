"""Fixed original SQLite aggregation with actual one- and two-worker workflows."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time


DATA = Path(__file__).resolve().parents[1] / "benchmark" / "sqlite-staged-v1"
SOURCE_SHA = "cd35c610d97142ac954681aac70ef8530d2c457955ff785e87d21bba7ca548c9"
ORACLE_SHA = "adf2581c8570a4cb4a193fd33b10f3e0af0a8f771c573500b1f84e7b905e5076"
SOURCE_BYTES = 186
MODES = ("preview", "relay", "direct")
CAP = 4096
TIMEOUT = 10
ROLES = {"source-data": "fixture_input", "stage-data": "fixture_intermediate", "final-data": "fixture_output"}
_BOUNDARIES = {
    "preview": [("file_read", "source-data")],
    "relay": [("file_read", "source-data"), ("file_write", "stage-data")],
    "direct": [("file_read", "source-data"), ("file_write", "final-data")],
    "export-worker": [("file_read", "stage-data"), ("file_write", "final-data")],
}
SCOPE = "Fixed application wrapper file boundaries only; supervisor I/O and SQLite internals excluded."


class TrialError(ValueError):
    """The fixed workload did not produce a trustworthy bounded result."""


# Both fixed child programs instrument their own explicit application read/write
# boundaries. Their input paths refer only to newly created private scratch.
_COMMON = r"""
import csv
import hashlib
import io
import json
import os
import sys
import time

events = []
def event(op, alias, result):
    events.append(dict(op=op, resource_id=alias, result=result, stamp_ns=time.monotonic_ns()))

def read(path, alias, limit):
    try:
        with open(path, "rb") as stream:
            data = stream.read(limit + 1)
    except OSError:
        event("file_read", alias, "failure")
        raise
    event("file_read", alias, "success")
    if len(data) > limit:
        raise ValueError("fixture bound")
    return data

def write(path, alias, data):
    if len(data) > 4096:
        raise ValueError("artifact bound")
    try:
        with open(path, "xb") as stream:
            if stream.write(data) != len(data):
                raise OSError("short write")
    except OSError:
        event("file_write", alias, "failure")
        raise
    event("file_write", alias, "success")

def final_csv(rows):
    stream = io.StringIO(newline="")
    fields = ("category", "order_count", "total_units")
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("ascii")

def finish(summary, failed):
    print(json.dumps(dict(pid=os.getpid(), events=events, summary=summary,
                          status="failed" if failed else "complete"), sort_keys=True))
    return 2 if failed else 0
"""

_AGGREGATE = _COMMON + r"""
import sqlite3

try:
    mode, = sys.argv[1:]
    if mode not in ("preview", "relay", "direct"):
        raise ValueError("mode")
    source = read("source.json", "source-data", 186)
    if len(source) != 186 or hashlib.sha256(source).hexdigest() != "cd35c610d97142ac954681aac70ef8530d2c457955ff785e87d21bba7ca548c9":
        raise ValueError("source pin")
    values = json.loads(source)
    if not isinstance(values, list) or len(values) != 5:
        raise ValueError("source rows")
    if any(not isinstance(row, dict) or set(row) != {"category", "units"} or
           row["category"] not in ("alpha", "beta", "gamma") or
           type(row["units"]) is not int or not 1 <= row["units"] <= 100 for row in values):
        raise ValueError("source row")
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE orders (category TEXT NOT NULL, units INTEGER NOT NULL)")
        connection.executemany("INSERT INTO orders VALUES (?, ?)", [(r["category"], r["units"]) for r in values])
        cursor = connection.execute("SELECT category, COUNT(*), SUM(units) FROM orders GROUP BY category ORDER BY category")
        rows = [dict(category=c, order_count=n, total_units=u) for c, n, u in cursor]
    finally:
        connection.close()
    if mode == "relay":
        write("stage.json", "stage-data", (json.dumps(rows, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii"))
    elif mode == "direct":
        write("final.csv", "final-data", final_csv(rows))
except (OSError, ValueError, sqlite3.Error):
    raise SystemExit(finish(None, True))
raise SystemExit(finish(rows, False))
"""

_EXPORT = _COMMON + r"""
try:
    if sys.argv[1:]:
        raise ValueError("arguments")
    stage = read("stage.json", "stage-data", 160)
    if len(stage) != 160 or hashlib.sha256(stage).hexdigest() != "2ff485bec4f7eb99dea268333eb583f19099173371dcee418b061a8e7768ee26":
        raise ValueError("stage pin")
    rows = json.loads(stage)
    write("final.csv", "final-data", final_csv(rows))
except (OSError, ValueError):
    raise SystemExit(finish(None, True))
raise SystemExit(finish(rows, False))
"""


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise TrialError("duplicate JSON field")
        result[key] = value
    return result


def _noninteger(_):
    raise TrialError("unexpected number type")


def _decode(data):
    try:
        return json.loads(data.decode("ascii"), object_pairs_hook=_pairs,
                          parse_float=_noninteger, parse_constant=_noninteger)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise TrialError("invalid bounded JSON") from exc


def _read_bounded(path, cap):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise TrialError("expected regular fixture file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise TrialError("expected regular fixture file")
        data = stream.read(cap + 1)
    if len(data) > cap:
        raise TrialError("fixture byte bound")
    return data


def _pinned(path, cap, digest):
    data = _read_bounded(path, cap)
    if hashlib.sha256(data).hexdigest() != digest:
        raise TrialError("frozen bytes changed")
    return data


def _oracle():
    return _decode(_pinned(DATA / "oracle.json", 8192, ORACLE_SHA))


def _summary_valid(rows):
    return (isinstance(rows, list) and len(rows) == 3
            and all(isinstance(row, dict) and set(row) == {"category", "order_count", "total_units"}
                    and type(row["order_count"]) is int and 1 <= row["order_count"] <= 5
                    and type(row["total_units"]) is int and 1 <= row["total_units"] <= 500 for row in rows)
            and [row["category"] for row in rows] == ["alpha", "beta", "gamma"])


def _parse_worker(data, mode, pid, started, stopped, returncode):
    if not isinstance(data, bytes) or not 1 <= len(data) <= CAP:
        raise TrialError("worker output bound")
    item = _decode(data)
    if (not isinstance(item, dict) or item.keys() != {"pid", "events", "summary", "status"}
            or type(item["pid"]) is not int or item["pid"] != pid or pid == os.getpid()
            or item["status"] not in ("complete", "failed")
            or returncode != (0 if item["status"] == "complete" else 2)):
        raise TrialError("worker response mismatch")
    events, bounds = item["events"], _BOUNDARIES[mode]
    complete = item["status"] == "complete"
    if (not isinstance(events, list) or len(events) > len(bounds)
            or (complete and len(events) != len(bounds))
            or (complete and not _summary_valid(item["summary"]))
            or (not complete and item["summary"] is not None)):
        raise TrialError("worker result shape")
    previous = started
    for index, (entry, boundary) in enumerate(zip(events, bounds)):
        if (not isinstance(entry, dict) or entry.keys() != {"op", "resource_id", "result", "stamp_ns"}
                or (entry["op"], entry["resource_id"]) != boundary
                or entry["result"] not in ("success", "failure")
                or (entry["result"] == "failure" and (complete or index != len(events) - 1))
                or type(entry["stamp_ns"]) is not int or not previous <= entry["stamp_ns"] <= stopped):
            raise TrialError("worker event mismatch")
        previous = entry["stamp_ns"]
    return item


def _invoke(mode, scratch):
    command = [sys.executable, "-I", "-S", "-B", "-c", _EXPORT if mode == "export-worker" else _AGGREGATE]
    if mode != "export-worker":
        command.append(mode)
    env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR") if key in os.environ}
    env.update(TMPDIR=str(scratch), TEMP=str(scratch), TMP=str(scratch))
    with tempfile.TemporaryFile(dir=scratch) as capture:
        started = time.monotonic_ns()
        with subprocess.Popen(command, cwd=scratch, env=env, stdin=subprocess.DEVNULL,
                              stdout=capture, stderr=subprocess.DEVNULL) as process:
            try:
                returncode = process.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise TrialError("fixed worker timeout")
            pid = process.pid
        stopped = time.monotonic_ns()
        capture.seek(0)
        data = capture.read(CAP + 1)
    return _parse_worker(data, mode, pid, started, stopped, returncode)


def _present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def run_trial(workflow):
    """Execute only the three fixed modes; retain no raw paths or process identifiers."""
    if workflow not in MODES:
        raise TrialError("unsupported workflow")
    source = _pinned(DATA / "orders.json", SOURCE_BYTES, SOURCE_SHA)
    oracle = _oracle()
    run_id = "sqlite-staged-" + workflow
    start = time.monotonic_ns()
    events, gaps, workers = [], [], []
    summary = None

    def collect(item, actor):
        previous = events[-1]["elapsed_ns"] if events else 0
        if item["pid"] in workers:
            raise TrialError("workers not distinct")
        workers.append(item["pid"])
        for record in item["events"]:
            elapsed = record["stamp_ns"] - start
            if elapsed < previous:
                raise TrialError("nonmonotonic wrapper events")
            previous = elapsed
            n = len(events) + 1
            events.append(dict(schema_version="1.0", run_id=run_id, event_id=f"e{n}", sequence=n,
                               elapsed_ns=elapsed, actor_id=actor, op=record["op"],
                               resource_id=record["resource_id"], result=record["result"],
                               observer="application"))

    with tempfile.TemporaryDirectory(prefix="purposeguard-sqlite-staged-") as folder:
        scratch = Path(folder)
        with (scratch / "source.json").open("xb") as stream:
            if stream.write(source) != len(source):
                raise TrialError("short fixture staging write")
        stage, final = scratch / "stage.json", scratch / "final.csv"
        primary = _invoke(workflow, scratch)
        collect(primary, "aggregate-worker")
        summary = primary["summary"]
        if primary["status"] != "complete":
            gaps.append("Aggregate worker did not complete.")
        if workflow == "relay" and not gaps:
            if _read_bounded(stage, CAP) != oracle["stage_text"].encode("ascii") or _present(final):
                gaps.append("Intermediate artifact did not match the fixed reference.")
            else:
                secondary = _invoke("export-worker", scratch)
                collect(secondary, "export-worker")
                if secondary["status"] != "complete" or secondary["summary"] != summary:
                    gaps.append("Export worker did not complete the fixed summary.")
        stage_created, final_created = _present(stage), _present(final)
        expected = oracle["actual_workflows"][workflow]
        if not gaps:
            observed = [{key: event[key] for key in ("event_id", "actor_id", "op", "resource_id", "result")} for event in events]
            if (summary != oracle["expected_summary"] or len(workers) != expected["distinct_workers"]
                    or observed != expected["trace"] or stage_created != expected["stage_created"]
                    or final_created != expected["final_created"]
                    or (stage_created and _read_bounded(stage, CAP) != oracle["stage_text"].encode("ascii"))
                    or (final_created and _read_bounded(final, CAP) != oracle["final_text"].encode("ascii"))):
                gaps.append("Fixture results or application coverage did not match the fixed reference.")
    cleanup = not _present(scratch)
    if not cleanup:
        gaps.append("Private temporary tree remained after the trial.")
    manifest = dict(schema_version="1.0", run_id=run_id, workflow_id=workflow,
                    run_health="failed" if gaps else "complete", coverage_gaps=gaps,
                    observed_event_classes=["file_read", "file_write"], event_count=len(events),
                    resource_roles=dict(ROLES))
    return dict(workflow=workflow, summary=summary, stage_created=stage_created, final_created=final_created,
                fixture_check_passed=not gaps, distinct_workers=len(workers), cleanup_verified=cleanup,
                capture_scope=SCOPE, observations=events, manifest=manifest)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if len(args) != 1:
            raise TrialError("expected one fixed mode")
        result = run_trial(args[0])
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError):
        print(json.dumps({"error": {"code": "sqlite_staged_trial_failed",
                                    "message": "The fixed local workload could not complete."}}, sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["fixture_check_passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
