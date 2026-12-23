"""Run one of two fixed, non-sensitive journal workflows in private temporary storage."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic_ns

from purposeguard.fixture_io import read_regular


DATA = Path(__file__).resolve().parents[1] / "benchmark" / "journal-control-v1"
PINS = {
    "primary": "9da1dfa3bf5ec046eac856b75e06d02132a4792c6d50bf090ef9bc8796083202",
    "alternate": "72b93c982a596de83126a601c961863a156733257da9a8ba1ec15dda1e56ca75",
}
HEADER, TRAILER = b"PG JOURNAL 1\n", b"END OK\n"
LIMIT = 256


def _read(path):
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("fixture exceeds bound")
    return data


def _write(path, mode, data):
    with path.open(mode) as stream:
        if stream.write(data) != len(data):
            raise OSError("incomplete fixed write")


def _workflow(reference, journal, record):
    # These are precisely the four measured boundaries. Record only after close.
    # Read completion is necessary to proceed, but its bytes do not supply the trailer.
    _write(journal, "xb", HEADER)
    record("file_write", "journal")
    checklist = _read(reference)
    record("file_read", "reference")
    _write(journal, "ab", TRAILER)
    record("file_write", "journal")
    readback = _read(journal)
    record("file_read", "journal")
    return checklist, readback


def run_trial(variant):
    if variant not in PINS:
        raise ValueError("unsupported fixed variant")
    source = read_regular(DATA / (variant + ".txt"), LIMIT)
    if sha256(source).hexdigest() != PINS[variant]:
        raise ValueError("reference pin mismatch")
    events = []
    run_id = "journal." + variant
    start = monotonic_ns()

    def record(op, resource):
        n = len(events) + 1
        events.append(dict(schema_version="1.0", run_id=run_id, event_id=f"e{n}", sequence=n,
                           elapsed_ns=monotonic_ns() - start, actor_id="journal-worker",
                           op=op, resource_id=resource, result="success", observer="journal-wrapper"))

    with TemporaryDirectory(prefix="purposeguard-journal-") as temp:
        root = Path(temp)
        reference, journal = root / "checklist.txt", root / "journal.txt"
        _write(reference, "xb", source)
        consumed, readback = _workflow(reference, journal, record)
        # A supervisor verifies results separately. These bytes never reach a predictor.
        expected = b"PG JOURNAL 1\nEND OK\n"
        if consumed != source or readback != expected or _read(journal) != expected:
            raise ValueError("fixed workload failed independent byte check")
        if _read(reference) != source or {p.name for p in root.iterdir()} != {reference.name, journal.name}:
            raise ValueError("unexpected workspace contents")
    if root.exists():
        raise ValueError("workspace cleanup incomplete")
    return dict(events=events, run_id=run_id,
                checks=dict(consumed_reference_sha256=sha256(consumed).hexdigest(),
                            journal_bytes=len(readback), journal_sha256=sha256(readback).hexdigest(),
                            exact_bytes_verified=True, cleanup_verified=True))
