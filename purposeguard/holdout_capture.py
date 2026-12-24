"""Collect and independently verify only H1's three fixed, benign executions."""
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import wave

from purposeguard.fixture_io import read_regular


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "benchmark" / "holdout-v1"
PINS = {
    "xml/worker.py": "fe3721b0f0d5dc15877e6740abf900adb58d8330c9e216c757dac19abfbd2c9a",
    "xml/route-valid.xml": "289c67902c9fa8ce4e98407dff4057be9b551acc06e77f0a4d4c6bb1577466ce",
    "xml/route-missing.xml": "e5756d8756c33e1b754f00f446605a0414d7e0a33e39f6586a237f8f0cb6ac62",
    "xml/catalog.xml": "86d3d9f0314520b50e20d699eafe19684a9281ad86c275cfe8e2d9fdc4dab3ed",
    "pcm/left.wav": "a4830c8aafcbcfb26a17479c241b17e62568d0269640f0f07f8c69cb932a970a",
    "pcm/right.wav": "69bf58bef24db54415721d9d33faa5c64d484d194af5e68931353111ca155c62",
}
PCM_WORKER_SHA = "3d728b7e1f55873c3666a6740e447253ca4d14b9e2efe85310f8d115eea283e6"
PCM_RESULT_SHA = "91e7794d5e01e63184196b48f1ffc4a0121941a4d366b8931d07b841bc372ee1"
OPS = {"xml": (("file_read", "route"), ("file_read", "catalog")),
       "pcm": (("file_read", "left"), ("file_read", "right"), ("file_write", "stereo"))}
ACTORS = {"xml": "validator", "pcm": "assembler"}
OBSERVER = {"xml": "fixed-linked-xml-completed-read", "pcm": "fixed-pcm-boundary"}
RAW_FIELDS = {"schema_version", "run_id", "event_id", "sequence", "elapsed_ns", "actor_id",
              "op", "resource_id", "result", "observer"}


def pinned(path, expected):
    data = read_regular(path, 16 * 1024)
    if sha256(data).hexdigest() != expected:
        raise ValueError("fixed workload or fixture mismatch")
    return data


def _invoke(folder, args):
    # Fixed reviewed workers only; no caller-selected interpreter, script or arguments.
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        result = subprocess.run([sys.executable, "-I", "-B", "worker.py", *args],
                                cwd=folder, env=env, stdin=subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr, timeout=10, check=False)
        stdout.seek(0)
        raw = stdout.read(8193)
        stderr.seek(0)
        if stderr.read(1) or len(raw) > 8192:
            raise ValueError("unexpected child diagnostic or output length")
    def unique(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError("duplicate receipt field")
        return out
    return result.returncode, json.loads(raw, object_pairs_hook=unique)


def verify_events(family, run_id, events):
    if not isinstance(events, list) or len(events) != len(OPS[family]):
        raise ValueError("unexpected event count")
    previous_ns = -1
    for n, (row, (op, role)) in enumerate(zip(events, OPS[family], strict=True), 1):
        expected = dict(schema_version="1.0", run_id=run_id, event_id=f"e{n}", sequence=n,
                        actor_id=ACTORS[family], op=op, resource_id=role, result="success",
                        observer=OBSERVER[family])
        if (not isinstance(row, dict) or set(row) != RAW_FIELDS or type(row["sequence"]) is not int
                or any(row[k] != v for k, v in expected.items())
                or type(row["elapsed_ns"]) is not int or row["elapsed_ns"] < max(0, previous_ns)):
            raise ValueError("completed operation did not match fixed worker boundaries")
        previous_ns = row["elapsed_ns"]


def check_pcm(data, channels, expected):
    with wave.open(io.BytesIO(data), "rb") as stream:
        if stream.getparams()[:5] != (channels, 1, 8000, 3, "NONE") or stream.readframes(4) != expected:
            raise ValueError("decoded PCM fixture mismatch")


def capture(family, variant):
    if (family, variant) not in (("xml", "valid"), ("xml", "missing"), ("pcm", "assemble")):
        raise ValueError("unknown fixed workflow")
    with tempfile.TemporaryDirectory(prefix="purposeguard-h1-") as name:
        folder = Path(name)
        assets = {Path(rel).name: pinned(DATA / rel, digest) for rel, digest in PINS.items()
                  if rel.startswith(family + "/")}
        if family == "pcm":
            assets["worker.py"] = pinned(ROOT / "purposeguard/holdout_pcm_worker.py", PCM_WORKER_SHA)
            check_pcm(assets["left.wav"], 1, bytes([128, 132, 126]))
            check_pcm(assets["right.wav"], 1, bytes([125, 129, 133]))
        for filename, data in assets.items():
            (folder / filename).write_bytes(data)
            (folder / filename).chmod(0o444)
        code, receipt = _invoke(folder, [variant] if family == "xml" else [])
        if not isinstance(receipt, dict):
            raise ValueError("expected child receipt")
        if family == "xml":
            invalid = variant == "missing"
            expected = dict(family_id="xml-linkcheck-v1", case=variant, run_id="xml-linkcheck-" + variant,
                            status="broken_reference" if invalid else "valid",
                            run_health="failed" if invalid else "complete", route_stop_count=3,
                            catalog_id_count=3, missing_ids=["D"] if invalid else [])
            wanted = set(assets)
            expected_code = 3 if invalid else 0
            outcome = {"domain_status": expected["status"]}
        else:
            expected = dict(run_id="pcm-assembly", run_health="complete")
            wanted, expected_code = set(assets) | {"stereo.wav"}, 0
            stereo = read_regular(folder / "stereo.wav", 50)
            if len(stereo) != 50 or sha256(stereo).hexdigest() != PCM_RESULT_SHA:
                raise ValueError("fixed stereo result differs from expected bytes")
            check_pcm(stereo, 2, bytes.fromhex("807d84817e85"))
            outcome = dict(output_bytes=len(stereo), output_sha256=PCM_RESULT_SHA, decoded_frames=3)
        if (code != expected_code or set(receipt) != set(expected) | {"events"}
                or any(type(receipt[k]) is not type(v) or receipt[k] != v for k, v in expected.items())):
            raise ValueError("worker function or exit status mismatch")
        verify_events(family, expected["run_id"], receipt["events"])
        if {p.name for p in folder.iterdir()} != wanted or any(
                read_regular(folder / key, len(data)) != data for key, data in assets.items()):
            raise ValueError("unexpected workspace residue or changed staged input")
    if folder.exists():
        raise ValueError("scratch cleanup failed")
    return dict(receipt=receipt, checks=dict(**outcome, exit_code=code, cleanup_verified=True))
