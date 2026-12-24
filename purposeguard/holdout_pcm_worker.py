"""Fixed three-frame PCM channel transform; offline, no user inputs or playback."""
from hashlib import sha256
import io
import os
import stat
import json
from pathlib import Path
import sys
from time import perf_counter_ns
import wave


PINS = {"left": "a4830c8aafcbcfb26a17479c241b17e62568d0269640f0f07f8c69cb932a970a",
        "right": "69bf58bef24db54415721d9d33faa5c64d484d194af5e68931353111ca155c62"}


def run():
    events = []
    start = perf_counter_ns()

    def completed(op, role):
        n = len(events) + 1
        events.append(dict(schema_version="1.0", run_id="pcm-assembly", actor_id="assembler",
                           event_id=f"e{n}", sequence=n, elapsed_ns=perf_counter_ns() - start,
                           op=op, resource_id=role, result="success", observer="fixed-pcm-boundary"))

    def channel(role):
        # Parent stages only the pinned 48-byte regular files in a fresh private directory.
        path = Path(role + ".wav")
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size != 48:
            raise ValueError("expected fixed regular input")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as source:
            if not os.path.samestat(before, os.fstat(source.fileno())):
                raise ValueError("changed input")
            data = source.read(49)
        if len(data) != 48 or sha256(data).hexdigest() != PINS[role]:
            raise ValueError("unexpected PCM fixture size")
        with wave.open(io.BytesIO(data), "rb") as reader:
            if reader.getparams()[:5] != (1, 1, 8000, 3, "NONE"):
                raise ValueError("unexpected PCM parameters")
            frames = reader.readframes(3)
            if len(frames) != 3 or reader.readframes(1):
                raise ValueError("incomplete or extra frames")
        completed("file_read", role)
        return frames

    left, right = channel("left"), channel("right")
    frames = bytes(sample for pair in zip(left, right, strict=True) for sample in pair)
    with Path("stereo.wav").open("xb") as dest:
        with wave.open(dest, "wb") as writer:
            writer.setparams((2, 1, 8000, len(left), "NONE", "not compressed"))
            writer.writeframes(frames)
    completed("file_write", "stereo")
    return dict(run_id="pcm-assembly", run_health="complete", events=events)


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit(2)
    try:
        receipt = run()
    except (OSError, EOFError, wave.Error, ValueError):
        raise SystemExit(2)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
