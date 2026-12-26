"""Create or check an offline, fixed-inventory research source kit. Never extracts files."""
import hashlib
import io
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import struct
import sys
import zipfile


_ROOT = Path(__file__).absolute().parent.parent
_INVENTORY = "release/source-kit-files.json"
_PIN = "1aa7167f98ff31011e8f1201d6b7e8c38357109bad3dac039e5826f17f4bd441"
_MANIFEST = "MANIFEST.json"
_MAX_FILES = 512
_MAX_MEMBER = 512 * 1024
_MAX_MANIFEST = 128 * 1024
_MAX_PAYLOAD = 8 * 1024 * 1024
_MAX_ARCHIVE = 9 * 1024 * 1024
_LOCAL = struct.Struct("<4s5H3I2H")
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    prefix + i for prefix in ("COM", "LPT") for i in "123456789¹²³"
}
_SCOPE = {"format": "purposeguard-source-kit-v1", "source_authenticated": False,
          "safety_certified": False, "dependency_completeness_verified": False}


def _require(ok):
    if not ok:
        raise ValueError("invalid source kit")


def _portable(part):
    return (part not in (".", "..") and not part.endswith((".", " "))
            and part.split(".")[0].rstrip(" ").upper() not in _RESERVED
            and not any(c in '<>:"|?*' or ord(c) < 32 for c in part))


def _path(raw):
    # Stable, caller-controlled local directories only; no UNC, ADS, device, or traversal.
    _require(isinstance(raw, str) and raw and not raw.replace("\\", "/").startswith("//"))
    _require(os.name == "nt" or "\\" not in raw)
    win = PureWindowsPath(raw)
    _require(not win.drive or (os.name == "nt" and win.is_absolute()
                               and re.fullmatch(r"[A-Za-z]:", win.drive)))
    _require(all(_portable(p) for p in (win.parts[1:] if win.anchor else win.parts)))
    path = Path(raw)
    for parent in reversed(path.absolute().parents):
        info = parent.lstat()
        _require(stat.S_ISDIR(info.st_mode) and not _indirect(info))
    return path


def _indirect(info):
    return bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _read(path, limit):
    before = path.lstat()
    _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and not _indirect(before) and before.st_size <= limit)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                     and os.path.samestat(before, info) and info.st_size == before.st_size)
            data = stream.read(limit + 1)
            _require(len(data) == info.st_size)
            return data
    finally:
        os.close(fd)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _list_pin(data):
    # Windows checkouts may use CRLF. File records still hash the actual bytes.
    return _sha(data.replace(b"\r\n", b"\n"))


def _inventory():
    data = _read(_path(str(_ROOT / _INVENTORY)), 64 * 1024)
    # An edited list cannot silently select new local files.
    _require(_list_pin(data) == _PIN)
    names = json.loads(data)
    _require(type(names) is list and 0 < len(names) <= _MAX_FILES)
    for name in names:
        _require(type(name) is str and 0 < len(name) <= 180
                 and all(re.fullmatch(r"[A-Za-z0-9._-]+", p) and _portable(p)
                         for p in name.split("/")))
    lowered = {n.lower() for n in names}
    _require(names == sorted(names) and len(lowered) == len(names)
             and _INVENTORY in names and _MANIFEST.lower() not in lowered)
    return names, data


def _manifest(entries):
    obj = dict(_SCOPE, files=[{"path": n, "size": len(data), "sha256": _sha(data)}
                              for n, data in entries])
    data = (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    _require(len(data) <= _MAX_MANIFEST)
    return data


def _wire(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as z:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, data, compress_type=zipfile.ZIP_STORED)
    _require(output.tell() <= _MAX_ARCHIVE)
    return output.getvalue()


def _build(names, inventory):
    entries, remaining = [], _MAX_PAYLOAD
    for name in names:
        data = (inventory if name == _INVENTORY else
                _read(_path(str(_ROOT / name)), min(remaining, _MAX_MEMBER)))
        _require(len(data) <= min(remaining, _MAX_MEMBER))
        remaining -= len(data)
        entries.append((name, data))
    return _wire([*entries, (_MANIFEST, _manifest(entries))])


def _check(data, names):
    # Parse only ordered local STORED records. Never extract, decompress, or let an
    # attacker-controlled central directory allocate arbitrarily many ZipInfo objects.
    entries, pos, remaining = [], 0, _MAX_PAYLOAD
    for name in [*names, _MANIFEST]:
        _require(pos + _LOCAL.size <= len(data))
        sig, _, flags, method, _, _, _, packed, size, nlen, extra = _LOCAL.unpack_from(data, pos)
        pos += _LOCAL.size
        bound = _MAX_MANIFEST if name == _MANIFEST else min(_MAX_MEMBER, remaining)
        _require(sig == b"PK\x03\x04" and flags == method == extra == 0
                 and packed == size <= bound and nlen == len(name) and
                 pos + nlen + size <= len(data) and data[pos:pos+nlen] == name.encode("ascii"))
        pos += nlen
        member = data[pos:pos+size]
        pos += size
        if name == _MANIFEST:
            _require(member == _manifest(entries))
        else:
            remaining -= size
            if name == _INVENTORY:
                _require(_list_pin(member) == _PIN)
        entries.append((name, member))
    # Also checks CRCs, central/local agreement, permissions, ordering, and EOF.
    _require(_wire(entries) == data)


def _write_new(path, data):
    # Caller controls a stable parent directory. Never truncate an existing name;
    # default to owner-only mode where POSIX permissions are supported.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    identity = None
    try:
        try:
            identity = os.fstat(fd)
            # Keep descriptor ownership here, even if fdopen itself fails.
            with os.fdopen(fd, "wb", closefd=False) as stream:
                _require(stream.write(data) == len(data))
        finally:
            os.close(fd)
    except (OSError, ValueError):
        # If identity could not be established, changed, or cannot be verified,
        # retain the failed output rather than risk deleting an unrelated file.
        try:
            if identity is not None and identity.st_ino:
                current = path.lstat()
                if (stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                        and not _indirect(current) and os.path.samestat(identity, current)):
                    path.unlink()
        except OSError:
            pass
        raise


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args in (["-h"], ["--help"]):
        print("usage: python -m purposeguard source-kit (--out NEW.zip | --check KIT.zip)")
        return 0
    try:
        _require(len(args) == 2 and args[0] in ("--out", "--check"))
        path = _path(args[1])
        _require(path.suffix.lower() == ".zip")
        names, inventory = _inventory()
        if args[0] == "--out":
            data = _build(names, inventory)
            _write_new(path, data)
        else:
            data = _read(path, _MAX_ARCHIVE)
            _check(data, names)
        print(json.dumps(dict(_SCOPE, files=len(names), archive_sha256=_sha(data),
                              result="created" if args[0] == "--out" else "consistent"),
                         sort_keys=True, separators=(",", ":")))
        return 0
    except (OSError, ValueError, RuntimeError):
        print("source kit rejected; check arguments, files, and bounds", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
