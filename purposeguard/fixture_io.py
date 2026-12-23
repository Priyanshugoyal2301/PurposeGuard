"""Bounded regular-file reads for fixed, reviewed benchmark assets."""
import os
import stat


def read_regular(path, cap):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected regular fixture file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected regular fixture file")
        data = stream.read(cap + 1)
    if len(data) > cap:
        raise ValueError("fixture byte bound")
    return data
