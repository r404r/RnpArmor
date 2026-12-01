#!/usr/bin/env python3
"""Read-only evidence for disposable Linux mail QA directories."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import stat
import struct
import sys
import time


EVENT = struct.Struct("iIII")
EVENT_NAMES = {
    0x2: "modify",
    0x8: "close-write",
    0x40: "move-from",
    0x80: "move-to",
    0x100: "create",
    0x200: "delete",
    0x400: "delete-self",
    0x800: "move-self",
}
WATCH_MASK = sum(EVENT_NAMES)
IS_DIRECTORY = 0x40000000
ONLY_DIRECTORY = 0x01000000
DONT_FOLLOW = 0x02000000
QUEUE_OVERFLOW = 0x4000
IGNORED = 0x8000
MIN_LARGE_PARTIAL = 1 << 20


def scratch_directory(argument):
    candidate = Path(argument).resolve(strict=True)
    # TMPDIR belongs to the application under test and can be a sibling of
    # the save target. It should not restrict the observer's own scope.
    temporary = Path("/tmp").resolve(strict=True)
    if candidate == temporary or not candidate.is_relative_to(temporary):
        raise ValueError(f"expected an isolated directory under {temporary}")
    if not candidate.is_dir() or candidate.stat().st_uid != os.getuid():
        raise ValueError(f"expected a QA directory owned by this user: {candidate}")
    return candidate


def snapshot(root):
    entries = []
    for parent, directories, files in os.walk(root, followlinks=False, onerror=raise_error):
        for name in sorted(directories + files):
            path = Path(parent, name)
            meta = path.lstat()
            item = {"path": path.relative_to(root).as_posix(), "bytes": meta.st_size}
            if stat.S_ISREG(meta.st_mode):
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as stream:
                    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                        raise ValueError(f"file type changed during snapshot: {path}")
                    item.update(kind="file", sha256=hashlib.file_digest(stream, "sha256").hexdigest())
            elif stat.S_ISDIR(meta.st_mode):
                item = {"path": item["path"], "kind": "directory"}
            else:
                item["kind"] = "symlink" if stat.S_ISLNK(meta.st_mode) else "special"
            entries.append(item)
    print(json.dumps(sorted(entries, key=lambda item: item["path"]), ensure_ascii=True, indent=2))


def raise_error(error):
    raise error


def timestamped(kind, **fields):
    print(json.dumps({"kind": kind, "epoch_ns": time.time_ns(), **fields}), flush=True)


def inotify():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.inotify_init1.argtypes = (ctypes.c_int,)
    libc.inotify_init1.restype = ctypes.c_int
    libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
    libc.inotify_add_watch.restype = ctypes.c_int
    return libc


def syscheck(result):
    if result < 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))
    return result


def add_tree(libc, fd, directories, root):
    for parent, _, _ in os.walk(root, followlinks=False, onerror=raise_error):
        wd = syscheck(libc.inotify_add_watch(fd, os.fsencode(parent), WATCH_MASK | ONLY_DIRECTORY | DONT_FOLLOW))
        directories[wd] = Path(parent)


def events(data):
    offset = 0
    while offset < len(data):
        wd, flags, cookie, length = EVENT.unpack_from(data, offset)
        offset += EVENT.size
        raw = data[offset:offset + length].split(b"\x00", 1)[0]
        offset += length
        yield wd, flags, cookie, os.fsdecode(raw)


def live_metadata(path, flags, large_bytes):
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return {}
    if not stat.S_ISREG(meta.st_mode):
        return {}
    report = {"observed_bytes": meta.st_size, "inode": meta.st_ino}
    if flags & 0x2 and large_bytes and MIN_LARGE_PARTIAL <= meta.st_size < large_bytes:
        report["large_partial"] = True
    return report


def watch(roots, seconds, large_bytes):
    libc = inotify()
    fd = syscheck(libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK))
    directories = {}
    try:
        for root in roots:
            add_tree(libc, fd, directories, root)
        timestamped("ready", roots=[str(root) for root in roots])
        deadline = time.monotonic() + seconds
        while (remaining := deadline - time.monotonic()) > 0:
            if not select.select([fd], [], [], remaining)[0]:
                break
            for wd, flags, cookie, name in events(os.read(fd, 65536)):
                if flags & QUEUE_OVERFLOW:
                    raise ValueError("inotify queue overflowed; this trace is inconclusive")
                parent = directories.get(wd)
                if flags & IGNORED:
                    directories.pop(wd, None)
                if parent is None or not flags & WATCH_MASK:
                    continue
                path = parent / name
                timestamped(
                    "event",
                    path=str(path),
                    actions=[label for bit, label in EVENT_NAMES.items() if flags & bit],
                    directory=bool(flags & IS_DIRECTORY),
                    cookie=cookie,
                    **live_metadata(path, flags, large_bytes),
                )
                if flags & IS_DIRECTORY and flags & (0x100 | 0x80):
                    # The creation/move is already evidence. Report that rapid
                    # events within a new subtree may precede its watch.
                    timestamped("new-subtree", path=str(path))
                    if path.is_dir() and not path.is_symlink():
                        add_tree(libc, fd, directories, path)
        timestamped("finished")
    except KeyboardInterrupt:
        timestamped("interrupted")
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    inventory = sub.add_parser("snapshot")
    inventory.add_argument("root")
    stream = sub.add_parser("watch")
    stream.add_argument("root", nargs="+")
    stream.add_argument("--seconds", type=int, default=60)
    stream.add_argument("--large-bytes", type=int, default=0)
    args = parser.parse_args()
    try:
        if args.command == "snapshot":
            snapshot(scratch_directory(args.root))
        else:
            if args.seconds <= 0 or args.large_bytes < 0:
                raise ValueError("watch duration must be positive and large byte count nonnegative")
            watch([scratch_directory(root) for root in args.root], args.seconds, args.large_bytes)
    except (OSError, ValueError) as error:
        print(f"observe-files: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
