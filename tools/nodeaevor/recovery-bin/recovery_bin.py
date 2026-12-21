#!/usr/bin/env python3
"""Offline, operator-private same-filesystem trash (Linux). No overwrite or automatic purge."""
import argparse
import ctypes
import errno
import json
import os
import re
import stat
import uuid
from contextlib import contextmanager
from pathlib import Path

FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
ID = re.compile(r"[0-9a-f]{32}\Z")
RENAME_NOREPLACE = 1

def parts(path):
    if not isinstance(path, str) or not path.startswith("/") or len(path.encode()) > 4096:
        raise ValueError("use an absolute volume-relative path")
    result = path[1:].split("/")
    if any(not p or p in (".", "..") or "\\" in p or any(ord(c)<32 or ord(c)==127 for c in p) for p in result):
        raise ValueError("invalid path components")
    return result

@contextmanager
def directory(root, components=()):
    fd = os.open(root, FLAGS)
    try:
        for component in components:
            new = os.open(component, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = new
        yield fd
    finally:
        os.close(fd)

def rename_exclusive(srcfd, src, dstfd, dst):
    libc = ctypes.CDLL(None, use_errno=True)
    fn = getattr(libc, "renameat2", None)
    if fn is None:
        raise OSError(errno.ENOTSUP, "atomic no-replace rename unavailable")
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(srcfd, os.fsencode(src), dstfd, os.fsencode(dst), RENAME_NOREPLACE):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    os.fsync(srcfd)
    os.fsync(dstfd)

def setup(volume, bin_path):
    vol = Path(volume).absolute()
    binroot = Path(bin_path).absolute()
    # Resolve ancestors; explicit direct symlinks are refused by directory().
    if vol.resolve() == binroot.resolve() or vol.resolve() in binroot.resolve().parents or binroot.resolve() in vol.resolve().parents:
        raise ValueError("recovery bin must be outside and separate from the server volume")
    with directory(vol) as v, directory(binroot) as b:
        vstat, bstat = os.fstat(v), os.fstat(b)
        if bstat.st_uid != os.geteuid() or stat.S_IMODE(bstat.st_mode) != 0o700:
            raise PermissionError("bin must be owned by this operator and mode 0700")
        if vstat.st_dev != bstat.st_dev:
            raise ValueError("volume and recovery bin must share a filesystem")
        return vol, binroot, [vstat.st_dev, vstat.st_ino]

def metadata(fd):
    entry = os.open("receipt.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    with os.fdopen(entry, "rb") as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > 8192 or st.st_uid != os.geteuid():
            raise ValueError("invalid receipt")
        row = json.loads(source.read(8193))
    parts(row["path"])
    return row

def exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False

def move(volume, bin_path, path):
    vol, binroot, binding = setup(volume, bin_path)
    segments = parts(path)
    operation = uuid.uuid4().hex
    with directory(vol, segments[:-1]) as parent, directory(binroot) as b:
        source = os.stat(segments[-1], dir_fd=parent, follow_symlinks=False)
        if not (stat.S_ISREG(source.st_mode) or stat.S_ISDIR(source.st_mode)):
            raise ValueError("only regular files and directories may be moved")
        os.mkdir(operation, 0o700, dir_fd=b)
        os.fsync(b)
        with directory(binroot, [operation]) as dest:
            fd = os.open("receipt.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dest)
            with os.fdopen(fd, "w") as f:
                json.dump({"version":1,"id":operation,"volume":binding,"path":path},f,ensure_ascii=True)
                f.flush()
                os.fsync(f.fileno())
            os.fsync(dest)
            try:
                rename_exclusive(parent, segments[-1], dest, "payload")
            except OSError as e:
                raise RuntimeError(f"Move not confirmed. Inspect receipt {operation}; do not retry blindly.") from e
    return operation

def restore(volume, bin_path, operation):
    vol, binroot, binding = setup(volume, bin_path)
    if not ID.fullmatch(operation):
        raise ValueError("invalid receipt ID")
    with directory(binroot, [operation]) as entry:
        row=metadata(entry)
        if row.get("version")!=1 or row.get("id")!=operation or row.get("volume")!=binding:
            raise ValueError("receipt is not bound to this volume")
        segments=parts(row["path"])
        if not exists(entry,"payload"):
            raise ValueError("no retained payload; inspect receipt before retrying")
        with directory(vol, segments[:-1]) as parent:
            rename_exclusive(entry,"payload",parent,segments[-1])
        try:
            # Marker is written only after the restored directory entries were synced.
            marker=os.open("restored",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=entry)
            try:
                os.write(marker,b"restored\n")
                os.fsync(marker)
            finally:
                os.close(marker)
            os.fsync(entry)
        except OSError as e:
            raise RuntimeError(f"Restore moved the payload but receipt {operation} could not be finalized; inspect the original path.") from e
    return row["path"]

def inventory(volume, bin_path):
    _, binroot, binding=setup(volume,bin_path)
    result=[]
    with directory(binroot) as b:
        names=sorted(os.listdir(b))
        if len(names)>10000:raise ValueError("too many entries; use operator review")
        for operation in names:
            if not ID.fullmatch(operation):continue
            try:
                with directory(binroot,[operation]) as entry:
                    row=metadata(entry)
                    if row.get("volume")!=binding:continue
                    state="retained" if exists(entry,"payload") else "restored" if exists(entry,"restored") else "no_payload_needs_review"
                    result.append({"id":operation,"path":row["path"],"state":state})
            except (OSError,ValueError,TypeError,KeyError):
                result.append({"id":operation,"state":"unreadable_needs_review"})
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--volume",required=True)
    parser.add_argument("--bin",required=True)
    parser.add_argument("--offline-confirm",action="store_true",help="I stopped this server and excluded all SFTP/daemon/game writers")
    sub=parser.add_subparsers(dest="action",required=True)
    a=sub.add_parser("move");a.add_argument("path")
    a=sub.add_parser("restore");a.add_argument("id")
    sub.add_parser("list")
    args=parser.parse_args()
    if args.action!="list" and not args.offline_confirm:
        parser.error("move/restore require --offline-confirm")
    try:
        result=move(args.volume,args.bin,args.path) if args.action=="move" else restore(args.volume,args.bin,args.id) if args.action=="restore" else inventory(args.volume,args.bin)
        print(json.dumps(result,ensure_ascii=True))
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as e:
        parser.exit(1,f"Recovery-bin operation refused or unconfirmed: {e}\n")

if __name__=="__main__":
    main()
