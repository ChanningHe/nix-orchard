#!/usr/bin/env python3
"""Executable reference of the orchard stream wire format (design.md, "Wire format (v1)").

Stream disk: a 4096-byte header block at offset 0, the payload (blob area followed by
the index) at offset 1 MiB. All integers are little-endian.

NAR nodes are plain tuples so that malformed archives can be written on purpose:
    ("regular", contents: bytes, executable: bool)
    ("symlink", target: bytes)
    ("directory", [(name: bytes, node), ...])     # written in the given order

Command line:
    stream_ref.py put STREAM --nonce HEX [--size-mib N] [--output NAME]...
                  [--store NAME=PATH]... [--build DIR] [--run FILE]
    stream_ref.py read STREAM --nonce HEX [--magic ORCHOUT1] [--extract DIR]
    stream_ref.py nar-dump PATH > FILE
    stream_ref.py nar-check FILE
"""
import argparse
import hashlib
import os
import re
import stat
import struct
import sys

MIB = 1 << 20
HEADER_SIZE = 4096
DATA_OFF = MIB
MAGIC_PUT = b"ORCHPUT1"
MAGIC_OUT = b"ORCHOUT1"
VERSION = 1
MAX_INDEX = 16 * MIB
MAX_COUNT = 65536

STORE, BUILD, RUN, OUTPUT = 1, 2, 3, 4
KINDS = (STORE, BUILD, RUN, OUTPUT)

NAR_MAGIC = b"nix-archive-1"
MAX_NAME = 255
MAX_TARGET = 4095
MAX_DEPTH = 64
MAX_TAG = 32

STORE_NAME_RE = re.compile(rb"[0123456789abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+\-_?=][A-Za-z0-9+\-._?=]*\Z")
STORE_NAME_MAX = 211


class FormatError(ValueError):
    pass


def is_store_name(name: bytes) -> bool:
    return 34 <= len(name) <= STORE_NAME_MAX and STORE_NAME_RE.match(name) is not None


# ---------------------------------------------------------------- strings

def pad(n: int) -> bytes:
    return b"\0" * (-n % 8)


def enc_str(b: bytes) -> bytes:
    return struct.pack("<Q", len(b)) + b + pad(len(b))


class Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n > len(self.data) - self.pos:
            raise FormatError("truncated")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def str(self, limit: int) -> bytes:
        n = self.u64()
        if n > limit:
            raise FormatError(f"string of {n} bytes exceeds {limit}")
        b = self.take(n)
        if self.take(-n % 8).strip(b"\0"):
            raise FormatError("non-zero padding")
        return b

    def expect(self, tag: bytes):
        got = self.str(MAX_TAG)
        if got != tag:
            raise FormatError(f"expected {tag!r}, got {got!r}")


# ---------------------------------------------------------------- NAR

def nar_node(node) -> bytes:
    t = node[0]
    out = [enc_str(b"("), enc_str(b"type")]
    if t == "regular":
        out.append(enc_str(b"regular"))
        if node[2]:
            out += [enc_str(b"executable"), enc_str(b"")]
        out += [enc_str(b"contents"), enc_str(node[1])]
    elif t == "symlink":
        out += [enc_str(b"symlink"), enc_str(b"target"), enc_str(node[1])]
    elif t == "directory":
        out.append(enc_str(b"directory"))
        for name, child in node[1]:
            out += [enc_str(b"entry"), enc_str(b"("), enc_str(b"name"), enc_str(name),
                    enc_str(b"node"), nar_node(child), enc_str(b")")]
    else:
        out.append(enc_str(t.encode() if isinstance(t, str) else t))
    out.append(enc_str(b")"))
    return b"".join(out)


def nar(node) -> bytes:
    return enc_str(NAR_MAGIC) + nar_node(node)


def tree_from_path(path) -> tuple:
    """Node tree of a filesystem path, following the NAR rules (lstat, S_IXUSR, byte order)."""
    st = os.lstat(path)
    if stat.S_ISREG(st.st_mode):
        with open(path, "rb") as f:
            return ("regular", f.read(), bool(st.st_mode & stat.S_IXUSR))
    if stat.S_ISLNK(st.st_mode):
        return ("symlink", os.fsencode(os.readlink(path)))
    if stat.S_ISDIR(st.st_mode):
        names = sorted(os.fsencode(n) for n in os.listdir(path))
        return ("directory", [(n, tree_from_path(os.path.join(os.fsencode(path), n))) for n in names])
    raise FormatError(f"{path}: type not representable in a NAR")


def nar_dump(path) -> bytes:
    return nar(tree_from_path(path))


def check_name(name: bytes):
    if not 1 <= len(name) <= MAX_NAME or b"/" in name or b"\0" in name or name in (b".", b".."):
        raise FormatError(f"invalid NAR entry name {name!r}")


def parse_node(r: Reader, depth: int):
    if depth >= MAX_DEPTH:
        raise FormatError("NAR too deep")
    r.expect(b"(")
    r.expect(b"type")
    t = r.str(MAX_TAG)
    if t == b"regular":
        tag, executable = r.str(MAX_TAG), False
        if tag == b"executable":
            if r.str(0) != b"":
                raise FormatError("executable marker has a value")
            tag, executable = r.str(MAX_TAG), True
        if tag != b"contents":
            raise FormatError(f"expected 'contents', got {tag!r}")
        node = ("regular", r.str(len(r.data)), executable)
    elif t == b"symlink":
        r.expect(b"target")
        target = r.str(MAX_TARGET)
        if not target or b"\0" in target:
            raise FormatError("invalid symlink target")
        node = ("symlink", target)
    elif t == b"directory":
        entries, prev = [], None
        while True:
            tag = r.str(MAX_TAG)
            if tag == b")":
                return ("directory", entries)
            if tag != b"entry":
                raise FormatError(f"expected 'entry' or ')', got {tag!r}")
            r.expect(b"(")
            r.expect(b"name")
            name = r.str(MAX_NAME)
            check_name(name)
            if prev is not None and name <= prev:
                raise FormatError("directory entries not strictly sorted")
            prev = name
            r.expect(b"node")
            entries.append((name, parse_node(r, depth + 1)))
            r.expect(b")")
    else:
        raise FormatError(f"unknown node type {t!r}")
    r.expect(b")")
    return node


def nar_parse(data: bytes):
    """Validate a NAR that must fill `data` exactly; return its node tree."""
    r = Reader(data)
    r.expect(NAR_MAGIC)
    node = parse_node(r, 0)
    if r.pos != len(data):
        raise FormatError("bytes after the end of the NAR")
    return node


def restore(node, path):
    t = node[0]
    if t == "regular":
        with open(path, "xb") as f:
            f.write(node[1])
        os.chmod(path, 0o755 if node[2] else 0o644)
    elif t == "symlink":
        os.symlink(node[1], path)
    else:
        os.mkdir(path)
        for name, child in node[1]:
            restore(child, os.path.join(os.fsencode(path), name))


# ---------------------------------------------------------------- index and header

def enc_index(entries) -> bytes:
    """entries: (kind, name, off, len) tuples, written as given."""
    out = [struct.pack("<Q", len(entries))]
    for kind, name, off, ln in entries:
        out += [struct.pack("<Q", kind), enc_str(name), struct.pack("<QQ", off, ln)]
    return b"".join(out)


def parse_index(data: bytes, index_off: int, kinds=KINDS):
    r = Reader(data)
    count = r.u64()
    if count > MAX_COUNT:
        raise FormatError("index count too large")
    entries, end = [], 0
    for _ in range(count):
        kind = r.u64()
        name = r.str(MAX_NAME)
        off, ln = r.u64(), r.u64()
        if kind not in kinds:
            raise FormatError(f"unknown kind {kind}")
        if off % 8 or off + ln > index_off or off < end:
            raise FormatError("bad blob range")
        end = off + ln
        if kind in (STORE, OUTPUT) and not is_store_name(name):
            raise FormatError(f"bad store name {name!r}")
        if kind in (BUILD, RUN) and name:
            raise FormatError("BUILD/RUN carry a name")
        if kind == OUTPUT and (off or ln):
            raise FormatError("OUTPUT with a blob")
        entries.append((kind, name, off, ln))
    if r.pos != len(data):
        raise FormatError("bytes after the index")
    for k in (STORE, OUTPUT):
        names = [e[1] for e in entries if e[0] == k]
        if len(names) != len(set(names)):
            raise FormatError("duplicate name")
    return entries


def check_put_counts(entries):
    n = {k: sum(1 for e in entries if e[0] == k) for k in KINDS}
    if n[BUILD] != 1 or n[RUN] != 1 or n[OUTPUT] < 1:
        raise FormatError("wrong entry counts")


def build_payload(items):
    """items: (kind, name, blob) in stream order. Returns (payload, index_off)."""
    blobs, entries, off = [], [], 0
    for kind, name, blob in items:
        if kind == OUTPUT:
            entries.append((kind, name, 0, 0))
            continue
        entries.append((kind, name, off, len(blob)))
        blobs += [blob, pad(len(blob))]
        off += len(blob) + len(pad(len(blob)))
    return b"".join(blobs) + enc_index(entries), off


def header(magic, nonce: bytes, payload: bytes, index_off: int, version=VERSION) -> bytes:
    h = magic + struct.pack("<II", version, 0) + nonce + struct.pack("<QQ", len(payload), index_off)
    h += hashlib.sha256(payload).digest()
    return h + b"\0" * (HEADER_SIZE - len(h))


def write_stream(path, size, hdr: bytes, payload: bytes):
    """Create a sparse stream file of `size` bytes holding `hdr` and `payload`."""
    with open(path, "wb") as f:
        f.truncate(size)
        f.write(hdr)
        f.seek(DATA_OFF)
        f.write(payload)


def read_stream(path, nonce: bytes, magic=MAGIC_OUT):
    """Verify a stream the way the receiving side must; return its entries with blobs."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        h = f.read(HEADER_SIZE)
        if h[:8] != magic:
            raise FormatError(f"magic {h[:8]!r}")
        version, reserved = struct.unpack_from("<II", h, 8)
        plen, ioff = struct.unpack_from("<QQ", h, 32)
        if version != VERSION or reserved or h[80:].strip(b"\0"):
            raise FormatError("bad header fields")
        if h[16:32] != nonce:
            raise FormatError("nonce mismatch")
        if plen > size - DATA_OFF or ioff > plen or ioff % 8 or plen - ioff > MAX_INDEX:
            raise FormatError("bad payload range")
        f.seek(DATA_OFF)
        payload = f.read(plen)
    if hashlib.sha256(payload).digest() != h[48:80]:
        raise FormatError("payload sha256 mismatch")
    kinds = KINDS if magic == MAGIC_PUT else (STORE,)
    entries = parse_index(payload[ioff:], ioff, kinds)
    return [(k, n, payload[o:o + ln]) for k, n, o, ln in entries]


# ---------------------------------------------------------------- CLI

def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("put")
    p.add_argument("stream")
    p.add_argument("--nonce", required=True)
    p.add_argument("--size-mib", type=int, default=64)
    p.add_argument("--output", action="append", default=[])
    p.add_argument("--store", action="append", default=[], metavar="NAME=PATH")
    p.add_argument("--build")
    p.add_argument("--run")
    p = sub.add_parser("read")
    p.add_argument("stream")
    p.add_argument("--nonce", required=True)
    p.add_argument("--magic", default=MAGIC_OUT.decode())
    p.add_argument("--extract")
    p = sub.add_parser("nar-dump")
    p.add_argument("path")
    p = sub.add_parser("nar-check")
    p.add_argument("file")
    a = ap.parse_args(argv)

    if a.cmd == "put":
        items = [(OUTPUT, o.encode(), b"") for o in a.output]
        for spec in a.store:
            name, path = spec.split("=", 1)
            items.append((STORE, name.encode(), nar_dump(path)))
        build = nar_dump(a.build) if a.build else nar(("directory", []))
        items.append((BUILD, b"", build))
        with open(a.run, "rb") if a.run else open(os.devnull, "rb") as f:
            items.append((RUN, b"", f.read()))
        payload, ioff = build_payload(items)
        write_stream(a.stream, a.size_mib * MIB, header(MAGIC_PUT, bytes.fromhex(a.nonce), payload, ioff), payload)
    elif a.cmd == "read":
        entries = read_stream(a.stream, bytes.fromhex(a.nonce), a.magic.encode())
        for kind, name, blob in entries:
            print(kind, name.decode(errors="replace"), len(blob))
            if a.extract and kind == STORE:
                restore(nar_parse(blob), os.path.join(a.extract, name.decode()))
    elif a.cmd == "nar-dump":
        sys.stdout.buffer.write(nar_dump(a.path))
    else:
        with open(a.file, "rb") as f:
            nar_parse(f.read())
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except FormatError as e:
        print(f"stream_ref: {e}", file=sys.stderr)
        sys.exit(1)
