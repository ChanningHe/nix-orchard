#!/usr/bin/env python3
"""orchard-store (Linux build) against the wire format, with nix-store as the NAR oracle.

    ORCHARD_STORE=<binary> python3 -m unittest test_orchard_store

Linux CLI of the tool under test:
    orchard-store unpack <nonce> <stream> <store> <build> <state>
    orchard-store pack   <nonce> <stream> <store> <state>
    orchard-store fill   <nonce> <stream> <store>
"""
import hashlib
import os
import random
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import unittest

import stream_ref as sr
from stream_ref import BUILD, MAGIC_OUT, MAGIC_PUT, MIB, OUTPUT, RUN, STORE

TOOL = os.environ.get("ORCHARD_STORE", "orchard-store")
NONCE = bytes(range(16))
SAN_ENV = dict(os.environ,
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=0",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")


def sname(tag: str) -> bytes:
    return ("0" * 32 + "-" + tag).encode()


OUT_DIR, OUT_FILE, OUT_LINK, OUT_MISSING = (sname(t) for t in ("out", "out-bin", "out-link", "out-missing"))
IN_TREE, IN_FILE, IN_LINK = sname("tree"), sname("file"), sname("link")
RUN_SH = b"#!/bin/sh\nexec /bin/true\n"


def nix_dump(path) -> bytes:
    return subprocess.run(["nix-store", "--dump", path], check=True, stdout=subprocess.PIPE).stdout


def make_tree(root):
    """Every NAR shape the round trip has to preserve."""
    os.makedirs(os.path.join(root, "deep/er/est"))
    os.mkdir(os.path.join(root, "empty"))
    for name, data, mode in [("B", b"upper", 0o644), ("a", b"x" * 13, 0o644), ("a-b", b"", 0o644),
                             ("a.b", b"12345678", 0o644), ("run", b"#!/bin/sh\n", 0o755),
                             ("x-user", b"u", 0o744), ("x-others", b"o", 0o611),
                             ("deep/er/est/f", b"nested", 0o600), ("n" * 255, b"long name", 0o644)]:
        p = os.path.join(root, name)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
    os.symlink("a.b", os.path.join(root, "rel"))
    os.symlink("/nix/store/nowhere", os.path.join(root, "abs"))


def make_build(root):
    os.makedirs(os.path.join(root, "sub"))
    for name, data, mode in [(".attrs.json", b"{}", 0o644), ("sub/tool", b"#!/bin/sh\n", 0o700)]:
        p = os.path.join(root, name)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)


def nest(depth: int):
    """A NAR node whose deepest node sits at `depth` (root is 0)."""
    node = ("regular", b"leaf", False)
    for _ in range(depth):
        node = ("directory", [(b"d", node)])
    return node


def rmtree(path):
    for d, _, _ in os.walk(path):
        os.chmod(d, 0o700)
    shutil.rmtree(path)


class Env:
    """One guest: a stream file plus store, build and state directories."""

    def __init__(self, base, size_mib=8):
        self.base = tempfile.mkdtemp(dir=base)
        self.stream = os.path.join(self.base, "stream")
        self.size = size_mib * MIB
        self.store, self.build, self.state = (os.path.join(self.base, d) for d in ("store", "build", "state"))
        for d in (self.store, self.build, self.state):
            os.mkdir(d)

    def write(self, payload, index_off, magic=MAGIC_PUT, nonce=NONCE, version=1):
        sr.write_stream(self.stream, self.size, sr.header(magic, nonce, payload, index_off, version), payload)

    def patch_header(self, off, fmt, *vals):
        with open(self.stream, "r+b") as f:
            f.seek(off)
            f.write(struct.pack(fmt, *vals))

    def run(self, *args):
        p = subprocess.run([TOOL, *args], env=SAN_ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        err = p.stderr.decode(errors="replace")
        assert "Sanitizer" not in err and "runtime error" not in err, err
        assert p.returncode >= 0, f"killed by signal {-p.returncode}: {err}"
        return p.returncode

    def unpack(self, nonce=NONCE):
        return self.run("unpack", nonce.hex(), self.stream, self.store, self.build, self.state)

    def fill(self):
        return self.run("fill", NONCE.hex(), self.stream, self.store)

    def pack(self):
        return self.run("pack", NONCE.hex(), self.stream, self.store, self.state)

    def header_block(self):
        with open(self.stream, "rb") as f:
            return f.read(sr.HEADER_SIZE)


class OrchardStoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        fx = os.path.join(cls.tmp, "fixture")
        os.mkdir(fx)
        cls.tree = os.path.join(fx, "tree")
        make_tree(cls.tree)
        cls.file = os.path.join(fx, "file")
        with open(cls.file, "wb") as f:
            f.write(b"single file, 31 bytes long....\n")
        os.chmod(cls.file, 0o555)
        cls.link = os.path.join(fx, "link")
        os.symlink("tree/a.b", cls.link)
        cls.buildsrc = os.path.join(fx, "build")
        make_build(cls.buildsrc)
        cls.nars = {IN_TREE: nix_dump(cls.tree), IN_FILE: nix_dump(cls.file), IN_LINK: nix_dump(cls.link)}
        cls.build_nar = nix_dump(cls.buildsrc)

    @classmethod
    def tearDownClass(cls):
        rmtree(cls.tmp)

    def env(self, size_mib=8):
        return Env(self.tmp, size_mib)

    def items(self):
        return ([(OUTPUT, n, b"") for n in (OUT_DIR, OUT_FILE, OUT_LINK, OUT_MISSING)]
                + [(STORE, n, b) for n, b in self.nars.items()]
                + [(BUILD, b"", self.build_nar), (RUN, b"", RUN_SH)])

    def put(self, env, items=None):
        payload, ioff = sr.build_payload(self.items() if items is None else items)
        env.write(payload, ioff)
        return payload, ioff

    def unpacked(self, size_mib=8):
        e = self.env(size_mib)
        self.put(e)
        self.assertEqual(e.unpack(), 0)
        return e

    # ------------------------------------------------------------ receive PUT

    def test_put_round_trips_through_nix_store(self):
        e = self.env()
        os.makedirs(os.path.join(e.store, OUT_DIR.decode(), "ro"))
        os.chmod(os.path.join(e.store, OUT_DIR.decode(), "ro"), 0o555)
        self.put(e)
        self.assertEqual(e.unpack(), 0)

        for name, nar in self.nars.items():
            got = nix_dump(os.path.join(e.store, name.decode()))
            self.assertEqual(hashlib.sha256(got).hexdigest(), hashlib.sha256(nar).hexdigest(), name)
        self.assertEqual(nix_dump(e.build), self.build_nar)
        self.assertFalse(os.path.lexists(os.path.join(e.store, OUT_DIR.decode())))
        with open(os.path.join(e.state, "run.sh"), "rb") as f:
            self.assertEqual(f.read(), RUN_SH)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(e.state, "run.sh")).st_mode), 0o700)

    def test_store_paths_get_store_metadata(self):
        e = self.unpacked()
        for name in (IN_TREE, IN_FILE, IN_LINK):
            top = os.path.join(e.store, name.decode())
            for p in [top] + [os.path.join(d, n) for d, ds, fs in os.walk(top) for n in ds + fs]:
                st = os.lstat(p)
                self.assertEqual(st.st_mtime, 1, p)
                if stat.S_ISDIR(st.st_mode):
                    self.assertEqual(stat.S_IMODE(st.st_mode), 0o555, p)
                elif stat.S_ISREG(st.st_mode):
                    want = 0o555 if os.path.basename(p) in ("run", "x-user") or name == IN_FILE else 0o444
                    self.assertEqual(stat.S_IMODE(st.st_mode), want, p)

    def test_build_dir_gets_writable_metadata(self):
        e = self.unpacked()
        modes = {os.path.relpath(os.path.join(d, n), e.build): stat.S_IMODE(os.lstat(os.path.join(d, n)).st_mode)
                 for d, ds, fs in os.walk(e.build) for n in ds + fs}
        self.assertEqual(modes, {".attrs.json": 0o644, "sub": 0o755, "sub/tool": 0o755})

    def test_build_unpacks_its_delta_onto_a_filled_store(self):
        # The capture fills the store image; a build restored from that snapshot
        # unpacks the inputs the image lacks with the same state directory.
        e = self.env()
        self.put(e, [(OUTPUT, OUT_MISSING, b""), (STORE, IN_TREE, self.nars[IN_TREE]),
                     (BUILD, b"", self.build_nar), (RUN, b"", RUN_SH)])
        self.assertEqual(e.fill(), 0)
        self.assertEqual((os.listdir(e.build), os.listdir(e.state)), ([], []))
        self.put(e, [(OUTPUT, OUT_DIR, b""), (STORE, IN_FILE, self.nars[IN_FILE]),
                     (BUILD, b"", self.build_nar), (RUN, b"", RUN_SH)])
        self.assertEqual(e.unpack(), 0)
        for name in (IN_TREE, IN_FILE):
            self.assertEqual(nix_dump(os.path.join(e.store, name.decode())), self.nars[name], name)
        self.assertEqual(nix_dump(e.build), self.build_nar)

    # ------------------------------------------------------------ rejected PUT

    def assert_rejected(self, e, rc, want):
        """Rejected before RUN is written, so there is no script for the runner to execute."""
        self.assertEqual(rc, want)
        self.assertEqual(os.listdir(e.state), [])

    def test_header_rejects_leave_targets_untouched(self):
        payload, ioff = sr.build_payload(self.items())
        cases = {
            "bad magic": lambda e: e.patch_header(0, "8s", b"ORCHPUTX"),
            "OUT magic": lambda e: e.patch_header(0, "8s", MAGIC_OUT),
            "version 2": lambda e: e.patch_header(8, "<I", 2),
            "payload_len beyond device": lambda e: e.patch_header(32, "<Q", e.size - MIB + 8),
            "index_off beyond payload": lambda e: e.patch_header(40, "<Q", len(payload) + 8),
            "index_off unaligned": lambda e: e.patch_header(40, "<Q", ioff - 4),
            "payload byte flipped": lambda e: e.patch_header(MIB + 5, "B", payload[5] ^ 1),
            "nonce mismatch": None,
        }
        for what, patch in cases.items():
            with self.subTest(what):
                e = self.env()
                os.mkdir(os.path.join(e.store, OUT_DIR.decode()))
                e.write(payload, ioff)
                if patch:
                    patch(e)
                rc = e.unpack(nonce=bytes(16) if patch is None else NONCE)
                self.assert_rejected(e, rc, 90)
                self.assertEqual(os.listdir(e.store), [OUT_DIR.decode()])
                self.assertEqual(os.listdir(e.build), [])

    def test_index_rejects(self):
        nar = sr.nar(("regular", b"x", False))
        n, bn = len(nar), len(self.build_nar)
        out = (OUTPUT, OUT_DIR, 0, 0)
        tail = [(BUILD, b"", 0, bn), (RUN, b"", bn, 0)]

        def shifted(by):
            return [(k, name, o + by, ln) for k, name, o, ln in tail]

        def idx(entries, blobs=self.build_nar):
            return blobs + sr.enc_index(entries), len(blobs)

        cases = {
            "count huge": (self.build_nar + struct.pack("<Q", 1 << 63), bn),
            "off+len wraps": idx([out] + tail + [(STORE, IN_FILE, bn, (1 << 64) - bn)]),
            "unknown kind": idx([out] + tail + [(5, b"", bn, 0)]),
            "two RUN": idx([out] + tail + [(RUN, b"", bn, 0)]),
            "no BUILD": idx([out, (RUN, b"", 0, 0)], b""),
            "no OUTPUT": idx(tail),
            "OUTPUT with an offset": idx([out] + tail + [(OUTPUT, OUT_FILE, bn, 0)]),
            "blobs overlap": idx([out, (STORE, IN_FILE, 0, 16)] + tail),
            "STORE duplicate": idx([out, (STORE, IN_FILE, 0, n), (STORE, IN_FILE, n, n)] + shifted(2 * n),
                                   nar + nar + self.build_nar),
            "OUTPUT duplicate": idx([out, out] + tail),
        }
        for what, bad in [("STORE ..", b".."), ("STORE slash", sname("a/b")), ("STORE grammar", b"hello"),
                          ("STORE leading dot", ("0" * 32 + "-.x").encode())]:
            cases[what] = idx([out, (STORE, bad, 0, n)] + shifted(n), nar + self.build_nar)
        for what, (payload, ioff) in cases.items():
            with self.subTest(what):
                e = self.env()
                e.write(payload, ioff)
                self.assert_rejected(e, e.unpack(), 91)

    def store_blob_cases(self):
        reg = ("regular", b"abc", False)
        good = sr.nar(reg)
        pad_flipped = bytearray(good)
        pad_flipped[len(good) - 16 - 1] = 1
        return {
            "name ..": sr.nar(("directory", [(b"..", reg)])),
            "name with slash": sr.nar(("directory", [(b"a/b", reg)])),
            "name empty": sr.nar(("directory", [(b"", reg)])),
            "name 256 bytes": sr.nar(("directory", [(b"n" * 256, reg)])),
            "unsorted": sr.nar(("directory", [(b"b", reg), (b"a", reg)])),
            "duplicate": sr.nar(("directory", [(b"a", reg), (b"a", reg)])),
            "depth 64": sr.nar(nest(64)),
            "unknown type": sr.nar(("fifo",)),
            "empty symlink target": sr.nar(("symlink", b"")),
            "non-zero padding": bytes(pad_flipped),
            "bytes after the NAR": good + bytes(8),
            "blob shorter than the NAR": good[:-8],
            "executable marker with value": good.replace(sr.enc_str(b"contents"),
                                                         sr.enc_str(b"executable") + sr.enc_str(b"x")
                                                         + sr.enc_str(b"contents")),
        }

    def test_nar_rejects(self):
        for what, blob in self.store_blob_cases().items():
            with self.subTest(what):
                e = self.env()
                items = self.items()
                items.insert(4, (STORE, sname("bad"), blob))
                self.put(e, items)
                self.assert_rejected(e, e.unpack(), 91)

    def test_build_root_must_be_a_directory(self):
        e = self.env()
        items = [it if it[0] != BUILD else (BUILD, b"", sr.nar(("regular", b"", False))) for it in self.items()]
        self.put(e, items)
        self.assert_rejected(e, e.unpack(), 91)

    def test_depth_63_is_accepted(self):
        e = self.env()
        items = self.items()
        items.insert(4, (STORE, sname("deep"), sr.nar(nest(63))))
        self.put(e, items)
        self.assertEqual(e.unpack(), 0)

    # ------------------------------------------------------------ send OUT

    def test_out_blobs_match_nix_store_dump(self):
        e = self.unpacked()
        shutil.copytree(self.tree, os.path.join(e.store, OUT_DIR.decode()), symlinks=True)
        shutil.copy2(self.file, os.path.join(e.store, OUT_FILE.decode()))
        os.symlink("/nix/store/" + IN_TREE.decode(), os.path.join(e.store, OUT_LINK.decode()))
        self.assertEqual(e.pack(), 0)

        entries = sr.read_stream(e.stream, NONCE, MAGIC_OUT)
        self.assertEqual(sorted(n for _, n, _ in entries), sorted([OUT_DIR, OUT_FILE, OUT_LINK]))
        dst = os.path.join(e.base, "restored")
        os.mkdir(dst)
        for kind, name, blob in entries:
            self.assertEqual(kind, STORE)
            self.assertEqual(blob, nix_dump(os.path.join(e.store, name.decode())), name)
            target = os.path.join(dst, name.decode())
            subprocess.run(["nix-store", "--restore", target], input=blob, check=True)
            self.assertEqual(nix_dump(target), blob)

    def test_out_failures_keep_the_put_header(self):
        def fifo(p):
            os.mkdir(p)
            os.mkfifo(os.path.join(p, "fifo"))

        def sock(p):
            os.mkdir(p)
            cwd = os.getcwd()
            os.chdir(p)
            try:
                with socket.socket(socket.AF_UNIX) as s:
                    s.bind("sock")
            finally:
                os.chdir(cwd)

        def too_big(p):
            with open(p, "wb") as f:
                f.write(os.urandom(MIB + 4096))

        for what, make, size_mib in [("fifo", fifo, 8), ("socket", sock, 8), ("stream full", too_big, 2)]:
            with self.subTest(what):
                e = self.unpacked(size_mib)
                before = e.header_block()
                make(os.path.join(e.store, OUT_DIR.decode()))
                self.assertEqual(e.pack(), 95)
                self.assertEqual(e.header_block(), before)
                self.assertEqual(os.path.getsize(e.stream), e.size)

    # ------------------------------------------------------------ robustness

    def test_mutated_payloads_never_crash(self):
        payload, ioff = sr.build_payload(self.items())
        rng = random.Random(20261212)
        e = self.env()
        rcs = set()
        for _ in range(2000):
            buf = bytearray(payload)
            for _ in range(rng.randint(1, 4)):
                buf[rng.randrange(len(buf))] = rng.randrange(256)
            for d in (e.store, e.build, e.state):
                rmtree(d)
                os.mkdir(d)
            e.write(bytes(buf), ioff)
            rc = e.unpack()
            self.assertIn(rc, (0, 91))
            rcs.add(rc)
        self.assertIn(91, rcs)


if __name__ == "__main__":
    unittest.main()
