#!/usr/bin/env python3
"""`orchard stream-put` / `stream-get` against the guest's orchard-store and the
wire format's reference implementation, with nix-store as the NAR oracle.

    ORCHARD=<orchard> ORCHARD_STORE=<native orchard-store> PYTHONPATH=<guest-tools/tests> \
        python3 -m unittest stream_interop

Every attack must leave the real store and the decoys exactly as they were,
with no staging directory behind.
"""
import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest

import stream_ref as sr
from stream_ref import BUILD, MAGIC_OUT, OUTPUT, RUN, STORE

ORCHARD = os.environ.get("ORCHARD", "orchard")
TOOL = os.environ.get("ORCHARD_STORE", "orchard-store")
NIX_STORE = shutil.which("nix-store")
NONCE = bytes(range(16))
SIZE_MIB = 16


def sname(tag: str) -> str:
    return "0" * 32 + "-" + tag


OUT1, OUT2, EXTRA, DECOY = (sname(t) for t in ("out", "dev", "extra", "decoy"))
IN_TREE, IN_FILE = sname("tree"), sname("file")


def nix_dump(path) -> bytes:
    return subprocess.run([NIX_STORE, "--dump", path], check=True, stdout=subprocess.PIPE).stdout


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read(path) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def write(path, data: bytes, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def rmtree(path):
    for d, _, _ in os.walk(path):
        os.chmod(d, 0o700)
    shutil.rmtree(path)


GOOD_TREE = ("directory", [
    (b"bin", ("directory", [(b"tool", ("regular", b"#!/bin/sh\necho hi\n", True))])),
    (b"lib", ("symlink", b"bin")),
    (b"share", ("directory", [(b"doc", ("regular", b"docs", False))])),
])
GOOD_FILE = ("regular", b"single file output\n", False)


class Env:
    """A real store with inputs and a decoy, a build directory, a config and a build.json."""

    def __init__(self, test):
        self.base = tempfile.mkdtemp()
        test.addCleanup(rmtree, self.base)
        b = self.base
        self.store, self.top = os.path.join(b, "store"), os.path.join(b, "top")
        self.build = os.path.join(self.top, "build")
        self.stream = os.path.join(b, "stream.raw")
        tree = os.path.join(self.store, IN_TREE)
        write(os.path.join(tree, "bin/run"), b"#!/bin/sh\nexit 0\n", 0o555)
        write(os.path.join(tree, "share/data"), b"x" * 13, 0o444)
        os.makedirs(os.path.join(tree, "empty"))
        os.symlink("bin/run", os.path.join(tree, "link"))
        write(os.path.join(self.store, IN_FILE), b"a single input file", 0o444)
        write(os.path.join(self.store, DECOY, "keep"), b"decoy store path", 0o444)
        self.outside = os.path.join(b, "decoy")
        write(self.outside, b"decoy outside the store")
        write(os.path.join(self.build, ".attrs.json"), b'{"outputs":{}}')
        write(os.path.join(self.build, "passAsFile"), b"passed as file", 0o600)
        write(os.path.join(self.build, "sub/tool"), b"#!/bin/sh\n", 0o700)

        self.config = os.path.join(b, "config.json")
        with open(self.config, "w") as f:
            json.dump({"version": 1, "kernel_collection": "/nonexistent/kc.bin",
                       "state_dir": os.path.join(b, "state"),
                       "external_builder": {"stream_disk_mib": SIZE_MIB},
                       "tools": {"nix_store": NIX_STORE}}, f)
        self.request = os.path.join(b, "build.json")
        with open(self.request, "w") as f:
            json.dump({"version": 1, "system": "aarch64-darwin", "builder": "/bin/sh",
                       "args": ["-c", "true"], "env": {"out": f"/nix/store/{OUT1}"},
                       "inputPaths": [f"/nix/store/{IN_TREE}", f"/nix/store/{IN_FILE}"],
                       "outputs": {"out": f"/nix/store/{OUT1}", "dev": f"/nix/store/{OUT2}"},
                       "storeDir": "/nix/store", "realStoreDir": self.store,
                       "tmpDir": self.build, "tmpDirInSandbox": "/build", "topTmpDir": self.top}, f)
        self.before = self.snapshot()

    def orchard(self, cmd):
        return subprocess.run([ORCHARD, "--config", self.config, cmd, self.request, self.stream,
                               NONCE.hex()], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def snapshot(self):
        """What an attack must not change: the store's entries and the decoys' contents."""
        return (sorted(os.listdir(self.store)), sha(nix_dump(os.path.join(self.store, DECOY))),
                sha(read(self.outside)))

    def write_out(self, payload: bytes, index_off: int, **hdr):
        h = sr.header(hdr.get("magic", MAGIC_OUT), hdr.get("nonce", NONCE), payload, index_off,
                      version=hdr.get("version", sr.VERSION))
        sr.write_stream(self.stream, SIZE_MIB * sr.MIB, h, payload)

    def write_items(self, items, **hdr):
        payload, ioff = sr.build_payload(items)
        self.write_out(payload, ioff, **hdr)

    def write_entries(self, blob: bytes, entries, **hdr):
        """A payload of `blob` (padded) and an index of raw (kind, name, off, len) entries."""
        blob += sr.pad(len(blob))
        self.write_out(blob + sr.enc_index(entries), len(blob), **hdr)


class StreamInterop(unittest.TestCase):
    def assertUntouched(self, env, res):
        self.assertNotEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(env.snapshot(), env.before)

    def test_round_trip_through_orchard_store(self):
        env = Env(self)
        res = env.orchard("stream-put")
        self.assertEqual(res.returncode, 0, res.stderr.decode())

        g = os.path.join(env.base, "guest")
        gstore, gbuild, gstate = (os.path.join(g, d) for d in ("store", "build", "state"))
        for d in (gstore, gbuild, gstate):
            os.makedirs(d)
        res = subprocess.run([TOOL, "unpack", NONCE.hex(), env.stream, gstore, gbuild, gstate],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(res.returncode, 0, res.stdout.decode())
        for name in (IN_TREE, IN_FILE):
            self.assertEqual(sha(nix_dump(os.path.join(gstore, name))),
                             sha(nix_dump(os.path.join(env.store, name))), name)
        self.assertEqual(nix_dump(gbuild), nix_dump(env.build))
        self.assertIn(b"exec /usr/bin/env -i", read(os.path.join(gstate, "run.sh")))

        sr.restore(GOOD_TREE, os.path.join(gstore, OUT1))
        sr.restore(GOOD_FILE, os.path.join(gstore, OUT2))
        res = subprocess.run([TOOL, "pack", NONCE.hex(), env.stream, gstore, gstate],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(res.returncode, 0, res.stdout.decode())

        res = env.orchard("stream-get")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        for name in (OUT1, OUT2):
            installed = os.path.join(env.store, name)
            self.assertEqual(sha(nix_dump(installed)), sha(nix_dump(os.path.join(gstore, name))))
            for d, dirs, files in os.walk(installed):
                if os.path.isdir(d):
                    self.assertEqual(stat.S_IMODE(os.lstat(d).st_mode), 0o755, d)
                for f in files:
                    st = os.lstat(os.path.join(d, f))
                    if stat.S_ISREG(st.st_mode):
                        self.assertIn(stat.S_IMODE(st.st_mode), (0o644, 0o755), f)
            if os.path.isfile(installed):
                self.assertEqual(stat.S_IMODE(os.lstat(installed).st_mode), 0o644)
        self.assertEqual(sorted(os.listdir(env.store)), sorted(env.before[0] + [OUT1, OUT2]))

    def test_put_is_not_an_out(self):
        env = Env(self)
        self.assertEqual(env.orchard("stream-put").returncode, 0)
        self.assertUntouched(env, env.orchard("stream-get"))

    def test_bad_headers_are_rejected(self):
        good = [(STORE, OUT1.encode(), sr.nar(GOOD_TREE))]
        payload, ioff = sr.build_payload(good)
        cases = {
            "nonce": lambda e: e.write_items(good, nonce=bytes(16)),
            "version 2": lambda e: e.write_items(good, version=2),
            "payload_len beyond the file": lambda e: self.patch_header(e, payload, ioff, 32, SIZE_MIB * sr.MIB),
            "index_off beyond payload_len": lambda e: self.patch_header(e, payload, ioff, 40, len(payload) + 8),
            "payload changed after hashing": lambda e: self.flip_payload(e, payload, ioff),
        }
        for what, make in cases.items():
            with self.subTest(what):
                env = Env(self)
                make(env)
                self.assertUntouched(env, env.orchard("stream-get"))

    def patch_header(self, env, payload, ioff, at, value):
        env.write_out(payload, ioff)
        with open(env.stream, "r+b") as f:
            f.seek(at)
            f.write(struct.pack("<Q", value))

    def flip_payload(self, env, payload, ioff):
        env.write_out(payload, ioff)
        with open(env.stream, "r+b") as f:
            f.seek(sr.DATA_OFF + 100)
            b = f.read(1)
            f.seek(sr.DATA_OFF + 100)
            f.write(bytes([b[0] ^ 0xff]))

    def test_bad_indexes_are_rejected(self):
        nar = sr.nar(GOOD_FILE)
        n = len(nar) + len(sr.pad(len(nar)))
        o1 = OUT1.encode()
        cases = {
            "count 2^40": (nar, None),
            "off + len wraps": (nar, [(STORE, o1, 8, 2**64 - 8)]),
            "kind BUILD": (nar, [(BUILD, b"", 0, len(nar))]),
            "kind RUN": (nar, [(RUN, b"", 0, len(nar))]),
            "kind OUTPUT": (nar, [(OUTPUT, o1, 0, 0)]),
            "name ../x": (nar, [(STORE, b"../x", 0, len(nar))]),
            "name with /": (nar, [(STORE, o1 + b"/x", 0, len(nar))]),
            "name off the store grammar": (nar, [(STORE, b"not-a-store-path", 0, len(nar))]),
            "duplicate name": (nar + sr.pad(len(nar)) + nar, [(STORE, o1, 0, len(nar)), (STORE, o1, n, len(nar))]),
        }
        for what, (blob, entries) in cases.items():
            with self.subTest(what):
                env = Env(self)
                if entries is None:
                    padded = blob + sr.pad(len(blob))
                    env.write_out(padded + struct.pack("<Q", 1 << 40), len(padded))
                else:
                    env.write_entries(blob, entries)
                self.assertUntouched(env, env.orchard("stream-get"))

    def test_bad_nars_are_rejected(self):
        unsorted = ("directory", [(b"b", GOOD_FILE), (b"a", GOOD_FILE)])
        cases = {
            "entry named ..": sr.nar(("directory", [(b"..", GOOD_FILE)])),
            "entry name with /": sr.nar(("directory", [(b"a/b", GOOD_FILE)])),
            "unsorted directory": sr.nar(unsorted),
        }
        for what, nar in cases.items():
            with self.subTest(what):
                env = Env(self)
                env.write_items([(STORE, OUT1.encode(), nar)])
                self.assertUntouched(env, env.orchard("stream-get"))
        with self.subTest("blob shorter than its NAR"):
            env = Env(self)
            nar = sr.nar(GOOD_TREE)
            env.write_entries(nar, [(STORE, OUT1.encode(), 0, len(nar) - 16)])
            self.assertUntouched(env, env.orchard("stream-get"))

    def test_existing_target_is_left_alone(self):
        env = Env(self)
        write(os.path.join(env.store, OUT1), b"already there", 0o444)
        env.before = env.snapshot()
        before = sha(nix_dump(os.path.join(env.store, OUT1)))
        # Same type on both sides: a plain rename would replace the file silently.
        env.write_items([(STORE, OUT1.encode(), sr.nar(GOOD_FILE))])
        self.assertUntouched(env, env.orchard("stream-get"))
        self.assertEqual(sha(nix_dump(os.path.join(env.store, OUT1))), before)

    def test_one_bad_output_installs_none(self):
        env = Env(self)
        bad = sr.nar(("directory", [(b"b", GOOD_FILE), (b"a", GOOD_FILE)]))
        env.write_items([(STORE, OUT1.encode(), sr.nar(GOOD_TREE)), (STORE, OUT2.encode(), bad)])
        self.assertUntouched(env, env.orchard("stream-get"))

    def test_undeclared_name_is_ignored(self):
        env = Env(self)
        env.write_items([(STORE, OUT1.encode(), sr.nar(GOOD_TREE)), (STORE, EXTRA.encode(), sr.nar(GOOD_FILE))])
        res = env.orchard("stream-get")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(sorted(os.listdir(env.store)), sorted(env.before[0] + [OUT1]))

    def test_missing_output_is_skipped(self):
        env = Env(self)
        env.write_items([(STORE, OUT2.encode(), sr.nar(GOOD_FILE))])
        res = env.orchard("stream-get")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertEqual(sorted(os.listdir(env.store)), sorted(env.before[0] + [OUT2]))

    def test_symlink_output_stays_a_symlink(self):
        env = Env(self)
        env.write_items([(STORE, OUT1.encode(), sr.nar(("symlink", b"/etc/passwd")))])
        res = env.orchard("stream-get")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        out = os.path.join(env.store, OUT1)
        self.assertTrue(os.path.islink(out))
        self.assertEqual(os.readlink(out), "/etc/passwd")
        self.assertEqual(env.snapshot()[1:], env.before[1:])


if __name__ == "__main__":
    unittest.main()
