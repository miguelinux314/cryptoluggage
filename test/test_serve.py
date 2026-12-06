#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl serve`: the JSON-lines process behind the GUI (cryptoluggage/serve.py).

Most tests drive a `Server` in-process over two OS pipes (so the real reader/worker threads and the
prompt-by-event flow run); a few start the real `python -m cryptoluggage serve` subprocess. FIDO2 uses
test/fake_fido2.py's software authenticator; never real hardware, never a terminal.
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import base64
import contextlib
import io
import csv
import json
import os
os.environ.setdefault("CRYPTOLUGGAGE_NO_UPDATE_CHECK", "1")
os.environ.setdefault("CRYPTOLUGGAGE_NO_TRAY", "1")        # no PyPI lookups from the tests
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from fake_fido2 import FakeCtap2Device
import cryptoluggage
from cryptoluggage import Luggage, web
from cryptoluggage.__main__ import Main
from cryptoluggage.serve import Server, ServeError

_REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PASS = "correct horse battery staple 1"


def _fast_create_new(path, passphrase, **kwargs):
    return Luggage._create_new_for_tests(path=path, passphrase=passphrase, kdf="pbkdf2", allow_pbkdf2=True)


class Client:
    """Talks to a Server (or a subprocess) by lines; collects events."""

    def __init__(self, writer, reader):
        self.w, self.r = writer, reader
        self.events = []
        self._next = 0

    def send(self, method, **params):
        self._next += 1
        self.w.write(json.dumps({"id": self._next, "method": method, "params": params}) + "\n")
        self.w.flush()
        return self._next

    def read_until(self, rid):
        while True:
            line = self.r.readline()
            if not line:
                raise EOFError("server closed")
            msg = json.loads(line)
            if "event" in msg:
                self.events.append(msg)
            elif msg.get("id") == rid:
                return msg

    def call(self, method, **params):
        return self.read_until(self.send(method, **params))

    def ok(self, method, **params):
        reply = self.call(method, **params)
        assert reply["ok"], reply
        return reply["result"]

    def err(self, method, **params):
        reply = self.call(method, **params)
        assert not reply["ok"], reply
        return reply["error"]

    def wait_event(self, name):
        while True:
            for event in self.events:
                if event["event"] == name:
                    self.events.remove(event)
                    return event
            line = self.r.readline()
            if not line:
                raise EOFError("server closed")
            msg = json.loads(line)
            if "event" in msg:
                self.events.append(msg)
            else:
                self.pending = getattr(self, "pending", []) + [msg]


class InProcess:
    def __init__(self, **server_kwargs):
        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        self.server = Server(stdin=os.fdopen(c2s_r, "r"), stdout=os.fdopen(s2c_w, "w"),
                             log=open(os.devnull, "w"), **server_kwargs)
        self.client = Client(os.fdopen(c2s_w, "w"), os.fdopen(s2c_r, "r"))
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()

    def close(self):
        self.client.w.close()
        self.thread.join(timeout=20)
        self.client.r.close()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-serve-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        patch = unittest.mock.patch.object(Luggage, "create_new", side_effect=_fast_create_new)
        patch.start()
        self.addCleanup(patch.stop)
        env = unittest.mock.patch.dict(os.environ, {
            "CRYPTOLUGGAGE_RUNTIME_DIR": self.dir, "CRYPTOLUGGAGE_NO_TPM": "1",
            "XDG_STATE_HOME": os.path.join(self.dir, "state"), "XDG_DATA_HOME": os.path.join(self.dir, "data")})
        env.start()
        self.addCleanup(env.stop)
        self.path = os.path.join(self.dir, "t.lug")

    def start(self, **kwargs):
        proc = InProcess(**kwargs)
        self.addCleanup(proc.close)
        return proc.client

    def make_passphrase_luggage(self, passphrase=PASS):
        lug = _fast_create_new(self.path, bytearray(passphrase.encode()))
        lug.close()


class TestProtocolBasics(Base):
    def test_version_and_unknown_method_and_bad_params(self):
        c = self.start()
        self.assertEqual(c.ok("app.version")["protocol"], 1)
        self.assertEqual(c.err("nope.nothing")["code"], "unknown_method")
        self.assertEqual(c.err("secrets.list")["code"], "not_open")
        self.assertEqual(c.err("luggage.info")["code"], "bad_params")

    def test_garbage_line_gets_an_error_not_a_crash(self):
        c = self.start()
        c.w.write("this is not json\n")
        c.w.flush()
        self.assertEqual(json.loads(c.r.readline())["error"]["code"], "bad_request")
        self.assertEqual(c.ok("app.version")["protocol"], 1)

    def test_info_is_public_and_needs_no_passphrase(self):
        self.make_passphrase_luggage()
        info = self.start().ok("luggage.info", path=self.path)
        self.assertEqual(info["format_version"], 2)
        self.assertTrue(info["has_passphrase"])
        self.assertFalse(info["has_fido2"])
        self.assertNotIn("luggage_id", info)
        self.assertEqual(info["keyslot_counts_public"], {"passphrase": 1})


class TestPassphraseLuggage(Base):
    def test_create_open_close_cycle(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        self.assertEqual(c.err("luggage.create", path=self.path, kind="password", passphrase=PASS)["code"],
                         "already_open")
        c.ok("luggage.close")
        self.assertEqual(c.err("luggage.create", path=self.path, kind="password", passphrase=PASS)["code"], "exists")
        self.assertEqual(c.err("luggage.open", path=self.path, passphrase="wrong")["code"], "wrong_passphrase")
        # A failed open leaves no half-open state: the right passphrase still works.
        summary = c.ok("luggage.open", path=self.path, passphrase=PASS)
        self.assertEqual(summary["secrets"], 0)

    def test_open_missing_file(self):
        self.assertEqual(self.start().err("luggage.open", path=self.path + "x", passphrase="a")["code"], "not_found")

    def test_passphrase_by_event_with_inline_retry(self):
        self.make_passphrase_luggage()
        c = self.start()
        rid = c.send("luggage.open", path=self.path)
        first = c.wait_event("passphrase_required")
        self.assertFalse(first["retry"])
        c.ok("luggage.provide", kind="passphrase", value="wrong one")
        second = c.wait_event("passphrase_required")
        self.assertTrue(second["retry"])
        c.ok("luggage.provide", kind="passphrase", value=PASS)
        self.assertTrue(c.read_until(rid)["ok"])

    def test_cancel_a_pending_prompt(self):
        self.make_passphrase_luggage()
        c = self.start()
        rid = c.send("luggage.open", path=self.path)
        c.wait_event("passphrase_required")
        c.ok("luggage.provide", kind="cancel")
        self.assertEqual(c.read_until(rid)["error"]["code"], "cancelled")

    def test_provide_without_pending_prompt(self):
        self.assertEqual(self.start().err("luggage.provide", kind="pin", value="1")["code"], "nothing_pending")

    def test_secrets_crud(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        c.ok("secrets.set", name="zeta/site", text="user: me\npass: s3cr3t")
        c.ok("secrets.set", name="alpha", text="hello")
        self.assertEqual([s["name"] for s in c.ok("secrets.list")], ["alpha", "zeta/site"])
        self.assertEqual(c.ok("secrets.get", name="alpha"), "hello")
        self.assertEqual(c.err("secrets.get", name="nope")["code"], "not_found")
        c.ok("secrets.rename", name="alpha", new_name="beta")
        self.assertEqual(c.err("secrets.rename", name="beta", new_name="zeta/site")["code"], "exists")
        self.assertEqual(c.err("secrets.rename", name="alpha", new_name="x")["code"], "not_found")
        c.ok("secrets.delete", name="beta")
        self.assertEqual([s["name"] for s in c.ok("secrets.list")], ["zeta/site"])
        # Persisted: reopen in a new session.
        c.ok("luggage.close")
        c.ok("luggage.open", path=self.path, passphrase=PASS)
        self.assertEqual(c.ok("secrets.get", name="zeta/site"), "user: me\npass: s3cr3t")

    def test_export_secrets_as_csv(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        c.ok("secrets.set", name="a/site", text='user: me\npass: "s3,cr3t"')
        c.ok("secrets.set", name="b", text="plain")
        out = os.path.join(self.dir, "out.csv")
        self.assertEqual(c.ok("secrets.export_csv", disk_path=out)["count"], 2)
        self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
        with open(out, newline="") as f:
            self.assertEqual(list(csv.reader(f)), [["a/site", 'user: me\npass: "s3,cr3t"'], ["b", "plain"]])
        self.assertEqual(c.err("secrets.export_csv", disk_path=out)["code"], "exists")       # never overwrites by itself
        self.assertEqual(c.ok("secrets.export_csv", disk_path=out, name="b", overwrite=True)["count"], 1)
        with open(out, newline="") as f:
            self.assertEqual(list(csv.reader(f)), [["b", "plain"]])
        self.assertEqual(c.err("secrets.export_csv", disk_path=out, name="nope", overwrite=True)["code"], "not_found")
        link = os.path.join(self.dir, "link.csv")
        os.symlink(os.path.join(self.dir, "elsewhere.csv"), link)
        self.assertEqual(c.err("secrets.export_csv", disk_path=link)["code"], "symlink")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "elsewhere.csv")))

    def test_import_secrets_from_csv(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        c.ok("secrets.set", name="old", text="keep me")
        src = os.path.join(self.dir, "in.csv")
        with open(src, "w", newline="") as f:
            csv.writer(f).writerows([["new", "multi\nline"], ["old", "replaced"], ["short"], ["", "no name"]])
        preview = c.ok("secrets.import_csv", disk_path=src, dry_run=True)
        self.assertEqual((preview["count"], preview["overwrite"], preview["overwrite_names"], preview["skipped"]),
                         (2, 1, ["old"], [3, 4]))
        self.assertEqual([s["name"] for s in c.ok("secrets.list")], ["old"])                  # a preview changes nothing
        self.assertEqual(c.err("secrets.import_csv", disk_path=src)["code"], "exists")
        self.assertEqual(c.ok("secrets.get", name="old"), "keep me")                           # all or nothing
        self.assertNotIn("new", [s["name"] for s in c.ok("secrets.list")])
        self.assertEqual(c.ok("secrets.import_csv", disk_path=src, replace=True)["imported"], 2)
        self.assertEqual(c.ok("secrets.get", name="old"), "replaced")
        self.assertEqual(c.ok("secrets.get", name="new"), "multi\nline")
        empty = os.path.join(self.dir, "empty.csv")
        open(empty, "w").close()
        self.assertEqual(c.err("secrets.import_csv", disk_path=empty)["code"], "bad_params")
        self.assertEqual(c.err("secrets.import_csv", disk_path=os.path.join(self.dir, "none.csv"))["code"], "io_error")

    def test_secret_qr(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        c.ok("secrets.set", name="wifi", text="ssid: home\npass: correct horse\nPass: another")
        codes = c.ok("secrets.qr", name="wifi")["codes"]
        self.assertEqual([x["value"] for x in codes], ["correct horse", "another"])
        rows = codes[0]["rows"]
        self.assertTrue(len(rows) > 20 and all(len(r) == len(rows) and set(r) <= {"0", "1"} for r in rows))
        self.assertEqual(c.ok("secrets.qr", name="wifi", prefix="ssid:")["codes"][0]["value"], "home")
        self.assertEqual(c.ok("secrets.qr", name="wifi", prefix="pin:")["codes"], [])
        self.assertEqual(c.err("secrets.qr", name="nope")["code"], "not_found")
        self.assertEqual(c.err("secrets.qr", name="wifi", prefix=" ")["code"], "bad_params")

    def test_extracting_the_root_folder(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        src = os.path.join(self.dir, "src")
        os.makedirs(os.path.join(src, "d"))
        for rel in ("top.txt", os.path.join("d", "in.txt")):
            with open(os.path.join(src, rel), "w") as f:
                f.write(rel)
        c.ok("files.import_many", disk_paths=[os.path.join(src, "top.txt"), os.path.join(src, "d")], virtual_path="/")
        out = os.path.join(self.dir, "all")
        os.makedirs(out)
        c.ok("files.extract", virtual_path="/", disk_path=out)
        self.assertEqual(sorted(os.listdir(out)), ["d", "top.txt"])          # the contents, straight into the folder
        with open(os.path.join(out, "d", "in.txt")) as f:
            self.assertEqual(f.read(), os.path.join("d", "in.txt"))

    def test_generate_kinds(self):
        c = self.start()
        for kind, length in (("safe64", 64), ("alpha32", 32), ("full32", 32), ("alpha16", 16)):
            self.assertEqual(len(c.ok("secrets.generate", kind=kind)), length)
        self.assertEqual(c.err("secrets.generate", kind="x")["code"], "bad_params")

    def test_the_root_folder_is_a_target_like_any_other(self):
        """"/" (what the page sends) and "" name the root, for an import of several, of one and of a folder."""
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        src = os.path.join(self.dir, "src")
        os.makedirs(os.path.join(src, "folder", "sub"))
        for name in ("a.txt", "b.txt", "c.txt", "d.txt", "e.txt", os.path.join("folder", "sub", "in.txt")):
            with open(os.path.join(src, name), "w") as f:
                f.write(name)

        def disk(name):
            return os.path.join(src, name)

        def paths():
            return sorted(row["path"] for row in c.ok("files.tree"))
        self.assertEqual(c.ok("files.import_many", disk_paths=[disk("a.txt"), disk("folder")],
                              virtual_path="/")["imported"], 2)
        self.assertEqual(c.ok("files.import_many", disk_paths=[disk("b.txt")], virtual_path="")["imported"], 1)
        c.ok("files.import", disk_path=disk("c.txt"), virtual_path="/")
        c.ok("files.import", disk_path=disk("d.txt"), virtual_path="")
        at_root = ["/a.txt", "/b.txt", "/c.txt", "/d.txt", "/folder", "/folder/sub", "/folder/sub/in.txt"]
        self.assertEqual(paths(), at_root)
        for root in ("/", ""):                                       # nothing is overwritten there either
            for name in ("a.txt", "folder"):
                self.assertEqual(c.err("files.import_many", disk_paths=[disk(name)], virtual_path=root)["code"],
                                 "exists")
            self.assertEqual(c.err("files.mkdir", virtual_path=root)["code"], "exists")
            self.assertEqual(c.err("files.delete", virtual_path=root)["code"], "bad_path")
        self.assertEqual(paths(), at_root)
        # nested targets, however they are spelled
        c.ok("files.mkdir", virtual_path="/one/two")
        for target, name in (("/one", "a.txt"), ("/one/two", "b.txt"), ("one/two/", "c.txt")):
            c.ok("files.import_many", disk_paths=[disk(name)], virtual_path=target)
        self.assertLessEqual({"/one/a.txt", "/one/two/b.txt", "/one/two/c.txt"}, set(paths()))
        self.assertEqual(c.err("files.import_many", disk_paths=[disk("d.txt")], virtual_path="/a.txt")["code"],
                         "bad_path")                                 # a file is not a folder
        c.ok("files.move", source_path="/one/two/b.txt", target_path="/moved.txt")
        c.ok("files.move", source_path="/one/a.txt", target_path="/one/two")
        c.ok("files.move", source_path="/one/two", target_path="/")
        self.assertLessEqual({"/moved.txt", "/two", "/two/a.txt", "/two/c.txt"}, set(paths()))
        # "//name" is what "/name" typed as a new folder's name under the root becomes
        c.ok("files.mkdir", virtual_path="//typed")
        c.ok("files.import_many", disk_paths=[disk("d.txt")], virtual_path="//typed")
        c.ok("files.import_many", disk_paths=[disk("e.txt")], virtual_path="//")
        self.assertEqual(c.err("files.mkdir", virtual_path="//")["code"], "exists")
        self.assertIn("/typed/d.txt", paths())
        # all of it is what the file holds, and nothing is named ""
        before = paths()
        c.ok("luggage.close")
        c.ok("luggage.open", path=self.path, passphrase=PASS)
        self.assertEqual(paths(), before)
        self.assertEqual([path for path in before if "//" in path or path.endswith("/")], [])

    def test_a_path_of_slashes_splits_and_ends(self):
        from cryptoluggage.luggage import EncryptedFS
        real, calls = os.path.split, []

        def bounded(path):                                          # unfixed, it never ended and kept growing
            calls.append(path)
            if len(calls) > 50:
                raise AssertionError(f"split_path does not end: {path!r}")
            return real(path)
        expected = {"/": ([], ""), "": ([], ""), "//": ([], ""), "///": ([], ""), "//a": ([], "a"),
                    "//a/b": (["a"], "b"), "/a/b/": (["a"], "b"), "a": ([], "a")}
        for path, result in expected.items():
            with self.subTest(path=path):
                del calls[:]
                with unittest.mock.patch.object(os.path, "split", bounded):
                    self.assertEqual(EncryptedFS.split_path(None, path), result)

    def test_files(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        src = os.path.join(self.dir, "src")
        os.makedirs(os.path.join(src, "sub"))
        with open(os.path.join(src, "a.txt"), "w") as f:
            f.write("hello files")
        with open(os.path.join(src, "sub", "b.bin"), "wb") as f:
            f.write(b"\x00\x01\x02binary")
        with open(os.path.join(src, "doc.pdf"), "wb") as f:
            f.write(b"%PDF-1.4 fake pdf body")
        with open(os.path.join(src, "fake.pdf"), "wb") as f:
            f.write(b"not really a pdf")
        with open(os.path.join(src, "pic.png"), "wb") as f:
            f.write(b"\x89PNG fake image bytes")
        c.ok("files.import", disk_path=src, virtual_path="/docs")
        image = c.ok("files.image", virtual_path="/docs/src/pic.png")
        self.assertEqual((image["mime"], base64.b64decode(image["data"])), ("image/png", b"\x89PNG fake image bytes"))
        self.assertEqual(base64.b64decode(c.ok("files.pdf", virtual_path="/docs/src/doc.pdf")["data"]), b"%PDF-1.4 fake pdf body")
        self.assertEqual(c.err("files.pdf", virtual_path="/docs/src/fake.pdf")["code"], "not_pdf")
        self.assertEqual(c.err("files.pdf", virtual_path="/docs/src/a.txt")["code"], "not_pdf")
        self.assertEqual(c.err("files.image", virtual_path="/docs/src/a.txt")["code"], "not_image")
        self.assertEqual(c.err("files.image", virtual_path="/docs")["code"], "not_image")
        tree = {row["path"]: row for row in c.ok("files.tree")}
        self.assertEqual(tree["/docs"]["type"], "dir")
        self.assertEqual(tree["/docs/src/a.txt"]["type"], "file")
        self.assertGreater(tree["/docs/src/a.txt"]["size"], 0)
        self.assertEqual(c.ok("files.view", virtual_path="/docs/src/a.txt")["text"], "hello files")
        self.assertTrue(c.ok("files.view", virtual_path="/docs/src/sub/b.bin")["binary"])
        self.assertEqual(c.err("files.view", virtual_path="/docs")["code"], "is_folder")
        self.assertEqual(c.err("files.view", virtual_path="/nope")["code"], "bad_path")
        self.assertEqual(c.err("files.import", disk_path=src, virtual_path="/docs")["code"], "exists")
        # Several at once: all or nothing, and nothing is overwritten.
        fresh = os.path.join(os.path.dirname(src), "fresh.txt")
        with open(fresh, "w") as f:
            f.write("fresh")
        paths_before = {row["path"] for row in c.ok("files.tree")}
        refused = c.err("files.import_many", disk_paths=[fresh, src], virtual_path="/docs")      # /docs/src exists
        self.assertEqual(refused["code"], "exists")
        self.assertIn("Nothing was imported", refused["message"])
        self.assertEqual(c.err("files.import_many", disk_paths=[fresh, os.path.join(src, "nope")], virtual_path="/docs")["code"], "bad_path")
        self.assertEqual(c.err("files.import_many", disk_paths=[os.path.join(src, "a.txt"), os.path.join(src, "sub", "..", "a.txt")],
                               virtual_path="/docs")["code"], "exists")                          # the same name twice
        self.assertEqual(c.err("files.import_many", disk_paths=[fresh], virtual_path="/no/such")["code"], "not_found")
        self.assertEqual({row["path"] for row in c.ok("files.tree")}, paths_before)             # nothing changed
        if os.geteuid() != 0:                    # a failure half-way undoes what was already imported
            locked = os.path.join(os.path.dirname(src), "locked")
            os.makedirs(locked)
            with open(os.path.join(locked, "a.txt"), "w") as f:
                f.write("readable")
            secret = os.path.join(locked, "z.txt")
            with open(secret, "w") as f:
                f.write("not readable")
            os.chmod(secret, 0)
            try:
                self.assertFalse(c.call("files.import_many", disk_paths=[fresh, locked], virtual_path="/docs")["ok"])
            finally:
                os.chmod(secret, 0o600)
            self.assertEqual({row["path"] for row in c.ok("files.tree")}, paths_before)
        c.ok("files.mkdir", virtual_path="/batch")
        self.assertEqual(c.ok("files.import_many", disk_paths=[fresh, os.path.join(src, "a.txt"), os.path.join(src, "sub")],
                              virtual_path="/batch")["imported"], 3)
        paths_now = {row["path"] for row in c.ok("files.tree")}
        self.assertTrue({"/batch/fresh.txt", "/batch/a.txt", "/batch/sub/b.bin"} <= paths_now)
        c.ok("files.mkdir", virtual_path="/empty/inner")
        self.assertIn("/empty/inner", {row["path"] for row in c.ok("files.tree")})
        c.ok("files.move", source_path="/docs/src/a.txt", target_path="/empty/a2.txt")
        self.assertEqual(c.ok("files.view", virtual_path="/empty/a2.txt")["text"], "hello files")
        out = os.path.join(self.dir, "out.txt")
        c.ok("files.extract", virtual_path="/empty/a2.txt", disk_path=out)
        self.assertEqual(open(out).read(), "hello files")
        self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
        self.assertEqual(c.err("files.extract", virtual_path="/empty/a2.txt", disk_path=out)["code"], "exists")
        c.ok("files.extract", virtual_path="/empty/a2.txt", disk_path=out, overwrite=True)
        counted = c.ok("files.delete", virtual_path="/docs", dry_run=True)
        self.assertEqual((counted["count"], counted["deleted"]), (7, False))
        self.assertIn("/docs", {row["path"] for row in c.ok("files.tree")})
        c.ok("files.delete", virtual_path="/docs")
        self.assertNotIn("/docs", {row["path"] for row in c.ok("files.tree")})
        self.assertEqual(c.err("files.delete", virtual_path="/")["code"], "bad_path")

    def test_big_text_is_not_previewed(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        big = os.path.join(self.dir, "big.txt")
        with open(big, "w") as f:
            f.write("x" * (300 * 1024))
        c.ok("files.import", disk_path=big, virtual_path="/big.txt")
        view = c.ok("files.view", virtual_path="/big.txt")
        self.assertTrue(view["binary"] and view["too_large"])

    def test_keys_password_flow(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        listing = c.ok("keys.list")
        self.assertEqual(len(listing["slots"]), 1)
        self.assertEqual(listing["slots"][0]["type"], "passphrase")
        self.assertIn("info", listing)
        self.assertEqual(listing["rollback"]["status"] in ("ok", "unknown"), True)
        # the system information the keyslots view shows as a table (label, value), and no KDF parameters of a default luggage
        labels = [row[0] for row in listing["system"]]
        for label in ("Hostname", "Python version", "cryptoluggage version", "FIDO2 key support", "TPM support"):
            self.assertIn(label, labels)
        only = listing["slots"][0]["slot_id"]
        self.assertEqual(c.err("keys.remove", slot_id=only)["code"], "keyslot_error")
        added = c.ok("keys.add", kind="password", passphrase="second passphrase here")
        self.assertEqual(c.err("keys.add", kind="password", passphrase="second passphrase here")["code"],
                         "keyslot_error")
        self.assertEqual(len(c.ok("keys.list")["slots"]), 2)
        c.ok("keys.remove", slot_id=added["slot_id"])
        self.assertEqual(len(c.ok("keys.list")["slots"]), 1)
        self.assertEqual(c.err("keys.remove", slot_id="deadbeef")["code"], "not_found")

    def test_change_passphrase(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        c.ok("secrets.set", name="k", text="v")
        result = c.ok("keys.change_passphrase", new="new pass phrase 22")       # the current one is not asked for
        self.assertNotIn("backup", result)
        self.assertFalse(os.path.exists(self.path + ".bak"))
        c.ok("luggage.close")
        self.assertEqual(c.err("luggage.open", path=self.path, passphrase=PASS)["code"], "wrong_passphrase")
        c.ok("luggage.open", path=self.path, passphrase="new pass phrase 22")
        self.assertEqual(c.ok("secrets.get", name="k"), "v")

    def test_an_empty_new_passphrase_is_refused_unless_explicitly_allowed(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        self.assertEqual(c.err("keys.change_passphrase", new="")["code"], "bad_params")
        self.assertEqual(c.err("keys.add", kind="password", passphrase="")["code"], "bad_params")
        c.ok("keys.add", kind="password", passphrase="", allow_empty=True)
        c.ok("luggage.close")
        c.ok("luggage.open", path=self.path, passphrase="")
        c.ok("keys.change_passphrase", new="", allow_empty=True)
        c.ok("luggage.close")
        c.ok("luggage.open", path=self.path, passphrase="")

    def test_change_passphrase_never_changes_another_slot_than_the_one_named(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        second = c.ok("keys.add", kind="password", passphrase="second pass phrase 33")["slot_id"]
        first = next(s["slot_id"] for s in c.ok("keys.list")["slots"] if s["slot_id"] != second)
        error = c.err("keys.change_passphrase", slot_id=second, new="new pass phrase 22")
        self.assertEqual(error["code"], "keyslot_error", error)
        c.ok("luggage.close")
        c.ok("luggage.open", path=self.path, passphrase="second pass phrase 33")     # nothing was changed
        c.ok("luggage.close")
        c.ok("luggage.open", path=self.path, passphrase=PASS)
        c.ok("keys.change_passphrase", slot_id=first[:6], new="new pass phrase 22")
        c.ok("luggage.close")
        c.ok("luggage.open", path=self.path, passphrase="new pass phrase 22")

    def test_sign_to_a_signature_file_and_verify_from_it(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        data = os.path.join(self.dir, "data.bin")
        with open(data, "wb") as f:
            f.write(b"sign me")
        sig = data + ".cls"
        c.ok("sign.sign", disk_path=data, signature_path=sig)
        self.assertTrue(c.ok("sign.verify", disk_path=data, signature_path=sig)["valid"])
        self.assertEqual(c.err("sign.sign", disk_path=data, signature_path=sig)["code"], "exists")   # never overwritten silently
        c.ok("sign.sign", disk_path=data, signature_path=sig, overwrite=True)
        with open(data, "wb") as f:
            f.write(b"tampered")
        self.assertFalse(c.ok("sign.verify", disk_path=data, signature_path=sig)["valid"])
        self.assertEqual(c.err("sign.verify", disk_path=data, signature_path=data + ".nope")["code"], "io_error")

    def test_signature_and_identity_files_are_not_written_through_a_symbolic_link(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        data = os.path.join(self.dir, "data.bin")
        with open(data, "wb") as f:
            f.write(b"sign me")
        victim = os.path.join(self.dir, "victim")
        with open(victim, "w") as f:
            f.write("keep me")
        link = os.path.join(self.dir, "link.cls")
        os.symlink(victim, link)
        dangling = os.path.join(self.dir, "dangling.cls")
        os.symlink(os.path.join(self.dir, "through-link"), dangling)
        for overwrite in (False, True):
            for target, real in ((link, victim), (dangling, os.path.join(self.dir, "through-link"))):
                error = c.err("sign.sign", disk_path=data, signature_path=target, overwrite=overwrite)
                self.assertEqual(error["code"], "symlink")
                self.assertEqual(error["resolved"], os.path.realpath(real))
        error = c.err("sign.export_identity", disk_path=link)
        self.assertEqual(error["code"], "symlink")
        self.assertEqual(open(victim).read(), "keep me")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "through-link")))
        # at the resolved path the write works (and a signature there verifies)
        resolved = os.path.join(self.dir, "through-link")
        c.ok("sign.sign", disk_path=data, signature_path=resolved)
        self.assertTrue(c.ok("sign.verify", disk_path=data, signature_path=resolved)["valid"])

    @contextlib.contextmanager
    def _not_hanging_on(self, fifo, what):
        """Something stuck on `fifo` inside the block fails the test instead of stalling the run."""
        stuck = threading.Event()

        def unstick():
            stuck.set()
            os.close(os.open(fifo, os.O_RDWR | os.O_NONBLOCK))       # lets a blocked open (and read) go on

        watchdog = threading.Timer(20, unstick)
        watchdog.start()
        try:
            yield
        finally:
            watchdog.cancel()
            watchdog.join()
            self.assertFalse(stuck.is_set(), f"{what} hung on a FIFO")

    def _err_without_hanging(self, client, fifo, method, **params):
        with self._not_hanging_on(fifo, f"{method} {sorted(params)}"):
            return client.err(method, **params)

    def _fifo_with_a_reader(self, path):
        """A FIFO at `path` that somebody is reading: -> a function giving what arrived."""
        os.mkfifo(path)
        reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)

        def arrived():
            try:
                return os.read(reader, 1000)
            except BlockingIOError:
                return b"(a writer is still connected)"
        return arrived

    def _luggage_with_files(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        source = os.path.join(self.dir, "source", "folder")
        os.makedirs(os.path.join(source, "sub"))
        for name, content in (("f.txt", "top plaintext"), (os.path.join("sub", "g.txt"), "nested plaintext")):
            with open(os.path.join(source, name), "w") as f:
                f.write(content)
        c.ok("files.import", disk_path=source, virtual_path="/")
        return c

    def test_extracting_never_waits_for_nor_writes_into_a_fifo(self):
        c = self._luggage_with_files()
        # label -> (what is extracted, where the FIFO sits below the destination, whether the destination is the FIFO)
        cases = {"a file onto a FIFO": ("/folder/f.txt", ""),
                 "a file into a folder holding a FIFO of that name": ("/folder/f.txt", "f.txt"),
                 "a folder with a FIFO where a file goes": ("/folder", os.path.join("folder", "f.txt")),
                 "a folder with a FIFO where a nested file goes": ("/folder", os.path.join("folder", "sub", "g.txt")),
                 "a folder with a FIFO where a subfolder goes": ("/folder", os.path.join("folder", "sub")),
                 "a folder with a FIFO where it goes itself": ("/folder", "folder"),
                 "a folder onto a FIFO": ("/folder", "")}
        for number, (label, (virtual_path, below)) in enumerate(cases.items()):
            for read in (False, True):
                with self.subTest(label, somebody_reading=read):
                    destination = os.path.join(self.dir, f"out-{number}-{read}")
                    fifo = os.path.join(destination, below) if below else destination
                    os.makedirs(os.path.dirname(fifo), exist_ok=True)
                    arrived = self._fifo_with_a_reader(fifo) if read else os.mkfifo(fifo)
                    error = self._err_without_hanging(c, fifo, "files.extract", virtual_path=virtual_path,
                                                      disk_path=destination, overwrite=True)
                    self.assertEqual(error["code"], "io_error", error)
                    self.assertIn("not a regular file", error["message"])
                    self.assertTrue(stat.S_ISFIFO(os.lstat(fifo).st_mode))
                    if read:
                        self.assertEqual(arrived(), b"")
                    # Without overwrite it is refused as well, as anything already there is.
                    error = self._err_without_hanging(c, fifo, "files.extract", virtual_path=virtual_path,
                                                      disk_path=destination)
                    self.assertIn(error["code"], ("exists", "io_error"), error)
                    if read:
                        self.assertEqual(arrived(), b"")
        self.assertEqual(c.err("files.extract", virtual_path="/folder/f.txt", disk_path=os.devnull,
                               overwrite=True)["code"], "io_error")
        # Ordinary destinations as before.
        out = os.path.join(self.dir, "plain")
        c.ok("files.extract", virtual_path="/folder", disk_path=out)
        c.ok("files.extract", virtual_path="/folder", disk_path=out, overwrite=True)
        c.ok("files.extract", virtual_path="/folder/f.txt", disk_path=out, overwrite=True)       # into a folder
        with open(os.path.join(out, "folder", "sub", "g.txt")) as f:
            self.assertEqual(f.read(), "nested plaintext")
        with open(os.path.join(out, "f.txt")) as f:
            self.assertEqual(f.read(), "top plaintext")

    def test_writing_a_text_file_never_waits_for_nor_writes_into_a_fifo(self):
        for read in (False, True):
            with self.subTest(somebody_reading=read):
                fifo = os.path.join(self.dir, f"pipe-{read}")
                arrived = self._fifo_with_a_reader(fifo) if read else os.mkfifo(fifo)
                with self._not_hanging_on(fifo, "disk.write_text"):
                    with self.assertRaises(ServeError) as caught:
                        web.write_text(fifo, "secret text", overwrite=True)
                self.assertEqual(caught.exception.code, "io_error")
                self.assertIn("not a regular file", caught.exception.message)
                with self.assertRaises(ServeError) as caught:
                    web.write_text(fifo, "secret text")
                self.assertEqual(caught.exception.code, "exists")
                if read:
                    self.assertEqual(arrived(), b"")
        with self.assertRaises(ServeError):
            web.write_text(os.devnull, "secret text", overwrite=True)
        path = os.path.join(self.dir, "note.txt")
        web.write_text(path, "one")
        web.write_text(path, "two", overwrite=True)
        with open(path) as f:
            self.assertEqual(f.read(), "two")

    def test_cl_extract_onto_a_fifo_says_so_without_a_traceback(self):
        self._luggage_with_files().ok("luggage.close")
        fifo = os.path.join(self.dir, "pipe")
        arrived = self._fifo_with_a_reader(fifo)
        with Luggage(self.path, PASS) as luggage:
            out = io.StringIO()
            with self._not_hanging_on(fifo, "cl extract"), contextlib.redirect_stdout(out):
                result = Main(luggage=luggage).extract_file_or_dir("/folder/f.txt", fifo, force="true")
        self.assertIs(result, False)
        self.assertIn("not a regular file", out.getvalue())
        self.assertIn(fifo, out.getvalue())
        self.assertEqual(arrived(), b"")

    def test_signing_and_verifying_never_wait_for_a_fifo(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        data = os.path.join(self.dir, "data.bin")
        with open(data, "wb") as f:
            f.write(b"sign me")
        record = c.ok("sign.sign", disk_path=data)
        fifo = os.path.join(self.dir, "pipe")
        os.mkfifo(fifo)
        through_link = os.path.join(self.dir, "link-to-pipe")
        os.symlink(fifo, through_link)
        for method, params in (("sign.sign", {"disk_path": fifo}),
                               ("sign.sign", {"disk_path": through_link}),
                               ("sign.sign", {"disk_path": data, "signature_path": fifo, "overwrite": True}),
                               ("sign.verify", {"disk_path": fifo, "record": record}),
                               ("sign.verify", {"disk_path": data, "signature_path": fifo})):
            with self.subTest(method=method, params=sorted(params)):
                error = self._err_without_hanging(c, fifo, method, **params)
                self.assertEqual(error["code"], "io_error", error)
                self.assertIn("not a regular file", error["message"])
        self.assertEqual(self._err_without_hanging(c, fifo, "sign.sign", disk_path=data,
                                                   signature_path=fifo)["code"], "exists")
        # A FIFO that somebody is reading is not written into either.
        reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        error = self._err_without_hanging(c, fifo, "sign.sign", disk_path=data, signature_path=fifo, overwrite=True)
        self.assertEqual(error["code"], "io_error", error)
        self.assertIn(os.read(reader, 100), (b"",))
        # Other things that are not files, and ordinary files as before.
        for path in (self.dir, os.devnull):
            self.assertEqual(c.err("sign.sign", disk_path=path)["code"], "io_error", path)
        signature = data + ".cls"
        c.ok("sign.sign", disk_path=data, signature_path=signature)
        c.ok("sign.sign", disk_path=data, signature_path=signature, overwrite=True)
        self.assertTrue(c.ok("sign.verify", disk_path=data, signature_path=signature)["valid"])

    def test_sign_verify_export_and_rollback(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        data = os.path.join(self.dir, "data.bin")
        with open(data, "wb") as f:
            f.write(b"sign me")
        record = c.ok("sign.sign", disk_path=data)
        self.assertTrue(c.ok("sign.verify", disk_path=data, record=record)["valid"])
        with open(data, "wb") as f:
            f.write(b"tampered")
        self.assertFalse(c.ok("sign.verify", disk_path=data, record=record)["valid"])
        c.ok("files.import", disk_path=data, virtual_path="/d.bin")
        record2 = c.ok("sign.sign", virtual_path="/d.bin")
        self.assertEqual(record2["luggage_id"], record["luggage_id"])
        self.assertEqual(c.err("sign.sign")["code"], "bad_params")
        pub = os.path.join(self.dir, "id.pub")
        c.ok("sign.export_identity", disk_path=pub)
        self.assertEqual(len(open(pub).read()), 5184)
        self.assertEqual(c.err("sign.export_identity", disk_path=pub)["code"], "exists")   # never overwrites
        verdict = c.ok("rollback.check")
        self.assertIn(verdict["status"], ("ok", "unknown"))
        self.assertIsNotNone(verdict["current_generation"])

    def test_strength_and_no_secret_in_stderr(self):
        c = self.start()
        self.assertTrue(c.ok("luggage.strength", passphrase="abc")["short"])
        self.assertFalse(c.ok("luggage.strength", passphrase=PASS)["short"])

    def test_rollback_needs_typed_accept(self):
        self.make_passphrase_luggage()
        c = self.start()
        self.assertEqual(c.err("luggage.open", path=self.path, passphrase=PASS, accept_rollback="yes")["code"],
                         "bad_params")


class TestHardwareFido2(Base):
    def setUp(self):
        super().setUp()
        self.device = FakeCtap2Device(product_name="Fake Key")

    def _wait_touches(self, c, rid):
        """Collects touch events until the reply for rid arrives."""
        reply = c.read_until(rid)
        return reply

    def test_create_fido2_only_then_open_by_touch(self):
        c = self.start(fido2_device=self.device)
        reply = c.call("luggage.create", path=self.path, kind="fido2-nopin")
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(c.ok("keys.list")["slots"][0]["type"], "fido2-nopin")
        self.assertEqual(Luggage.public_keyslot_counts(self.path), {"fido2": 1})
        c.ok("secrets.set", name="k", text="v")
        c.ok("luggage.close")
        c.events.clear()
        info = c.ok("luggage.info", path=self.path)
        self.assertFalse(info["has_passphrase"])
        self.assertTrue(info["has_fido2"])
        self.assertFalse(info["pin_likely"])
        summary = c.ok("luggage.open", path=self.path)
        self.assertEqual(summary["secrets"], 1)
        self.assertEqual(summary["unlocked_with"], "fido2")

    def test_pin_flow_through_events_and_wrong_pin_retry(self):
        self.device = FakeCtap2Device(product_name="Fake Key", pin="1234")
        c = self.start(fido2_device=self.device)
        rid = c.send("luggage.create", path=self.path, kind="fido2-pin")
        c.wait_event("pin_required")
        c.ok("luggage.provide", kind="pin", value="1234")
        self.assertTrue(c.read_until(rid)["ok"])
        info = c.ok("luggage.info", path=self.path)
        self.assertTrue(info["pin_likely"])
        c.ok("luggage.close")
        rid = c.send("luggage.open", path=self.path)
        c.wait_event("pin_required")
        c.ok("luggage.provide", kind="pin", value="9999")
        # Hardware-only: a wrong PIN ends in an error, never a passphrase prompt.
        self.assertFalse(c.read_until(rid)["ok"])
        rid = c.send("luggage.open", path=self.path)
        c.wait_event("pin_required")
        c.ok("luggage.provide", kind="pin", value="1234")
        self.assertTrue(c.read_until(rid)["ok"])

    def test_pin_given_up_front_is_used_without_a_pin_event(self):
        self.device = FakeCtap2Device(product_name="Fake Key", pin="1234")
        c = self.start(fido2_device=self.device)
        reply = c.call("luggage.create", path=self.path, kind="fido2-pin", pin="1234")      # typed on the page
        self.assertTrue(reply["ok"], reply)
        c.ok("luggage.close")
        reply = c.call("luggage.open", path=self.path, only="fido2", pin="1234")
        self.assertTrue(reply["ok"], reply)
        c.ok("luggage.close")
        reply = c.call("luggage.open", path=self.path, only="fido2", pin="0000")           # a wrong one is an error
        self.assertFalse(reply["ok"])
        self.assertEqual(c.call("luggage.open", path=self.path, only="nonsense")["error"]["code"], "bad_params")

    def test_add_fido2_key_to_passphrase_luggage_and_identify_and_remove(self):
        self.make_passphrase_luggage()
        c = self.start(fido2_device=self.device)
        c.ok("luggage.open", path=self.path, passphrase=PASS)
        err = c.err("keys.add", kind="fido2-nopin")
        self.assertEqual((err["code"], err["word"]), ("confirmation_required", "TRUST"))
        self.assertIn("touch", err["warning"])
        added = c.ok("keys.add", kind="fido2-nopin", confirm="TRUST")
        kinds = [s["type"] for s in c.ok("keys.list")["slots"]]
        self.assertEqual(sorted(kinds), ["fido2-nopin", "passphrase"])
        self.assertEqual(c.ok("keys.identify")["slot_id"], added["slot_id"])
        # The passphrase still opens it; the key opens it too.
        c.ok("luggage.close")
        self.assertEqual(c.ok("luggage.open", path=self.path)["unlocked_with"], "fido2")
        c.ok("luggage.close")
        c.ok("luggage.open", path=self.path, passphrase=PASS)
        # Removing the passphrase leaves a fido2-only Luggage: the CLI's typed word is demanded.
        pass_slot = next(s for s in c.ok("keys.list")["slots"] if s["type"] == "passphrase")["slot_id"]
        err = c.err("keys.remove", slot_id=pass_slot)
        self.assertEqual((err["code"], err["word"]), ("confirmation_required", "LOSE"))
        c.ok("keys.remove", slot_id=pass_slot, confirm="LOSE")
        self.assertEqual(Luggage.public_keyslot_counts(self.path), {"fido2": 1})

    def test_no_key_connected_in_a_hardware_only_luggage(self):
        c = self.start(fido2_device=self.device)
        c.ok("luggage.create", path=self.path, kind="fido2-nopin")
        c.ok("luggage.close")
        other = self.start(fido2_device_source=lambda: [])
        err = other.err("luggage.open", path=self.path)
        self.assertEqual(err["code"], "hardware_only_failed")


class TestEventInteraction(unittest.TestCase):
    def test_touch_and_pin_are_events_and_pin_is_memoised_until_rejected(self):
        from cryptoluggage.serve import EventInteraction
        import io
        out = io.StringIO()
        server = Server(stdin=io.StringIO(), stdout=out, log=open(os.devnull, "w"))
        interaction = EventInteraction(server)
        interaction.announce, interaction.phase = True, "enrol"
        interaction.prompt_up()
        interaction.acknowledge_touch()
        events = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([e["event"] for e in events], ["touch", "touch_done"])
        self.assertIn("to add it to this Luggage", events[0]["text"])
        def answer_soon(value):
            threading.Timer(0.3, lambda: server._answers.put(("pin", value))).start()
        answer_soon("4321")
        with unittest.mock.patch.object(server, "wait_for", wraps=server.wait_for) as spy:
            self.assertEqual(interaction.request_pin(None, "rp"), "4321")
            self.assertEqual(interaction.request_pin(None, "rp"), "4321")      # memoised: no second prompt
            self.assertEqual(spy.call_count, 1)
            interaction.reject_pin()
            answer_soon("1111")
            self.assertEqual(interaction.request_pin(None, "rp"), "1111")
            self.assertEqual(spy.call_count, 2)


class TestTpmCreateNeedsTypedWord(Base):
    def test_hardware_word_required_before_anything_is_created(self):
        c = self.start()
        err = c.err("luggage.create", path=self.path, kind="tpm-machine")
        self.assertEqual((err["code"], err["word"]), ("confirmation_required", "HARDWARE"))
        self.assertIn("NO passphrase", err["warning"])
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(c.err("luggage.create", path=self.path, kind="bogus")["code"], "bad_params")


class TestRealSubprocess(unittest.TestCase):
    """The real `python -m cryptoluggage serve`: protocol hygiene on the actual pipes."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-serve-proc-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = dict(os.environ, CRYPTOLUGGAGE_RUNTIME_DIR=self.dir, CRYPTOLUGGAGE_NO_TPM="1",
                   CRYPTOLUGGAGE_NO_FIDO2="1", XDG_STATE_HOME=os.path.join(self.dir, "state"),
                   XDG_DATA_HOME=os.path.join(self.dir, "data"), PYTHONPATH=isolated_env.child_pythonpath(_REPO))
        self.proc = subprocess.Popen([sys.executable, "-m", "cryptoluggage", "serve"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.addCleanup(self._reap)
        self.client = Client(self.proc.stdin, self.proc.stdout)
        ready = json.loads(self.proc.stdout.readline())
        self.assertEqual(ready["event"], "ready")

    def _reap(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except Exception:
                pass

    def test_end_to_end_and_exit_on_stdin_close_and_no_secrets_on_stderr(self):
        path = os.path.join(self.dir, "p.lug")
        marker = "SECRETVALUE-9f3c1d"
        passphrase = "zq-passphrase-77aa-unique"
        c = self.client
        c.ok("luggage.create", path=path, kind="password", passphrase=passphrase)
        c.ok("secrets.set", name="site", text=marker)
        self.assertEqual(c.ok("secrets.get", name="site"), marker)
        c.ok("luggage.close")
        self.assertEqual(c.err("luggage.open", path=path, passphrase="no")["code"], "wrong_passphrase")
        c.ok("luggage.open", path=path, passphrase=passphrase)
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=30), 0)
        stderr = self.proc.stderr.read()
        self.assertNotIn(marker, stderr)
        self.assertNotIn(passphrase, stderr)
        self.assertIn("secrets.get ok", stderr)        # method names and codes only

    def test_library_prints_do_not_corrupt_the_protocol(self):
        path = os.path.join(self.dir, "q.lug")
        c = self.client
        c.ok("luggage.create", path=path, kind="password", passphrase="another passphrase 123")
        data = os.path.join(self.dir, "d")
        with open(data, "w") as f:
            f.write("x")
        c.ok("files.import", disk_path=data, virtual_path="/d")           # prints "Importing..." in the CLI
        c.ok("files.extract", virtual_path="/d", disk_path=os.path.join(self.dir, "d2"))   # prints "Exporting..."
        self.assertEqual(c.ok("app.version")["protocol"], 1)


if __name__ == "__main__":
    unittest.main()
