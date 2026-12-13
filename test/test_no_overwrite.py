#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Nothing that makes a new Luggage file replaces, deletes, truncates or writes through anything that is already
there - whether it was there before the operation or was put there while it ran.

For every way of making one (library, `cl`, `cl serve`, the web session, backup, clone, compaction, the rename of the
old GUI luggage, the legacy migration script's backup): a file, a directory, a FIFO, a symbolic link (to a victim file,
dangling, to a directory) at the target is refused, and afterwards the target and what a link there leads to are
byte for byte what they were.

Only the software security key and the fake TPM are used.
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import io
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import test_tpmd
import test_web as tw
from fake_fido2 import FakeCtap2Device
from fake_webauthn import FakeBrowserPasskeys

import cryptoluggage
from cryptoluggage import Luggage, serve, web
from cryptoluggage import __main__ as cli
from cryptoluggage import luggage as library
from cryptoluggage.fido2_keyslot import Fido2Factor
from cryptoluggage.luggage import OverwriteRefuseError

if sys.platform == "win32":                  # these are about what POSIX leaves on disk (FIFOs, links, modes, SIGALRM)
    raise unittest.SkipTest("POSIX file-system hazards: not run on Windows")

_REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PASS = "correct horse battery staple 1"
SERVE_KINDS = ("password", "none", "passkey", "fido2-nopin", "fido2-pin", "tpm-machine", "tpm-os")


def cheap_create_new(path, passphrase, **kwargs):
    """create_new with the smallest Argon2id cost the library takes (the cost is not what is tested)."""
    return Luggage._create_new_for_tests(path=path, passphrase=passphrase, format_version=kwargs.get("format_version"),
                                         argon2_memory_cost_kib=8 * 1024, argon2_time_cost=1, argon2_parallelism=1)


def instead(owner, name, behaviour):
    """owner.name replaced by a plain function (a MagicMock cannot stand for a method of Main: its constructor reads
    the registration marks of its methods). `.calls` counts how often it was reached."""
    def replacement(*args, **kwargs):
        replacement.calls += 1
        return behaviour()
    replacement.calls = 0

    @contextlib.contextmanager
    def patched():
        with unittest.mock.patch.object(owner, name, replacement):
            yield replacement
    return patched()


def pw(text=PASS):
    return bytearray(text.encode())


def look(path):
    """What is at `path` itself: type, inode, permissions and content (of a link: where it leads; of a directory: its
    names)."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode):
        content = os.readlink(path)
    elif stat.S_ISREG(info.st_mode):
        with open(path, "rb") as handle:
            content = handle.read()
    elif stat.S_ISDIR(info.st_mode):
        content = tuple((name, look(os.path.join(path, name))) for name in sorted(os.listdir(path)))
    else:
        content = None
    return (stat.S_IFMT(info.st_mode), info.st_ino, stat.S_IMODE(info.st_mode), content)


class Base(test_tpmd.FakeTpmTestCase):
    KEEP = ()              # names in the place that belong to a test's set-up, not to one case

    @contextlib.contextmanager
    def subTest(self, msg=None, **params):
        """Every case starts clean, also after one that failed (else its leftovers would fail the next ones)."""
        with super().subTest(msg, **params):
            try:
                yield
            finally:
                self.clear()

    def setUp(self):
        super().setUp()
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="cl-noover-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.place = os.path.join(self.dir, "place")            # where new luggages are made
        self.outside = os.path.join(self.dir, "outside")        # what links lead to
        os.makedirs(self.place)
        os.makedirs(os.path.join(self.outside, "a directory"))
        os.makedirs(os.path.join(self.dir, "run"), mode=0o700)
        self.victim = os.path.join(self.outside, "victim")
        with open(self.victim, "wb") as handle:
            handle.write(b"precious bytes")
        self.empty_victim = os.path.join(self.outside, "empty victim")      # what sqlite would happily fill
        open(self.empty_victim, "wb").close()
        self.target = os.path.join(self.place, "new.lug")
        env = unittest.mock.patch.dict(os.environ, {
            "CRYPTOLUGGAGE_RUNTIME_DIR": os.path.join(self.dir, "run"), "CRYPTOLUGGAGE_NO_TPM": ""})
        env.start()
        self.addCleanup(env.stop)
        patch = unittest.mock.patch.object(Luggage, "create_new", side_effect=cheap_create_new)
        patch.start()
        self.addCleanup(patch.stop)

    def plants(self):
        """name -> a function that puts something at a path."""
        def write(content):
            def plant(path):
                with open(path, "wb") as handle:
                    handle.write(content)
            return plant

        def link(to):
            return lambda path: os.symlink(to, path)
        return {"a file": write(b"someone's file"), "an empty file": write(b""), "a directory": os.mkdir,
                "a FIFO": os.mkfifo, "a link to a file": link(self.victim),
                "a link to an empty file": link(self.empty_victim),
                "a dangling link": link(os.path.join(self.outside, "not there")),
                "a link to a directory": link(os.path.join(self.outside, "a directory"))}

    def clear(self):
        with open(self.victim, "wb") as handle:
            handle.write(b"precious bytes")
        open(self.empty_victim, "wb").close()
        for name in os.listdir(self.outside):
            if name not in ("victim", "empty victim", "a directory"):
                os.remove(os.path.join(self.outside, name))
        for name in os.listdir(os.path.join(self.outside, "a directory")):
            os.remove(os.path.join(self.outside, "a directory", name))
        for name in os.listdir(self.place):
            if name in self.KEEP:
                continue
            path = os.path.join(self.place, name)
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.remove(path)

    def state(self):
        """Everything in the place and everything outside it a link could reach."""
        return look(self.place), look(self.outside)

    @contextlib.contextmanager
    def refused_and_untouched(self, plant, path=None):
        """`plant` something now; the body must leave everything as that made it."""
        plant(path or self.target)
        before = self.state()
        yield
        self.assertEqual(self.state(), before)

    def assert_only(self, *names):
        self.assertEqual(sorted(os.listdir(self.place)), sorted(names))


class TestCreateNew(Base):
    def makers(self):
        return {"format 2": lambda path: cheap_create_new(path, pw()),
                "format 1": lambda path: Luggage._create_new_for_tests(path, pw(), format_version=1, kdf="pbkdf2",
                                                                       allow_pbkdf2=True)}

    def test_whatever_is_at_the_target_is_refused_and_left(self):
        for version, make in self.makers().items():
            for name, plant in self.plants().items():
                with self.subTest(version=version, what=name):
                    with self.refused_and_untouched(plant):
                        with self.assertRaises(FileExistsError):
                            make(self.target)

    def test_leftover_side_files_are_refused_and_left(self):
        for version, make in self.makers().items():
            for suffix in ("-journal", "-wal", "-shm"):
                for name, plant in self.plants().items():
                    with self.subTest(version=version, suffix=suffix, what=name):
                        with self.refused_and_untouched(plant, self.target + suffix):
                            with self.assertRaises(FileExistsError):
                                make(self.target)
    
    def test_a_backup_file_next_to_it_is_never_touched(self):
        with self.refused_and_untouched(self.plants()["a file"], self.target + ".bak"):
            with unittest.mock.patch.object(Luggage, "_create_new_v2_bootstrap", side_effect=RuntimeError("fails")):
                with self.assertRaises(RuntimeError):
                    cheap_create_new(self.target, pw())

    def during(self, plant, path, moment):
        """A patch that plants at `path` while a creation runs: "writing" (before sqlite has written the database) or
        "publishing" (after the last look, right before the file gets its name)."""
        planted = []

        def once():
            if not planted:
                plant(path)
                planted.append(self.state())
        if moment == "writing":
            real = Luggage._create_new_v2_bootstrap.__func__

            def bootstrap(cls, *args, **kwargs):
                once()
                return real(cls, *args, **kwargs)
            return planted, unittest.mock.patch.object(Luggage, "_create_new_v2_bootstrap", classmethod(bootstrap))
        real_link = os.link

        def link(source, destination, **kwargs):
            if destination == self.target:
                once()
            return real_link(source, destination, **kwargs)
        return planted, unittest.mock.patch.object(library.os, "link", link)

    def test_put_there_while_it_is_being_made(self):
        for moment in ("writing", "publishing"):
            for name, plant in self.plants().items():
                with self.subTest(moment=moment, what=name):
                    planted, patch = self.during(plant, self.target, moment)
                    with patch, self.assertRaises(FileExistsError):
                        cheap_create_new(self.target, pw())
                    self.assertEqual(len(planted), 1, "nothing was planted: the seam is gone")
                    after = self.state()
                    # only the draft's own directory may differ: it is gone
                    self.assertEqual(self.without_drafts(after), self.without_drafts(planted[0]))
                    self.assert_only("new.lug")

    @staticmethod
    def without_drafts(state):
        place, outside = state
        kind, inode, mode, names = place
        return [(n, v) for n, v in names if not n.startswith(".")], outside

    def test_a_side_file_put_there_while_it_is_being_made(self):
        for moment in ("writing", "publishing"):
            for name in ("a file", "a link to a file", "a dangling link"):
                with self.subTest(moment=moment, what=name):
                    planted, patch = self.during(self.plants()[name], self.target + "-journal", moment)
                    with patch, self.assertRaises(FileExistsError):
                        cheap_create_new(self.target, pw())
                    self.assertEqual(len(planted), 1)
                    self.assertEqual(self.without_drafts(self.state()), self.without_drafts(planted[0]))
                    self.assert_only("new.lug-journal")                          # and no luggage

    def test_without_hard_links(self):
        no_links = unittest.mock.patch.object(library.os, "link", side_effect=PermissionError(1, "no hard links"))
        with no_links:
            for name, plant in self.plants().items():
                with self.subTest(what=name):
                    with self.refused_and_untouched(plant):
                        with self.assertRaises(FileExistsError):
                            cheap_create_new(self.target, pw())
            cheap_create_new(self.target, pw()).close()
        self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o600)
        self.assert_only("new.lug")

    def test_the_result_is_private_and_nothing_else_is_left(self):
        with cheap_create_new(self.target, pw()) as made:
            self.assertEqual(made.path, self.target)
            made.secrets["a"] = "b"
        self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o600)
        self.assertEqual(os.stat(self.target).st_nlink, 1)
        self.assert_only("new.lug")

    def test_a_creation_that_fails_leaves_nothing(self):
        for seam in ("_create_new_v2_bootstrap", "_open"):
            with self.subTest(failing=seam):
                with unittest.mock.patch.object(Luggage, seam, side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        cheap_create_new(self.target, pw())
                self.assert_only()

    def test_a_creation_that_fails_after_the_file_was_replaced_leaves_the_replacement(self):
        other = os.path.join(self.outside, "other")
        with open(other, "wb") as handle:
            handle.write(b"somebody else's file")

        def replaced(*args, **kwargs):
            os.replace(other, self.target)
            raise RuntimeError("the open fails")
        with unittest.mock.patch.object(Luggage, "_open", side_effect=replaced):
            with self.assertRaises(RuntimeError):
                cheap_create_new(self.target, pw())
        with open(self.target, "rb") as handle:
            self.assertEqual(handle.read(), b"somebody else's file")

    def read_target(self):
        with open(self.target, "rb") as handle:
            return handle.read()

    def test_the_same_inode_with_other_content_is_not_ours(self):
        """What a reused inode number looks like, and what another program writing into the same file leaves."""
        def rewritten(*args, **kwargs):
            with open(self.target, "wb") as handle:
                handle.write(b"somebody else's content")
            raise RuntimeError("the open fails")
        with unittest.mock.patch.object(Luggage, "_open", side_effect=rewritten):
            with self.assertRaises(RuntimeError):
                cheap_create_new(self.target, pw())
        self.assertEqual(self.read_target(), b"somebody else's content")

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "needs /proc/self/fd")
    def test_the_published_file_is_held_open_until_the_clean_up_has_decided(self):
        """While it is open, its inode number cannot be given to a file made in its place."""
        def holds(identity):
            found = 0
            for name in os.listdir("/proc/self/fd"):
                try:
                    info = os.fstat(int(name))
                except OSError:
                    continue
                found += (info.st_dev, info.st_ino) == identity
            return found
        for links in ("hard links", "no hard links"):
            with self.subTest(links=links):
                seen = {}

                def replaced(*args, **kwargs):
                    info = os.lstat(self.target)
                    seen["identity"] = (info.st_dev, info.st_ino)
                    os.remove(self.target)                           # nothing of the library's has it open now ...
                    seen["held"] = holds(seen["identity"])           # ... but for the record of the publication
                    with open(self.target, "wb") as handle:
                        handle.write(b"somebody else's file")
                    seen["newcomer"] = os.lstat(self.target).st_ino
                    raise RuntimeError("the open fails")
                linking = (contextlib.nullcontext() if links == "hard links" else
                           unittest.mock.patch.object(library.os, "link",
                                                      side_effect=PermissionError(1, "no hard links")))
                with linking, unittest.mock.patch.object(Luggage, "_open", side_effect=replaced):
                    with self.assertRaises(RuntimeError):
                        cheap_create_new(self.target, pw())
                self.assertEqual(seen["held"], 1)
                self.assertNotEqual(seen["newcomer"], seen["identity"][1])
                self.assertEqual(self.read_target(), b"somebody else's file")
                self.assertEqual(holds(seen["identity"]), 0)         # and let go afterwards

    def test_a_copy_without_hard_links_removes_only_what_it_wrote(self):
        no_links = unittest.mock.patch.object(library.os, "link", side_effect=PermissionError(1, "no hard links"))

        def half_then_fails(source, target, *args):
            target.write(source.read(1000))
            raise OSError(28, "No space left on device")

        def another_writes_then_fails(source, target, *args):
            with open(self.target, "wb") as handle:                  # the same file, no longer our content
                handle.write(b"somebody else's content")
            raise OSError(28, "No space left on device")
        for name, behaviour, left in (("our half", half_then_fails, False),
                                      ("another's content", another_writes_then_fails, True)):
            with self.subTest(what=name):
                with no_links, unittest.mock.patch.object(library.shutil, "copyfileobj", side_effect=behaviour):
                    with self.assertRaises(OSError):
                        cheap_create_new(self.target, pw())
                if left:
                    self.assertEqual(self.read_target(), b"somebody else's content")
                else:
                    self.assert_only()

    def test_an_interruption_right_after_publication_leaves_nothing(self):
        real_link, real_rmtree = os.link, shutil.rmtree

        def link_then_ctrl_c(source, destination, **kwargs):
            real_link(source, destination, **kwargs)
            raise KeyboardInterrupt

        def ctrl_c_while_removing_the_draft():
            calls = []

            def rmtree(path, *args, **kwargs):
                calls.append(path)
                if len(calls) == 1:
                    raise KeyboardInterrupt
                return real_rmtree(path, *args, **kwargs)
            return unittest.mock.patch.object(library.shutil, "rmtree", rmtree)
        for moment, seam in (("linking", lambda: unittest.mock.patch.object(library.os, "link", link_then_ctrl_c)),
                             ("removing the draft", ctrl_c_while_removing_the_draft)):
            with self.subTest(moment=moment):
                with seam(), self.assertRaises(KeyboardInterrupt):
                    cheap_create_new(self.target, pw())
                self.assert_only()

    def test_an_interruption_in_the_last_step_after_publication_leaves_nothing(self):
        """The step that follows the new Luggage's first opening is inside what is cleaned up."""
        real_init, real_generation = Luggage.__init__, Luggage._v2_current_generation
        opened = []

        def init(luggage, *args, **kwargs):
            real_init(luggage, *args, **kwargs)
            opened.append(luggage)

        def generation(luggage, *args, **kwargs):
            if opened:
                raise KeyboardInterrupt
            return real_generation(luggage, *args, **kwargs)
        with unittest.mock.patch.object(Luggage, "__init__", init), \
                unittest.mock.patch.object(Luggage, "_v2_current_generation", generation), \
                self.assertRaises(KeyboardInterrupt):
            cheap_create_new(self.target, pw())
        self.assertEqual(len(opened), 1)
        self.assert_only()

    def test_the_new_id_is_witnessed_before_the_file_can_exist(self):
        seen = []
        real_publish = library.publish_new_file

        def publish(draft, path, **kwargs):
            seen.append(list(ids))
            return real_publish(draft, path, **kwargs)
        ids = []
        with unittest.mock.patch.object(library, "publish_new_file", publish), \
                library._witness_new_luggage_ids(ids):
            luggage = cheap_create_new(self.target, pw())
        self.addCleanup(luggage.close)
        self.assertEqual((seen, ids), ([[luggage.params.luggage_id]], [luggage.params.luggage_id]))
        other = os.path.join(self.place, "other.lug")
        cheap_create_new(other, pw()).close()
        self.assertEqual(len(ids), 1)                       # no longer witnessing


class TestServeAndWebCreate(Base):
    """`cl serve` luggage.create, which the web session calls."""

    def server(self):
        device = FakeCtap2Device(product_name="Fake Key", pin="1234")
        server = serve.Server(None, None, fido2_device=device, log=io.StringIO())
        server.emit = lambda event: None
        self.addCleanup(server._close_luggage)
        return server

    def create(self, server, kind, path=None):
        kwargs = {"password": {"passphrase": PASS}, "none": {"confirm": "OPEN"},
                  "passkey": {"passkey": FakeBrowserPasskeys().enrol_payload(), "confirm": "PASSKEY"},
                  "fido2-pin": {"pin": "1234"}, "fido2-nopin": {"pin": "1234"},
                  "tpm-machine": {"confirm": "HARDWARE"}, "tpm-os": {"confirm": "HARDWARE"}}[kind]
        return server.luggage_create(path or self.target, kind, **kwargs)

    def test_every_kind_works_and_leaves_only_the_luggage(self):
        for kind in SERVE_KINDS:
            with self.subTest(kind=kind):
                server = self.server()
                self.create(server, kind)
                server._close_luggage()
                self.assert_only("new.lug")

    def test_every_kind_refuses_whatever_is_there_and_leaves_it(self):
        for kind in SERVE_KINDS:
            for name, plant in self.plants().items():
                with self.subTest(kind=kind, what=name):
                    with self.refused_and_untouched(plant):
                        with self.assertRaises((FileExistsError, serve.ServeError)):
                            self.create(self.server(), kind)

    def test_every_kind_when_it_appears_after_the_first_look(self):
        """The case that deleted the target: the file appears (or is a dangling link, which the first look did not see)
        after the existence check, create_new refuses, and the clean-up of a failed creation ran on that path."""
        for kind in SERVE_KINDS:
            for name, plant in self.plants().items():
                with self.subTest(kind=kind, what=name):
                    server = self.server()
                    real = Luggage.create_new.side_effect
                    planted = []

                    def create_new(path, passphrase, **kwargs):
                        plant(self.target)
                        planted.append(self.state())
                        return real(path, passphrase, **kwargs)
                    with unittest.mock.patch.object(Luggage, "create_new", side_effect=create_new):
                        with self.assertRaises((FileExistsError, serve.ServeError)):
                            self.create(server, kind)
                    self.assertEqual(self.state(), planted[0])

    def other_luggage(self, name="other.lug"):
        other = os.path.join(self.outside, name)
        cheap_create_new(other, pw("another one")).close()
        return other

    def test_a_hardware_creation_that_fails_after_the_file_was_replaced_deletes_nothing(self):
        """While the key waits for a touch, another file lands at the path (a synchronisation client, say)."""
        for kind, seam in (("fido2-nopin", "trust_hw_key"), ("tpm-machine", "add_tpm"), ("passkey", "enroll_keyslot")):
            with self.subTest(kind=kind):
                other = self.other_luggage(f"{kind}.lug")
                with open(other, "rb") as handle:
                    content = handle.read()

                def replaced():
                    os.replace(other, self.target)
                    raise RuntimeError("the enrolment fails")
                owner = Luggage if seam == "enroll_keyslot" else cli.Main
                with instead(owner, seam, replaced) as step, self.assertRaises(serve.ServeError) as caught:
                    self.create(self.server(), kind)
                self.assertEqual(step.calls, 1, caught.exception.message)
                self.assertNotIn("was deleted", caught.exception.message)
                self.assertIn("left as it is", caught.exception.message)
                with open(self.target, "rb") as handle:
                    self.assertEqual(handle.read(), content)

    def test_a_hardware_creation_that_fails_deletes_its_own_file(self):
        for kind, seam in (("fido2-nopin", "trust_hw_key"), ("tpm-machine", "add_tpm")):
            with self.subTest(kind=kind):
                with instead(cli.Main, seam, lambda: False) as step, self.assertRaises(serve.ServeError) as caught:
                    self.create(self.server(), kind)
                self.assertEqual(step.calls, 1, caught.exception.message)
                self.assertIn("was deleted", caught.exception.message)
                self.assert_only()


class TestWebSession(tw.Base):
    def test_the_session_cannot_create_over_anything(self):
        self.first_run()
        victim = os.path.join(self.dir, "victim")
        with open(victim, "wb") as handle:
            handle.write(b"precious")
        for name, plant in (("file", lambda p: shutil.copy(victim, p)), ("dangling", lambda p: os.symlink(p + ".x", p)),
                            ("link", lambda p: os.symlink(victim, p))):
            with self.subTest(what=name):
                path = os.path.join(self.root, name + ".lug")
                plant(path)
                before = look(path), look(victim)
                for body in ({"kind": "password", "passphrase": PASS}, {"kind": "none", "confirm": "OPEN"},
                             {"kind": "password", "passphrase": PASS, "overwrite": True},
                             {"kind": "password", "passphrase": PASS, "force": True},
                             {"kind": "passkey", "passkey": FakeBrowserPasskeys().enrol_payload(), "confirm": "PASSKEY"}):
                    status, reply, _ = self.post("/api/luggage.create", dict(body, path=path))
                    self.assertNotEqual(status, 200, reply)
                    self.assertEqual((look(path), look(victim)), before, body)
                self.assertFalse(os.path.lexists(path + ".x"))
        # the GUI's own luggage is no exception
        before = look(self.webui_path)[3]
        status, _, _ = self.post("/api/luggage.create", {"path": self.webui_path, "kind": "none", "confirm": "OPEN"})
        self.assertNotEqual(status, 200)
        self.assertEqual(look(self.webui_path)[3], before)


class TestCliCreate(Base):
    def cl_create(self, *options, typed=(), secrets=(PASS, PASS)):
        out = io.StringIO()
        typed, secrets = list(typed), list(secrets)
        device = FakeCtap2Device(product_name="Fake Key", pin="1234")
        with unittest.mock.patch.object(sys, "argv", ["cl", "create", self.target, *options]), \
                unittest.mock.patch.object(cli, "getpass_bytes", side_effect=lambda *a: pw(secrets.pop(0))), \
                unittest.mock.patch.object(cli.prompt_toolkit, "prompt", side_effect=lambda *a, **k: typed.pop(0)), \
                unittest.mock.patch.object(cli, "Fido2Factor", side_effect=lambda interaction=None, timeout_ms=None,
                                           **kw: Fido2Factor(device=device, interaction=interaction,
                                                             uv=kw.get("uv", "discouraged"))), \
                unittest.mock.patch.object(cli, "_print_system_banner"), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            cli.__main__()
        return caught.exception.code, out.getvalue()

    def test_cl_create_refuses_whatever_is_there_and_leaves_it(self):
        for options, typed in (((), ()), (("--tpm-machine",), ("HARDWARE",)), (("--fido2-nopin",), ())):
            for name, plant in self.plants().items():
                with self.subTest(options=options, what=name):
                    with self.refused_and_untouched(plant):
                        code, said = self.cl_create(*options, typed=typed)
                        self.assertNotEqual(code, 0, said)

    def hardware(self, keyslot, mode):
        out = io.StringIO()
        with unittest.mock.patch.object(cli.prompt_toolkit, "prompt", return_value="HARDWARE"), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli._create_hardware_only_luggage(self.target, keyslot, mode, False)
        return out.getvalue()

    def test_the_hardware_flow_when_the_target_appears_during_the_confirmation(self):
        for name, plant in self.plants().items():
            with self.subTest(what=name):
                planted = []

                def confirm(*args, **kwargs):
                    plant(self.target)
                    planted.append(self.state())
                    return "HARDWARE"
                with unittest.mock.patch.object(cli.prompt_toolkit, "prompt", side_effect=confirm), \
                        contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                    cli._create_hardware_only_luggage(self.target, "tpm", "machine", False)
                self.assertEqual(self.state(), planted[0])

    def test_the_hardware_flow_when_creation_itself_fails_deletes_nothing(self):
        """create_new fails for another reason while something is at the path or its side files."""
        for suffix in ("", "-journal"):
            with self.subTest(suffix=suffix):
                planted = []

                def fails(*args, **kwargs):
                    self.plants()["a file"](self.target + suffix)
                    planted.append(self.state())
                    raise MemoryError("not enough memory for the key derivation")
                with unittest.mock.patch.object(Luggage, "create_new", side_effect=fails):
                    self.hardware("tpm", "machine")
                self.assertEqual(self.state(), planted[0])

    def test_the_hardware_flow_after_the_file_was_replaced_deletes_nothing(self):
        for name in ("a file", "a link to a file", "another luggage"):
            with self.subTest(what=name):
                planted = []

                def replaced():
                    os.remove(self.target)
                    if name == "another luggage":
                        cheap_create_new(self.target, pw("another one")).close()
                    else:
                        self.plants()[name](self.target)
                    planted.append(self.state())
                    return False
                with instead(cli.Main, "add_tpm", replaced) as step:
                    said = self.hardware("tpm", "machine")
                self.assertEqual(step.calls, 1, said)
                self.assertIn("left as it is", said)
                self.assertEqual(self.state(), planted[0])

    def test_an_interruption_as_soon_as_the_file_exists_leaves_no_file_and_says_so(self):
        """Ctrl+C between the file's creation and the moment the flow has its new Luggage (and its id)."""
        def interrupted_on_return(path, passphrase, **kwargs):
            cheap_create_new(path, passphrase, **kwargs).close()
            self.assertTrue(os.path.exists(path))
            raise KeyboardInterrupt
        created_ids = []
        out = io.StringIO()
        with unittest.mock.patch.object(Luggage, "create_new", side_effect=interrupted_on_return), \
                unittest.mock.patch.object(cli.prompt_toolkit, "prompt", return_value="HARDWARE"), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli._create_hardware_only_luggage(self.target, "tpm", "machine", False, created_ids=created_ids)
        self.assertIn("The new file was deleted.", out.getvalue())
        self.assertNotIn("No file was created", out.getvalue())
        self.assertEqual(len(created_ids), 1)
        self.assert_only()

    def test_the_same_in_the_servers_creation_flows(self):
        def interrupted_on_return(path, passphrase, **kwargs):
            cheap_create_new(path, passphrase, **kwargs).close()
            raise KeyboardInterrupt
        server = serve.Server(None, None, log=io.StringIO())
        flows = {"hardware": lambda: server._create_hardware_only(self.target, "tpm-machine"),
                 "passkey": lambda: server._create_passkey_only(self.target, None)}
        for name, flow in flows.items():
            with self.subTest(name):
                with unittest.mock.patch.object(Luggage, "create_new", side_effect=interrupted_on_return), \
                        self.assertRaises(serve.ServeError) as caught:
                    flow()
                self.assertIn("The new file was deleted.", caught.exception.message)
                self.assert_only()

    def test_the_hardware_flow_that_fails_deletes_its_own_file(self):
        with instead(cli.Main, "add_tpm", lambda: False) as step:
            said = self.hardware("tpm", "machine")
        self.assertEqual(step.calls, 1, said)
        self.assertIn("was deleted", said)
        self.assert_only()


class TestBackupAndClone(Base):
    def setUp(self):
        super().setUp()
        source = os.path.join(self.dir, "source.lug")
        self.source = cheap_create_new(source, pw())
        self.source.secrets["s"] = "value"
        self.source.encrypted_fs.insert_disk_file("/f", io.BytesIO(b"content"))
        self.addCleanup(self.source.close)

    def operations(self):
        return {"backup": lambda **kw: self.source.backup(self.target, **kw),
                "clone_to": lambda **kw: self.source.clone_to(self.target, pw("new one"), **kw)}

    def test_without_overwrite_whatever_is_there_is_refused_and_left(self):
        for operation, run in self.operations().items():
            for suffix in ("", "-journal"):
                for name, plant in self.plants().items():
                    with self.subTest(operation=operation, suffix=suffix, what=name):
                        with self.refused_and_untouched(plant, self.target + suffix):
                            with self.assertRaises(OverwriteRefuseError):
                                run()
    
    def test_the_cli_backup_without_force(self):
        main = cli.Main(luggage=self.source)
        for name, plant in self.plants().items():
            with self.subTest(what=name):
                with self.refused_and_untouched(plant):
                    with unittest.mock.patch.object(cli, "getpass_bytes", side_effect=lambda *a: pw("new one")), \
                            unittest.mock.patch.object(cli, "_print_message_box"), \
                            contextlib.redirect_stdout(io.StringIO()):
                        self.assertFalse(main.backup_luggage(self.target))

    def test_put_there_while_the_copy_is_made(self):
        for operation, run in self.operations().items():
            for name, plant in self.plants().items():
                with self.subTest(operation=operation, what=name):
                    planted = []
                    real_link, real_replace = os.link, os.replace

                    def intrude(destination):
                        if destination == self.target and not planted:
                            plant(self.target)
                            planted.append(look(self.target))

                    def link(source, destination, **kwargs):
                        intrude(destination)
                        return real_link(source, destination, **kwargs)

                    def replace(source, destination, **kwargs):
                        intrude(destination)
                        return real_replace(source, destination, **kwargs)
                    outside = look(self.outside)
                    with unittest.mock.patch.object(library.os, "link", link), \
                            unittest.mock.patch.object(library.os, "replace", replace), \
                            self.assertRaises(OverwriteRefuseError):
                        run()
                    self.assertEqual(len(planted), 1)
                    self.assertEqual((look(self.target), look(self.outside)), (planted[0], outside))
                    self.assert_only("new.lug")

    def test_a_copy_that_fails_removes_only_its_own_work(self):
        for operation, run in self.operations().items():
            with self.subTest(operation=operation):
                seam = (unittest.mock.patch.object(library.sqlite3, "connect", side_effect=KeyboardInterrupt)
                        if operation == "backup" else
                        unittest.mock.patch.object(library.EncryptedFS, "insert_disk_file",
                                                   side_effect=KeyboardInterrupt))
                self.plants()["a file"](os.path.join(self.place, ".clone-looks-like-ours.tmp"))
                before = self.state()
                with seam, self.assertRaises(KeyboardInterrupt):
                    run()
                self.assertEqual(self.state(), before)

    def test_the_explicit_overwrite_still_replaces_and_never_follows_a_link(self):
        for operation, run in self.operations().items():
            for name in ("a file", "a link to a file", "a dangling link", "a FIFO"):
                with self.subTest(operation=operation, what=name):
                    self.plants()[name](self.target)
                    outside = look(self.outside)
                    run(overwrite=True)
                    self.assertTrue(stat.S_ISREG(os.lstat(self.target).st_mode))
                    self.assertEqual(look(self.outside), outside)
                    self.assert_only("new.lug")

    def test_a_forced_clone_that_fails_keeps_what_was_there(self):
        with self.refused_and_untouched(self.plants()["a file"]):
            with unittest.mock.patch.object(library.os, "replace", side_effect=OSError(5, "I/O error")):
                with self.assertRaises(OSError):
                    self.operations()["clone_to"](overwrite=True)

    def leave_unfinished_writes(self, path, kind):
        """What a writer of the database at `path` that dies leaves behind: a hot journal, or a -wal."""
        setup = {"journal": [], "wal": ["PRAGMA journal_mode=WAL", "PRAGMA wal_autocheckpoint=0"]}[kind]
        code = (
            "import os, sqlite3, sys\n"
            "conn = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
            "for statement in ['PRAGMA cache_size=1'] + sys.argv[2:] + ['BEGIN IMMEDIATE']:\n"
            "    conn.execute(statement)\n"
            "conn.execute('UPDATE token_store SET token = zeroblob(length(token))')\n"
            "conn.execute('CREATE TABLE filler(x)')\n"
            "conn.executemany('INSERT INTO filler VALUES (?)', [(b'z' * 4000,) for _ in range(200)])\n"
            + ("conn.execute('COMMIT')\n" if kind == "wal" else "")
            + "os._exit(0)\n")
        subprocess.run([sys.executable, "-c", code, path, *setup], check=True, timeout=60)
        self.assertGreater(os.path.getsize(path + "-" + kind), 10000, "no leftover: the seam is gone")

    def test_a_forced_copy_opens_whatever_an_earlier_writer_left_beside_the_old_one(self):
        for operation, run in self.operations().items():
            for kind in ("journal", "wal"):
                for old_one in ("still there", "removed"):
                    with self.subTest(operation=operation, kind=kind, old_one=old_one):
                        if "later" in self.source.secrets:
                            del self.source.secrets["later"]
                        self.source.backup(self.target)
                        self.leave_unfinished_writes(self.target, kind)
                        if old_one == "removed":
                            os.remove(self.target)
                        self.source.secrets["later"] = "second"
                        run(overwrite=True)
                        self.assertFalse(os.path.lexists(self.target + "-" + kind))
                        passphrase = pw() if operation == "backup" else pw("new one")
                        with Luggage(path=self.target, passphrase=passphrase, try_fido2=False,
                                     try_tpm=False) as copy:
                            self.assertEqual((copy.secrets["s"], copy.secrets["later"]), ("value", "second"))
                            self.assertEqual(copy.encrypted_fs["/f"], b"content")

    def test_a_forced_clone_that_cannot_replace_gives_the_side_files_back(self):
        real_rename = os.rename

        def interrupted_at_the_wal(source, destination):
            if source == self.target + "-wal":
                raise KeyboardInterrupt
            return real_rename(source, destination)
        seams = {
            "replace": (OSError, lambda: unittest.mock.patch.object(library.os, "replace",
                                                                    side_effect=OSError(5, "I/O error"))),
            "the second move": (KeyboardInterrupt,
                                lambda: unittest.mock.patch.object(library.os, "rename", interrupted_at_the_wal))}
        for failing, (expected, seam) in seams.items():
            with self.subTest(failing=failing):
                for suffix in ("", "-journal", "-wal", "-shm"):
                    with open(self.target + suffix, "wb") as handle:
                        handle.write(b"old" + suffix.encode())
                before = self.state()
                with seam(), self.assertRaises(expected):
                    self.operations()["clone_to"](overwrite=True)
                self.assertEqual(self.state(), before)

    def kept_side_files(self):
        """What a forced clone that could not put everything back left in its directory."""
        (staging,) = [name for name in os.listdir(self.place) if name.startswith(".clone-")]
        directory = os.path.join(self.place, staging)
        found = {}
        for name in os.listdir(directory):
            with open(os.path.join(directory, name), "rb") as handle:
                found[name] = handle.read()
        return directory, found

    def test_a_side_file_that_cannot_be_put_back_keeps_the_others_going_back_and_is_never_deleted(self):
        real_rename, real_replace = os.rename, os.replace
        suffixes = ("-journal", "-wal", "-shm")
        for stuck in [(suffix,) for suffix in suffixes] + [suffixes]:
            for why in ("the rename fails", "another file has the name", "interrupted"):
                with self.subTest(stuck=stuck, why=why):
                    for suffix in ("",) + suffixes:
                        with open(self.target + suffix, "wb") as handle:
                            handle.write(b"old" + suffix.encode())
                    interrupted = []

                    def rename(source, destination):
                        if os.path.basename(source).startswith("replaced") and destination[len(self.target):] in stuck:
                            if why == "the rename fails":
                                raise PermissionError(13, "no")
                            if why == "interrupted" and not interrupted:
                                interrupted.append(destination)
                                raise KeyboardInterrupt
                        return real_rename(source, destination)

                    def replace(source, destination):
                        if destination != self.target:
                            return real_replace(source, destination)
                        if why == "another file has the name":
                            for suffix in stuck:
                                with open(self.target + suffix, "wb") as handle:
                                    handle.write(b"newcomer")
                        raise OSError(5, "I/O error")
                    errors = io.StringIO()
                    with unittest.mock.patch.object(library.os, "rename", rename), \
                            unittest.mock.patch.object(library.os, "replace", replace), \
                            contextlib.redirect_stderr(errors), \
                            self.assertRaises(KeyboardInterrupt if why == "interrupted" else
                                              library.SideFilesNotRestoredError) as caught:
                        self.operations()["clone_to"](overwrite=True)
                    still = stuck[:1] if why == "interrupted" else stuck
                    directory, kept = self.kept_side_files()
                    self.assertEqual(kept, {"replaced" + suffix: b"old" + suffix.encode() for suffix in still})
                    said = errors.getvalue() if why == "interrupted" else str(caught.exception)
                    for suffix in still:
                        self.assertIn(os.path.join(directory, "replaced" + suffix), said)
                        self.assertIn(self.target + suffix, said)
                    for suffix in ("",) + suffixes:
                        if suffix in still:
                            if why == "another file has the name":
                                with open(self.target + suffix, "rb") as handle:
                                    self.assertEqual(handle.read(), b"newcomer")
                            else:
                                self.assertFalse(os.path.lexists(self.target + suffix))
                        else:
                            with open(self.target + suffix, "rb") as handle:
                                self.assertEqual(handle.read(), b"old" + suffix.encode(), suffix)

    def test_a_forced_clone_moves_a_side_link_and_never_follows_it(self):
        self.plants()["a link to a file"](self.target + "-journal")
        outside = look(self.outside)
        self.operations()["clone_to"](overwrite=True)
        self.assertEqual(look(self.outside), outside)
        self.assert_only("new.lug")

    def test_a_forced_clone_takes_away_no_directory_and_not_its_own_source(self):
        os.makedirs(os.path.join(self.target + "-wal", "inside"))
        for suffix in ("", "-journal"):
            with open(self.target + suffix, "wb") as handle:
                handle.write(b"old" + suffix.encode())
        before = self.state()
        with self.assertRaisesRegex(ValueError, "directory"):
            self.operations()["clone_to"](overwrite=True)
        self.assertEqual(self.state(), before)
        # a source whose own name is that of a side file of the destination
        odd_path = os.path.join(self.place, "odd-journal")
        with cheap_create_new(odd_path, pw()) as odd:
            with self.assertRaisesRegex(ValueError, "own file"):
                odd.clone_to(os.path.join(self.place, "odd"), pw("new one"), overwrite=True)
        self.assertTrue(os.path.isfile(odd_path))


class TestCompaction(Base):
    def make(self, path):
        lug = cheap_create_new(path, pw())
        lug.encrypted_fs.insert_disk_file("/big", io.BytesIO(os.urandom(3 * 1024 * 1024)))
        lug.secrets["kept"] = "value"
        # without the rebuild a removal now does: the tests need the room to still be there
        with unittest.mock.patch.object(Luggage, "_compact_after_removal", Luggage._maybe_auto_compact):
            del lug.encrypted_fs["/big"]
        return lug

    def test_a_luggage_opened_through_a_link_keeps_the_link(self):
        real = os.path.join(self.outside, "real.lug")
        self.make(real).close()
        os.symlink(real, self.target)
        inode = os.stat(real).st_ino
        with Luggage(self.target, pw()) as lug:
            result = lug.compact(force=True)
            self.assertTrue(result["compacted"], result)
            self.assertNotEqual(os.stat(real).st_ino, inode)           # the destination is what was swapped
            lug.secrets["after"] = "compaction"
        self.assertTrue(os.path.islink(self.target))
        self.assertEqual(os.readlink(self.target), real)
        with Luggage(real, pw()) as lug:
            self.assertEqual(lug.secrets["after"], "compaction")
        self.assert_only("new.lug")

    def test_a_file_put_at_the_path_is_not_replaced(self):
        for moment in ("before", "during"):
            for name, plant in self.plants().items():
                if name == "a directory" and moment == "during":
                    continue
                with self.subTest(moment=moment, what=name):
                    lug = self.make(self.target)
                    planted = []

                    def intrude():
                        os.remove(self.target)
                        plant(self.target)
                        planted.append((look(self.target), look(self.outside)))
                    real_chmod = os.chmod
                    try:
                        if moment == "before":
                            intrude()
                            # (of a link that leads nowhere not even the size can be read: an OSError, as good)
                            with self.assertRaises((library.LuggageIntegrityError, FileNotFoundError)):
                                lug.compact(force=True)
                        else:
                            def chmod(path, mode, **kwargs):
                                real_chmod(path, mode, **kwargs)
                                if ".cryptoluggage-compact-" in str(path):
                                    intrude()                           # right before the swap
                            with unittest.mock.patch.object(library.os, "chmod", chmod), \
                                    self.assertRaises(library.LuggageIntegrityError):
                                lug.compact(force=True)
                        self.assertEqual((look(self.target), look(self.outside)), planted[0])
                        self.assert_only("new.lug")
                    finally:
                        with contextlib.suppress(Exception):
                            lug.close()
    

class TestOldGuiNameMigration(Base):
    KEEP = ("manager.lug",)

    def clear(self):
        super().clear()
        old = os.path.join(self.place, "manager.lug")
        if not os.path.lexists(old):               # a case moved it
            with open(old, "wb") as handle:
                handle.write(b"the old gui luggage")

    def setUp(self):
        super().setUp()
        self.old = os.path.join(self.place, "manager.lug")
        self.new = os.path.join(self.place, "webui.lug")
        with open(self.old, "wb") as handle:
            handle.write(b"the old gui luggage")

    def test_nothing_at_the_new_name_is_replaced(self):
        for name, plant in self.plants().items():
            with self.subTest(what=name):
                with self.refused_and_untouched(plant, self.new):
                    web._migrate_old_name(self.new)

    def test_nothing_that_appears_after_the_look_is_replaced(self):
        for name, plant in self.plants().items():
            with self.subTest(what=name):
                planted = []
                real_exists = os.path.exists

                def exists(path):
                    found = real_exists(path)
                    if path == self.old and not planted:
                        plant(self.new)
                        planted.append(self.state())
                    return found
                real_lexists = os.path.lexists
                with unittest.mock.patch.object(web.os.path, "exists", exists), \
                        unittest.mock.patch.object(web.os.path, "lexists",
                                                   lambda p: False if p == self.new else real_lexists(p)):
                    web._migrate_old_name(self.new)
                self.assertEqual(self.state(), planted[0])

    def test_it_still_moves_a_file_and_a_link(self):
        web._migrate_old_name(self.new)
        self.assert_only("webui.lug")
        os.remove(self.new)
        os.symlink(self.victim, self.old)
        web._migrate_old_name(self.new)
        self.assert_only("webui.lug")
        self.assertEqual(os.readlink(self.new), self.victim)


class TestPlaintextWritersWithoutForce(Base):
    """`secret export` and `sign` looked first and then truncated: without force, what appears in between (or a
    dangling link, which the look does not see) must stay as it is. (They can destroy a Luggage as any file.)"""

    def setUp(self):
        super().setUp()
        self.lug = cheap_create_new(os.path.join(self.dir, "source.lug"), pw())
        self.lug.secrets["s"] = "value"
        self.addCleanup(self.lug.close)
        self.data = os.path.join(self.dir, "data")
        with open(self.data, "wb") as handle:
            handle.write(b"sign me")

    def test_put_there_after_the_look_or_a_dangling_link(self):
        main = cli.Main(luggage=self.lug)
        operations = {"secret export": lambda: main.export_secret_csv(self.target),
                      "sign": lambda: main.sign_data(self.data, self.target)}
        for operation, run in operations.items():
            for name, plant in self.plants().items():
                if name in ("a FIFO", "a directory", "a link to a directory"):
                    continue
                with self.subTest(operation=operation, what=name):
                    real_exists = os.path.exists
                    with self.refused_and_untouched(plant):
                        with unittest.mock.patch.object(
                                cli.os.path, "exists",
                                lambda p: False if p == self.target else real_exists(p)), \
                                contextlib.redirect_stdout(io.StringIO()):
                            self.assertFalse(run())


@unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(signal, "SIGALRM"), "needs FIFOs and SIGALRM")
class TestSignAndVerifyReadRegularFilesOnly(Base):
    """`sign` and `verify`, one-shot and at the prompt: opening a FIFO to read it waits for a writer, for ever if none
    comes. Anything but a regular file (links followed) is refused instead."""

    def setUp(self):
        super().setUp()
        self.source = os.path.join(self.dir, "source.lug")
        self.lug = cheap_create_new(self.source, pw())
        self.addCleanup(self.lug.close)
        self.data = os.path.join(self.dir, "data")
        with open(self.data, "wb") as handle:
            handle.write(b"sign me")
        self.record = os.path.join(self.dir, "record")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(cli.Main(luggage=self.lug).sign_data(self.data, self.record))
        self.fifo = os.path.join(self.dir, "fifo")
        os.mkfifo(self.fifo)
        self.link = os.path.join(self.dir, "link to the fifo")
        os.symlink(self.fifo, self.link)

    @contextlib.contextmanager
    def not_for_ever(self):
        def waited(signum, frame):
            raise RuntimeError("still waiting after 20 s")          # not an OSError: nothing here catches it
        previous = signal.signal(signal.SIGALRM, waited)
        signal.alarm(20)
        try:
            yield
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)

    def test_at_the_prompt(self):
        main = cli.Main(luggage=self.lug)
        out = os.path.join(self.dir, "new record")
        for what in (self.fifo, self.link, os.devnull):
            for name, run in (("sign", lambda: main.sign_data(what, out)),
                              ("verify, the file", lambda: main.verify_identity(what, self.record)),
                              ("verify, the record", lambda: main.verify_identity(self.data, what))):
                with self.subTest(name, what=what):
                    said = io.StringIO()
                    with self.not_for_ever(), contextlib.redirect_stdout(said):
                        self.assertIs(run(), False)
                    self.assertEqual(said.getvalue(), f"Cannot read {what!r}: not a regular file.\n")
                    self.assertFalse(os.path.lexists(out))

    def test_regular_files_through_links_and_the_message_for_a_directory_are_as_before(self):
        main = cli.Main(luggage=self.lug)
        linked = os.path.join(self.dir, "link to the data")
        os.symlink(self.data, linked)
        linked_record = os.path.join(self.dir, "link to the record")
        os.symlink(self.record, linked_record)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(main.verify_identity(linked, linked_record))
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            self.assertFalse(main.verify_identity(self.dir, self.record))
        self.assertEqual(said.getvalue(), f"Cannot read {self.dir!r}: Is a directory.\n")

    def test_one_shot_cl_verify(self):
        for argv in ((self.source, self.fifo, self.record), (self.source, self.data, self.fifo),
                     (self.fifo, self.data, self.record)):
            with self.subTest(argv=[os.path.basename(word) for word in argv]):
                said = io.StringIO()
                with self.not_for_ever(), unittest.mock.patch.object(sys, "argv", ["cl", "verify", *argv]), \
                        contextlib.redirect_stdout(said), self.assertRaises(SystemExit) as ended:
                    cli.__main__()
                self.assertNotEqual(ended.exception.code, 0)
                self.assertRegex(said.getvalue(), "not a regular file")


@unittest.skipUnless(shutil.which("bash") and shutil.which("dd"), "needs bash and dd")
class TestLegacyMigrationScriptBackup(Base):
    """container/legacy-migrate/migrate-legacy.sh copies the luggage to <path>.bak before migrating it. The container
    engine is /bin/false here: the script stops right after that copy."""
    SCRIPT = os.path.join(_REPO, "container", "legacy-migrate", "migrate-legacy.sh")
    SENTENCE = ("I confirm this Luggage was created with cryptoluggage < 3.1.0, I am ENTIRELY SURE it has not been "
                "tampered with, and I understand that migrating it is unsafe otherwise")

    KEEP = ("new.lug",)

    def setUp(self):
        super().setUp()
        with open(self.target, "wb") as handle:
            handle.write(b"an old luggage" * 1000)

    def run_script(self):
        return subprocess.run(["bash", self.SCRIPT, self.target], input=self.SENTENCE + "\n", text=True,
                              capture_output=True, timeout=60,
                              env={"PATH": os.environ.get("PATH", os.defpath), "CONTAINER": "false", "HOME": self.dir})

    def test_an_existing_backup_is_never_replaced_or_written_through(self):
        for name, plant in self.plants().items():
            with self.subTest(what=name):
                with self.refused_and_untouched(plant, self.target + ".bak"):
                    done = self.run_script()
                    self.assertNotEqual(done.returncode, 0)
                    self.assertIn("Nothing was migrated", done.stderr)

    def test_a_free_name_gets_a_private_copy(self):
        self.run_script()
        with open(self.target, "rb") as first, open(self.target + ".bak", "rb") as second:
            self.assertEqual(first.read(), second.read())
        self.assertEqual(stat.S_IMODE(os.stat(self.target + ".bak").st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
