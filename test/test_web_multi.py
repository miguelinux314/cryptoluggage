#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl gui` with several luggages open: every request names the luggage it acts on, and nothing crosses from one to
another. Same harness as test_web.py: a real server on a free loopback port (never 10099), a fake clock and the software
FIDO2 authenticator."""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import io
import os
import shutil
import sqlite3
import threading
import time
import unittest
import unittest.mock

import test_web as tw
from fake_fido2 import FakeCtap2Device
from cryptoluggage import Luggage, serve, web

PIN = "1234"

# What each method of cryptoluggage.serve is bound to. A method added there must be put in one of the three, here and
# (when it needs no luggage) in web.py: until then web.py treats it as bound to a luggage.
NO_LUGGAGE = {"app.version", "luggage.info", "luggage.strength", "luggage.create_warning", "secrets.generate",
              "keys.warning"}
OPENING = {"luggage.open", "luggage.create"}


def bound_methods():
    return set(serve.Server(None, None, log=io.StringIO())._handlers()) - NO_LUGGAGE - OPENING


def worker_threads():
    return {t for t in threading.enumerate() if t.name == "web-worker" and t.is_alive()}


class Multi(tw.Base):
    def setUp(self):
        super().setUp()
        self.first_run()

    # ---- client ----
    def open_luggage(self, path, passphrase=tw.PASS, **more):
        return self.ok("/api/luggage.open", dict({"path": path, "passphrase": passphrase}, **more))

    def open_new(self, name, secret=None):
        """(path, id) of a new password luggage, open; `secret` is stored under the name "whose"."""
        path = self.make_luggage(name)
        lid = self.open_luggage(path)["luggage"]
        if secret is not None:
            self.call("secrets.set", lid, name="whose", text=secret)
        return path, lid

    def call(self, method, lid, **params):
        return self.ok("/api/" + method, dict(params, luggage=lid))

    def reply(self, method, lid=None, **params):
        if lid is not None:
            params["luggage"] = lid
        status, reply, _ = self.post("/api/" + method, params)
        return status, reply

    def error(self, method, lid=None, **params):
        status, reply = self.reply(method, lid, **params)
        self.assertFalse(reply["ok"], (method, reply))
        return status, reply["error"]["code"]

    def listed(self):
        return [item["luggage"] for item in self.ok("/api/luggage.list")]

    def assert_released(self, *paths):
        """Nothing holds these files any more: the library opens each (it refuses a file that is locked)."""
        for path in paths:
            Luggage(path, bytearray(tw.PASS.encode())).close()

    def assert_held(self, path):
        from cryptoluggage.luggage import LuggageInUseError
        with self.assertRaises(LuggageInUseError):
            Luggage(path, bytearray(tw.PASS.encode())).close()

    def stored(self, path):
        with Luggage(path, bytearray(tw.PASS.encode())) as luggage:
            return dict(luggage.secrets)

    def in_thread(self, call):
        result = {}
        thread = threading.Thread(target=lambda: result.update(value=call()), daemon=True)
        thread.start()
        return thread, result

    def backend(self, lid):
        return self.app._session.luggages[lid].backend

    def hold(self, backend, method):
        """The next `method` on this backend waits (in its worker) until the returned release is set, then runs."""
        entered, release = threading.Event(), threading.Event()
        handlers = backend.server._handlers

        def patched():
            table = handlers()
            real = table[method]

            def slow(**params):
                entered.set()
                release.wait(30)
                return real(**params)
            table[method] = slow
            return table
        backend.server._handlers = patched
        self.addCleanup(release.set)
        return entered, release


class TestEveryRequestNamesItsLuggage(Multi):
    def test_the_three_kinds_of_method_are_the_decided_ones(self):
        self.assertEqual(web.NO_LUGGAGE_METHODS, NO_LUGGAGE)
        self.assertEqual(web.OPEN_METHODS, OPENING)
        self.assertLessEqual({"secrets.set", "secrets.delete", "files.delete", "files.extract", "keys.remove",
                              "keys.change_passphrase", "sign.sign", "luggage.close", "luggage.compact"},
                             bound_methods())

    def test_what_needs_no_luggage_works_with_none_open_and_takes_none(self):
        path = self.make_luggage()
        for method, params in (("app.version", {}), ("luggage.info", {"path": path}),
                               ("luggage.strength", {"passphrase": "x"}), ("luggage.create_warning", {"kind": "none"}),
                               ("secrets.generate", {}), ("keys.warning", {"kind": "tpm-os"})):
            with self.subTest(method):
                self.ok("/api/" + method, dict(params))
        _, lid = self.open_new("b.lug")
        for method in sorted(NO_LUGGAGE | OPENING):
            with self.subTest(method, named=True):
                self.assertEqual(self.error(method, lid), (400, "bad_params"))

    def test_without_a_luggage_nothing_is_done_even_with_only_one_open(self):
        path, lid = self.open_new("a.lug", secret="A")
        for method in sorted(bound_methods() | {"luggage.provide"}):
            for given in ({}, {"luggage": ""}, {"luggage": None}, {"luggage": 7}, {"luggage": [lid]}):
                with self.subTest(method=method, given=given):
                    params = dict(given, name="whose", virtual_path="/x", slot_id="0", kind="cancel")
                    status, reply, _ = self.post("/api/" + method, params)
                    self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"), reply)
        self.assertEqual(self.listed(), [lid])
        self.assertEqual(self.call("secrets.get", lid, name="whose"), "A")

    def test_unknown_closed_and_earlier_sessions_ids_fail_and_touch_nothing(self):
        a, id_a = self.open_new("a.lug", secret="A")
        b, id_b = self.open_new("b.lug", secret="B")
        self.assertEqual(self.call("luggage.close", id_b), {"closed": True})
        out = os.path.join(self.root, "out")
        params = {"secrets.set": {"name": "whose", "text": "overwritten"}, "secrets.delete": {"name": "whose"},
                  "secrets.rename": {"name": "whose", "new_name": "x"}, "secrets.get": {"name": "whose"},
                  "files.mkdir": {"virtual_path": "/d"}, "files.delete": {"virtual_path": "/d"},
                  "files.extract": {"virtual_path": "/", "disk_path": out},
                  "keys.change_passphrase": {"new": "another passphrase 12345"},
                  "sign.sign": {"disk_path": a, "signature_path": out}}
        for stale in (id_b, "made-up", id_a[:-1], id_a + "x", "0", "current"):
            for method in sorted(bound_methods()):
                with self.subTest(stale=stale, method=method):
                    self.assertEqual(self.error(method, stale, **params.get(method, {})), (404, "unknown_luggage"))
            self.assertEqual(self.error("luggage.provide", stale, kind="cancel"), (404, "unknown_luggage"))
        self.assertFalse(os.path.exists(out))
        self.assertEqual(self.call("secrets.get", id_a, name="whose"), "A")
        # opened again, B gets a NEW id: what still has the old one reaches nothing
        again = self.open_luggage(b)["luggage"]
        self.assertNotEqual(again, id_b)
        self.assertEqual(self.error("secrets.delete", id_b, name="whose"), (404, "unknown_luggage"))
        self.ok("/api/session.lock")
        self.clock.t += 10
        self.assertEqual(self.unlock()[0], 200)
        for stale in (id_a, again):
            self.assertEqual(self.error("secrets.delete", stale, name="whose"), (404, "unknown_luggage"))
        self.assertEqual((self.stored(a), self.stored(b)), ({"whose": "A"}, {"whose": "B"}))

    def test_ids_are_long_random_and_the_list_says_what_is_open_in_order(self):
        paths_ids = [self.open_new(name) for name in ("a.lug", "sub/a.lug", "c.lug")]
        ids = [lid for _, lid in paths_ids]
        self.assertEqual(len(set(ids)), 3)
        self.assertTrue(all(len(lid) >= 22 for lid in ids), ids)
        self.assertEqual(self.ok("/api/luggage.list"),
                         [{"luggage": lid, "name": os.path.basename(path), "path": path} for path, lid in paths_ids])


class TestIsolation(Multi):
    def test_secrets_files_and_keys_stay_in_their_own_luggage(self):
        a, id_a = self.open_new("a.lug", secret="A")
        b, id_b = self.open_new("b.lug", secret="B")
        source = os.path.join(self.root, "in.txt")
        with open(source, "w") as handle:
            handle.write("only in A")
        self.call("files.import", id_a, disk_path=source, virtual_path="/in.txt")
        self.call("secrets.set", id_a, name="a-only", text="1")
        self.assertEqual([s["name"] for s in self.call("secrets.list", id_b)], ["whose"])
        self.assertEqual(self.call("files.tree", id_b), [])
        self.assertEqual(self.error("files.view", id_b, virtual_path="/in.txt")[1], "bad_path")
        self.assertEqual(self.call("keys.list", id_a)["info"]["name"], "a.lug")
        self.assertEqual(self.call("keys.list", id_b)["info"]["name"], "b.lug")
        slot = self.call("keys.add", id_b, kind="password", passphrase="second passphrase 12345 xyz")["slot_id"]
        self.assertEqual(len(self.call("keys.list", id_a)["slots"]), 1)
        # a slot of B does not exist in A, so it cannot be removed through A's id
        self.assertEqual(self.error("keys.remove", id_a, slot_id=slot), (404, "not_found"))
        self.assertEqual(len(self.call("keys.list", id_b)["slots"]), 2)
        self.call("secrets.delete", id_b, name="whose")
        self.assertEqual(self.call("secrets.get", id_a, name="whose"), "A")
        # each signs with its own identity
        sig = os.path.join(self.root, "in.sig")
        self.call("sign.sign", id_a, disk_path=source, signature_path=sig)
        self.assertTrue(self.call("sign.verify", id_a, disk_path=source, signature_path=sig)["valid"])
        self.assertFalse(self.call("sign.verify", id_b, disk_path=source, signature_path=sig)["valid"])
        self.ok("/api/session.lock")
        self.assertEqual(self.stored(a), {"whose": "A", "a-only": "1"})
        self.assertEqual(self.stored(b), {})

    def test_concurrent_writes_from_many_threads_land_where_they_were_sent(self):
        luggages = {letter: self.open_new(f"{letter}.lug") for letter in "abc"}
        failures = []

        def writer(letter, number):
            _, lid = luggages[letter]
            for i in range(8):
                name = f"{letter}-{number}-{i}"
                for method, params in (("secrets.set", {"name": name, "text": letter}),
                                       ("secrets.get", {"name": name})):
                    status, reply = self.reply(method, lid, **params)
                    if status != 200 or (method == "secrets.get" and reply["result"] != letter):
                        failures.append((name, method, status, reply))
        threads = [threading.Thread(target=writer, args=(letter, n)) for letter in "abc" for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(failures, [])
        self.ok("/api/session.lock")
        for letter, (path, _) in luggages.items():
            values = self.stored(path)
            self.assertEqual(len(values), 32, letter)
            self.assertEqual(set(values.values()), {letter})
            self.assertTrue(all(name.startswith(letter + "-") for name in values))

    def test_a_slow_request_of_one_blocks_no_other_and_finishes_in_its_own(self):
        a, id_a = self.open_new("a.lug", secret="A")
        b, id_b = self.open_new("b.lug", secret="B")
        entered, release = self.hold(self.backend(id_a), "secrets.set")
        slow, done = self.in_thread(lambda: self.reply("secrets.set", id_a, name="whose", text="A2"))
        self.assertTrue(entered.wait(10))
        # while it is on its way, another luggage is read, written, and even opened and locked
        self.call("secrets.set", id_b, name="whose", text="B2")
        self.assertEqual(self.call("secrets.get", id_b, name="whose"), "B2")
        c, id_c = self.open_new("c.lug", secret="C")
        self.call("luggage.close", id_c)
        self.assertTrue(slow.is_alive())
        release.set()
        slow.join(30)
        self.assertEqual(done["value"][0], 200, done)
        self.ok("/api/session.lock")
        self.assertEqual((self.stored(a), self.stored(b), self.stored(c)),
                         ({"whose": "A2"}, {"whose": "B2"}, {"whose": "C"}))


class TestLockingOneAndAll(Multi):
    def test_locking_one_releases_its_file_and_leaves_the_others_open(self):
        a, id_a = self.open_new("a.lug", secret="A")
        b, id_b = self.open_new("b.lug", secret="B")
        before = len(worker_threads())
        self.assertEqual(self.call("luggage.close", id_a), {"closed": True})
        self.assertEqual(self.listed(), [id_b])
        self.assertEqual(len(worker_threads()), before - 1)
        self.assert_released(a)
        self.assert_held(b)
        self.assertEqual(self.call("secrets.get", id_b, name="whose"), "B")
        self.assertEqual(self.error("luggage.close", id_a), (404, "unknown_luggage"))
        self.assertEqual(self.error("luggage.close", id_b, force=True), (400, "bad_params"))
        self.assertEqual(self.listed(), [id_b])

    def test_a_lock_with_requests_in_flight_answers_them_and_never_ends_the_session(self):
        """What was on its way finishes in its luggage; what comes after the lock gets unknown_luggage, never 401 (which
        the page takes for the end of the whole session)."""
        a, id_a = self.open_new("a.lug", secret="A")
        _, id_b = self.open_new("b.lug", secret="B")
        backend = self.backend(id_a)
        entered, release = self.hold(backend, "secrets.set")
        running, first = self.in_thread(lambda: self.reply("secrets.set", id_a, name="whose", text="A2"))
        self.assertTrue(entered.wait(10))
        lock, locked = self.in_thread(lambda: self.reply("luggage.close", id_a))
        for _ in range(200):
            if id_a not in self.app._session.luggages:
                break
            time.sleep(0.02)
        self.assertEqual(self.error("secrets.set", id_a, name="whose", text="late"), (404, "unknown_luggage"))
        reply = backend.call("secrets.set", {"name": "whose", "text": "later still"})
        self.assertEqual(reply["error"]["code"], "unknown_luggage")
        self.assertTrue(lock.is_alive())                     # it waits for the file to be released
        release.set()
        for thread in (running, lock):
            thread.join(30)
        self.assertEqual(first["value"][0], 200, first)
        self.assertEqual(locked["value"][1]["result"], {"closed": True})
        self.assertEqual(self.call("secrets.get", id_b, name="whose"), "B")
        self.assertEqual(self.stored(a), {"whose": "A2"})

    def test_a_lock_that_cannot_finish_in_time_says_so_and_a_new_open_waits_for_the_file(self):
        a, id_a = self.open_new("a.lug", secret="A")
        entered, release = self.hold(self.backend(id_a), "secrets.list")
        running, _ = self.in_thread(lambda: self.reply("secrets.list", id_a))
        self.assertTrue(entered.wait(10))
        with unittest.mock.patch.object(web, "BACKEND_CLOSE_SECONDS", 0.3):
            self.assertEqual(self.call("luggage.close", id_a), {"closed": False})
        self.assertEqual(self.listed(), [])
        reopening, reopened = self.in_thread(lambda: self.reply("luggage.open", path=a, passphrase=tw.PASS))
        time.sleep(0.5)
        self.assertTrue(reopening.is_alive())                # not an "in use" error: it waits for the old one
        release.set()
        reopening.join(30)
        running.join(30)
        self.assertEqual(reopened["value"][0], 200, reopened)
        self.assertNotEqual(reopened["value"][1]["result"]["luggage"], id_a)

    def open_three(self):
        made = [self.open_new(name, secret=name) for name in ("a.lug", "b.lug", "c.lug")]
        for path, _ in made:
            self.assert_held(path)
        return [path for path, _ in made], [lid for _, lid in made]

    def assert_all_gone(self, paths, before_threads):
        self.assert_released(*paths)
        self.assertEqual(worker_threads() - before_threads, set())

    def test_lock_gui_closes_every_one(self):
        before = worker_threads()
        paths, _ = self.open_three()
        self.ok("/api/session.lock")
        self.assertEqual(self.get("/api/session.state")[0], 401)
        self.assertEqual({t for t in worker_threads() if t not in before}, set())
        self.assert_released(*paths)

    def test_idle_expiry_closes_every_one(self):
        paths, ids = self.open_three()
        self.clock.t += 301
        self.assertEqual(self.reply("secrets.get", ids[1], name="whose")[0], 401)
        self.assert_released(*paths)

    def test_reset_gui_closes_every_one(self):
        paths, _ = self.open_three()
        self.ok("/api/gate/reset", {"confirm": True})
        self.assert_released(*paths)

    def test_a_replaced_gui_luggage_closes_every_one(self):
        paths, _ = self.open_three()
        os.remove(self.webui_path)
        self.make_gui()
        self.assertEqual(self.get("/api/session.state")[0], 401)
        self.assert_released(*paths)

    def test_a_new_session_closes_every_one_of_the_earlier(self):
        paths, ids = self.open_three()
        self.app._start_session()                            # (what an unlock does once it has succeeded)
        self.assert_released(*paths)
        self.token = self.app.token
        self.assertEqual(self.listed(), [])
        self.assertEqual(self.error("secrets.list", ids[0]), (404, "unknown_luggage"))

    def test_shutting_the_server_down_closes_every_one_and_waits_for_one_still_closing(self):
        paths, ids = self.open_three()
        entered, release = self.hold(self.backend(ids[0]), "secrets.list")
        running, _ = self.in_thread(lambda: self.reply("secrets.list", ids[0]))
        self.assertTrue(entered.wait(10))
        with unittest.mock.patch.object(web, "BACKEND_CLOSE_SECONDS", 0.2):
            self.call("luggage.close", ids[0])               # gives up waiting: still held
        stopping, _ = self.in_thread(self.app.shutdown)
        time.sleep(0.3)
        self.assertTrue(stopping.is_alive())
        release.set()
        stopping.join(30)
        running.join(30)
        self.assertFalse(stopping.is_alive())
        self.assert_released(*paths)

    def test_lock_gui_also_waits_for_one_locked_just_before(self):
        paths, ids = self.open_three()
        entered, release = self.hold(self.backend(ids[0]), "secrets.list")
        running, _ = self.in_thread(lambda: self.reply("secrets.list", ids[0]))
        self.assertTrue(entered.wait(10))
        with unittest.mock.patch.object(web, "BACKEND_CLOSE_SECONDS", 0.2):
            self.assertEqual(self.call("luggage.close", ids[0]), {"closed": False})
        locking, locked = self.in_thread(lambda: self.reply("session.lock"))
        time.sleep(0.5)
        self.assertTrue(locking.is_alive())                  # "locked" is not said while a file is still held
        release.set()
        locking.join(30)
        self.assertEqual(locked["value"][0], 200, locked)
        self.assert_released(*paths)
        running.join(30)

    def test_a_reloaded_page_closes_every_one_and_keeps_the_session(self):
        paths, ids = self.open_three()
        self.ok("/api/session.fresh", {})
        self.assertEqual(self.listed(), [])
        self.assert_released(*paths)
        for lid in ids:
            self.assertEqual(self.error("secrets.list", lid), (404, "unknown_luggage"))


class TestOpeningTwice(Multi):
    def test_information_about_an_open_file_does_not_read_it(self):
        """It would be read beside the worker that writes it, and closing it would drop SQLite's locks."""
        path, lid = self.open_new("a.lug")
        with unittest.mock.patch.object(serve.Server, "luggage_info", side_effect=AssertionError("read")):
            self.assertEqual(self.ok("/api/luggage.info", {"path": path}), {"name": "a.lug", "open_luggage": lid})

    def test_the_same_file_by_any_path_gives_the_same_luggage_and_asks_nothing(self):
        path, lid = self.open_new("a.lug", secret="A")
        link = os.path.join(self.root, "link.lug")
        os.symlink("a.lug", link)
        hard = os.path.join(self.root, "hard.lug")
        os.link(path, hard)
        folder = os.path.join(self.dir, "folder-link")
        os.symlink(self.root, folder)
        threads = len(worker_threads())
        spellings = [path, link, hard, os.path.join(folder, "a.lug"), os.path.join(self.root, ".", "a.lug"),
                     os.path.relpath(path)]
        with unittest.mock.patch.dict(os.environ, {"HOME": self.root}):
            for spelling in spellings + ["~/a.lug"]:
                with self.subTest(spelling):
                    result = self.open_luggage(spelling, passphrase="not even the right one 1")
                    self.assertEqual((result["luggage"], result["already_open"], result["path"]), (lid, True, path))
                    self.assertEqual(self.ok("/api/luggage.info", {"path": spelling})["open_luggage"], lid)
        self.assertEqual((self.listed(), len(worker_threads())), ([lid], threads))
        self.assertNotIn("open_luggage", self.ok("/api/luggage.info", {"path": self.make_luggage("other.lug")}))

    def test_still_the_same_one_after_compaction_gave_the_path_a_new_file(self):
        path, lid = self.open_new("a.lug", secret="A" * 100000)
        # without the rebuild a removal now does, so that there is something to compact
        with unittest.mock.patch.object(Luggage, "_compact_after_removal", Luggage._maybe_auto_compact):
            self.call("secrets.delete", lid, name="whose")
        inode = os.stat(path).st_ino
        self.assertTrue(self.call("luggage.compact", lid, force=True)["compacted"])
        self.assertNotEqual(os.stat(path).st_ino, inode)
        link = os.path.join(self.root, "link.lug")
        os.symlink(path, link)
        for spelling in (path, link):
            self.assertEqual(self.open_luggage(spelling)["luggage"], lid)
        self.assertEqual(self.listed(), [lid])

    def test_a_copy_of_an_open_luggage_is_refused_until_it_is_locked(self):
        path, lid = self.open_new("a.lug", secret="A")
        copy = os.path.join(self.root, "copy.lug")
        shutil.copyfile(path, copy)
        status, reply = self.reply("luggage.open", path=copy, passphrase=tw.PASS)
        self.assertEqual((status, reply["error"]["code"], reply["error"]["luggage"]), (409, "copy_open", lid))
        self.assertIn(path, reply["error"]["message"])
        self.assertEqual(self.listed(), [lid])
        self.assert_released(copy)
        self.call("luggage.close", lid)
        self.assertEqual(self.open_luggage(copy)["already_open"], False)

    def test_a_copy_the_first_look_could_not_tell_is_closed_right_after(self):
        path, lid = self.open_new("a.lug", secret="A")
        copy = os.path.join(self.root, "copy.lug")
        shutil.copyfile(path, copy)
        with unittest.mock.patch.object(web, "_public_id_of", return_value=""):       # (it said: none to compare)
            self.assertEqual(self.error("luggage.open", path=copy, passphrase=tw.PASS), (409, "copy_open"))
        self.assertEqual(self.listed(), [lid])
        self.assert_released(copy)

    def test_while_another_is_open_a_file_whose_identity_cannot_be_read_is_not_opened(self):
        """Opening a copy of an open one, only to close it again, may already move this machine's rollback record."""
        path, lid = self.open_new("a.lug", secret="A")
        other = self.make_luggage("other.lug")
        with unittest.mock.patch.object(web.gui_setup, "public_luggage_id",
                                        side_effect=sqlite3.OperationalError("database is locked")), \
                unittest.mock.patch.object(serve.Server, "luggage_open", side_effect=AssertionError("opened")):
            status, reply = self.reply("luggage.open", path=other, passphrase=tw.PASS)
        self.assertEqual((status, reply["error"]["code"]), (409, "busy"), reply)
        self.assertEqual(self.listed(), [lid])
        self.assert_released(other)
        with unittest.mock.patch.object(web.gui_setup, "public_luggage_id", return_value=None):   # a format with none
            second = self.open_luggage(other)["luggage"]
        self.call("luggage.close", second)
        self.call("luggage.close", lid)
        with unittest.mock.patch.object(web, "_public_id_of", return_value=None):     # none open: the open says what
            self.assertFalse(self.open_luggage(other)["already_open"])

    def test_another_file_put_at_an_open_luggages_path_is_not_taken_for_it(self):
        path, lid = self.open_new("a.lug", secret="A")
        os.rename(path, path + ".moved")
        self.make_luggage("a.lug")                            # a different luggage, at the same path
        result = self.open_luggage(path)
        self.assertEqual((result["already_open"], result["luggage"] != lid), (False, True))
        self.assertEqual(self.call("secrets.list", result["luggage"]), [])
        self.assertEqual(self.call("secrets.get", lid, name="whose"), "A")

    def test_two_requests_at_once_for_one_file_open_it_once(self):
        path = self.make_luggage()
        results = [self.in_thread(lambda: self.reply("luggage.open", path=path, passphrase=tw.PASS)) for _ in range(4)]
        for thread, _ in results:
            thread.join(60)
        replies = [result["value"] for _, result in results]
        self.assertEqual([status for status, _ in replies], [200] * 4, replies)
        self.assertEqual(len({reply["result"]["luggage"] for _, reply in replies}), 1)
        self.assertEqual(len(self.listed()), 1)


def posix_locks_on(path):
    """The POSIX (fcntl) locks this process holds on the file at `path`: SQLite's. None where the system cannot tell."""
    if not os.path.exists("/proc/locks"):
        return None
    inode = os.stat(path).st_ino
    with open("/proc/locks") as handle:
        rows = [line.split() for line in handle]
    return sorted(" ".join(row[1:]) for row in rows
                  if "POSIX" in row and row[-3].endswith(":%d" % inode) and int(row[-4]) == os.getpid())


def raw_bytes(path):
    """Only for a file nothing holds, or after the test's last use of it."""
    with open(path, "rb") as handle:
        return handle.read()


class TestFilesOfHeldLuggagesAreNotTouched(Multi):
    """Closing any descriptor of a file drops the process's POSIX locks on it, which are SQLite's; writing over it
    destroys it. So no request reads or writes a file that a luggage worker, or the GUI, holds."""

    def readers(self, lid, target):
        """Every request that would read `target`, with the luggage `lid` doing it where one is needed."""
        self.call("files.mkdir", lid, virtual_path="/in")
        record = self.call("sign.sign", lid, disk_path=self.plain("signed.txt"))
        return [("files.import", lid, {"disk_path": target, "virtual_path": "/taken"}),
                ("files.import_many", lid, {"disk_paths": [self.plain("ok.txt"), target], "virtual_path": "/in"}),
                ("sign.sign", lid, {"disk_path": target}),
                ("sign.verify", lid, {"disk_path": target, "record": record}),
                ("sign.verify", lid, {"disk_path": self.plain("signed.txt"), "signature_path": target}),
                ("disk.read_text", None, {"path": target})]

    def plain(self, name, text="plain"):
        path = os.path.join(self.dir, name)
        if not os.path.exists(path):
            with open(path, "w") as handle:
                handle.write(text)
        return path

    def assert_nothing_imported(self, lid):
        self.assertEqual([row["path"] for row in self.call("files.tree", lid)], ["/in"])

    def assert_refused(self, requests):
        for method, lid, params in requests:
            with self.subTest(method, params=sorted(params)):
                status, reply = self.reply(method, lid, **params)
                self.assertEqual((status, reply.get("ok"), (reply.get("error") or {}).get("code")),
                                 (409, False, "open_luggage"), reply)

    @contextlib.contextmanager
    def writing(self, lid=None, backend=None):
        """The worker of `lid` (or `backend`) is inside a write transaction of its database, so it holds SQLite's
        locks."""
        backend = backend or self.backend(lid)
        server = backend.server
        entered, release = threading.Event(), threading.Event()
        handlers = server._handlers

        def patched():
            table = handlers()

            def in_write():
                connection = server._luggage.db_conn
                connection.execute("BEGIN IMMEDIATE")
                entered.set()
                release.wait(60)
                connection.rollback()
                return []
            table["secrets.list"] = in_write
            return table
        server._handlers = patched
        thread, _ = self.in_thread(lambda: backend.call("secrets.list"))
        self.addCleanup(release.set)
        self.assertTrue(entered.wait(20))
        try:
            yield
        finally:
            release.set()
            thread.join(30)
            server._handlers = handlers

    def test_another_open_luggage_is_not_read_by_any_path_and_keeps_its_locks(self):
        _, id_a = self.open_new("a.lug")
        b, id_b = self.open_new("b.lug", secret="B")
        link = os.path.join(self.dir, "link-to-b")
        os.symlink(b, link)
        hard = os.path.join(self.dir, "hard-b")
        os.link(b, hard)
        record = self.call("sign.sign", id_a, disk_path=self.plain("signed.txt"))
        self.call("files.mkdir", id_a, virtual_path="/in")
        with self.writing(id_b):
            held = posix_locks_on(b)
            if held is not None:
                self.assertTrue(held)
            for target in (b, link, hard):
                self.assert_refused([
                    ("files.import", id_a, {"disk_path": target, "virtual_path": "/taken"}),
                    ("files.import_many", id_a, {"disk_paths": [self.plain("ok.txt"), target], "virtual_path": "/in"}),
                    ("sign.sign", id_a, {"disk_path": target}),
                    ("sign.verify", id_a, {"disk_path": target, "record": record}),
                    ("sign.verify", id_a, {"disk_path": self.plain("signed.txt"), "signature_path": target}),
                    ("disk.read_text", None, {"path": target})])
            self.assertEqual(posix_locks_on(b), held)
        self.assert_nothing_imported(id_a)
        message = self.reply("disk.read_text", path=b)[1]["error"]["message"]
        self.assertIn("that file is an open Luggage; lock it first", message)

    def test_its_own_file_is_not_read_either(self):
        a, id_a = self.open_new("a.lug")
        self.assert_refused(self.readers(id_a, a))

    def test_a_folder_that_holds_one_is_not_imported_at_all(self):
        _, id_a = self.open_new("a.lug")
        b, _ = self.open_new("b.lug")
        folder = os.path.join(self.dir, "folder")
        os.makedirs(os.path.join(folder, "deeper"))
        with open(os.path.join(folder, "first.txt"), "w") as handle:
            handle.write("first")
        os.symlink(b, os.path.join(folder, "deeper", "innocent.txt"))
        around = os.path.join(self.dir, "around")                    # also reached through a linked folder
        os.makedirs(around)
        os.symlink(folder, os.path.join(around, "linked"))
        self.call("files.mkdir", id_a, virtual_path="/in")
        for source in (folder, around):
            self.assert_refused([("files.import", id_a, {"disk_path": source, "virtual_path": "/taken"}),
                                 ("files.import_many", id_a, {"disk_paths": [source], "virtual_path": "/in"})])
        self.assert_nothing_imported(id_a)

    def test_also_when_it_gets_there_after_the_first_look(self):
        """Each actual read is checked too, and an import of several then adds nothing."""
        _, id_a = self.open_new("a.lug")
        b, _ = self.open_new("b.lug")
        before = posix_locks_on(b)
        with unittest.mock.patch.object(web.App, "_refuse_held_params"):
            self.assert_refused([item for item in self.readers(id_a, b) if item[0] != "disk.read_text"])
        self.assert_nothing_imported(id_a)
        self.assertEqual(posix_locks_on(b), before)

    def test_it_is_not_written_over_by_any_way_out(self):
        _, id_a = self.open_new("a.lug")
        b, id_b = self.open_new("b.lug", secret="B")
        out = os.path.join(self.dir, "out")
        os.makedirs(os.path.join(out, "tree"))
        os.link(b, os.path.join(out, "tree", "x.txt"))               # where exporting the folder would write
        self.call("files.import", id_a, disk_path=self.plain("x.txt"), virtual_path="/tree/x.txt")
        size = os.path.getsize(b)
        inside = os.path.join(out, "tree", "x.txt")
        requests = [
            ("files.extract", id_a, {"virtual_path": "/tree/x.txt", "disk_path": b, "overwrite": True}),
            ("files.extract", id_a, {"virtual_path": "/tree/x.txt", "disk_path": inside, "overwrite": True}),
            ("sign.sign", id_a, {"virtual_path": "/tree/x.txt", "signature_path": b, "overwrite": True}),
            ("sign.export_identity", id_a, {"disk_path": b}),
            ("disk.write_text", None, {"path": b, "text": "gone", "overwrite": True}),
            ("disk.write_text", None, {"path": b + "-journal", "text": "not a journal"}),
            ("files.extract", id_a, {"virtual_path": "/tree/x.txt", "disk_path": b + "-journal"})]
        self.assert_refused(requests)
        # a folder written over it: only the export itself knows where it writes
        status, reply = self.reply("files.extract", id_a, virtual_path="/tree", disk_path=out, overwrite=True)
        self.assertEqual((status, reply["error"]["code"]), (409, "open_luggage"), reply)
        self.assertEqual(os.path.getsize(b), size)
        self.assertFalse(os.path.lexists(b + "-journal"))
        self.assertEqual(self.call("secrets.get", id_b, name="whose"), "B")
        self.call("luggage.close", id_b)
        self.assertEqual(self.stored(b), {"whose": "B"})

    def test_no_luggage_is_created_under_a_side_file_name_of_a_held_one(self):
        b, id_b = self.open_new("b.lug", secret="B")
        linked = os.path.join(self.dir, "linked folder")
        os.symlink(os.path.dirname(b), linked)
        for suffix in ("-journal", "-wal", "-shm"):
            targets = [b + suffix, os.path.join(linked, "b.lug" + suffix), self.webui_path + suffix]
            with self.writing(id_b):
                held = posix_locks_on(b)
                present = [os.path.lexists(target) for target in targets]       # SQLite's own, while it writes
                self.assert_refused([("luggage.create", None, {"path": target, "kind": "password", "passphrase": tw.PASS})
                                     for target, there in zip(targets, present) if not there])
                self.assertEqual(posix_locks_on(b), held)
                self.assertEqual([os.path.lexists(target) for target in targets], present)
        self.assertEqual(self.listed(), [id_b])
        # a name that only looks like one, with nothing held beside it, is an ordinary name
        free = os.path.join(self.dir, "free.lug-journal")
        self.ok("/api/luggage.create", {"path": free, "kind": "password", "passphrase": tw.PASS})
        self.assertEqual(self.call("secrets.get", id_b, name="whose"), "B")

    def test_the_gui_luggage_is_neither_read_written_nor_opened(self):
        _, id_a = self.open_new("a.lug")
        before = raw_bytes(self.webui_path)
        self.assert_refused(self.readers(id_a, self.webui_path) + [
            ("disk.write_text", None, {"path": self.webui_path, "text": "gone", "overwrite": True}),
            ("luggage.info", None, {"path": self.webui_path}),
            ("luggage.open", None, {"path": self.webui_path, "passphrase": tw.WEBUI_PASS})])
        self.assertEqual(raw_bytes(self.webui_path), before)

    def test_the_gate_state_leaves_the_gui_workers_locks_and_stays_right(self):
        """The gate endpoints need no token, also during a session, while the GUI's own worker may be writing."""
        def state():
            status, reply, _ = self.get("/api/gate/state", token=None)
            self.assertEqual(status, 200, reply)
            return reply["result"]
        before = state()
        self.assertEqual((before["session_active"], before["webui"]["has_passphrase"], before["webui"]["error"]),
                         (True, True, None), before)
        with self.writing(backend=self.app._webui):
            held = posix_locks_on(self.webui_path)
            if held is not None:
                self.assertTrue(held)
            self.assertEqual(state(), before)
            self.assertEqual(posix_locks_on(self.webui_path), held)
            for path in ("/api/gate/auto", "/api/gate/try_empty"):
                status, reply, _ = self.post(path, {}, token=None)
                self.assertEqual((status, reply["result"]["opened"]), (200, False), reply)
                self.assertEqual(posix_locks_on(self.webui_path), held, path)
        self.ok("/api/session.lock")                                  # nothing holds it: what a full look says
        full = serve.Server(None, None, log=io.StringIO()).luggage_info(self.webui_path)
        shown = {key: value for key, value in state()["webui"].items() if key != "empty_passphrase"}
        self.assertEqual(shown, {key: full.get(key) for key in shown})
        self.assertIn("sha256", full)                                 # `cl gui`'s luggage.info still gives it
        fifo = os.path.join(self.dir, "fifo")
        os.mkfifo(fifo)
        with self.assertRaisesRegex(OSError, "not a regular file"):
            Luggage.inspect(fifo, fingerprint=False)

    def test_one_that_is_locked_but_still_finishing_is_not_touched(self):
        _, id_a = self.open_new("a.lug")
        b, id_b = self.open_new("b.lug")
        entered, release = self.hold(self.backend(id_b), "secrets.list")
        running, _ = self.in_thread(lambda: self.reply("secrets.list", id_b))
        self.assertTrue(entered.wait(10))
        with unittest.mock.patch.object(web, "BACKEND_CLOSE_SECONDS", 0.2):
            self.assertEqual(self.call("luggage.close", id_b), {"closed": False})
            before = posix_locks_on(b)
            self.assert_refused(self.readers(id_a, b) + [
                ("luggage.info", None, {"path": b}),
                ("luggage.open", None, {"path": b, "passphrase": tw.PASS})])     # a try would open and close it
        self.assertEqual(posix_locks_on(b), before)
        release.set()
        running.join(30)
        self.assertTrue(web.App._join(list(self.app._closing)))
        self.call("files.import", id_a, disk_path=b, virtual_path="/b.lug")      # released: an ordinary file

    def test_one_that_is_still_being_opened_is_not_touched(self):
        _, id_a = self.open_new("a.lug")
        b = self.make_luggage("b.lug")
        requests = self.readers(id_a, b)
        thread, result, release = TestOpenInProgress.start_held_open(self, b)
        self.assert_refused(requests + [("luggage.info", None, {"path": b})])
        TestOpenInProgress.finish(self, thread, release)
        self.assertEqual(result["value"][0], 200, result)

    def test_the_new_file_that_compaction_is_swapping_in_is_not_touched(self):
        _, id_a = self.open_new("a.lug")
        b, id_b = self.open_new("b.lug", secret="B" * 100000)
        with unittest.mock.patch.object(Luggage, "_compact_after_removal", Luggage._maybe_auto_compact):
            self.call("secrets.delete", id_b, name="whose")
        requests = self.readers(id_a, b)
        old = os.stat(b).st_ino
        entered, release = threading.Event(), threading.Event()
        real = Luggage._reconnect_after_swap

        def slow(luggage):
            entered.set()
            release.wait(60)
            return real(luggage)
        self.addCleanup(release.set)
        with unittest.mock.patch.object(Luggage, "_reconnect_after_swap", slow):
            thread, result = self.in_thread(lambda: self.reply("luggage.compact", id_b, force=True))
            self.assertTrue(entered.wait(30))
            self.assertNotEqual(os.stat(b).st_ino, old)             # at the path already, in nobody's `open_file` yet
            self.assert_refused(requests)
            self.assertEqual(self.ok("/api/luggage.info", {"path": b}), {"name": "b.lug", "open_luggage": id_b})
            release.set()
            thread.join(30)
        self.assertEqual(result["value"][0], 200, result)

    def test_an_open_waits_for_whoever_is_reading_the_file(self):
        b = self.make_luggage("b.lug")
        entered, release = threading.Event(), threading.Event()

        def slow(path):
            entered.set()
            release.wait(60)
            return {"text": ""}
        self.addCleanup(release.set)
        with unittest.mock.patch.object(web, "read_text", slow):
            reading, _ = self.in_thread(lambda: self.reply("disk.read_text", path=b))
            self.assertTrue(entered.wait(20))
            with unittest.mock.patch.object(web, "DISK_WAIT_SECONDS", 0.2):
                self.assertEqual(self.error("luggage.open", path=b, passphrase=tw.PASS), (409, "busy"))
            self.assertEqual(self.listed(), [])
            opening, opened = self.in_thread(lambda: self.reply("luggage.open", path=b, passphrase=tw.PASS))
            time.sleep(0.5)
            self.assertTrue(opening.is_alive())
            release.set()
            reading.join(30)
            opening.join(30)
        self.assertEqual(opened["value"][0], 200, opened)
        self.assertEqual(dict(self.app._disk_use), {})


class TestOpenInProgress(Multi):
    def start_held_open(self, path):
        """An open that waits inside its worker: (thread, result, release)."""
        entered, release = threading.Event(), threading.Event()
        real = serve.Server.luggage_open

        def slow(server, **params):
            reply = real(server, **params)
            entered.set()
            release.wait(30)
            return reply
        patch = unittest.mock.patch.object(serve.Server, "luggage_open", slow)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(release.set)
        thread, result = self.in_thread(lambda: self.reply("luggage.open", path=path, passphrase=tw.PASS))
        self.assertTrue(entered.wait(30))
        return thread, result, release

    def finish(self, thread, release):
        release.set()
        thread.join(60)
        self.assertFalse(thread.is_alive())

    def test_it_is_not_one_of_the_open_ones_until_it_has_succeeded(self):
        path = self.make_luggage()
        thread, result, release = self.start_held_open(path)
        opening = self.app._session.opening.server.origin
        self.assertEqual(self.listed(), [])
        self.assertEqual(self.error("secrets.set", opening, name="n", text="t"), (404, "unknown_luggage"))
        self.assertEqual(self.error("luggage.close", opening), (404, "unknown_luggage"))
        self.finish(thread, release)
        self.assertEqual(result["value"][1]["result"]["luggage"], opening)

    def test_the_gui_locked_meanwhile_the_luggage_is_not_kept(self):
        path = self.make_luggage()
        before = worker_threads()
        thread, result, release = self.start_held_open(path)
        locking, _ = self.in_thread(self.app.lock)
        for _ in range(200):
            if not self.app.session_active:
                break
            time.sleep(0.02)
        self.finish(thread, release)
        locking.join(30)
        self.assertEqual(result["value"][0], 401, result)
        self.assert_released(path)
        self.assertEqual(worker_threads() - before, set())

    def test_all_luggages_closed_meanwhile_the_luggage_is_not_kept(self):
        path = self.make_luggage()
        thread, result, release = self.start_held_open(path)
        closing, _ = self.in_thread(lambda: self.reply("session.fresh"))
        deadline = time.monotonic() + 10
        while self.app._session.opening is not None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.finish(thread, release)
        closing.join(30)
        self.assertEqual(result["value"][1]["error"]["code"], "cancelled", result)
        self.assertEqual(self.listed(), [])
        self.assert_released(path)

    def test_a_late_answer_to_a_failed_opens_worker_never_ends_the_session(self):
        made = []
        new_backend = self.app._new_backend

        def remember(origin=None):
            made.append(new_backend(origin))
            return made[-1]
        with unittest.mock.patch.object(self.app, "_new_backend", remember):
            self.assertEqual(self.error("luggage.open", path=self.make_luggage(), passphrase="wrong wrong wrong 1")[1],
                             "wrong_passphrase")
        for reply in (made[0].provide({"kind": "cancel"}), made[0].call("secrets.list")):
            self.assertEqual(reply["error"]["code"], "unknown_luggage")

    def test_a_failed_open_leaves_no_worker_and_no_entry(self):
        path = self.make_luggage()
        before = len(worker_threads())
        for body in ({"path": path, "passphrase": "wrong wrong wrong 1"}, {"path": path + ".none", "passphrase": "x"},
                     {"path": self.webui_path, "passphrase": tw.WEBUI_PASS}, {"passphrase": "x"}, {"path": path, "bogus": 1},
                     {"path": os.path.join(self.root, "n.lug")}):
            with self.subTest(body=sorted(body)):
                status, reply, _ = self.post("/api/luggage.open", body)
                self.assertFalse(reply["ok"], reply)
        self.assertEqual((self.listed(), len(worker_threads())), ([], before))
        self.assertIsNone(self.app._session.opening)

    def test_unauthenticated_clients_start_no_workers(self):
        path = self.make_luggage()
        before = len(worker_threads())
        for token in (None, "not-the-token"):
            for _ in range(10):
                self.assertEqual(self.post("/api/luggage.open", {"path": path, "passphrase": tw.PASS}, token=token)[0], 401)
                self.assertEqual(self.post("/api/luggage.create", {"path": path + "2", "kind": "none"}, token=token)[0], 401)
        self.assertEqual(len(worker_threads()), before)


class TestPromptsOfSeveralLuggages(Multi):
    """A touch or PIN prompt belongs to one luggage and one question: no other can be answered with it."""

    def start(self, **kwargs):
        self.device = FakeCtap2Device(product_name="Fake Key", pin=PIN)
        super().start(fido2_device=self.device, **kwargs)

    def events(self):
        return self.get("/api/events?after=0&wait=0")[1]["result"]["events"]

    def wait_prompt(self, after=0):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            for event in self.get(f"/api/events?after={after}&wait=1")[1]["result"]["events"]:
                if event["event"] == "pin_required":
                    return event
        self.fail("no PIN prompt")

    def add_key(self, lid, tag="tab.1"):
        return self.in_thread(lambda: self.reply("keys.add", lid, kind="fido2-pin", confirm="TRUST", tag=tag))

    def answer(self, lid, prompt, value=PIN):
        return self.reply("luggage.provide", lid, kind="pin", value=value, prompt=prompt)

    def test_a_pin_goes_only_to_the_prompt_it_names(self):
        a, id_a = self.open_new("a.lug")
        b, id_b = self.open_new("b.lug")
        thread, result = self.add_key(id_a)
        prompt = self.wait_prompt()
        self.assertEqual((prompt["luggage"], prompt["tag"]), (id_a, "tab.1"))
        self.assertTrue(all(e["luggage"] == id_a and e["tag"] == "tab.1" for e in self.events()), self.events())
        # not through B, not without saying which prompt, not for another prompt
        status, reply = self.answer(id_b, prompt["prompt"])
        self.assertEqual(reply["error"]["code"], "nothing_pending", reply)
        self.assertEqual(self.error("luggage.provide", id_a, kind="pin", value="0000"), (400, "bad_params"))
        status, reply = self.answer(id_a, "an-earlier-prompt", value="0000")
        self.assertEqual(reply["error"]["code"], "nothing_pending", reply)
        status, reply = self.reply("luggage.provide", id_a, kind="cancel", prompt="an-earlier-prompt")
        self.assertEqual(reply["error"]["code"], "nothing_pending", reply)
        self.reply("luggage.provide", id_b, kind="cancel")              # cancels nothing of A's
        time.sleep(0.3)
        self.assertTrue(thread.is_alive())
        self.assertEqual(self.device.pin_retries, 8)
        self.assertEqual(self.answer(id_a, prompt["prompt"])[0], 200)
        thread.join(60)
        self.assertEqual(result["value"][0], 200, result)
        self.assertEqual(len(self.call("keys.list", id_a)["slots"]), 2)
        self.assertEqual(len(self.call("keys.list", id_b)["slots"]), 1)

    def test_only_one_operation_with_the_key_at_a_time(self):
        """Two luggages never talk to a security key at once, so the PIN-retry gate cannot be passed twice on one count."""
        _, id_a = self.open_new("a.lug")
        _, id_b = self.open_new("b.lug")
        thread, result = self.add_key(id_a)
        prompt = self.wait_prompt()
        for method, params in (("keys.identify", {}), ("keys.add", {"kind": "fido2-pin", "confirm": "TRUST"}),
                               ("keys.add", {"kind": "tpm-os", "confirm": "OS"})):
            with self.subTest(method=method, params=params):
                self.assertEqual(self.error(method, id_b, **params), (409, "busy"))
        for method, params in (("luggage.create", {"path": os.path.join(self.root, "k.lug"), "kind": "fido2-nopin"}),
                               ("luggage.open", {"path": self.make_luggage("c.lug")})):
            with self.subTest(method=method):
                self.assertEqual(self.error(method, **params), (409, "busy"))
        # what needs no key goes on: reading, writing, opening with a passphrase
        self.call("secrets.set", id_b, name="n", text="t")
        self.open_new("d.lug")
        self.answer(id_a, prompt["prompt"])
        thread.join(60)
        self.assertEqual(result["value"][0], 200, result)
        self.assertEqual(self.device.pin_retries, 8)
        self.assertTrue(self.app._hardware_busy.acquire(blocking=False))     # given back
        self.app._hardware_busy.release()

    def test_locking_a_luggage_cancels_its_prompt_and_no_other(self):
        a, id_a = self.open_new("a.lug")
        _, id_b = self.open_new("b.lug", secret="B")
        thread, result = self.add_key(id_a)
        prompt = self.wait_prompt()
        self.assertEqual(self.call("luggage.close", id_a), {"closed": True})
        thread.join(30)
        self.assertEqual(result["value"][1]["error"]["code"], "cancelled", result)
        self.assertEqual(self.answer(id_a, prompt["prompt"])[1]["error"]["code"], "unknown_luggage")
        self.assertEqual(self.call("secrets.get", id_b, name="whose"), "B")
        with Luggage(a, bytearray(tw.PASS.encode())) as luggage:
            self.assertEqual(len(luggage.list_keyslots()), 1)
        self.assertEqual(self.device.pin_retries, 8)

    def test_an_open_waiting_for_a_pin_is_answered_by_its_own_id_and_replaced_by_the_next_one(self):
        path = os.path.join(self.root, "hardware.lug")
        creating, created = self.in_thread(
            lambda: self.reply("luggage.create", path=path, kind="fido2-pin", tag="tab.7"))
        prompt = self.wait_prompt()
        self.assertEqual(prompt["tag"], "tab.7")
        self.assertEqual(prompt["luggage"], self.app._session.opening.server.origin)
        # the next open does not wait for a PIN nobody will type: it cancels that question
        other = self.make_luggage("a.lug")
        self.assertEqual(self.open_luggage(other)["name"], "a.lug")
        creating.join(30)
        self.assertEqual(created["value"][1]["error"]["code"], "cancelled", created)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.answer(prompt["luggage"], prompt["prompt"])[1]["error"]["code"], "unknown_luggage")
        self.assertEqual(len(self.listed()), 1)


class TestProtocolOfClServeIsUnchanged(unittest.TestCase):
    def test_its_events_carry_what_they_did(self):
        """`cl serve` is one luggage per process: no `luggage`, no `prompt` to send back, no `tag`."""
        events = []
        server = serve.Server(None, None, log=io.StringIO())
        server.emit = events.append
        server._answers.put(("pin", "stale"))

        def answer():
            while server._waiting_for is None:
                time.sleep(0.01)
            server._provide({"id": 1, "params": {"kind": "pin", "value": "1"}})
        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        self.assertEqual(server.wait_for("pin", {"event": "pin_required"}), "1")
        thread.join(10)
        self.assertEqual(events[0], {"event": "pin_required"})


if __name__ == "__main__":
    unittest.main()
