"""Regression tests for the `cl gui` findings of the 2026-11-28 security review. Same harness as test_web.py: a real
server on a free loopback port (never 10099), a fake clock and the software FIDO2 authenticator."""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import errno
import http.client
import io
import json
import os
import socket
import threading
import time
import unittest
import unittest.mock

import test_web as tw
from fake_fido2 import FakeCtap2Device
from cryptoluggage import Luggage, serve, web
from cryptoluggage.fido2_keyslot import Fido2Factor, Fido2Interaction

PIN = "1234"


class GuiKeyBase(tw.Base):
    """The GUI with a software security key that has a PIN."""

    def start(self, **kwargs):
        if not hasattr(self, "device"):
            self.device = FakeCtap2Device(product_name="Fake Key", pin=PIN)
        super().start(fido2_device=self.device, **kwargs)

    def server(self):
        """A `cl serve` server (the method layer of the page's session) on the same software key."""
        self.events = []
        server = serve.Server(None, None, fido2_device=self.device, log=io.StringIO())
        server.emit = self.events.append

        def no_prompt(kind, event):
            self.events.append(event)
            raise serve.Cancelled()
        server.wait_for = no_prompt
        self.addCleanup(server._close_luggage)
        return server

    def gate_post(self, path, body):
        status, reply, _ = self.post(path, body, token=None)
        return status, reply

    def gui_with_pin_key(self):
        status, reply = self.gate_post("/api/gate/first_run", {"kind": "fido2-pin", "pin": PIN})
        self.assertEqual(status, 200, reply)
        self.token = reply["result"]["token"]
        self.ok("/api/session.lock")
        self.token = None

    def make_slot_luggage(self, uv, name="k.lug"):
        """A passphrase luggage with one security-key slot ("required": with the PIN) added."""
        path = self.make_luggage(name)
        with Luggage(path, bytearray(tw.PASS.encode())) as luggage:
            interaction = Fido2Interaction()
            interaction.request_pin = lambda permissions, rp_id: PIN
            factor = Fido2Factor(interaction=interaction, device=self.device, uv=uv)
            factor.enroll_or_reuse_credential(luggage.params.luggage_id, require_uv_match=True)
            luggage.enroll_keyslot(factor)
        return path


class TestHardwareOnlyCreationKeepsItsKey(GuiKeyBase):
    """Re-review R5: the key that was checked and enrolled is the one that verifies the new Luggage; the connected keys
    are not listed again."""

    def test_a_second_key_plugged_in_before_the_verification_changes_nothing(self):
        for kind in ("fido2-nopin", "fido2-pin"):
            with self.subTest(kind=kind):
                key = FakeCtap2Device(product_name="Key A", pin=PIN)
                other = FakeCtap2Device(product_name="Key B", pin=PIN, aaguid=b"\x02" * 16)
                plugged = [key]
                server = serve.Server(None, None, fido2_device_source=lambda: list(plugged), log=io.StringIO())

                def emit(event):
                    if event.get("text", "").startswith("Verifying"):
                        plugged.insert(0, other)
                server.emit = emit
                path = os.path.join(self.root, f"{kind}.lug")
                lug = server._create_hardware_only(path, kind, pin=PIN)
                self.addCleanup(lug.close)
                self.assertEqual(plugged, [other, key])         # the second key did appear
                self.assertEqual([slot["type"] for slot in lug.list_keyslots()], ["fido2"])
                self.assertEqual((other.touch_count, other.get_assertion_count, other.pin_retries), (0, 0, 8))


class TestIdentifyOffersAWrongPinOnce(GuiKeyBase):
    """Second review F3: key identify tries both FIDO2 modes. On a key that always verifies the user (alwaysUv) the
    touch-only mode offers the PIN too, so the second mode must belong to the same look-up (after=)."""

    def test_one_wrong_pin_one_retry(self):
        self.device = FakeCtap2Device(product_name="Fake Key", pin=PIN, always_uv=True)
        self.start()
        path = self.make_slot_luggage("required")
        server = self.server()
        server.luggage_open(path, passphrase=tw.PASS)
        asked = []

        def wrong_pin(kind, event):
            asked.append(kind)
            return "0000"
        server.wait_for = wrong_pin
        self.assertIsNone(server.keys_identify()["slot_id"])
        self.assertEqual((asked, 8 - self.device.pin_retries), (["pin"], 1))
        # The next identify is a new look-up: it may ask again, and with the right PIN it finds the slot.
        server.wait_for = lambda kind, event: PIN
        self.assertIsNotNone(server.keys_identify()["slot_id"])
        self.assertEqual(self.device.pin_retries, 8)


class TestPinRetryGate(GuiKeyBase):
    """With two or fewer PIN attempts left, or a key that wants a power cycle, the GUI sends it no PIN."""

    def exhaust(self, retries=2, power_cycle=False):
        self.device.pin_retries = retries
        self.device.power_cycle_state = power_cycle

    def test_unlock_sends_no_pin_and_asks_for_nothing(self):
        self.gui_with_pin_key()
        for retries, power_cycle in ((2, False), (1, False), (8, True)):
            with self.subTest(retries=retries, power_cycle=power_cycle):
                self.exhaust(retries, power_cycle)
                touches = self.device.touch_count
                for body in ({"method": "fido2", "pin": "0000"}, {"method": "fido2", "pin": PIN}, {"method": "fido2"}):
                    status, reply = self.gate_post("/api/gate/unlock", body)
                    self.assertEqual((status, reply["error"]["code"], reply["error"]["pin_retries"]),
                                     (400, "pin_retries_low", retries), reply)
                self.assertEqual((self.device.pin_retries, self.device.touch_count), (retries, touches))
                events = self.get("/api/gate/events?after=0&wait=0")[1]["result"]["events"]
                self.assertNotIn("pin_required", [event["event"] for event in events])
                self.assertEqual(self.app.throttle.retry_after(), 0)          # nothing was guessed

    def test_three_attempts_left_still_takes_the_pin_then_the_gate_closes(self):
        self.gui_with_pin_key()
        self.exhaust(3)
        status, reply = self.gate_post("/api/gate/unlock", {"method": "fido2", "pin": "0000"})
        self.assertEqual((status, reply["error"]["code"], self.device.pin_retries), (401, "unlock_failed", 2), reply)
        self.clock.t += 60
        status, reply = self.gate_post("/api/gate/unlock", {"method": "fido2", "pin": "0000"})
        self.assertEqual((reply["error"]["code"], self.device.pin_retries), ("pin_retries_low", 2), reply)

    def test_set_up_with_a_pin_key_is_refused_before_anything_is_made(self):
        self.exhaust(2)
        status, reply = self.gate_post("/api/gate/first_run", {"kind": "fido2-pin", "pin": "0000"})
        self.assertEqual((status, reply["error"]["code"], reply["error"]["pin_retries"]), (400, "pin_retries_low", 2))
        self.assertEqual(self.device.pin_retries, 2)
        self.assertFalse(os.path.exists(self.webui_path))
        self.assertEqual(self.device.credentials, {})

    def test_touch_only_set_up_that_would_need_the_pin_is_refused(self):
        """A key with a PIN asks for it to create the credential, even for a touch-only slot."""
        self.exhaust(2)
        status, reply = self.gate_post("/api/gate/first_run", {"kind": "fido2-nopin"})
        self.assertEqual((status, reply["error"]["code"]), (400, "pin_retries_low"), reply)
        self.assertEqual(self.device.pin_retries, 2)
        self.assertFalse(os.path.exists(self.webui_path))

    def test_a_touch_only_slot_still_opens(self):
        path = self.make_slot_luggage("discouraged")
        self.exhaust(2)
        server = self.server()
        self.assertEqual(server.luggage_open(path, only="fido2", pin=PIN)["unlocked_with"], "fido2")
        found = server.keys_identify()
        self.assertIsNotNone(found["slot_id"])
        self.assertEqual(self.device.pin_retries, 2)

    def test_session_methods_send_no_pin(self):
        path = self.make_slot_luggage("required")
        self.exhaust(2)
        server = self.server()
        with self.assertRaises(serve.ServeError) as caught:
            server.luggage_open(path, only="fido2", pin="0000")
        self.assertEqual(caught.exception.code, "pin_retries_low")
        server.luggage_open(path, passphrase=tw.PASS)
        slots = len(server.keys_list()["slots"])
        for call in (lambda: server.keys_add("fido2-pin", confirm="TRUST"), server.keys_identify):
            with self.assertRaises(serve.ServeError) as caught:
                call()
            self.assertEqual((caught.exception.code, caught.exception.data["pin_retries"]), ("pin_retries_low", 2))
        self.assertEqual(len(server.keys_list()["slots"]), slots)
        server.luggage_close()
        with self.assertRaises(serve.ServeError) as caught:
            server.luggage_create(os.path.join(self.root, "new.lug"), "fido2-pin", pin="0000")
        self.assertEqual(caught.exception.code, "pin_retries_low")
        self.assertFalse(os.path.exists(os.path.join(self.root, "new.lug")))
        self.assertEqual(self.device.pin_retries, 2)

    def test_the_general_open_falls_back_to_the_passphrase(self):
        path = self.make_slot_luggage("required")
        self.exhaust(2)
        server = self.server()
        with self.assertRaises(serve.Cancelled):
            server.luggage_open(path)                     # reaches the passphrase prompt
        self.assertEqual([e["event"] for e in self.events], ["info", "passphrase_required"])
        self.assertIn("2 PIN attempt(s) left", self.events[0]["text"])
        self.assertEqual(self.device.pin_retries, 2)


class TestUnlockThrottleCannotBeBypassed(tw.Base):
    """Web F4 / triage B2: what is sent decides what is tried and counted, never a field of the client's choosing."""

    WRONG = "wrong wrong wrong 1"

    def setUp(self):
        super().setUp()
        self.first_run()
        self.ok("/api/session.lock")
        self.token = None

    def guess(self, body):
        status, reply, _ = self.post("/api/gate/unlock", body, token=None)
        return status, reply

    def streak(self):
        return self.app.throttle.streak

    def test_a_method_that_contradicts_what_is_sent_is_refused_and_tests_nothing(self):
        passkey = {"credential_id": "A" * 44, "prf": "A" * 43 + "="}
        for secret in ({"passphrase": self.WRONG}, {"passphrase": tw.WEBUI_PASS}, {"passkey": passkey}):
            for method in ("tpm", "fido2", "passkey" if "passphrase" in secret else "passphrase"):
                with self.subTest(sent=sorted(secret), method=method):
                    status, reply = self.guess(dict(secret, method=method))
                    self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"), reply)
                    self.assertNotIn("result", reply)
        self.assertEqual((self.streak(), self.app.session_active), (0, False))

    def test_every_accepted_way_of_sending_a_wrong_secret_is_counted(self):
        passkey = {"credential_id": "A" * 44, "prf": "A" * 43 + "="}
        bodies = ({"passphrase": self.WRONG}, {"passphrase": self.WRONG, "method": "passphrase"},
                  {"passkey": passkey}, {"passkey": passkey, "method": "passkey"})
        for number, body in enumerate(bodies, 1):
            with self.subTest(body=sorted(body)):
                self.clock.t += 60
                status, reply = self.guess(dict(body))
                self.assertEqual(status, 401, reply)
                self.assertEqual(self.streak(), number)
                self.assertEqual(self.guess({"passphrase": tw.WEBUI_PASS})[0], 429)

    def test_a_request_that_names_no_way_never_reaches_the_passphrase_prompt(self):
        bodies = ({}, {"method": None}, {"method": "passkey"}, {"method": "passphrase"}, {"pin": "1234"},
                  {"passphrase": None, "passkey": None})
        for body in bodies:
            with self.subTest(body=body):
                status, reply = self.guess(dict(body))
                self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"), reply)
        events = self.get("/api/gate/events?after=0&wait=0")[1]["result"]["events"]
        self.assertEqual(events, [])
        status, reply, _ = self.post("/api/gate/provide", {"kind": "passphrase", "value": self.WRONG}, token=None)
        self.assertEqual((status, reply["error"]["code"]), (400, "nothing_pending"))

    def test_the_tpm_button_is_not_a_guess(self):
        for _ in range(3):
            self.assertEqual(self.guess({"method": "tpm"})[0], 401)
        self.assertEqual(self.streak(), 0)

    def test_the_method_layer_can_forbid_its_prompt(self):
        path = self.make_luggage("p.lug")
        events = []
        server = serve.Server(None, None, log=io.StringIO())
        server.emit = events.append
        server.wait_for = lambda kind, event: self.fail("prompted")
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_FIDO2": "1"}):
            with self.assertRaises(serve.ServeError) as caught:
                server.luggage_open(path, allow_prompt=False)
        self.assertEqual(caught.exception.code, "bad_params")


def _has_ipv6_loopback() -> bool:
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
        return True
    except OSError:
        return False


def _listener(family, address, port):
    """What another local program would do: listen on this address and port."""
    other = socket.socket(family, socket.SOCK_STREAM)
    try:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind((address, port))
        other.listen()
    except OSError:
        other.close()
        raise
    return other


@unittest.skipUnless(_has_ipv6_loopback(), "no IPv6 loopback here")
class TestBothLoopbackAddresses(tw.Base):
    """Web F2: `localhost` may resolve to ::1, so cl gui must hold [::1]:<port> as well as 127.0.0.1:<port>."""

    def test_nobody_else_can_listen_on_the_ipv6_loopback_while_the_server_runs(self):
        for family, address in ((socket.AF_INET6, "::1"), (socket.AF_INET6, "::"), (socket.AF_INET, "127.0.0.1")):
            with self.subTest(address=address):
                with self.assertRaises(OSError) as caught:
                    _listener(family, address, self.port).close()
                self.assertEqual(caught.exception.errno, errno.EADDRINUSE)

    def test_the_page_is_served_on_ipv6_with_the_same_host_rules(self):
        def get(host_header):
            conn = http.client.HTTPConnection("::1", self.port, timeout=30)
            try:
                conn.request("GET", "/api/gate/state", headers={"Host": host_header})
                return conn.getresponse().status
            finally:
                conn.close()
        self.assertEqual(get(f"localhost:{self.port}"), 200)
        self.assertEqual(get(f"[::1]:{self.port}"), 403)                  # the accepted Host values did not change

    def test_stopping_the_server_frees_both(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.assertFalse(self.httpd._ipv6_thread.is_alive())
        _listener(socket.AF_INET6, "::1", self.port).close()
        _listener(socket.AF_INET, "127.0.0.1", self.port).close()
        self.start()                                                      # (the clean-up stops a running server)

    def test_it_refuses_to_start_when_ipv6_is_taken_and_leaves_ipv4_free(self):
        port = tw.free_port()
        squatter = _listener(socket.AF_INET6, "::1", port)
        self.addCleanup(squatter.close)
        app = web.App(port=port, webui_path=self.webui_path, root=self.root, log=io.StringIO())
        with self.assertRaises(web.LoopbackHeldError) as caught:
            web.WebServer(app)
        self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
        _listener(socket.AF_INET, "127.0.0.1", port).close()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(web.main(["--no-browser", "--no-tray"], port=port, webui_path=self.webui_path), 1)
        self.assertIn("another program holds that port", out.getvalue())
        self.assertNotIn("listening on", out.getvalue())

    def test_a_machine_without_an_ipv6_loopback_runs_on_ipv4_alone(self):
        for number in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            with self.subTest(errno=errno.errorcode[number]):
                with unittest.mock.patch.object(web._IPv6Server, "server_bind",
                                                side_effect=OSError(number, os.strerror(number))):
                    self.start()
                self.assertIsNone(self.httpd.ipv6)
                self.assertEqual(self.get("/api/gate/state")[0], 200)


class TestSessionExpiryAndLocking(tw.Base):
    """Web F8: a session is not expired under its own request, expiry does not hold the state lock while it waits for a
    worker, and no caller of a closed backend waits for ever."""

    def setUp(self):
        super().setUp()
        self.first_run()

    def in_thread(self, call):
        result = {}
        thread = threading.Thread(target=lambda: result.update(value=call()), daemon=True)
        thread.start()
        return thread, result

    def block_a_worker(self, backend):
        """Occupy this backend's worker until the returned event is set."""
        entered, release = threading.Event(), threading.Event()

        def slow():
            entered.set()
            release.wait(30)
            return {}
        handlers = backend.server._handlers
        backend.server._handlers = lambda: dict(handlers(), slow=slow)
        self.addCleanup(release.set)
        thread, result = self.in_thread(lambda: backend.call("slow"))
        self.assertTrue(entered.wait(10))
        return release, thread, result

    def test_a_request_that_outlasts_the_idle_time_keeps_its_session(self):
        seen = []

        def slow_chooser(*args, **kwargs):
            self.clock.t += 10000
            seen.append((self.app.expire_if_idle(), self.app.should_stop(), self.app.session_active))
            return {"path": None}
        with unittest.mock.patch.object(web, "choose_file", slow_chooser):
            self.assertEqual(self.ok("/api/disk.choose_file", {}), {"path": None})
        self.assertEqual(seen, [(False, False, True)])
        self.assertEqual(self.get("/api/session.state")[0], 200)     # the idle time started again when it ended
        self.clock.t += 301
        self.assertEqual(self.get("/api/session.state")[0], 401)
        self.assertEqual(sum(self.app._running.values()), 0)

    def test_expiring_with_a_busy_worker_does_not_block_other_requests(self):
        release, busy, _ = self.block_a_worker(self.app._session)
        self.clock.t += 301
        expiry, expired = self.in_thread(self.app.expire_if_idle)       # waits for the busy worker
        for _ in range(100):
            if not self.app.session_active:
                break
            time.sleep(0.05)
        self.assertFalse(self.app.session_active)
        self.assertTrue(expiry.is_alive())
        got = self.app._state_lock.acquire(timeout=5)
        self.assertTrue(got, "the state lock is held while waiting for the worker")
        self.app._state_lock.release()
        self.assertEqual(self.get("/api/gate/state")[0], 200)
        self.assertEqual(self.get("/api/session.state")[0], 401)
        self.assertEqual(self.unlock()[0], 200)                          # the web UI luggage is free again
        release.set()
        expiry.join(10)
        busy.join(10)
        self.assertEqual(expired, {"value": True})

    def test_calls_to_a_closed_backend_are_answered(self):
        backend = self.app._session
        self.app.lock()
        for call in (lambda: backend.call("app.version"), lambda: backend.provide({"kind": "pin", "value": "1"})):
            thread, result = self.in_thread(call)
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result["value"]["error"]["code"], "unauthorized")

    def test_a_call_that_lands_behind_the_stop_marker_is_answered(self):
        backend = self.app._session
        release, busy, first = self.block_a_worker(backend)
        # As if close() had run between this caller's registration and its put.
        rid, waiter, send = backend._register()
        self.assertTrue(send)
        backend.server._requests.put(None)
        backend.server._requests.put({"id": rid, "method": "app.version", "params": {}})
        release.set()
        self.assertEqual(waiter.get(timeout=10)["error"]["code"], "unauthorized")
        busy.join(10)
        self.assertTrue(first["value"]["ok"], first)

    def test_a_closing_server_starts_no_prompt(self):
        server = serve.Server(None, None, log=io.StringIO())
        events = []
        server.emit = events.append
        server.closing = True
        with self.assertRaises(serve.Cancelled):
            server.wait_for("pin", {"event": "pin_required"})
        self.assertEqual((events, server._waiting_for), ([], None))


class TestStalledAndWaitingClients(tw.Base):
    """Web F9: every connection has a thread, so what clients can hold is bounded in time and in number."""

    def connect(self, data=b""):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=20)
        self.addCleanup(sock.close)
        if data:
            sock.sendall(data)
        return sock

    def closed_after(self, sock, limit, trickle=b""):
        """Seconds until the server closes the connection, sending `trickle` every 0.3 s meanwhile; None if not within
        `limit`."""
        start = time.monotonic()
        sock.settimeout(0.3)
        while time.monotonic() - start < limit:
            try:
                if not sock.recv(4096):
                    return time.monotonic() - start
            except socket.timeout:
                if trickle:
                    try:
                        sock.sendall(trickle)
                    except OSError:
                        return time.monotonic() - start
            except OSError:
                return time.monotonic() - start
        return None

    def head(self, verb, path, extra=""):
        return (f"{verb} {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                f"Origin: http://127.0.0.1:{self.port}\r\n{extra}").encode()

    def test_a_request_trickling_in_is_dropped_at_its_deadline(self):
        with unittest.mock.patch.object(web, "REQUEST_DEADLINE_SECONDS", 2):
            took = self.closed_after(self.connect(self.head("GET", "/api/gate/state")), 10, trickle=b"X-A: b\r\n")
        self.assertIsNotNone(took)
        self.assertGreater(took, 1.0)

    def test_a_body_that_never_arrives_is_dropped_at_the_deadline(self):
        post = self.head("POST", "/api/gate/unlock",
                         "Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
        framed = self.head("POST", "/api/gate/unlock",
                           "Content-Type: application/vnd.cryptoluggage.framed\r\nContent-Length: 100\r\n\r\n\0")
        with unittest.mock.patch.object(web, "REQUEST_DEADLINE_SECONDS", 1):
            for request in (post, framed):
                self.assertIsNotNone(self.closed_after(self.connect(request), 10))
        self.assertNotIn("internal error", self.app._log.getvalue())

    def test_the_deadline_is_for_the_request_not_for_the_work_it_asks_for(self):
        self.first_run()

        def slow_chooser(*args, **kwargs):
            time.sleep(2)
            return {"path": None}
        with unittest.mock.patch.object(web, "REQUEST_DEADLINE_SECONDS", 1), \
                unittest.mock.patch.object(web, "choose_file", slow_chooser):
            self.assertEqual(self.ok("/api/disk.choose_file", {}), {"path": None})

    def test_unauthenticated_long_polls_do_not_pile_up_threads(self):
        before = threading.active_count()
        poll = self.head("GET", "/api/gate/events?after=0&wait=25", "\r\n")
        for _ in range(web.MAX_GATE_WAITERS + 40):
            self.connect(poll)
        time.sleep(1.0)
        self.assertLessEqual(threading.active_count() - before, web.MAX_GATE_WAITERS + 4)
        self.assertEqual(self.get("/api/gate/state")[0], 200)               # others are still served
        # a poll that does not get to wait still receives what is already there, and the cursor request still works
        self.assertEqual(self.get("/api/gate/events?after=0&wait=0")[0], 200)
        self.assertEqual(self.get("/api/gate/events?after=0&wait=5")[0], 503)
        self.app.gate_hub.push({"event": "touch", "text": "x"})
        time.sleep(0.5)                                                     # the waiting ones leave with it
        with unittest.mock.patch.object(self.app, "gate_waiters", threading.Semaphore(0)):
            status, reply, _ = self.get("/api/gate/events?after=0&wait=5")
        self.assertEqual((status, [e["event"] for e in reply["result"]["events"]]), (200, ["touch"]))

    def test_connections_beyond_the_cap_are_turned_away_and_slots_come_back(self):
        with unittest.mock.patch.object(web, "MAX_CONNECTIONS", 3):
            self.start()
        idle = [self.connect(self.head("GET", "/api/gate/state")) for _ in range(3)]
        time.sleep(0.5)
        extra = self.connect()
        self.assertTrue(extra.recv(100).startswith(b"HTTP/1.0 503"))
        for sock in idle:
            sock.close()
        time.sleep(0.5)
        for _ in range(8):                                                  # more than the cap, one after another
            self.assertEqual(self.get("/api/gate/state")[0], 200)


class TestDamagedRecentsAndSettings(tw.Base):
    """Web F10: a stored value of the wrong shape used to answer 500 from then on."""

    def setUp(self):
        super().setUp()
        self.first_run()
        self.known = self.make_luggage("known.lug")

    def store(self, name, text):
        reply = self.app._webui_call("secrets.set", {"name": name, "text": text})
        self.assertTrue(reply["ok"], reply)

    def test_any_stored_recents_value_leaves_the_list_usable(self):
        bad_items = ['{"path": "/x", "last_used": "soon"}', '{"path": "/x", "last_used": 1e999}',
                     '{"path": "/x", "last_used": NaN}', '{"path": "/x", "last_used": []}',
                     '{"path": "/x", "last_used": null}', '{"path": 5}', '7', 'null', '"text"', '[]']
        values = ['{"a": 1}', "7", "null", "true", '"text"', "not json", "[" * 200000,
                  "[" + ", ".join(bad_items) + "]"]
        for value in values:
            with self.subTest(value=value[:40]):
                self.store(web.RECENTS_SECRET, value)
                self.assertEqual(self.ok("/api/browser.list", verb="GET")["recents"], [])
                self.assertEqual(self.ok("/api/recents.pin", {"path": "/y"}), [])
                self.ok("/api/recents.add", {"path": self.known})
                self.assertEqual([i["path"] for i in self.ok("/api/recents.delete", {"path": "/y"})], [self.known])

    def test_good_entries_survive_next_to_bad_ones(self):
        good = {"path": self.known, "pinned": True, "last_used": 12, "empty": False}
        self.store(web.RECENTS_SECRET, '[{"path": "/x", "last_used": "soon"}, ' + json.dumps(good) + ']')
        self.assertEqual(self.ok("/api/browser.list", verb="GET")["recents"], [good])

    def test_a_huge_number_in_the_settings_is_clamped(self):
        huge = 10 ** 400
        self.assertAlmostEqual(self.ok("/api/settings.set", {"key": "column_split", "value": huge})["column_split"],
                               2 / 3, places=3)
        self.store(web.SETTINGS_SECRET, '{"column_split": -%d}' % huge)
        self.assertAlmostEqual(self.ok("/api/settings.get", {})["column_split"], 1 / 3, places=3)


class TestLogAndHeaders(tw.Base):

    def raw(self, request: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=20) as sock:
            sock.sendall(request)
            reply = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    return reply
                reply += chunk

    def assertCleanLog(self):
        log = self.app._log.getvalue()
        for line in log.split("\n"):
            self.assertTrue(all(" " <= c <= "~" for c in line), repr(line))
            self.assertLessEqual(len(line), web.LOG_LINE_MAX + len("gui: "))
        return log

    def test_control_characters_of_the_client_never_reach_the_log(self):
        """Web F11: the path and the method name are the client's own strings."""
        self.first_run()
        host = f"Host: 127.0.0.1:{self.port}\r\n".encode()
        self.raw(b"GET /x\x1b[2J\x1b[31mFAKE\x07\x9b?q=1 HTTP/1.0\r\n" + host + b"\r\n")
        self.raw(b"G\x1bT /y HTTP/1.0\r\n" + host + b"\r\n")
        self.raw(b"\x1b[31mrubbish\r\n\r\n")
        reply = self.raw(b"GET //[\x1b HTTP/1.0\r\n" + host + b"\r\n")
        self.assertTrue(reply.startswith(b"HTTP/1.0 "), reply[:80])
        self.raw(b"POST /api/evil\x1b[2J" + b"m" * 5000 + b" HTTP/1.0\r\n" + host
                 + f"Origin: http://127.0.0.1:{self.port}\r\nAuthorization: Bearer {self.token}\r\n".encode()
                 + b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
        log = self.assertCleanLog()
        self.assertIn("GET /x?[2J?[31mFAKE??", log)
        self.assertIn("evil?[2J", log)

    def test_the_policy_frames_nothing_and_names_the_worker_source(self):
        """Web F14."""
        _, _, response = self.get("/")
        policy = response.getheader("Content-Security-Policy").split("; ")
        self.assertIn("frame-src 'none'", policy)
        self.assertIn("worker-src 'self'", policy)
        self.assertNotIn("blob:", "; ".join(policy))


class TestSmallerDefects(tw.Base):
    """Web F17."""

    def test_find_luggages_works_with_the_file_system_root(self):
        with open(os.path.join(self.root, "a.lug"), "wb"):
            pass
        with unittest.mock.patch.object(web.os, "walk", return_value=[(self.root, [], ["a.lug"])]):
            found = web.find_luggages("/")
        self.assertEqual([item["path"] for item in found], [os.path.join(self.root, "a.lug")])

    def test_no_gui_luggage_in_a_directory_of_another_user(self):
        someone_else = os.getuid() + 1
        with unittest.mock.patch.object(web.os, "getuid", return_value=someone_else):
            status, reply, _ = self.post("/api/gate/first_run", {"kind": "password", "passphrase": tw.WEBUI_PASS})
        self.assertEqual((status, reply["error"]["code"]), (400, "unsafe_directory"), reply)
        self.assertNotIn(self.dir, json.dumps(reply))                  # the gate is public
        self.assertFalse(os.path.exists(self.webui_path))

    def test_reading_a_text_file_refuses_what_could_block(self):
        self.first_run()
        fifo = os.path.join(self.root, "fifo")
        os.mkfifo(fifo)
        link = os.path.join(self.root, "link")
        os.symlink(fifo, link)
        for path in (fifo, link, self.root, "/dev/null", "/no/such/file", "a\0b"):
            with self.subTest(path=path):
                status, reply, _ = self.post("/api/disk.read_text", {"path": path})
                self.assertEqual((status, reply["error"]["code"]), (400, "io_error"), reply)
        text = os.path.join(self.root, "t.txt")
        with open(text, "w") as handle:
            handle.write("hello")
        os.symlink(text, link + "2")                                    # links to regular files are followed
        self.assertEqual(self.ok("/api/disk.read_text", {"path": link + "2"}), {"text": "hello"})

    def test_chooser_parameters_of_the_wrong_type_are_bad_params(self):
        self.first_run()
        with unittest.mock.patch.object(web.subprocess, "run", side_effect=AssertionError("chooser run")):
            for method in ("disk.choose_file", "disk.choose_files", "disk.choose_folder"):
                for key in ("start", "title", "save_name"):
                    if key == "save_name" and method != "disk.choose_file":
                        continue
                    for value in (5, ["x"], {"a": 1}, True, "a\0b"):
                        with self.subTest(method=method, key=key, value=value):
                            status, reply, _ = self.post("/api/" + method, {key: value})
                            self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"), reply)


if __name__ == "__main__":
    unittest.main()
