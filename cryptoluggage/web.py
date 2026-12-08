#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl gui [luggage]`: the browser interface (see doc/gui-design.md).

A small HTTP server (stdlib only) in this very process, bound to the loopback addresses and one fixed port. It reuses the
method layer of `cl serve` (cryptoluggage/serve.py): each request becomes one `Server` method call.

Layers, outermost first:
  1. Request defences (every request): exact Host, Origin on POST, JSON content type, bounded body, fixed
     static allowlist, security headers, no CORS, no logging of bodies/params.
  2. Gate: until the *web UI luggage* (the server's own config, `~/.config/cryptoluggage/webui.lug` under the account's
     home directory, see gui_place.py; no secrets in it: only the recent-luggages list) is unlocked, every endpoint
     except the unlock page and its API answers 401. Unlock attempts are throttled server-wide. This server never creates
     or replaces that luggage: it is set up in a terminal (cryptoluggage/gui_setup.py).
  3. Session: one at a time, one random token (header only, never cookie/URL), idle expiry, explicit lock.

A session can hold several luggages open. Each one has an opaque id that the server issues when it opens it, and every
request that acts on a luggage names it (`luggage`): there is no "current luggage" on the server, so nothing the page,
a second tab or a late request does can redirect a request to another luggage. An unknown or closed id is refused.

Every Luggage object (the web UI's and each open one) lives in its own worker thread (sqlite connections are
thread-bound), see `Backend`.
"""
import collections
import contextlib
import errno
import hmac
import io
import json
import math
import os
import queue
import re
import secrets as _secrets
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import cryptoluggage
from cryptoluggage import gui_place, gui_setup, hostos
from cryptoluggage.luggage import (OverwriteRefuseError, SymlinkRefusedError, open_plaintext_for_write,
                                   publish_new_file, _SQLITE_SIDE_SUFFIXES)
from cryptoluggage.serve import Server, ServeError, _symlink_error

DEFAULT_PORT = 10099
HOST = "127.0.0.1"
HOST6 = "::1"
# bind() / socket() errors that mean "this machine has no IPv6 loopback", so nobody else can listen there either.
NO_IPV6_ERRNOS = (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT)
MAX_BODY_BYTES = 4 * 1024 * 1024
# A request that carries passkey secrets does not put them in the JSON text: the body is "4 bytes (big endian) = length of
# the JSON part", the JSON part (no secret in it; "_bin" maps each secret's name to [offset, length] in the raw part), then
# the raw secrets. The server reads the raw part straight into a bytearray and zeroes it as soon as the request is done.
# This narrows where a secret can linger; it does not remove it: the kernel's socket buffers, the HTTP server's read buffer
# and the browser's memory may still hold copies that this process cannot zero.
FRAMED_MEDIA = "application/vnd.cryptoluggage.framed"
FRAMED_SECRETS = {"passkey.prf": ("passkey", "prf"), "passkey.prf_check": ("passkey", "prf_check")}
SESSION_IDLE_SECONDS = 300
SERVER_IDLE_SECONDS = 30 * 60
EVENT_WAIT_MAX_SECONDS = 25
BACKEND_CLOSE_SECONDS = 60      # how long locking waits for a worker that is still busy
DISK_WAIT_SECONDS = 5           # how long an open waits for another request that is reading or writing that very file
# Each connection has its own thread, so what a client can hold is bounded:
REQUEST_DEADLINE_SECONDS = 30    # for all of a request's line, headers and body, however slowly it trickles in
MAX_CONNECTIONS = 64             # at a time, on both loopback addresses together; more are answered 503 and closed
MAX_GATE_WAITERS = 16            # unauthenticated long polls that may wait at once (they must not use up the above)
RECENTS_SECRET = "recents"
SETTINGS_SECRET = "settings"
COLUMN_SPLIT_MIN, COLUMN_SPLIT_MAX = 1 / 3, 2 / 3


def _setting_bool(value) -> bool:
    if not isinstance(value, bool):
        raise ServeError("bad_params", "This setting is true or false.")
    return value


def _setting_fraction(value) -> float:
    """The share of the main view's width taken by the left column: kept between 1/3 and 2/3 (the page's drag limits)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        raise ServeError("bad_params", "This setting is a number between 1/3 and 2/3.")
    return round(float(min(COLUMN_SPLIT_MAX, max(COLUMN_SPLIT_MIN, value))), 4)     # clamp first: any size of int


def _setting_choice(*choices):
    def check(value) -> str:
        if value not in choices:
            raise ServeError("bad_params", f"This setting is one of {list(choices)}.")
        return value
    return check


# General GUI settings kept in the web UI luggage (the `settings` secret), each with the check its value must pass:
# idle_pause: the automatic lock timer is off; column_split: left column share of the open-luggage view;
# secrets_view / files_view: the list mode of the Secrets and Files tabs; maximized: the main box fills the window.
SETTINGS_KEYS = {"idle_pause": _setting_bool, "column_split": _setting_fraction,
                 "secrets_view": _setting_choice("tree", "flat"), "files_view": _setting_choice("tree", "icons"),
                 "maximized": _setting_bool}
RECENTS_MAX = 50
FIND_MAX_DEPTH = 6
FIND_MAX_RESULTS = 500
FIND_MAX_DIRS = 20000
DISK_TEXT_MAX_BYTES = 1024 * 1024
TOKEN_HEADER = "Authorization"             # "Bearer <token>"

_WEBUI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webui")
# The only files ever served: path -> (file in webui/, content type).
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/logo.js": ("logo.js", "text/javascript; charset=utf-8"),
    "/passkey.js": ("passkey.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    # pdf.js 4.10.38 (Apache-2.0, see pdfjs-LICENSE.txt), used to draw PDFs when the browser's own viewer is off.
    "/pdf.min.mjs": ("pdf.min.mjs", "text/javascript; charset=utf-8"),
    "/pdf.worker.min.mjs": ("pdf.worker.min.mjs", "text/javascript; charset=utf-8"),
}
CSP = ("default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")

# Endpoints answered before the web UI luggage is unlocked: the unlock page and its API. None creates the web UI luggage.
# /api/gate/reset is NOT one of them: it deletes the web UI luggage, so it takes the session token like everything else.
PUBLIC_API = {("GET", "/api/gate/state"), ("POST", "/api/gate/unlock"), ("POST", "/api/gate/try_empty"),
              ("POST", "/api/gate/auto"), ("GET", "/api/gate/events"), ("POST", "/api/gate/provide")}
_NO_GUI_MESSAGE = "The GUI is not set up on this machine. Set it up from a terminal (cl gui setup), then reload the page."
_UNKNOWN = object()        # what the web UI luggage file is cannot be told right now

STATUS_BY_CODE = {"unauthorized": 401, "not_found": 404, "exists": 409, "session_active": 409, "busy": 409,
                  "throttled": 429, "locked_out": 429, "unknown_method": 404, "unknown_luggage": 404,
                  "copy_open": 409, "open_luggage": 409}

# The methods of cryptoluggage.serve that act on no open luggage (they read at most a file's public header): they run on
# the session's own worker and take no `luggage`.
NO_LUGGAGE_METHODS = frozenset({"app.version", "luggage.info", "luggage.strength", "luggage.create_warning",
                                "secrets.generate", "keys.warning"})
# The two that open a luggage: each gets a worker of its own, and the server issues the id that names it from then on.
OPEN_METHODS = frozenset({"luggage.open", "luggage.create"})
# EVERY OTHER method acts on one open luggage, which the request must name: a method added to serve.py later is bound to
# a luggage unless somebody lists it above.
TAG_MAX_CHARS = 64          # `tag`: the page's own label of a request, copied to the events it causes (routing only)


LOG_LINE_MAX = 200


def _loggable(text) -> str:
    """Printable ASCII only and a bounded length: parts of a log line are the client's own strings (request path,
    method name), and the log is a terminal or the journal."""
    return "".join(c if " " <= c <= "~" else "?" for c in str(text)[:LOG_LINE_MAX])


class Throttle:
    """Server-wide unlock throttling, not keyed by anything the client supplies. The k-th consecutive wrong
    attempt delays the next one by min(2**(k-1), 30) s; the 10th starts a lockout of 15 min (doubling for
    each further lockout, at most 1 h) and restarts the count. A success resets everything. Time comes
    from `clock` (monotonic seconds), injectable for tests."""
    LOCKOUT_AFTER = 10
    LOCKOUT_BASE = 900
    LOCKOUT_MAX = 3600
    DELAY_MAX = 30

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.streak = 0
        self.lockouts = 0
        self.blocked_until = 0.0
        self.locked_out = False
        self._lock = threading.Lock()

    def retry_after(self) -> int:
        with self._lock:
            return max(0, math.ceil(self.blocked_until - self.clock()))

    def failure(self) -> None:
        with self._lock:
            self.streak += 1
            if self.streak >= self.LOCKOUT_AFTER:
                self.lockouts += 1
                delay = min(self.LOCKOUT_BASE * 2 ** (self.lockouts - 1), self.LOCKOUT_MAX)
                self.streak = 0
                self.locked_out = True
            else:
                delay = min(2 ** (self.streak - 1), self.DELAY_MAX)
                self.locked_out = False
            self.blocked_until = self.clock() + delay

    def success(self) -> None:
        with self._lock:
            self.streak = 0
            self.lockouts = 0
            self.blocked_until = 0.0
            self.locked_out = False


class EventHub:
    """Numbered events for long-polling clients (a bounded ring)."""

    def __init__(self):
        self._cond = threading.Condition()
        self._events = []
        self._seq = 0

    def push(self, event: dict) -> None:
        with self._cond:
            self._seq += 1
            self._events.append((self._seq, event))
            del self._events[:-200]
            self._cond.notify_all()

    def clear(self) -> None:
        with self._cond:
            self._events = []
            self._cond.notify_all()

    def get(self, after: int, wait: float) -> dict:
        deadline = time.monotonic() + max(0.0, wait)
        with self._cond:
            while True:
                fresh = [(n, e) for n, e in self._events if n > after]
                remaining = deadline - time.monotonic()
                if fresh or remaining <= 0:
                    return {"last": self._seq, "events": [{"n": n, **e} for n, e in fresh]}
                self._cond.wait(remaining)


class _WebServer(Server):
    """A serve.Server with no stdin/stdout: replies go to the waiting caller, events to an EventHub.

    `origin` is the id of the luggage this server holds (None: it is not one of a session's luggages). Its events carry
    it as `luggage`, together with the `tag` of the request that caused them, and every prompt an id of its own
    (`prompt`): an answer that names another prompt than the one now waiting is refused, so a PIN typed for an earlier
    question can never answer a later one."""

    def __init__(self, hub: EventHub, log, origin: str = None, disk_guard=None, **kwargs):
        super().__init__(stdin=None, stdout=None, log=log, **kwargs)
        self.disk_guard = disk_guard
        self.claimed_path = None            # of the luggage it was asked to open or create, set before it is asked
        self.capture_stdout = False
        self.hub = hub
        self.origin = origin
        self.pending = {}
        self.pending_lock = threading.Lock()
        self.prompt = None                  # the id of the prompt being waited on
        self.prompt_lock = threading.Lock()
        self.worker_thread = None
        # Of the luggage that is open here, as of the last request that ended (compaction gives the path a new file):
        self.open_file = None               # (st_dev, st_ino) of the very file held open and locked
        self.open_luggage_id = None         # its public identity, which every copy of it shares

    def emit(self, obj: dict) -> None:
        if "event" in obj:
            if self.origin is not None:
                obj = {**obj, "luggage": self.origin}
            tag = (self.current_request or {}).get("tag")
            if tag is not None:
                obj = {**obj, "tag": tag}
            self.hub.push(obj)
            return
        if threading.current_thread() is self.worker_thread:
            self._note_open_file()          # before the caller learns that its request is done
        with self.pending_lock:
            waiter = self.pending.pop(obj.get("id"), None)
        if waiter is not None:
            waiter.put(obj)

    def _note_open_file(self) -> None:
        luggage = self._luggage
        if luggage is None:
            return
        try:
            info = os.fstat(luggage.lock.fh.fileno())
            identity = luggage.params.luggage_id
        except (AttributeError, OSError, ValueError):       # closed under us: keep what was known
            return
        self.open_file, self.open_luggage_id = (info.st_dev, info.st_ino), identity

    def wait_for(self, kind: str, event: dict):
        prompt = _secrets.token_urlsafe(12)
        with self.prompt_lock:
            self.prompt = prompt
        try:
            return super().wait_for(kind, {**event, "prompt": prompt})
        finally:
            with self.prompt_lock:
                self.prompt = None

    def _provide(self, request: dict) -> None:
        params = request.get("params") or {}
        named = params.get("prompt")
        # Under the lock, so the answer is queued while the prompt it names is still the one waiting: a later prompt
        # cannot start (and drain old answers) in between.
        with self.prompt_lock:
            if named is not None and named != self.prompt:
                self.emit({"id": request.get("id"), "ok": False, "error": {
                    "code": "nothing_pending", "message": "That prompt is not waiting for an answer any more."}})
                return
            super()._provide(request)


class Backend:
    """One `Server` with its worker thread; `call` runs a method and returns the reply dict."""

    def __init__(self, hub: EventHub, log, origin: str = None, **server_kwargs):
        self.server = _WebServer(hub, log, origin=origin, **server_kwargs)       # server_kwargs: also disk_guard
        self._next = 0
        self._id_lock = threading.Lock()
        self._closed = False                      # guarded by server.pending_lock
        self._closed_error = None                 # (code, message) for who calls it from then on
        self._thread = threading.Thread(target=self._run, name="web-worker", daemon=True)
        self.server.worker_thread = self._thread
        self._thread.start()

    def _run(self) -> None:
        try:
            self.server._worker()
        finally:
            self._answer_pending()

    def _closed_reply(self, rid) -> dict:
        return {"id": rid, **_error(*(self._closed_error or ("unauthorized", "The session was locked.")))}

    def _answer_pending(self) -> None:
        """The worker is gone: nothing else will ever answer a caller that is still waiting."""
        with self.server.pending_lock:
            self._closed = True
            waiting, self.server.pending = self.server.pending, {}
        for rid, waiter in waiting.items():
            waiter.put(self._closed_reply(rid))

    def _register(self):
        """(request id, the queue its reply arrives on, whether to send the request at all: a closed backend answers
        right away)."""
        with self._id_lock:
            self._next += 1
            rid = self._next
        waiter = queue.Queue()
        with self.server.pending_lock:
            if self._closed:
                waiter.put(self._closed_reply(rid))
                return rid, waiter, False
            self.server.pending[rid] = waiter
        return rid, waiter, True

    def call(self, method: str, params: dict = None, tag: str = None) -> dict:
        rid, waiter, send = self._register()
        if send:      # one that lands behind the stop marker is answered by _answer_pending when the worker ends
            self.server._requests.put({"id": rid, "method": method, "params": params or {}, "tag": tag})
        return waiter.get()

    def provide(self, params: dict) -> dict:
        rid, waiter, send = self._register()
        if send:
            self.server._provide({"id": rid, "params": params})        # answered here, not by the worker
        return waiter.get()

    def stop(self, closed_error: tuple = None) -> None:
        """Tell the worker to close its luggage and end; does not wait. `closed_error` is the (code, message) that
        later calls get, and that those still queued get when the worker ends."""
        with self.server.pending_lock:
            if self._closed:
                return
            self._closed = True                  # from here on, calls are answered at once
            self._closed_error = closed_error
        self.server.closing = True               # a prompt that has not started yet is cancelled as it starts ...
        self.server._answers.put(("cancel", None))     # ... and one that is waiting, now
        self.server._requests.put(None)

    def join(self, timeout: float) -> bool:
        """Wait for the worker to end, which is when its file is closed and unlocked. True when it has."""
        self._thread.join(timeout=max(0.0, timeout))
        return not self._thread.is_alive()

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    def holds(self, identity: tuple) -> bool:
        """Whether the file `identity` (device, inode) may be one this worker has open. While it runs a request, opens or
        closes, the file now at its luggage's path counts too: it may be opening it, or compaction may just have put a
        new file there, which `open_file` only tells once the request ends."""
        server = self.server
        if server.open_file == identity:
            return True
        if server.open_file is not None and not server.closing and not server.pending:
            return False                    # settled: another file put at its path is not its own
        return server.claimed_path is not None and _file_identity_of(server.claimed_path) == identity

    def close(self) -> None:
        self.stop()
        self.join(BACKEND_CLOSE_SECONDS)


class _OpenLuggage:
    """One luggage open in a session."""

    def __init__(self, ident: str, backend: Backend, path: str):
        self.id, self.backend, self.path = ident, backend, path

    def describe(self) -> dict:
        return {"luggage": self.id, "name": os.path.basename(self.path), "path": self.path}


class _Session:
    """What one GUI session holds open. `luggages`, `opening` and `closed` are guarded by App._state_lock."""

    def __init__(self, lobby: Backend):
        self.lobby = lobby          # for what needs no open luggage (NO_LUGGAGE_METHODS)
        self.luggages = {}          # id -> _OpenLuggage, in the order they were opened
        self.opening = None         # the Backend of the open / create in progress (at most one at a time)
        self.closed = False         # ended: nothing may be added any more


def _error(code: str, message: str, **data) -> dict:
    return {"ok": False, "error": {"code": code, "message": message, **data}}


_LUGGAGE_GONE = ("unknown_luggage", "That Luggage is not open (it was closed). Nothing was done to any other.")


def _may_use_hardware(method: str, params: dict) -> bool:
    """Whether this call may talk to a security key or the TPM. Only one such operation runs at a time in a session, so
    that two luggages never talk to a key at once, nor both pass the PIN-retry gate on the same count."""
    if method == "luggage.open":                    # with a passphrase or a passkey, only that is tried
        return params.get("passphrase") is None and params.get("passkey") is None
    if method in ("luggage.create", "keys.add"):
        return str(params.get("kind")).startswith(("fido2", "tpm"))
    return method == "keys.identify"


def _file_identity_of(path: str) -> "tuple | None":
    """(st_dev, st_ino) of the regular file at `path`, links followed; None when there is none."""
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return None
    return (info.st_dev, info.st_ino) if stat.S_ISREG(info.st_mode) else None


def _public_id_of(path: str) -> "str | None":
    """The file's public identity; "" for a format that has none, None when it cannot be read (not a luggage, or busy)."""
    try:
        return gui_setup.public_luggage_id(path) or ""
    except Exception:
        return None


def _files_under(top: str):
    """The files that importing the folder `top` reads: the library's own walk, links followed and no folder twice."""
    top = os.path.abspath(top)
    seen = {os.path.realpath(top)}
    for here, dirs, names in os.walk(top, followlinks=True):
        kept = []
        for name in dirs:
            real = os.path.realpath(os.path.join(here, name))
            if real not in seen:
                seen.add(real)
                kept.append(name)
        dirs[:] = kept
        for name in names:
            yield os.path.join(here, name)


def _copy_error(entry: _OpenLuggage) -> dict:
    return _error("copy_open", f"Another copy of this Luggage is already open: {entry.path}. Lock that one first: "
                  "two copies open at once would confuse this machine's record against rolled-back files.",
                  luggage=entry.id)


def find_luggages(root: str, max_depth: int = FIND_MAX_DEPTH, max_results: int = FIND_MAX_RESULTS) -> list:
    """`*.lug` regular files under root, like `find root -name '*.lug'`, bounded. Symlinked directories are
    never entered (so no loops and no escape), symlinked files only when they resolve inside root, and
    unreadable directories are skipped."""
    root_real = os.path.realpath(root)
    found, visited = [], 0
    base_depth = root_real.rstrip(os.sep).count(os.sep)
    for current, dirs, files in os.walk(root_real, followlinks=False, onerror=lambda err: None):
        visited += 1
        if visited > FIND_MAX_DIRS or len(found) >= max_results:
            break
        if current.count(os.sep) - base_depth >= max_depth:
            dirs[:] = []
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(current, d)))
        for name in sorted(files):
            if not name.endswith(".lug"):
                continue
            path = os.path.join(current, name)
            try:
                real = os.path.realpath(path)
                if os.path.commonpath([root_real, real]) != root_real:      # also right when the root is "/"
                    continue
                st = os.stat(real)
            except OSError:
                continue
            if not os.path.isfile(real):
                continue
            found.append({"path": path, "name": name, "size": st.st_size, "mtime": int(st.st_mtime)})
            if len(found) >= max_results:
                break
    return found


def default_webui_path() -> str:
    """The web UI luggage's one place (see gui_place), whatever the environment says.

    :raises gui_place.NoAccountHome: when that cannot be told."""
    return gui_place.luggage_path()


def _migrate_old_name(path: str) -> None:
    """The luggage behind the page used to be called manager.lug: move an existing one to its new name. Nothing at
    the new name is ever overwritten, also not what appears there meanwhile (a rename would replace it)."""
    old = os.path.join(os.path.dirname(path), "manager.lug")
    if os.path.basename(path) == "webui.lug" and os.path.exists(old) and not os.path.lexists(path):
        try:
            if os.path.islink(old):
                os.symlink(os.readlink(old), path)             # fails when the name is taken
            else:
                publish_new_file(old, path)                    # the same
            os.remove(old)
        except OSError:
            pass


class App:
    """The state behind the HTTP handler: gate, throttle, session, web UI luggage. No HTTP in here, so
    tests can drive it directly with a fake clock."""

    def __init__(self, port=DEFAULT_PORT, webui_path=None, root=None, initial_path=None,
                 clock=time.monotonic, wall_clock=time.time, session_idle=SESSION_IDLE_SECONDS,
                 server_idle=SERVER_IDLE_SECONDS, fido2_device=None, fido2_device_source=None, log=None):
        self.port = port
        self.allowed_hosts = (f"127.0.0.1:{port}", f"localhost:{port}")
        self.webui_path = webui_path or default_webui_path()
        if webui_path is None:
            _migrate_old_name(self.webui_path)
        # What the page shows to be typed in place of `cl`, where plain `cl` is not found. Fixed here: nothing a client
        # sends goes into it.
        self.program = gui_setup.program_to_type()
        self.root = os.path.abspath(root or os.getcwd())
        self.initial_path = os.path.abspath(os.path.expanduser(initial_path)) if initial_path else None
        self.clock = clock
        self.wall_clock = wall_clock
        self.session_idle = session_idle
        self.server_idle = server_idle
        self.throttle = Throttle(clock)
        self._log = log if log is not None else sys.stderr
        self._server_kwargs = {"fido2_device": fido2_device, "fido2_device_source": fido2_device_source}
        self._state_lock = threading.RLock()        # token, backends, activity
        self._gate_busy = threading.Lock()           # one unlock attempt at a time
        self._open_busy = threading.Lock()           # one open / create of a luggage at a time
        self._hardware_busy = threading.Lock()       # one operation with a security key or the TPM at a time
        self._closing = []                           # backends told to end whose workers may still hold a file
        self._disk_use = collections.Counter()       # (st_dev, st_ino) -> reads / writes of that file in progress
        self._disk_free = threading.Condition(self._state_lock)      # ... and told when one ends
        self._recents_lock = threading.Lock()
        self.token = None
        self.last_activity = clock()
        self.last_request = clock()
        self.gate_hub = EventHub()
        self.session_hub = EventHub()
        self.gate_waiters = threading.BoundedSemaphore(MAX_GATE_WAITERS)
        self._webui = None
        self._webui_closing = None                   # an Event while a detached web UI luggage is being closed
        self._running = collections.Counter()        # token -> its session requests that have not answered yet
        self._empty_tried = False
        self._empty_works = False     # the empty passphrase opened the web UI luggage once in this run
        self._session = None
        self._helper = Server(None, None, log=io.StringIO())
        self.stop_requested = threading.Event()
        self._sync_lock = threading.Lock()
        self._file_stamp = self._file_identity = None
        self._gui_identity = None                    # of the web UI luggage this server last saw (see sync_webui)
        self._gui_changes = 0
        identity = self._read_gui_identity()
        if identity is not _UNKNOWN:
            self._gui_identity = identity

    # ---- logging (method names and codes only) ---------------------------------------------------
    def debug(self, text: str) -> None:
        try:
            self._log.write(f"gui: {_loggable(text)}\n")
            self._log.flush()
        except Exception:
            pass

    # ---- session ---------------------------------------------------------------------------------
    @property
    def session_active(self) -> bool:
        return self.token is not None

    def authenticate(self, token) -> bool:
        """Constant-time comparison; also expires an idle session first."""
        self.expire_if_idle()
        with self._state_lock:
            expected = self.token
        candidate = (token or "").encode("utf-8", "replace")
        reference = (expected or _secrets.token_urlsafe(32)).encode("ascii")
        same = hmac.compare_digest(candidate, reference)
        return bool(same and expected is not None)

    def touch(self) -> None:
        with self._state_lock:
            self.last_activity = self.clock()

    @contextlib.contextmanager
    def running_request(self):
        """Around one request of the session: while it runs the session is in use (a large import or an open file
        chooser can outlast the idle time), and the idle time starts again when it ends."""
        with self._state_lock:
            token = self.token
            self._running[token] += 1
        try:
            yield
        finally:
            with self._state_lock:
                self._running[token] -= 1
                if not self._running[token]:
                    del self._running[token]
                if token is not None and token == self.token:
                    self.last_activity = self.clock()

    def _session_busy(self) -> bool:
        with self._state_lock:
            return self.token is not None and self._running[self.token] > 0

    def expire_if_idle(self) -> bool:
        """Ends the session that was idle too long (or whose web UI luggage is not there any more, see sync_webui).
        True when the idle time ended one."""
        self.sync_webui()
        with self._state_lock:
            if self.token is None or self._session_busy() or self.clock() - self.last_activity <= self.session_idle:
                return False
            self.debug("session expired")
            detached = self._detach()
        self._close_detached(*detached)           # waits for the workers, so never under the state lock
        return True

    def should_stop(self) -> bool:
        if self.server_idle is None:              # run as a service (--no-idle-exit): it stays, sessions still expire
            return False
        return self.clock() - self.last_request > self.server_idle and not self._session_busy()

    # ---- which web UI luggage is on the disk -----------------------------------------------------
    def _read_gui_identity(self):
        """What tells the web UI luggage now at webui_path from any other: None when there is no file, else its
        luggage_id (("unreadable", device, inode) for a file without a readable one). _UNKNOWN when it cannot be told
        right now. The file is only read again when its size, times or inode changed."""
        try:
            info = os.stat(self.webui_path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError:
            return _UNKNOWN
        if not stat.S_ISREG(info.st_mode):         # never opened: reading a FIFO would block
            return ("unreadable", info.st_dev, info.st_ino)
        stamp = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if stamp == self._file_stamp:
            return self._file_identity
        try:
            identity = gui_setup.public_luggage_id(self.webui_path)
        except sqlite3.OperationalError as ex:
            if "locked" in str(ex) or "busy" in str(ex):
                return _UNKNOWN
            identity = None
        except Exception:
            identity = None
        identity = identity or ("unreadable", info.st_dev, info.st_ino)
        self._file_stamp, self._file_identity = stamp, identity
        return identity

    def sync_webui(self) -> None:
        """Notice that the web UI luggage was removed, or replaced by another one, on the disk (by its owner: `rm` and
        `cl gui setup`, a reset). Nothing that belonged to the earlier one carries over: the session ends, its open
        files are closed, and the throttle and what is known about the empty passphrase are cleared."""
        with self._sync_lock:
            identity = self._read_gui_identity()
            if identity is _UNKNOWN or identity == self._gui_identity:
                return
            self._gui_identity = identity
            self._gui_changes += 1
            self.throttle.success()
            self._empty_tried = self._empty_works = False
            self.debug("the web UI luggage was removed or replaced")
            with self._state_lock:
                detached = self._detach()
        self._close_detached(*detached)

    def _start_session_unless_changed(self, changes: int) -> "dict | None":
        """The session of an unlock that succeeded; None when the web UI luggage changed while it was being tried
        (what was unlocked is then not the GUI that is there)."""
        self.sync_webui()
        if changes != self._gui_changes:
            self._drop_webui()
            return None
        return self._start_session()

    @staticmethod
    def _close_quietly(backend) -> None:
        if backend is not None:
            try:
                backend.close()
            except Exception:
                pass

    def _new_backend(self, origin: str = None) -> Backend:
        return Backend(self.session_hub, self._log, origin=origin, disk_guard=self._disk_access, **self._server_kwargs)

    def _retire(self, backend: Backend, closed_error: tuple = None) -> None:
        """Tell a backend of the session to end (the caller holds _state_lock and has taken it out of the session)."""
        backend.stop(closed_error)
        self._closing = [b for b in self._closing if b.running] + [backend]

    @staticmethod
    def _join(backends: list) -> bool:
        """Wait, for all of them together at most BACKEND_CLOSE_SECONDS. True when every one has ended."""
        deadline = time.monotonic() + BACKEND_CLOSE_SECONDS
        return all([backend.join(deadline - time.monotonic()) for backend in backends])

    def _wait_for_closing(self, path: str) -> None:
        """A luggage that was just locked may still be finishing: wait before its file is opened again."""
        wanted = _file_identity_of(path)
        if wanted is None:
            return
        with self._state_lock:
            holding = [b for b in self._closing if b.running and b.holds(wanted)]
        self._join(holding)

    # ---- files that a worker holds ----------------------------------------------------------------
    # SQLite locks a database with POSIX locks, and closing ANY descriptor of a file drops all of this process's locks on
    # it. So no thread may open a file that a worker of this process holds (and writing over one would destroy it).
    def _holder_of(self, identity: "tuple | None") -> "str | None":
        """Who holds the file `identity`: "open" (an open luggage), "gui" (the GUI's own luggage), "passing" (one being
        opened, or locked and still finishing), None. The caller holds _state_lock."""
        if identity is None:
            return None
        session = self._session
        passing = list(self._closing)
        if session is not None:
            if any(entry.backend.holds(identity) for entry in session.luggages.values()):
                return "open"
            if session.opening is not None:
                passing.append(session.opening)
        if identity == _file_identity_of(self.webui_path) or (self._webui is not None and self._webui.holds(identity)):
            return "gui"
        if any(backend.running and backend.holds(identity) for backend in passing):
            return "passing"
        return None

    def _refuse_held(self, path: str) -> "tuple | None":
        """ServeError when the file at `path` (links followed) is held; else its identity (None: no regular file)."""
        with self._state_lock:
            while True:
                identity = _file_identity_of(path)
                holder = self._holder_of(identity)
                # looked at again: a compaction may have ended in between and put another file at the path
                if holder is not None or _file_identity_of(path) == identity:
                    break
        if holder == "gui":
            raise ServeError("open_luggage", f"{path}: that file is the GUI's own Luggage, which `cl gui` uses. It "
                             "cannot be read, written or opened here.")
        if holder is not None:
            still = " (it is still being opened or locked: try again in a moment)" if holder == "passing" else ""
            raise ServeError("open_luggage", f"{path}: that file is an open Luggage; lock it first{still}.")
        return identity

    def _refuse_held_side_name(self, path: str) -> None:
        """ServeError when `path` is the name of a SQLite side file (journal, -wal, -shm) of a held file, present or not:
        SQLite applies a luggage's journal to it, or deletes it, so nothing is written or made under such a name."""
        real = os.path.realpath(path)
        for suffix in _SQLITE_SIDE_SUFFIXES:
            if real.endswith(suffix):
                self._refuse_held(real[:-len(suffix)])

    @contextlib.contextmanager
    def _disk_access(self, path, writing: bool = False):
        """Around every read or write of a file of this machine that a request names (or finds in a folder it names),
        on whatever thread: refused for a held file, and while it lasts nothing opens that file as a luggage."""
        if not isinstance(path, (str, bytes, os.PathLike)):        # a file object: opened by whoever made it
            yield
            return
        path = os.fsdecode(path)
        with self._state_lock:
            identity = self._refuse_held(path)
            if writing:
                self._refuse_held_side_name(path)
            if identity is not None:
                self._disk_use[identity] += 1
        try:
            yield
        finally:
            if identity is not None:
                with self._state_lock:
                    self._disk_use[identity] -= 1
                    if not self._disk_use[identity]:
                        del self._disk_use[identity]
                    self._disk_free.notify_all()

    def _refuse_held_params(self, method: str, params: dict) -> None:
        """Before a method starts: none of the disk paths it names, nor anything in a folder it is to import, is held
        (so that a refused import adds nothing). _disk_access checks again at each actual read and write."""
        named = [params.get("disk_path"), params.get("signature_path")]
        if isinstance(params.get("disk_paths"), list):
            named += params["disk_paths"]
        for raw in named:
            if not isinstance(raw, str) or not raw:
                continue                            # the method says what is wrong with it
            path = os.path.expanduser(raw)
            self._refuse_held(path)
            if method in ("files.import", "files.import_many") and os.path.isdir(path):
                for inner in _files_under(path):
                    self._refuse_held(inner)

    def _end_session(self) -> list:
        """Take every backend of the session out of the state and tell all of them to end (the caller holds _state_lock
        and joins them afterwards, outside it). The result also has those told to end earlier that are still running (a
        luggage locked on its own): ending the session waits for them too, all under one deadline (see _join)."""
        earlier = [backend for backend in self._closing if backend.running]
        session, self._session = self._session, None
        if session is None:
            return earlier
        session.closed = True
        backends = [entry.backend for entry in session.luggages.values()]
        if session.opening is not None:
            backends.append(session.opening)
        backends.append(session.lobby)
        session.luggages, session.opening = {}, None
        for backend in backends:
            self._retire(backend)
        return earlier + backends

    def _start_session(self) -> dict:
        with self._state_lock:
            self.token = _secrets.token_urlsafe(32)          # 256 bits
            self.last_activity = self.clock()
            self.session_hub.clear()
            previous = self._end_session()        # a new session never inherits an open luggage
            self._session = _Session(self._new_backend())
            self.gate_hub.clear()
            result = {"token": self.token, "idle_seconds": self.session_idle}
        self._join(previous)
        return result

    def _detach(self) -> tuple:
        """Forget the token and take every backend out of the state (the caller holds _state_lock); the result goes to
        _close_detached, outside the lock."""
        self.token = None
        backends = self._end_session()
        webui, self._webui = self._webui, None
        self.session_hub.clear()
        closed = None
        if webui is not None:
            closed = self._webui_closing = threading.Event()
        return backends, webui, closed

    def _close_detached(self, backends, webui, closed) -> None:
        self._close_quietly(webui)               # first: the next unlock opens the same file again
        if closed is not None:
            closed.set()
        self._join(backends)

    def lock(self) -> None:
        """Close every open luggage and the web UI luggage, forget the token."""
        with self._state_lock:
            detached = self._detach()
        self._close_detached(*detached)

    def close_all_luggages(self) -> None:
        """Close every open luggage, also one still being opened; the GUI session stays. The page forgets its luggages
        when it is reloaded, so the server must not keep them open behind its back."""
        with self._state_lock:
            session = self._session
            if session is None:
                return
            backends = [entry.backend for entry in session.luggages.values()]
            if session.opening is not None:
                backends.append(session.opening)
            session.luggages, session.opening = {}, None
            for backend in backends:
                self._retire(backend, _LUGGAGE_GONE)
        self._join(backends)

    def shutdown(self) -> None:
        self.lock()

    # ---- gate ------------------------------------------------------------------------------------
    def gate_state(self) -> dict:
        self.sync_webui()
        exists = os.path.exists(self.webui_path)
        out = {"state": "locked" if exists else "no_gui", "version": cryptoluggage.__version__,
               "session_active": self.session_active,
               "retry_after": self.throttle.retry_after(), "locked_out": self.throttle.locked_out}
        if hostos.is_windows():
            out["tpm_supported"] = False       # the page does not offer TPM keyslots (absent: it does)
        if self.program is not None:
            out["program"] = self.program
        if exists:
            try:
                # Its worker may have it open and be writing: through sqlite only, so no fingerprint of the file (which
                # opens and closes it, dropping the locks that sqlite holds; the gate does not show one).
                info = self._helper.public_info(self.webui_path, fingerprint=False)
                out["webui"] = {k: info.get(k) for k in
                                  ("has_passphrase", "has_fido2", "has_tpm", "has_passkey", "passkeys", "passkey_rp_id", "pin_likely", "error")}
                out["webui"]["empty_passphrase"] = self._empty_works
            except Exception as ex:
                out["webui"] = {"error": f"{type(ex).__name__}: {ex}"}
        return out

    def _webui_backend(self) -> Backend:
        with self._state_lock:
            closing = self._webui_closing
        if closing is not None:                  # an expiry in another thread may still be closing the same file
            closing.wait(BACKEND_CLOSE_SECONDS)
        with self._state_lock:
            if self._webui is None:
                self._webui = Backend(self.gate_hub, self._log, **self._server_kwargs)
            return self._webui

    def _drop_webui(self) -> None:
        with self._state_lock:
            webui, self._webui = self._webui, None
        if webui is not None:
            webui.close()

    def gate_unlock(self, params: dict) -> tuple:
        """Returns (http_status, reply). Wrong credentials feed the throttle; nothing else does."""
        self.sync_webui()
        changes = self._gui_changes
        if not os.path.exists(self.webui_path):
            return 409, _error("no_gui", _NO_GUI_MESSAGE)
        if not self._acquire_gate():
            return 409, _error("busy", "Another unlock attempt is still in progress. Try again in a moment.")
        try:
            self.expire_if_idle()
            if self.session_active:
                return 409, _error("session_active", "A session is already active. Lock it first, or wait "
                                   "until it expires.")
            wait = self.throttle.retry_after()
            if wait:
                code = "locked_out" if self.throttle.locked_out else "throttled"
                return 429, _error(code, f"Too many wrong attempts. Try again in {wait} s.", retry_after=wait)
            passphrase = params.get("passphrase")
            if passphrase is not None and not isinstance(passphrase, str):
                return 400, _error("bad_params", "The passphrase must be a string.")
            passkey = params.get("passkey")
            if passkey is not None and (passphrase is not None or not isinstance(passkey, dict)):
                return 400, _error("bad_params", "Give either a passphrase or a passkey (an object).")
            method = params.get("method")
            if method not in (None, "tpm", "fido2", "passphrase", "passkey"):
                return 400, _error("bad_params", "method must be tpm, fido2, passphrase or passkey.")
            # What is tried is decided by what is SENT: one secret, or else one named way that needs none. `method` may
            # only agree with it: no client value decides whether a failure counts, and a request that names no way is
            # refused (the general open would ask for passphrases, one guess after another, outside this throttle).
            if passphrase is not None or passkey is not None:
                if method not in (None, "passphrase" if passphrase is not None else "passkey"):
                    return 400, _error("bad_params", f"method {method!r} does not go with what was sent.")
                way = "secret"
            elif method in ("tpm", "fido2"):
                way = method
            else:
                return 400, _error("bad_params", "A passphrase is required." if method == "passphrase" else
                                   "Send a passphrase or a passkey, or method \"tpm\" or \"fido2\".")
            backend = self._webui_backend()
            call = {"path": self.webui_path, "allow_prompt": False}
            if passphrase is not None:
                call["passphrase"] = passphrase
            elif way in ("tpm", "fido2"):
                call["only"] = way
                if way == "fido2" and isinstance(params.get("pin"), str) and params["pin"]:
                    call["pin"] = params["pin"]
            if passkey is not None:
                call["passkey"] = {key: passkey.get(key) for key in ("credential_id", "prf")}
                passkey.clear()
            reply = backend.call("luggage.open", call)
            passphrase = passkey = call = None
            if not reply["ok"]:
                code = reply["error"]["code"]
                if code in ("wrong_passphrase", "unlock_failed"):
                    if way != "tpm":                    # a TPM that does not answer is not a wrong guess
                        self.throttle.failure()
                    wait = self.throttle.retry_after()
                    return 401, _error(code, "Wrong passphrase or key.", retry_after=wait)
                return STATUS_BY_CODE.get(code, 400), reply
            self.throttle.success()
            session = self._start_session_unless_changed(changes)
            if session is None:
                return 409, _error("gui_changed", "The GUI's setup changed on disk during this attempt. Reload the page.")
            return 200, {"ok": True, "result": session}
        finally:
            self._gate_busy.release()

    def _acquire_gate(self) -> bool:
        """The gate is busy while an attempt runs. An earlier attempt may be waiting for a PIN nobody will type any more
        (the page was reloaded): cancel that prompt so the new attempt does not wait for it to time out."""
        if self._gate_busy.acquire(blocking=False):
            return True
        with self._state_lock:
            webui = self._webui
        if webui is not None and webui.server._waiting_for is not None:
            webui.server._answers.put(("cancel", None))
        return self._gate_busy.acquire(timeout=5)

    def gate_reset(self, token, params: dict) -> tuple:
        """"Reset GUI" of the unlocked page: delete the web UI luggage so the GUI can be set up again (in a terminal),
        which ends the session. It holds only the GUI's own list of recent luggages, pins and settings; luggages and
        their keys are untouched. Only for who holds the CURRENT session token (401 otherwise, and nothing changes):
        while the GUI is locked this server resets for nobody, and its owner types `cl gui reset` in a terminal
        instead (see gui_setup.reset_main). Needs an explicit confirm."""
        denied = 401, _error("unauthorized", "Unlock first.")
        if not self.authenticate(token):
            return denied
        if params.get("confirm") is not True:
            return 400, _error("bad_params", "confirm must be true.")
        if not self._acquire_gate():
            return 409, _error("busy", "Another attempt is still in progress. Try again in a moment.")
        try:
            if not self.authenticate(token):      # again: while the gate is held no other session can start
                return denied
            self.lock()                           # closes the luggages before the file goes
            try:
                os.remove(self.webui_path)
            except FileNotFoundError:
                pass
            except OSError as ex:
                return 500, _error("io_error", f"Could not delete {self.webui_path}: {ex.strerror or ex}")
            self.sync_webui()
            self.debug("web UI luggage deleted by the user (reset)")
            return 200, {"ok": True, "result": {"deleted": True}}
        finally:
            self._gate_busy.release()

    def gate_auto(self) -> tuple:
        """The automatic ways, in order, without any input from the user: the TPM keyslot (if there is one), then the
        empty passphrase (see gate_try_empty). Nothing here counts as a wrong attempt. Returns {"opened": bool, ...};
        when the TPM was tried and refused, "tpm_error" says why."""
        self.sync_webui()
        changes = self._gui_changes
        if not os.path.exists(self.webui_path):
            return 409, _error("no_gui", _NO_GUI_MESSAGE)
        info = self.gate_state().get("webui") or {}
        tpm_error = None
        if info.get("has_tpm") and self._gate_busy.acquire(blocking=False):
            try:
                with self._state_lock:
                    busy = self.session_active
                if not busy:
                    reply = self._webui_backend().call("luggage.open", {"path": self.webui_path, "only": "tpm",
                                                                      "allow_prompt": False})
                    if reply["ok"]:
                        self.throttle.success()
                        session = self._start_session_unless_changed(changes)
                        return 200, {"ok": True, "result": {"opened": session is not None, **(session or {})}}
                    tpm_error = reply["error"]["message"]
                    if reply["error"]["code"] != "unlock_failed":
                        self._drop_webui()
            finally:
                self._gate_busy.release()
        status, reply = self.gate_try_empty()
        if status == 200 and not reply["result"]["opened"] and tpm_error:
            reply["result"]["tpm_error"] = tpm_error
        return status, reply

    def gate_try_empty(self) -> tuple:
        """Automatic unlock: if the web UI luggage has a passphrase slot, try the EMPTY passphrase once (a luggage set
        up with "No passphrase" opens by itself). A wrong guess here is not a failed login: it takes no input from the
        client, only ever tries the empty passphrase, and is not counted by the throttle. A failure is remembered for
        this run so the (slow) key derivation is not repeated on every page load."""
        self.sync_webui()
        changes = self._gui_changes
        if not os.path.exists(self.webui_path):
            return 409, _error("no_gui", _NO_GUI_MESSAGE)
        if (self._empty_tried and not self._empty_works) or self.throttle.retry_after():
            return 200, {"ok": True, "result": {"opened": False}}
        if not self._gate_busy.acquire(blocking=False):
            return 200, {"ok": True, "result": {"opened": False}}
        try:
            with self._state_lock:
                if self.session_active:
                    return 200, {"ok": True, "result": {"opened": False}}
            info = self.gate_state().get("webui") or {}
            if not info.get("has_passphrase"):
                return 200, {"ok": True, "result": {"opened": False}}
            self._empty_tried = True
            reply = self._webui_backend().call("luggage.open", {"path": self.webui_path, "passphrase": "",
                                                                  "allow_prompt": False})
            if not reply["ok"]:
                if reply["error"]["code"] not in ("wrong_passphrase", "unlock_failed"):
                    self._drop_webui()
                return 200, {"ok": True, "result": {"opened": False}}
            self.throttle.success()
            session = self._start_session_unless_changed(changes)
            if session is None:
                return 200, {"ok": True, "result": {"opened": False}}
            self._empty_works = True
            return 200, {"ok": True, "result": {"opened": True, **session}}
        finally:
            self._gate_busy.release()

    def gate_provide(self, params: dict) -> dict:
        """An answer (PIN, passphrase, cancel) to a prompt of the unlock attempt."""
        with self._state_lock:
            webui = self._webui
        if webui is None:
            return _error("nothing_pending", "No prompt is waiting for an answer.")
        return webui.provide(params)

    # ---- recents (kept in the web UI luggage) ---------------------------------------------------
    def _webui_call(self, method, params=None) -> dict:
        with self._state_lock:
            webui = self._webui
        if webui is None:
            raise ServeError("unauthorized", "The web UI luggage is locked.")
        return webui.call(method, params)

    def recents_list(self) -> list:
        reply = self._webui_call("secrets.get", {"name": RECENTS_SECRET})
        if not reply["ok"]:
            return []
        # Only this server writes the value, but a damaged one must not break the list for good: whatever is not a
        # list counts as empty, and an entry that does not make sense is left out.
        try:
            items = json.loads(reply["result"])
        except (ValueError, RecursionError):
            return []
        clean = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                continue
            try:
                last_used = int(item.get("last_used", 0))
            except (TypeError, ValueError, OverflowError):
                continue
            clean.append({"path": item["path"], "pinned": bool(item.get("pinned")), "last_used": last_used,
                          "empty": bool(item.get("empty"))})
        clean.sort(key=lambda i: (not i["pinned"], -i["last_used"]))
        return clean

    def _recents_save(self, items: list) -> None:
        pinned = [i for i in items if i["pinned"]]
        others = sorted((i for i in items if not i["pinned"]), key=lambda i: -i["last_used"])[:RECENTS_MAX]
        reply = self._webui_call("secrets.set", {"name": RECENTS_SECRET, "text": json.dumps(pinned + others)})
        if not reply["ok"]:
            raise ServeError(reply["error"]["code"], reply["error"]["message"])

    def settings_get(self) -> dict:
        reply = self._webui_call("secrets.get", {"name": SETTINGS_SECRET})
        try:
            data = json.loads(reply["result"]) if reply["ok"] else {}
        except (ValueError, RecursionError):
            data = {}
        out = {}
        for key, check in SETTINGS_KEYS.items():
            if isinstance(data, dict) and key in data:
                try:
                    out[key] = check(data[key])
                except ServeError:
                    pass                      # a stored value that no longer passes its check is as if unset
        return out

    def settings_set(self, key: str, value) -> dict:
        if key not in SETTINGS_KEYS:
            raise ServeError("bad_request", f"Unknown setting: {key}.")
        with self._recents_lock:
            data = self.settings_get()
            data[key] = SETTINGS_KEYS[key](value)
            reply = self._webui_call("secrets.set", {"name": SETTINGS_SECRET, "text": json.dumps(data)})
        if not reply["ok"]:
            raise ServeError(reply["error"]["code"], reply["error"]["message"])
        return data

    def recents_add(self, path: str, empty=None) -> None:
        """Remember a luggage as the most recently used. `empty` records that it opens with an empty passphrase (made
        so here), which the unlock page then tries by itself."""
        path = os.path.abspath(os.path.expanduser(path))
        with self._recents_lock:
            items = self.recents_list()
            for item in items:
                if item["path"] == path:
                    item["last_used"] = int(self.wall_clock())
                    if empty is not None:
                        item["empty"] = bool(empty)
                    break
            else:
                items.append({"path": path, "pinned": False, "last_used": int(self.wall_clock()),
                              "empty": bool(empty)})
            self._recents_save(items)

    def recents_empty(self, path: str) -> bool:
        path = os.path.abspath(os.path.expanduser(path))
        return any(i["path"] == path and i.get("empty") for i in self.recents_list())

    def recents_pin(self, path: str, pinned: bool = True) -> list:
        with self._recents_lock:
            items = self.recents_list()
            for item in items:
                if item["path"] == path:
                    item["pinned"] = bool(pinned)
            self._recents_save(items)
            return self.recents_list()

    def recents_delete(self, path: str) -> list:
        with self._recents_lock:
            items = [i for i in self.recents_list() if i["path"] != path]
            self._recents_save(items)
            return self.recents_list()

    # ---- methods of an authenticated session -----------------------------------------------------
    def session_call(self, method: str, params: dict) -> tuple:
        """Returns (http_status, reply) for one API method of the session."""
        with self._state_lock:
            session = self._session
        if session is None:
            return 401, _error("unauthorized", "No session.")
        try:
            if method == "session.lock":
                self.lock()
                return 200, {"ok": True, "result": {"locked": True}}
            elif method == "session.state":
                return 200, {"ok": True, "result": {"initial_path": self.initial_path, "root": self.root,
                                                    "idle_seconds": self.session_idle,
                                                    "version": cryptoluggage.__version__}}
            elif method == "browser.list":
                # Entries whose file is gone are not shown (they stay in the saved list, in case the drive is only
                # unmounted for now).
                recents = [item for item in self.recents_list() if os.path.isfile(item["path"])]
                return 200, {"ok": True, "result": {"root": self.root, "home": os.path.expanduser("~"),
                                                    "found": find_luggages(self.root), "recents": recents}}
            elif method == "settings.get":
                return 200, {"ok": True, "result": self.settings_get()}
            elif method == "settings.set":
                return 200, {"ok": True, "result": self.settings_set(_str(params, "key"), params.get("value"))}
            elif method == "recents.add":
                path = os.path.abspath(os.path.expanduser(_str(params, "path")))
                if not os.path.isfile(path):
                    return 404, _error("not_found", "That file does not exist.")
                self.recents_add(path)
                return 200, {"ok": True, "result": {"path": path}}
            elif method == "recents.pin":
                return 200, {"ok": True, "result": self.recents_pin(_str(params, "path"), bool(params.get("pinned", True)))}
            elif method == "recents.delete":
                return 200, {"ok": True, "result": self.recents_delete(_str(params, "path"))}
            elif method == "disk.write_text":
                path = _str(params, "path")
                with self._disk_access(os.path.expanduser(path), writing=True):
                    result = write_text(path, params.get("text"), bool(params.get("overwrite")))
                return 200, {"ok": True, "result": result}
            elif method == "disk.choose_file":
                return 200, {"ok": True, "result": choose_file(params.get("start"), any_file=bool(params.get("any")),
                                                              save_name=params.get("save_name") or None, title=params.get("title") or None)}
            elif method == "disk.choose_files":
                return 200, {"ok": True, "result": choose_file(params.get("start"), any_file=True, multiple=True,
                                                              title=params.get("title") or None)}
            elif method == "disk.stat_paths":
                return 200, {"ok": True, "result": stat_paths(params.get("paths"))}
            elif method == "disk.choose_folder":
                return 200, {"ok": True, "result": choose_file(params.get("start"), folder=True, title=params.get("title") or None)}
            elif method == "disk.check_new":
                return 200, {"ok": True, "result": check_new_luggage(params.get("folder"), params.get("name"))}
            elif method == "disk.read_text":
                path = _str(params, "path")
                with self._disk_access(os.path.expanduser(path)):
                    result = read_text(path)
                return 200, {"ok": True, "result": result}
            elif method == "luggage.list":
                with self._state_lock:
                    return 200, {"ok": True, "result": [entry.describe() for entry in session.luggages.values()]}
            elif method != "luggage.provide" and method not in session.lobby.server._handlers():
                return 404, _error("unknown_method", f"Unknown method {method!r}.")
            else:
                reply = self._method_call(session, method, params)
        except ServeError as ex:
            reply = _error(ex.code, ex.message, **ex.data)
        self.debug(f"{method} {'ok' if reply['ok'] else reply['error']['code']}")
        if reply["ok"]:
            return 200, reply
        return STATUS_BY_CODE.get(reply["error"]["code"], 400), reply

    def _method_call(self, session: _Session, method: str, params: dict) -> dict:
        """One method of cryptoluggage.serve, on the worker it belongs to. `luggage` and `tag` are for this layer: the
        method never sees them."""
        named = "luggage" in params
        ident = params.pop("luggage", None)
        tag = params.pop("tag", None)
        if not isinstance(tag, str) or len(tag) > TAG_MAX_CHARS:
            tag = None
        if method not in NO_LUGGAGE_METHODS and method not in OPEN_METHODS:
            return self._luggage_call(session, method, params, ident, tag)
        if named:
            raise ServeError("bad_params", f"{method} takes no luggage.")
        if method in OPEN_METHODS:
            reply = self._open_call(session, method, params, tag)
            if reply["ok"]:
                try:
                    self.recents_add(params["path"], empty=True if params.get("kind") == "none" else None)
                except Exception:
                    self.debug("recents update failed")
            return reply
        if method == "luggage.info" and isinstance(params.get("path"), str):
            entry = self._entry_of_file(session, os.path.expanduser(params["path"]))
            if entry is not None:
                # That very file is open in this session: nothing to unlock. And it is NOT read here, beside the worker
                # that may be writing it: closing any descriptor of a file drops the process's POSIX locks on it, which
                # are the ones SQLite takes.
                return {"ok": True, "result": {"name": entry.describe()["name"], "open_luggage": entry.id}}
        read = (os.path.expanduser(params["path"])
                if method == "luggage.info" and isinstance(params.get("path"), str) else None)
        with self._disk_access(read):
            reply = session.lobby.call(method, params, tag)
        if reply["ok"] and method == "luggage.info" and isinstance(reply.get("result"), dict):
            try:
                reply["result"]["empty_passphrase"] = self.recents_empty(params["path"])
            except Exception:
                reply["result"]["empty_passphrase"] = False
        return reply

    def _luggage_call(self, session: _Session, method: str, params: dict, ident, tag: str) -> dict:
        """A call that acts on ONE open luggage: the one the request names, and never any other."""
        if not isinstance(ident, str) or not ident:
            raise ServeError("bad_params", f"{method} needs `luggage`: the id of the open Luggage it is for.")
        with self._state_lock:
            entry = session.luggages.get(ident)
            backend = entry.backend if entry is not None else None
            opening = session.opening
        if method == "luggage.provide":
            if backend is None and opening is not None and opening.server.origin == ident:
                backend = opening           # the prompts of an open / create come before it is one of the open ones
            if params.get("kind") != "cancel" and not isinstance(params.get("prompt"), str):
                raise ServeError("bad_params", "An answer needs `prompt`: the id the prompt's event carries.")
        if backend is None:
            return _error(*_LUGGAGE_GONE)
        if method == "luggage.provide":
            return backend.provide(params)
        if method == "luggage.close":
            if params:
                raise ServeError("bad_params", "luggage.close takes only `luggage`.")
            return self._close_one(session, ident)
        self._refuse_held_params(method, params)
        with self._hardware(method, params):
            return backend.call(method, params, tag)

    def _close_one(self, session: _Session, ident: str) -> dict:
        """Lock one luggage; the others and the session stay. `closed` is False when it is still finishing an operation
        after BACKEND_CLOSE_SECONDS: nothing more can be asked of it, and its file is released when that ends."""
        with self._state_lock:
            entry = session.luggages.pop(ident, None)
            if entry is None:
                return _error(*_LUGGAGE_GONE)
            self._retire(entry.backend, _LUGGAGE_GONE)
        return {"ok": True, "result": {"closed": self._join([entry.backend])}}

    @contextlib.contextmanager
    def _hardware(self, method: str, params: dict):
        if not _may_use_hardware(method, params):
            yield
            return
        if not self._hardware_busy.acquire(blocking=False):
            raise ServeError("busy", "Another operation with a security key or the TPM is still in progress. Finish or "
                             "cancel it first.")
        try:
            yield
        finally:
            self._hardware_busy.release()

    def _entry_of_file(self, session: _Session, path: str) -> "_OpenLuggage | None":
        """The open luggage that holds the very file at `path` (by whatever path or link it is reached)."""
        wanted = _file_identity_of(path)
        if wanted is None:
            return None
        with self._state_lock:
            return next((e for e in session.luggages.values() if e.backend.holds(wanted)), None)

    def _entry_of_identity(self, session: _Session, luggage_id) -> "_OpenLuggage | None":
        if not luggage_id:
            return None
        with self._state_lock:
            return next((e for e in session.luggages.values() if e.backend.server.open_luggage_id == luggage_id), None)

    def _acquire_open(self, session: _Session) -> bool:
        """One open / create at a time. As at the gate (see _acquire_gate): an earlier one may wait for a PIN nobody
        will type any more, so that prompt is cancelled."""
        if self._open_busy.acquire(blocking=False):
            return True
        with self._state_lock:
            opening = session.opening
        if opening is not None and opening.server._waiting_for is not None:
            opening.server._answers.put(("cancel", None))
        return self._open_busy.acquire(timeout=5)

    def _open_call(self, session: _Session, method: str, params: dict, tag: str) -> dict:
        """luggage.open / luggage.create: on success one more luggage is open and the result carries its id
        (`luggage`). Opening a file that is already open, by whatever path, gives the id it already has
        (`already_open`) and asks for nothing. A second COPY of an open luggage is refused (`copy_open`)."""
        if not self._acquire_open(session):
            raise ServeError("busy", "Another Luggage is still being opened. Try again in a moment.")
        try:
            path = params.get("path")
            if method == "luggage.create" and isinstance(path, str) and path:
                self._refuse_held_side_name(os.path.expanduser(path))     # under _open_busy: nothing gets opened now
            if method == "luggage.open" and isinstance(path, str) and path:
                path = os.path.expanduser(path)
                entry = self._entry_of_file(session, path)
                if entry is not None:
                    return {"ok": True, "result": {**entry.describe(), "already_open": True}}
                self._wait_for_closing(path)
                self._refuse_held(path)         # trying to open it would open and close the file
                if _file_identity_of(path) is not None:
                    luggage_id = _public_id_of(path)
                    # Without it a copy of an open one cannot be told before it is opened, and opening a copy may move
                    # this machine's rollback record. (A file that cannot be read at all fails to open without that.)
                    if luggage_id is None and session.luggages and os.access(path, os.R_OK):
                        raise ServeError("busy", "That file's public identity cannot be read (it may be in use right "
                                         "now, or it is not a Luggage), so it cannot be told from a copy of an open "
                                         "one. Try again in a moment, or lock the open ones first.")
                    entry = self._entry_of_identity(session, luggage_id)
                    if entry is not None:
                        return _copy_error(entry)
            with self._hardware(method, params):
                return self._open_new(session, method, params, tag)
        finally:
            self._open_busy.release()

    def _open_new(self, session: _Session, method: str, params: dict, tag: str) -> dict:
        path = params.get("path")
        claimed = os.path.abspath(os.path.expanduser(path)) if isinstance(path, str) and path else None
        ident = _secrets.token_urlsafe(16)              # random, so never the id of an earlier luggage
        with self._state_lock:
            # Under the one lock with _disk_access: from the claim below on, that file is not read or written here.
            if claimed is not None and not self._disk_free.wait_for(
                    lambda: not self._disk_use[_file_identity_of(claimed)], DISK_WAIT_SECONDS):
                raise ServeError("busy", "That file is being read or written right now. Try again in a moment.")
            if session.closed:
                return _error("unauthorized", "The session was locked.")
            backend = session.opening = self._new_backend(origin=ident)
            backend.server.claimed_path = claimed
        kept = False
        try:
            reply = backend.call(method, params, tag)
            if not reply["ok"]:
                return reply
            twin = self._entry_of_identity(session, backend.server.open_luggage_id)
            with self._state_lock:
                if session.closed:
                    return _error("unauthorized", "The session was locked.")
                if session.opening is not backend:      # close_all_luggages ran while it was being opened
                    return _error("cancelled", "The Luggage was closed while it was being opened.")
                if twin is not None and twin.id in session.luggages:    # (what the look before opening could not tell)
                    return _copy_error(twin)
                absolute = os.path.abspath(os.path.expanduser(path))
                entry = session.luggages[ident] = _OpenLuggage(ident, backend, absolute)
                kept = True
            return {**reply, "result": {**reply["result"], **entry.describe(), "already_open": False}}
        finally:
            if not kept:                                # a failed attempt leaves no worker behind
                with self._state_lock:
                    if session.opening is backend:
                        session.opening = None
                    # (a late answer to its prompt must not get a 401: the GUI session is as alive as it was)
                    self._retire(backend, _LUGGAGE_GONE)
                self._join([backend])
            else:
                with self._state_lock:
                    if session.opening is backend:
                        session.opening = None


def _str(params: dict, key: str) -> str:
    value = params.get(key)
    if not isinstance(value, str) or not value:
        raise ServeError("bad_params", f"{key} is required.")
    return value


def write_text(path: str, text, overwrite: bool = False) -> dict:
    if not isinstance(text, str):
        raise ServeError("bad_params", "text must be a string.")
    path = os.path.expanduser(path)
    try:
        fd = open_plaintext_for_write(path, overwrite=bool(overwrite), mode=0o600, regular_only=True)
    except OverwriteRefuseError:
        raise ServeError("exists", f"{path!r} already exists; it is not overwritten.")
    except SymlinkRefusedError as ex:
        raise _symlink_error(ex)
    except OSError as ex:
        raise ServeError("io_error", f"{type(ex).__name__}: {ex}")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    return {"written": path}


_TK_CHOOSER = (
    "import sys, tkinter\nfrom tkinter import filedialog\nroot = tkinter.Tk(); root.withdraw()\n"
    "types = [('Luggages', '*.lug'), ('All files', '*.*')]\n"
    "if sys.argv[2] == 'save':\n"
    "    print(filedialog.asksaveasfilename(title=sys.argv[4], initialdir=sys.argv[1], initialfile=sys.argv[3]))\n"
    "elif sys.argv[2] == 'folder':\n"
    "    print(filedialog.askdirectory(title=sys.argv[4] or 'Folder for the new luggage', initialdir=sys.argv[1]))\n"
    "elif sys.argv[2] == 'openmulti':\n"
    "    print('\\n'.join(filedialog.askopenfilenames(title=sys.argv[4] or 'Choose files', initialdir=sys.argv[1])))\n"
    "else:\n"
    "    print(filedialog.askopenfilename(title='Open a luggage', initialdir=sys.argv[1], filetypes=types))\n")
CHOOSER_TIMEOUT_SECONDS = 600


def choose_file(start=None, folder=False, any_file=False, save_name=None, title=None, multiple=False) -> dict:
    """The system's chooser, shown on the machine running this server (a page in the browser cannot learn the path of
    what it picks): kdialog on KDE, else zenity, else kdialog, else tkinter. A luggage file (`*.lug` and everything
    filters), or with `folder` a folder (the place of a new luggage: its name is typed separately, and no dialog asks
    "overwrite?"). With `save_name` a "save as" dialog proposing that name, which itself asks before replacing a file.
    `title` replaces the dialog's title. With `multiple` an "open" dialog that selects several files at once. Returns
    {"path": the chosen path or None when cancelled}, or with `multiple` {"paths": [...]} (empty when cancelled)."""
    for name, value in (("start", start), ("save_name", save_name), ("title", title)):
        if value is not None and (not isinstance(value, str) or "\0" in value):
            raise ServeError("bad_params", f"{name} must be a string (without NUL characters).")
    start = os.path.expanduser(start) if start else os.getcwd()
    if not os.path.isdir(start):
        start = os.path.dirname(start) or os.getcwd()
    kde = "KDE" in os.environ.get("XDG_CURRENT_DESKTOP", "").upper()
    commands = []
    if shutil.which("kdialog"):
        if save_name:
            commands.append(["kdialog", "--title", title or "Save as", "--getsavefilename", start + "/" + save_name, "*|All files (*)"])
        elif folder:
            commands.append(["kdialog", "--title", title or "Folder for the new luggage", "--getexistingdirectory", start + "/"])
        elif multiple:
            commands.append(["kdialog", "--title", title or "Choose files", "--multiple", "--separate-output", "--getopenfilename",
                             start + "/", "*|All files (*)"])
        else:
            commands.append(["kdialog", "--title", "Choose a file" if any_file else "Open a luggage", "--getopenfilename",
                             start + "/", "*|All files (*)" if any_file else "*.lug|Luggages (*.lug)\n*|All files (*)"])
    if shutil.which("zenity"):
        command = ["zenity", "--file-selection", "--title=" + (title or ("Save as" if save_name else "Folder for the new luggage" if folder else "Choose a file" if any_file else "Open a luggage")),
                   "--filename=" + start + "/" + (save_name or "")]
        if save_name:
            command += ["--save", "--confirm-overwrite"]
        if multiple:
            command += ["--multiple", "--separator=\n"]
        command += [] if save_name else ["--directory"] if folder else ["--file-filter=All files | *"] if any_file else ["--file-filter=Luggages | *.lug", "--file-filter=All files | *"]
        commands.append(command)
    if not kde:
        commands.reverse()
    if not getattr(sys, "frozen", False):      # (a bundled build has no interpreter to run the tkinter chooser with)
        commands.append([sys.executable, "-c", _TK_CHOOSER, start,
                         "save" if save_name else "folder" if folder else "openmulti" if multiple else "open",
                         save_name or "", title or ""])
    for command in commands:
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=CHOOSER_TIMEOUT_SECONDS)
        except (OSError, subprocess.TimeoutExpired):
            continue
        chosen = done.stdout.strip()
        none = {"paths": []} if multiple else {"path": None}
        if done.returncode == 0 and chosen:
            return {"paths": [line for line in chosen.split("\n") if line]} if multiple else {"path": chosen}
        if done.returncode == 1 and command[0] != sys.executable:      # cancelled in kdialog / zenity
            return none
        if command[0] == sys.executable and done.returncode == 0:      # tkinter answers "" when cancelled
            return none
    raise ServeError("no_chooser", "No file chooser is available here (install zenity or kdialog); type the path instead.")


STAT_MAX_ENTRIES = 200000
STAT_MAX_LISTED = 500


def stat_paths(paths) -> dict:
    """What is about to be imported: for each path of this machine {"path", "kind": "file"|"dir"|"missing", "size" (a folder:
    the sum of its files), "files"}, and the totals. Links are not followed (a link counts as itself); the walk stops after
    STAT_MAX_ENTRIES entries and says so with "truncated"."""
    if not isinstance(paths, list) or not all(isinstance(item, str) for item in paths):
        raise ServeError("bad_params", "paths must be a list of strings.")
    items, seen, truncated = [], 0, False
    for raw in paths:
        path = os.path.abspath(os.path.expanduser(raw))
        try:
            info = os.lstat(path)
        except OSError:
            items.append({"path": path, "kind": "missing", "size": 0, "files": 0})
            continue
        if not stat.S_ISDIR(info.st_mode):
            seen += 1
            items.append({"path": path, "kind": "file", "size": info.st_size, "files": 1})
            continue
        size = count = 0
        entries = []                                   # what the folder holds, relative to it (folders end with "/")
        for here, dirs, names in os.walk(path):
            dirs.sort()
            rel = os.path.relpath(here, path)
            for name in sorted(dirs):
                if len(entries) < STAT_MAX_LISTED:
                    entries.append(os.path.normpath(os.path.join(rel, name)) + "/")
            for name in sorted(names):
                if len(entries) < STAT_MAX_LISTED:
                    entries.append(os.path.normpath(os.path.join(rel, name)))
                seen += 1
                if seen > STAT_MAX_ENTRIES:
                    truncated = True
                    break
                try:
                    size += os.lstat(os.path.join(here, name)).st_size
                    count += 1
                except OSError:
                    pass
            if truncated:
                break
        items.append({"path": path, "kind": "dir", "size": size, "files": count, "entries": entries,
                      "more_entries": max(0, count - sum(1 for e in entries if not e.endswith("/")))})
        if truncated:
            break
    return {"items": items, "total_size": sum(item["size"] for item in items),
            "total_files": sum(item["files"] for item in items), "truncated": truncated}


def check_new_luggage(folder, name) -> dict:
    """Is `folder`/`name` (as typed: no extension is added) a fine place for a NEW luggage? {"ok": bool, "path", "reason"}: the
    folder must exist and the name must be free; an existing file is never overwritten."""
    if not isinstance(folder, str) or not isinstance(name, str):
        raise ServeError("bad_params", "folder and name are required.")
    name = name.strip()
    if not folder.strip() or not name:
        return {"ok": False, "path": None, "reason": ""}
    if "/" in name or name in (".", ".."):
        return {"ok": False, "path": None, "reason": "The name cannot contain a /."}
    suggest = not name.lower().endswith(".lug")           # only a hint: luggages typically end in .lug
    directory = os.path.abspath(os.path.expanduser(folder.strip()))
    path = os.path.join(directory, name)
    if not os.path.isdir(directory):
        return {"ok": False, "path": path, "reason": "That folder does not exist.", "suggest_extension": suggest}
    if os.path.lexists(path):
        return {"ok": False, "path": path, "reason": f"{name} already exists there. Choose another name.", "suggest_extension": suggest}
    return {"ok": True, "path": path, "reason": "", "suggest_extension": suggest}


def read_text(path: str) -> dict:
    """A regular file's UTF-8 text. Links are followed. Anything else is refused: reading a FIFO would hold the request
    (and its thread) until somebody wrote to it, so it is opened without blocking and looked at before reading."""
    path = os.path.expanduser(path)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ServeError("io_error", "That is not a regular file.")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                data = handle.read(DISK_TEXT_MAX_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > DISK_TEXT_MAX_BYTES:
            raise ServeError("io_error", "The file is too large to load as text.")
        return {"text": data.decode("utf-8")}
    except ServeError:
        raise
    except (OSError, ValueError) as ex:          # ValueError: not UTF-8, or a NUL in the path
        raise ServeError("io_error", f"{type(ex).__name__}: {ex}")


# ---------------------------------------------------------------------------------------------------
# HTTP

class _DeadlineReader(io.RawIOBase):
    """Reads from a socket with ONE deadline for everything read. A socket timeout alone applies to each read, so a
    client that sends a line now and then would hold its thread for as long as it likes."""

    def __init__(self, sock, deadline: float):
        super().__init__()
        self._sock = sock
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("the request took too long to arrive")
        self._sock.settimeout(remaining)
        return self._sock.recv_into(buffer)


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "cryptoluggage"
        sys_version = ""
        protocol_version = "HTTP/1.0"
        timeout = 30                          # per write of the reply; reading has one deadline (see setup)

        def setup(self):
            super().setup()
            self.rfile.close()
            self.rfile = io.BufferedReader(_DeadlineReader(self.connection,
                                                           time.monotonic() + REQUEST_DEADLINE_SECONDS))

        def send_response(self, code, message=None):
            self.connection.settimeout(self.timeout)     # reading may have left only the rest of its deadline
            super().send_response(code, message)

        # -- plumbing --
        def log_message(self, fmt, *args):         # never the request line's query or any body
            pass

        def log_request(self, code="-", size="-"):
            # self.path is missing when the request line itself was refused, and may not even parse.
            path = getattr(self, "path", "").split("?", 1)[0].split("#", 1)[0]
            app.debug(f"{str(self.command)[:16]} {path[:80]} {int(code) if isinstance(code, int) else code}")

        def _headers(self, status, content_type, length):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _send_json(self, status, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self._headers(status, "application/json; charset=utf-8", len(body))
            self.wfile.write(body)

        def _deny(self, status, code, message):
            self._send_json(status, _error(code, message))

        # -- entry points --
        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def _other(self):
            self._deny(405, "method_not_allowed", "Only GET and POST.")

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _other

        _secret_buffers = ()

        def _read_framed(self, length):
            """(body, problem) for a framed request (see FRAMED_MEDIA). The raw part is read into one bytearray, each secret
            is moved into its own bytearray inside the parameters, and the framing buffer is zeroed at once; the
            secrets are zeroed when the request is done (_dispatch), whatever happened to it. A malformed frame is a
            plain 400: it never reaches the unlock throttle."""
            if length < 5:
                return None, "Bad frame."
            size = int.from_bytes(self.rfile.read(4), "big")
            if size < 2 or size > length - 4:
                return None, "Bad frame."
            head = self.rfile.read(size)
            tail = bytearray(length - 4 - size)
            view, got = memoryview(tail), 0
            try:
                while got < len(tail):
                    count = self.rfile.readinto(view[got:])
                    if not count:
                        return None, "Bad frame."
                    got += count
                try:
                    body = json.loads(head.decode("utf-8"))
                except ValueError:
                    return None, "Not valid JSON."
                if not isinstance(body, dict):
                    return None, "A JSON object is required."
                spec = body.pop("_bin", {})
                if not isinstance(spec, dict) or not set(spec) <= set(FRAMED_SECRETS):
                    return None, "Bad frame."
                made = self._secret_buffers = []        # zeroed by _dispatch, also when this frame is refused half way
                for name, place in spec.items():
                    if not (isinstance(place, list) and len(place) == 2 and all(type(v) is int and v >= 0 for v in place)
                            and place[0] + place[1] <= len(tail)):
                        return None, "Bad frame."
                    parent, field = FRAMED_SECRETS[name]
                    target = body.get(parent)
                    if not isinstance(target, dict) or field in target:
                        return None, "Bad frame."
                    secret = bytearray(tail[place[0]:place[0] + place[1]])
                    made.append(secret)
                    target[field] = secret
                return body, None
            finally:
                view.release()
                tail[:] = bytes(len(tail))

        def _dispatch(self, verb):
            try:
                self._handle(verb)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                self.close_connection = True
            except Exception:
                app.debug("internal error")
                if os.environ.get("CRYPTOLUGGAGE_DEBUG") == "1":
                    traceback.print_exc()
                try:
                    self._deny(500, "internal", "Internal error.")
                except Exception:
                    pass
            finally:
                for buf in self._secret_buffers:
                    buf[:] = bytes(len(buf))
                self._secret_buffers = ()

        def _handle(self, verb):
            host = self.headers.get("Host")
            if host not in app.allowed_hosts:
                return self._deny(403, "bad_host", "Bad Host header.")
            if verb == "POST" and self.headers.get("Origin") != f"http://{host}":
                return self._deny(403, "bad_origin", "Bad Origin.")
            parts = urllib.parse.urlsplit(self.path)
            route = parts.path
            query = urllib.parse.parse_qs(parts.query)
            body = {}
            if verb == "POST":
                media = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                if media not in ("application/json", FRAMED_MEDIA):
                    return self._deny(415, "bad_content_type", "JSON required.")
                try:
                    length = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    return self._deny(411, "length_required", "Content-Length required.")
                if length < 0 or length > MAX_BODY_BYTES:
                    return self._deny(413, "too_large", "Request body too large.")
                if media == FRAMED_MEDIA:
                    body, problem = self._read_framed(length)
                    if problem:
                        return self._deny(400, "bad_request", problem)
                else:
                    raw = self.rfile.read(length)
                    try:
                        body = json.loads(raw.decode("utf-8")) if raw else {}
                    except ValueError:
                        return self._deny(400, "bad_request", "Not valid JSON.")
                    if not isinstance(body, dict):
                        return self._deny(400, "bad_request", "A JSON object is required.")
            if route != "/api/events" and route != "/api/gate/events":
                app.last_request = app.clock()

            # Public: static files of the page, and the gate API.
            if verb == "GET" and route in STATIC_FILES:
                # Serving the page changes nothing: this GET is public, so any web page could make a browser send it (an
                # <img src="http://localhost:PORT/">). The page that is reloaded closes its own luggage afterwards, with its
                # session token (POST /api/session.fresh).
                return self._static(route)
            if (verb, route) in PUBLIC_API:
                return self._gate(verb, route, query, body)

            # Everything else needs the session token.
            header = self.headers.get(TOKEN_HEADER) or ""
            token = header[7:] if header[:7].lower() == "bearer " else ""
            if not app.authenticate(token):
                return self._deny(401, "unauthorized", "Unlock first.")
            if not route.startswith("/api/"):
                return self._deny(404, "not_found", "Not found.")
            name = route[5:]
            if verb == "GET":
                if name == "events":
                    return self._events(app.session_hub, query)
                if name in ("session.state", "browser.list"):
                    app.touch()
                    with app.running_request():
                        status, reply = app.session_call(name, {})
                    return self._send_json(status, reply)
                return self._deny(404, "not_found", "Not found.")
            app.touch()
            if name == "gate/reset":
                status, reply = app.gate_reset(token, body)
                return self._send_json(status, reply)
            if name == "session.fresh":
                # The page of this tab was (re)loaded and has forgotten its luggages (or its idle time ran out): close
                # them all. Needs the token, so nobody who merely reaches the port can close the user's luggages. The
                # GUI session stays valid.
                with app.running_request():
                    app.close_all_luggages()
                return self._send_json(200, {"ok": True, "result": {}})
            with app.running_request():
                status, reply = app.session_call(name, body)
            for value in body.values():          # a passkey secret lives in a nested object: empty that too
                if isinstance(value, dict):
                    value.clear()
            body.clear()
            body = None
            return self._send_json(status, reply)

        def _static(self, route):
            filename, content_type = STATIC_FILES[route]
            with open(os.path.join(_WEBUI, filename), "rb") as handle:
                data = handle.read()
            self._headers(200, content_type, len(data))
            self.wfile.write(data)

        def _events(self, hub, query, waiters=None):
            """A long poll. `waiters`, for the public one, bounds how many may wait at once: beyond that, events that
            are already there are still delivered at once, and with none the answer is 503 (the page tries again)."""
            try:
                after = int(query.get("after", ["0"])[0])
                wait = min(float(query.get("wait", ["0"])[0]), EVENT_WAIT_MAX_SECONDS)
            except ValueError:
                return self._deny(400, "bad_request", "Bad query.")
            if waiters is None or not wait > 0:
                result = hub.get(after, wait)
            elif waiters.acquire(blocking=False):
                try:
                    result = hub.get(after, wait)
                finally:
                    waiters.release()
            else:
                result = hub.get(after, 0)
                if not result["events"]:
                    return self._deny(503, "busy", "Too many requests are waiting. Try again in a moment.")
            self._send_json(200, {"ok": True, "result": result})

        def _gate(self, verb, route, query, body):
            if route == "/api/gate/state":
                return self._send_json(200, {"ok": True, "result": app.gate_state()})
            if route == "/api/gate/events":
                return self._events(app.gate_hub, query, waiters=app.gate_waiters)
            if route == "/api/gate/provide":
                reply = app.gate_provide(body)
                return self._send_json(200 if reply["ok"] else 400, reply)
            if route == "/api/gate/try_empty":
                status, reply = app.gate_try_empty()
            elif route == "/api/gate/auto":
                status, reply = app.gate_auto()
            else:
                status, reply = app.gate_unlock(body)
            body.clear()
            self._send_json(status, reply)

    return Handler


class LoopbackHeldError(OSError):
    """127.0.0.1 is ours but [::1] on the same port cannot be had: `localhost` could lead a browser elsewhere."""


class _LoopbackServer(ThreadingHTTPServer):
    daemon_threads = True
    # SO_REUSEADDR on POSIX only lets a restart bind while the previous run's connections sit in TIME_WAIT (about a
    # minute); it never allows a second listener on a port that is still being listened on, so a running `cl gui`
    # (or another program) on the port is still refused. On Windows the option WOULD allow that, so it stays off there.
    allow_reuse_address = os.name == "posix"
    slots = None            # a semaphore of MAX_CONNECTIONS, shared by both listeners

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n"
                                b"Connection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)       # starts the thread
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class _IPv6Server(_LoopbackServer):
    address_family = getattr(socket, "AF_INET6", None)

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


class WebServer(_LoopbackServer):
    """The server on 127.0.0.1, with a second listener on [::1] for the same port, handler and lifetime. The browser
    is sent to the name `localhost`, which may resolve to ::1 first: were that address left free, any local program
    could listen there and be shown to the user as this page, under its very origin (the one the passkeys belong to).
    Both are held or the server does not start; only a machine without an IPv6 loopback runs on 127.0.0.1 alone.
    serve_forever / shutdown / server_close drive both."""

    def __init__(self, app: App):
        self.app = app
        self.ipv6 = None
        self._ipv6_thread = None
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        handler = make_handler(app)
        super().__init__((HOST, app.port), handler)
        try:
            self.ipv6 = self._listen_on_ipv6(app.port, handler)
            if self.ipv6 is not None:
                self.ipv6.slots = self.slots
        except OSError as ex:
            self.server_close()
            raise LoopbackHeldError(ex.errno, ex.strerror or str(ex)) from ex

    @staticmethod
    def _listen_on_ipv6(port, handler) -> "_IPv6Server | None":
        if not socket.has_ipv6:
            return None
        try:
            return _IPv6Server((HOST6, port), handler)
        except OSError as ex:
            if ex.errno in NO_IPV6_ERRNOS:
                return None
            raise

    def serve_forever(self, poll_interval=0.5):
        if self.ipv6 is not None:
            self._ipv6_thread = threading.Thread(target=self.ipv6.serve_forever, args=(poll_interval,),
                                                 name="web-ipv6", daemon=True)
            self._ipv6_thread.start()
        try:
            super().serve_forever(poll_interval)
        finally:
            if self._ipv6_thread is not None:
                self.ipv6.shutdown()

    def shutdown(self):
        super().shutdown()
        if self._ipv6_thread is not None:
            self._ipv6_thread.join(timeout=10)

    def server_close(self):
        super().server_close()
        if self.ipv6 is not None:
            self.ipv6.server_close()


def _reaper(httpd: WebServer) -> None:
    app = httpd.app
    while not app.stop_requested.wait(0.5):
        app.expire_if_idle()
        if app.should_stop():
            app.debug("server idle timeout")
            threading.Thread(target=httpd.shutdown, daemon=True).start()
            return


TRAY_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trayicon", "tray.py")
SYSTEM_PYTHON = "/usr/bin/python3"        # the interpreter with the GTK/GLib bindings the tray script needs


STOP_WAIT_SECONDS = 5           # how long another instance gets to close its luggages before it is killed
EXIT_WAIT_SECONDS = 15          # ... and how long this one gets


def _program_name(word: str) -> str:
    """The file name of a program in a command line, without its folder (and, on Windows, without `.exe`, case folded)."""
    if not hostos.is_windows():
        return os.path.basename(word)
    name = re.split(r"[\\/]", word)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _is_gui_command(words: list) -> bool:
    """Whether the command line `words` is a running `cl gui` (not `cl gui setup` or `cl gui reset`, which a person is
    typing into): the `cl` script or `-m cryptoluggage`, run directly or by a python interpreter."""
    if words and _program_name(words[0]).startswith("python"):
        words = words[1:]
        while words and words[0].startswith("-") and words[0] != "-m":
            words = words[1:]
        if words[:2] == ["-m", "cryptoluggage"]:
            words = ["cl", *words[2:]]
    return (len(words) >= 2 and _program_name(words[0]) == "cl" and words[1] == "gui"
            and words[2:3] not in (["setup"], ["reset"]))


def split_windows_command_line(text: str) -> list:
    """The words of a Windows command line (what CommandLineToArgvW gives, for the cases that matter here): spaces
    separate, a double quote groups, backslashes are plain unless they come before a quote."""
    words, current, quoted, started, index = [], [], False, False, 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            count = 0
            while index < len(text) and text[index] == "\\":
                count, index = count + 1, index + 1
            if index < len(text) and text[index] == '"':
                current.append("\\" * (count // 2))
                if count % 2:
                    current.append('"')
                    index += 1
                started = True
                continue
            current.append("\\" * count)
            started = True
            continue
        if char == '"':
            quoted, started = not quoted, True
        elif char in " \t" and not quoted:
            if started:
                words.append("".join(current))
                current, started = [], False
        else:
            current.append(char)
            started = True
        index += 1
    if started:
        words.append("".join(current))
    return words


def _windows_gui_pids(run=subprocess.run) -> list:
    """other_gui_pids on Windows: the command lines of this user's session, from the system's process table (PowerShell's
    CIM query: nothing in the standard library reads another process's command line). Empty when that cannot be asked."""
    try:
        session = hostos.windows_session_id()
    except (AttributeError, OSError):
        session = None
    if session is None:
        return []
    query = ("Get-CimInstance Win32_Process | Where-Object { $_.SessionId -eq %d } | "
             "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress" % session)
    try:
        done = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", query], capture_output=True, text=True,
                   timeout=20)
        table = json.loads(done.stdout) if done.returncode == 0 and done.stdout.strip() else []
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    return _gui_pids_in(table if isinstance(table, list) else [table])


def _gui_pids_in(table: list) -> list:
    """The ids of the `cl gui` processes in [{"ProcessId": n, "CommandLine": text}, ...], this one left out."""
    found = []
    for row in table:
        try:
            pid, line = int(row["ProcessId"]), row.get("CommandLine")
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        if pid != os.getpid() and isinstance(line, str) and _is_gui_command(split_windows_command_line(line)):
            found.append(pid)
    return found


def other_gui_pids(proc: str = "/proc") -> list:
    """The process ids of this user's other running `cl gui` instances. Empty where there is no /proc (and, on
    Windows, where the process table cannot be read)."""
    if hostos.is_windows():
        return _windows_gui_pids()
    found = []
    try:
        names = os.listdir(proc)
    except OSError:
        return found
    for name in names:
        if not name.isdigit() or int(name) == os.getpid():
            continue
        try:
            if os.stat(os.path.join(proc, name)).st_uid != os.getuid():
                continue
            with open(os.path.join(proc, name, "cmdline"), "rb") as handle:
                words = [os.fsdecode(word) for word in handle.read().split(b"\0") if word]
        except OSError:
            continue                    # it ended meanwhile
        if _is_gui_command(words):
            found.append(int(name))
    return found


def stop_other_guis(find=other_gui_pids, kill=os.kill, wait=time.sleep, patience: float = STOP_WAIT_SECONDS) -> list:
    """Ask every other `cl gui` of this user to stop (SIGTERM: it closes its luggages) and kill the ones still there
    after `patience` seconds. Returns the ids it signalled. (On Windows there is no polite signal: os.kill ends the
    process at once, so the second round only finds what was already gone.)"""
    polite, forced = hostos.terminate_signals()
    gone = OSError if hostos.is_windows() else (ProcessLookupError, PermissionError)

    def send(pid, number):
        try:
            kill(pid, number)
        except gone:
            pass

    asked = find()
    for pid in asked:
        send(pid, polite)
    left, waited = set(asked), 0.0
    while left and waited < patience:
        wait(0.2)
        waited += 0.2
        left &= set(find())             # looked up again each time: a number that is no longer a cl gui is left alone
    for pid in left:
        send(pid, forced)
    return asked


def exit_all(httpd, stop_others=stop_other_guis, force_exit=os._exit, patience: float = EXIT_WAIT_SECONDS) -> None:
    """The tray's "Exit": stop every other instance, then this one, which closes its luggages on the way out. Should
    that take longer than `patience` seconds (a worker waiting for a key), the process is ended all the same, so it
    never stays behind holding a luggage. Called from a thread that is not serving."""
    try:
        stop_others()
    finally:
        watchdog = threading.Timer(patience, force_exit, args=(1,))
        watchdog.daemon = True          # does not keep a process that has finished
        watchdog.start()
        httpd.shutdown()


class TrayLink:
    """The tray icon of `cl gui`, run as a small helper process (cryptoluggage/trayicon/tray.py, under the system
    interpreter: python3-gi is not in a virtual environment) that this process feeds: a green padlock while the GUI is closed
    (locked, no session), an orange one while it is open (unlocked). Clicking the icon opens `url` in the browser; "Exit" in
    its menu calls `on_exit`, "Lock GUI" calls `on_lock` (the helper writes `exit` or `lock` on its standard output). A missing
    helper, interpreter or tray never stops `cl gui`: the reason goes to stderr and there is just no icon. A helper
    that stops is started again, so the icon comes back; after RESTART_DELAYS has been used up without one staying
    up for STABLE_SECONDS, that is given up. `command` replaces the helper's command line (tests)."""
    POLL_SECONDS = 1.0
    RESTART_DELAYS = (2, 10, 30, 60, 300)
    STABLE_SECONDS = 600

    def __init__(self, app, url, command=None, on_exit=None, on_lock=None):
        self.app, self.url, self.command = app, url, command
        self.on_exit, self.on_lock = on_exit, on_lock
        self.process = None
        self._windows_icon = None
        self._thread = None
        self._pass_state = False
        self._stopped = False
        self._process_lock = threading.Lock()

    def state(self) -> str:
        return "open" if self.app.session_active else "closed"

    def start(self) -> bool:
        if os.environ.get("CRYPTOLUGGAGE_NO_TRAY"):
            return False
        if self.command is None and hostos.is_windows():
            return self._start_windows_icon()
        if self.command is None:
            python = SYSTEM_PYTHON if os.path.exists(SYSTEM_PYTHON) else shutil.which("python3")
            if not python or not os.path.exists(TRAY_SCRIPT):
                return False
            self.command = [python, TRAY_SCRIPT, "--url", self.url]
            self._pass_state = True
        if not self._launch():
            return False
        self._thread = threading.Thread(target=self._feed, name="tray-feed", daemon=True)
        self._thread.start()
        return True

    def _start_windows_icon(self) -> bool:
        """The Windows icon (tray_windows.py) lives in this process, not in a helper: the feed thread only has to tell it
        when the GUI opens and closes. Without pystray and Pillow there is no icon, and the reason goes to stderr."""
        from cryptoluggage import tray_windows
        try:
            self._windows_icon = tray_windows.WindowsTray(self.url, self.state(), on_lock=self.on_lock,
                                                          on_exit=self.on_exit)
            self._windows_icon.start()
        except tray_windows.TrayNotAvailable as ex:
            print(f"cl gui: no tray icon ({ex})", file=sys.stderr)
            return False
        except Exception as ex:                  # a tray that cannot be shown must never stop the GUI
            print(f"cl gui: no tray icon ({type(ex).__name__}: {ex})", file=sys.stderr)
            return False
        self._thread = threading.Thread(target=self._feed_windows_icon, name="tray-feed", daemon=True)
        self._thread.start()
        return True

    def _feed_windows_icon(self) -> None:
        while not self.app.stop_requested.wait(self.POLL_SECONDS):
            self._windows_icon.set_state(self.state())

    def _launch(self) -> bool:
        command = self.command + (["--state", self.state()] if self._pass_state else [])
        with self._process_lock:
            if self._stopped:
                return False
            try:
                self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                                errors="replace")
            except OSError as ex:
                print(f"cl gui: no tray icon ({ex})", file=sys.stderr)
                return False
            threading.Thread(target=self._listen, args=(self.process.stdout,), name="tray-listen", daemon=True).start()
        return True

    def _listen(self, output) -> None:
        """What the helper says, until it stops: the words that mean something are `exit` and `lock`."""
        try:
            with output:
                for line in output:
                    word = line.strip()
                    if word == "exit" and self.on_exit is not None:
                        self.on_exit()
                    elif word == "lock" and self.on_lock is not None:
                        self.on_lock()
        except (OSError, ValueError):
            pass

    def _feed(self) -> None:
        last, failures, started = None, 0, time.monotonic()
        while not self.app.stop_requested.wait(self.POLL_SECONDS):
            process = self.process
            if process is None:
                return
            if process.poll() is not None:
                if time.monotonic() - started >= self.STABLE_SECONDS:
                    failures = 0
                if failures >= len(self.RESTART_DELAYS):
                    print("cl gui: the tray icon helper keeps stopping; no tray icon (is python3-gi installed for "
                          "/usr/bin/python3?)", file=sys.stderr)
                    return
                delay = self.RESTART_DELAYS[failures]
                failures += 1
                print(f"cl gui: the tray icon helper stopped; starting it again in {delay} s", file=sys.stderr)
                if self.app.stop_requested.wait(delay) or not self._launch():
                    return
                last, started = None, time.monotonic()
                continue
            current = self.state()
            if current != last:
                try:
                    process.stdin.write(current + "\n")
                    process.stdin.flush()
                except (OSError, ValueError):
                    continue                    # it has just stopped: seen at the next look
                last = current

    def stop(self) -> None:
        with self._process_lock:
            self._stopped = True
            process, self.process = self.process, None
        if self._windows_icon is not None:
            self._windows_icon.stop()
        if process is None:
            return
        try:
            process.stdin.close()               # the helper quits when its input ends
            process.wait(timeout=3)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            process.kill()


USAGE = "Usage: cl gui [--no-browser] [--no-tray] [--no-idle-exit] [<luggage_path>]  |  cl gui setup  |  cl gui reset"


def main(argv, port=DEFAULT_PORT, webui_path=None) -> int:
    """Entry of `cl gui`."""
    if argv and argv[0] == "setup":
        return gui_setup.main(argv[1:])
    if argv and argv[0] == "reset":
        return gui_setup.reset_main(argv[1:])
    open_browser = True
    tray = True
    server_idle = SERVER_IDLE_SECONDS
    paths = []
    for arg in argv:
        if arg == "--no-browser":
            open_browser = False
        elif arg == "--no-tray":
            tray = False
        elif arg == "--no-idle-exit":
            server_idle = None
        elif arg.startswith("-"):
            print(f"Unknown option {arg!r}. {USAGE}")
            return 2
        else:
            paths.append(arg)
    if len(paths) > 1:
        print(USAGE)
        return 2
    try:
        app = App(port=port, webui_path=webui_path, initial_path=paths[0] if paths else None, server_idle=server_idle)
    except gui_place.NoAccountHome as ex:
        print(f"cl gui cannot start. {ex}", file=sys.stderr)
        return gui_setup.EXIT_NO_GUI
    if not os.path.exists(app.webui_path):
        # The server never creates it, so it is set up here, before there is a port for anybody to reach.
        if not gui_setup.is_interactive():
            print("cl gui: the GUI is not set up on this machine, and there is no terminal to set it up in. Type this "
                  f"in a terminal:\n{gui_setup.command_to_type('gui setup')}", file=sys.stderr)
            return gui_setup.EXIT_NO_GUI
        if not gui_setup.set_up_new(app.webui_path):
            return 1
        app.sync_webui()
    try:
        httpd = WebServer(app)
    except LoopbackHeldError as ex:
        held = ("another program holds that port there" if ex.errno == errno.EADDRINUSE
                else ex.strerror or str(ex))
        print(f"Port {port} on [{HOST6}] is not available: {held}. A browser opening http://localhost:{port}/ may "
              "reach that program instead of cl gui, so cl gui does not start. Stop that program first.")
        return 1
    except OSError as ex:
        print(f"Port {port} on {HOST} is not available ({ex.strerror or ex}); is `cl gui` already running? "
              "Close it first.")
        return 1
    url = f"http://localhost:{port}/"
    print(f"cl gui listening on {url} (Ctrl+C to stop).")
    sys.stdout.flush()
    real_stdout = sys.stdout
    sys.stdout = open(os.devnull, "w")             # library code prints from the worker threads
    try:
        def _terminate(signum, frame):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, _terminate)
        if hasattr(signal, "SIGBREAK"):              # Windows: Ctrl+Break, and what a console close sends
            signal.signal(signal.SIGBREAK, _terminate)
    except ValueError:                               # not the main thread (tests)
        pass
    reaper = threading.Thread(target=_reaper, args=(httpd,), daemon=True)
    reaper.start()
    tray_link = TrayLink(app, url, on_exit=lambda: exit_all(httpd), on_lock=app.lock) if tray else None
    if tray_link is not None:
        tray_link.start()
    if open_browser:
        import webbrowser
        threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.stop_requested.set()
        if tray_link is not None:
            tray_link.stop()
        httpd.server_close()
        app.shutdown()
        sys.stdout = real_stdout
    print("cl gui stopped.")
    return 0
