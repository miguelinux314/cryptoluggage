import os
import sys

# MUST be the very first lines, before importing sibling modules (ROADMAP.md Workstream E,
# "the python3 -I bug"): this file is installed verbatim as /usr/local/lib/cryptoluggage-tpmd/
# tpmd.py, run as `python3 -I -B tpmd.py`. -I implies -P (don't prepend the script's own
# directory to sys.path), so `import protocol`/`import tpm_ops` below would otherwise fail with
# ModuleNotFoundError on Python >= 3.11 - confirmed empirically on the real dev machine. The
# directory is root-owned 0755 in the installed layout, so this is safe. Also works unmodified
# when this file is imported normally as cryptoluggage.tpmd.server (the try branch below wins
# in that case, and this insert is a harmless no-op).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from cryptoluggage.tpmd import protocol, tpm_ops
except ImportError:
    import protocol
    import tpm_ops

# cryptoluggage-tpmd: the TPM access-broker daemon server (ROADMAP.md Workstream E).
#
# Process model: the main/accept thread only does socket bookkeeping (accept, SO_PEERCRED, rate
# limiting) and spawns a short-lived reader thread per connection to read+validate one request
# frame (so one slow-loris connection can never block a concurrent well-behaved client's frame
# read). Every validated request is handed to exactly ONE bounded queue, drained by exactly ONE
# worker thread - the only thread that ever spawns a tpm2-tools subprocess. This is the
# corrected process model from ROADMAP.md's review (an initial "no threads, blocking
# subprocess.run in the accept loop" sketch was found broken: it made 'busy' responses
# impossible to send while a chain ran, and blocked every client for up to 30s per request).
#
# Idle exit: the daemon exits after IDLE_TIMEOUT_S with nothing queued and nothing in flight -
# NOT because a lost connection would be dropped (with Accept=no socket activation, systemd
# itself holds the listening socket's open file description and backlog, so a connection
# arriving just before exit is not lost, only delayed - see ROADMAP.md), but purely to amortize
# CPython startup cost across a burst of related requests. The listening socket is only ever
# close()d, NEVER shutdown() - shutdown() would tear down the same open file description
# systemd is holding.

import base64
import collections
import selectors
import socket
import struct
import threading
import time
import queue as queue_module

DAEMON_VERSION = "1"
IDLE_TIMEOUT_S = float(os.environ.get("CRYPTOLUGGAGE_TPMD_IDLE_TIMEOUT", "30"))
QUEUE_DEPTH = 16
SOCKET_BACKLOG = 32
FRAME_READ_DEADLINE_S = 2.0
DISPATCH_DEADLINE_S = 45.0
SEND_DEADLINE_S = 1.0
ACCEPT_POLL_S = 1.0
TOKEN_BUCKET_BURST = 12
TOKEN_BUCKET_REFILL_PER_S = 1.0
IN_FLIGHT_CAP_PER_UID = 2
# "wedged driver" guard: if a job's own subprocess timeout (20s unseal/30s seal, inside
# tpm_ops.py) somehow fails to actually return within its deadline plus this much more, exit
# the whole daemon rather than let one stuck worker silently wedge every future request. Not
# "any request over 60s" (that would let three merely-slow queued requests trip it, per
# ROADMAP.md's correction) - only the ACTIVE job's own deadline, checked against a margin.
STUCK_GUARD_MARGIN_S = 30.0


class _RateLimiter:
    """Per-uid token bucket + in-flight cap, keyed ONLY by SO_PEERCRED's numeric uid - never
    resolved to a username (see protocol.py/ROADMAP.md: not an access gate, not a
    confidentiality boundary - purely for logging/backpressure)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._buckets = {}
        self._in_flight = collections.Counter()

    def allow(self, uid: int) -> bool:
        with self._lock:
            tokens, last = self._buckets.get(uid, (float(TOKEN_BUCKET_BURST), time.monotonic()))
            now = time.monotonic()
            tokens = min(TOKEN_BUCKET_BURST, tokens + (now - last) * TOKEN_BUCKET_REFILL_PER_S)
            if tokens < 1:
                self._buckets[uid] = (tokens, now)
                return False
            self._buckets[uid] = (tokens - 1, now)
            return True

    def try_enter(self, uid: int) -> bool:
        with self._lock:
            if self._in_flight[uid] >= IN_FLIGHT_CAP_PER_UID:
                return False
            self._in_flight[uid] += 1
            return True

    def leave(self, uid: int) -> None:
        with self._lock:
            self._in_flight[uid] -= 1
            if self._in_flight[uid] <= 0:
                del self._in_flight[uid]


class _Job:
    __slots__ = ("conn", "uid", "request", "queued_at")

    def __init__(self, conn, uid, request):
        self.conn = conn
        self.uid = uid
        self.request = request
        self.queued_at = time.monotonic()


def _send_response(conn: socket.socket, payload: dict) -> None:
    try:
        conn.settimeout(SEND_DEADLINE_S)
        conn.sendall(protocol.pack_frame(payload))
    except OSError:
        pass  # a client that stopped reading loses its response; it will retry on EOF.


def _error_response(code: str, detail: str = "") -> dict:
    return {"v": protocol.CURRENT_PROTOCOL_VERSION, "ok": False, "error": code,
            "detail": detail[:200]}


def _handle_hello() -> dict:
    probe = tpm_ops.probe()
    return {
        "v": protocol.CURRENT_PROTOCOL_VERSION, "ok": True,
        "protocol_versions": sorted(protocol.PROTOCOL_VERSIONS),
        "daemon_version": DAEMON_VERSION,
        "payload_sha256": os.environ.get("CRYPTOLUGGAGE_TPMD_PAYLOAD_SHA256", ""),
        "tpm2_tools_version": os.environ.get("CRYPTOLUGGAGE_TPMD_TOOLS_VERSION", "unknown"),
        "tpm_reachable": bool(probe.get("tpm_reachable")),
        "profiles": ["unbound", "pcr"],
        # Ships false until the real-hardware parameter-encryption check has actually passed -
        # see ROADMAP.md: reported truthfully, never probed live/guessed.
        "param_encryption": False,
    }


def _handle_seal(request: dict) -> dict:
    plaintext = base64.b64decode(request["plaintext"], validate=True)
    if request.get("profile") == "unbound":
        container = tpm_ops.seal_unbound(request["auth_secret"], plaintext)
    else:
        container = tpm_ops.seal_pcr(request["pcrs"], request["auth_secret"], plaintext)
    return {"v": protocol.CURRENT_PROTOCOL_VERSION, "ok": True, "container": container}


def _handle_unseal(request: dict) -> dict:
    plaintext = tpm_ops.unseal(request["container"], request["auth_secret"])
    return {"v": protocol.CURRENT_PROTOCOL_VERSION, "ok": True,
            "plaintext": base64.b64encode(plaintext).decode("ascii")}


def _process_job(job: _Job) -> None:
    request = job.request
    op = request.get("op")
    try:
        if op == "hello":
            response = _handle_hello()
        elif op == "seal":
            response = _handle_seal(request)
        elif op == "unseal":
            response = _handle_unseal(request)
        else:
            response = _error_response("unknown_op")
    except tpm_ops.TpmOpsError:
        response = _error_response("tpm_refused", "The TPM refused or was unreachable.")
    except Exception:
        response = _error_response("internal", "Internal error.")
    _send_response(job.conn, response)
    try:
        job.conn.close()
    except OSError:
        pass


class Server:
    """One running daemon instance. Owns the worker thread and the job queue; accept()-side
    logic (adopt_listener/serve_forever) is kept as free functions below so tests can drive the
    worker/queue machinery directly without a real socket when that's all they need."""

    def __init__(self):
        self.queue = queue_module.Queue(maxsize=QUEUE_DEPTH)
        self.rate_limiter = _RateLimiter()
        self._stop = threading.Event()
        self._current_job_deadline = None
        self._current_job_lock = threading.Lock()
        self.worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self.worker_thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.queue.put(None)  # unblock the worker

    def pending_work(self) -> bool:
        return not self.queue.empty()

    def _worker_loop(self) -> None:
        while True:
            job = self.queue.get()
            if job is None:
                return
            self.rate_limiter.leave(job.uid)
            if time.monotonic() - job.queued_at > DISPATCH_DEADLINE_S:
                _send_response(job.conn, _error_response(
                    "busy", "Queued too long without starting."))
                try:
                    job.conn.close()
                except OSError:
                    pass
                continue
            with self._current_job_lock:
                self._current_job_deadline = time.monotonic() + STUCK_GUARD_MARGIN_S + 30.0
            try:
                _process_job(job)
            finally:
                with self._current_job_lock:
                    self._current_job_deadline = None

    def is_wedged(self) -> bool:
        with self._current_job_lock:
            deadline = self._current_job_deadline
        return deadline is not None and time.monotonic() > deadline

    def submit(self, conn: socket.socket, uid: int, request: dict) -> bool:
        """:return: True if queued, False if the queue was full (caller sends 'busy')."""
        job = _Job(conn, uid, request)
        try:
            self.queue.put_nowait(job)
            return True
        except queue_module.Full:
            return False


def _read_exact(conn: socket.socket, n: int, deadline: float) -> bytes:
    conn.settimeout(max(0.0, deadline - time.monotonic()))
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise protocol.ProtocolError("Connection closed before a full frame arrived.")
        data += chunk
        conn.settimeout(max(0.0, deadline - time.monotonic()))
    return data


def _reader_thread(server: Server, conn: socket.socket, uid: int) -> None:
    """Every return path from here on MUST release the in-flight slot _peer_uid's accept-loop
    caller acquired via rate_limiter.try_enter(uid) - the worker thread only does so for a job
    it actually dequeued (_worker_loop). An early return that skipped this (a real bug, caught
    in review) would leak that uid's in-flight slot forever for a client that merely sends one
    malformed frame - a self-inflicted rate-limit lockout, not exploitable against another uid,
    but a real correctness bug within a single daemon lifetime."""
    deadline = time.monotonic() + FRAME_READ_DEADLINE_S
    try:
        prefix = _read_exact(conn, 4, deadline)
        length = protocol.read_length_prefix(prefix)
        body = _read_exact(conn, length, deadline) if length else b""
        request = protocol.unpack_frame(body)
        protocol.validate_request(request)
    except protocol.ProtocolError as ex:
        _send_response(conn, _error_response("bad_request", str(ex)))
        server.rate_limiter.leave(uid)
        try:
            conn.close()
        except OSError:
            pass
        return
    except OSError:
        server.rate_limiter.leave(uid)
        try:
            conn.close()
        except OSError:
            pass
        return

    if request.get("v") not in protocol.PROTOCOL_VERSIONS:
        _send_response(conn, {"v": protocol.CURRENT_PROTOCOL_VERSION, "ok": False,
                              "error": "unsupported_version",
                              "supported": sorted(protocol.PROTOCOL_VERSIONS)})
        server.rate_limiter.leave(uid)
        try:
            conn.close()
        except OSError:
            pass
        return

    if not server.submit(conn, uid, request):
        _send_response(conn, _error_response("busy", "Queue is full."))
        server.rate_limiter.leave(uid)
        try:
            conn.close()
        except OSError:
            pass


def _peer_uid(conn: socket.socket) -> int:
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", creds)
    return uid


def sd_notify(message: str) -> None:
    """Raw AF_UNIX SOCK_DGRAM sd_notify - no python-systemd dependency needed."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.connect(addr)
        sock.sendall(message.encode("utf-8"))
    except OSError:
        pass
    finally:
        sock.close()


def adopt_listener() -> socket.socket:
    """Adopt fd 3 from systemd socket activation (LISTEN_FDS=1, LISTEN_PID matches us)."""
    listen_pid = os.environ.get("LISTEN_PID")
    listen_fds = os.environ.get("LISTEN_FDS")
    if listen_pid != str(os.getpid()) or listen_fds not in ("1",):
        raise RuntimeError("Not socket-activated (LISTEN_PID/LISTEN_FDS not as expected).")
    sock = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)
    sock.setblocking(False)
    return sock


def serve_forever(listener: socket.socket, idle_timeout: float = IDLE_TIMEOUT_S,
                   ready_notify: bool = True) -> None:
    """Runs until idle exit. NEVER calls listener.shutdown() - only listener.close(), right
    before returning - see the module docstring's idle-exit rationale."""
    server = Server()
    listener.setblocking(False)
    listener.settimeout(None)
    sel = selectors.DefaultSelector()
    sel.register(listener, selectors.EVENT_READ)
    last_activity = time.monotonic()
    if ready_notify:
        sd_notify("READY=1")
    try:
        while True:
            events = sel.select(timeout=ACCEPT_POLL_S)
            if events:
                try:
                    while True:
                        conn, _addr = listener.accept()
                        last_activity = time.monotonic()
                        try:
                            uid = _peer_uid(conn)
                        except OSError:
                            conn.close()
                            continue
                        if not server.rate_limiter.allow(uid):
                            _send_response(conn, _error_response("rate_limited"))
                            conn.close()
                            continue
                        if not server.rate_limiter.try_enter(uid):
                            _send_response(conn, _error_response(
                                "rate_limited", "Too many in-flight requests for this uid."))
                            conn.close()
                            continue
                        conn.setblocking(True)
                        threading.Thread(target=_reader_thread, args=(server, conn, uid),
                                          daemon=True).start()
                except BlockingIOError:
                    pass
            if server.is_wedged():
                # A wedged tpm2-tools child that ignored its own subprocess timeout: exit hard
                # rather than let one stuck worker silently wedge every future request. systemd
                # restarts a fresh instance on the next connection.
                sd_notify("STOPPING=1")
                os._exit(1)
            if (time.monotonic() - last_activity > idle_timeout
                    and not server.pending_work() and server.worker_thread.is_alive()
                    and server.queue.empty()):
                break
    finally:
        sd_notify("STOPPING=1")
        server.stop()
        sel.close()
        listener.close()  # NEVER shutdown() - see module docstring.


def main() -> None:
    listener = adopt_listener()
    serve_forever(listener)


if __name__ == "__main__":
    main()
