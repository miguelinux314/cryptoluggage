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
# Raised 5x (2026-10-10, found live: a legitimate bulk migration - many separate `cl`
# invocations in a row, each opening the Luggage and therefore each trying the TPM factor
# once - exhausted the original 12-burst/1-per-s bucket almost immediately) - still a real
# per-uid cap against a hostile local caller wasting CPU/TPM time (see ROADMAP.md), just
# sized for realistic legitimate traffic instead of only a handful of requests per minute.
# Tunable via env var, same convention as IDLE_TIMEOUT_S above, so a future adjustment
# doesn't need a source edit + daemon reinstall.
TOKEN_BUCKET_BURST = int(os.environ.get("CRYPTOLUGGAGE_TPMD_TOKEN_BUCKET_BURST", "60"))
TOKEN_BUCKET_REFILL_PER_S = float(os.environ.get("CRYPTOLUGGAGE_TPMD_TOKEN_BUCKET_REFILL_PER_S", "5.0"))
# Raised 2x (2026-10-15, found live: a legitimate caller with several Luggages/processes open
# at once hit "Too many in-flight requests for this uid" - this bounds CONCURRENCY, not rate
# (unlike the token bucket above), but 2 was too tight for that ordinary case. Tunable via env
# var for the same reason as the token bucket: a future adjustment doesn't need a source edit +
# daemon reinstall.
IN_FLIGHT_CAP_PER_UID = int(os.environ.get("CRYPTOLUGGAGE_TPMD_IN_FLIGHT_CAP_PER_UID", "4"))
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

    def total_in_flight(self) -> int:
        """Every accepted connection not yet answered (queued OR executing) - the idle-exit
        gate: the daemon must never exit while a job is still executing (its response would be
        lost with the process), not merely while the queue is non-empty."""
        with self._lock:
            return sum(self._in_flight.values())


class _Job:
    __slots__ = ("conn", "uid", "request", "queued_at")

    def __init__(self, conn, uid, request):
        self.conn = conn
        self.uid = uid
        self.request = request
        self.queued_at = time.monotonic()


def _send_response(conn: socket.socket, payload: dict) -> None:
    try:
        frame = protocol.pack_frame(payload)
    except protocol.ProtocolError:
        # Never expected (every response is small and fixed-shape) - but if a response could
        # not be framed, the client gets a clean "internal" rather than silence, and the
        # exception never escapes into the worker thread.
        frame = protocol.pack_frame(_error_response("internal", "Internal error."))
    try:
        conn.settimeout(SEND_DEADLINE_S)
        conn.sendall(frame)
    except OSError:
        pass  # a client that stopped reading loses its response; it will retry on EOF.


def _close_quietly(conn: socket.socket) -> None:
    try:
        conn.close()
    except OSError:
        pass


def _client_gone(conn: socket.socket) -> bool:
    """Non-blocking peek before dispatch (ROADMAP.md): a client that already hung up while its
    request sat in the queue is dropped without spending any TPM time on it. Only a clean EOF
    counts as gone; "would block" (no bytes, still connected) and any other error leave the
    decision to the ordinary send path."""
    try:
        previous_timeout = conn.gettimeout()
        # Genuinely non-blocking: with a timeout set (the reader thread left one), Python's
        # recv() polls for readability for that long BEFORE applying MSG_DONTWAIT, and a
        # waiting client has nothing more to send - that would stall the worker and then
        # misreport the client as gone on the resulting socket.timeout.
        conn.setblocking(False)
        try:
            return conn.recv(1, socket.MSG_PEEK) == b""
        finally:
            conn.settimeout(previous_timeout)
    except BlockingIOError:
        return False
    except OSError:
        return True


# Per-op TPM budget (seconds) - what the whole chain is allowed, matching tpm_ops.py's own
# per-request deadlines (Workstream D's 20s unseal / 30s seal; the hello probe is 5s).
_JOB_BUDGET_S = {"hello": tpm_ops.PROBE_DEADLINE_S, "seal": tpm_ops.SEAL_DEADLINE_S,
                 "unseal": tpm_ops.UNSEAL_DEADLINE_S}


def _error_response(code: str, detail: str = "") -> dict:
    return {"v": protocol.CURRENT_PROTOCOL_VERSION, "ok": False, "error": code,
            "detail": detail[:200]}


def _handle_hello() -> dict:
    probe = tpm_ops.probe()
    response = {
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
    # Additive fields (older clients ignore them): why the TPM is not reachable, when known.
    if not probe.get("tpm_reachable"):
        if probe.get("detail"):
            response["detail"] = str(probe["detail"])[:200]
        if probe.get("tools_missing"):
            response["tools_missing"] = True
    return response


def _handle_seal(request: dict) -> dict:
    plaintext = base64.b64decode(request["plaintext"], validate=True)
    if request.get("profile") == "unbound":
        container = tpm_ops.seal_unbound(request["auth_secret"], plaintext)
    else:
        # require_auth defaults to True (validate_request's own default) - validate_request
        # has already enforced that auth_secret is present iff require_auth, and refused
        # require_auth=False outright for profile=unbound, so seal_pcr's own auth_secret_hex
        # ternary here is reachable only in the already-validated combinations.
        auth_secret = request["auth_secret"] if request.get("require_auth", True) else None
        container = tpm_ops.seal_pcr(request["pcrs"], auth_secret, plaintext)
    return {"v": protocol.CURRENT_PROTOCOL_VERSION, "ok": True, "container": container}


def _handle_unseal(request: dict) -> dict:
    plaintext = tpm_ops.unseal(request["container"], request.get("auth_secret"))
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
    except tpm_ops.TpmOpsTimeout:
        response = _error_response("timeout", "The TPM operation timed out.")
    except tpm_ops.TpmToolsMissing as ex:
        print(f"cryptoluggage-tpmd: {op!r} failed: {ex}", file=sys.stderr)
        response = _error_response("tpm_unavailable", tpm_ops.TOOLS_MISSING_DETAIL)
    except tpm_ops.TpmOpsError as ex:
        # Logged to the journal only, never to the client (see tpm_ops.TpmOpsError's own
        # docstring): its message is already a short, vetted string (tool name, exit code, a
        # truncated stderr tail) - never raw enough to carry a secret - but the wire response
        # to the caller stays the closed, generic 'tpm_refused' code regardless.
        print(f"cryptoluggage-tpmd: {op!r} refused: {ex}", file=sys.stderr)
        response = _error_response("tpm_refused", "The TPM refused or was unreachable.")
    except Exception as ex:
        # Exception TYPE only, to the journal (systemd captures stderr) - never the message or
        # any payload: a message could in principle echo something request-derived, and this
        # class of failure (an escaped OSError etc.) is otherwise undiagnosable from outside the
        # process, as it was before this was added (found in review).
        print(f"cryptoluggage-tpmd: unhandled {type(ex).__name__} handling {op!r}",
              file=sys.stderr)
        response = _error_response("internal", "Internal error.")
    _send_response(job.conn, response)
    _close_quietly(job.conn)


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
        """True while ANY accepted connection is still unanswered - queued, being read, or
        executing on the worker. Not merely "queue non-empty": a job the worker has already
        dequeued but not finished is still pending (found in review: the earlier queue-only
        check let idle exit fire in the middle of an executing chain, whose response then died
        with the process - the client saw EOF and had to retry the whole TPM operation)."""
        return self.rate_limiter.total_in_flight() > 0 or not self.queue.empty()

    def _worker_loop(self) -> None:
        while True:
            job = self.queue.get()
            if job is None:
                return
            try:
                self._run_one(job)
            except Exception as ex:
                # Nothing below is expected to raise (every handler is wrapped), but the worker
                # is the only thread that ever drains the queue: if it died, every later
                # request would sit unanswered forever and idle exit could never fire. Answer
                # "internal" and carry on instead.
                print(f"cryptoluggage-tpmd: unhandled {type(ex).__name__} in worker loop",
                      file=sys.stderr)
                _send_response(job.conn, _error_response("internal", "Internal error."))
                _close_quietly(job.conn)
            finally:
                # The in-flight slot is released only once the job is fully answered (or
                # dropped) - it is what pending_work()/idle exit count.
                self.rate_limiter.leave(job.uid)

    def _run_one(self, job: _Job) -> None:
        if time.monotonic() - job.queued_at > DISPATCH_DEADLINE_S:
            _send_response(job.conn, _error_response(
                "busy", "Queued too long without starting."))
            _close_quietly(job.conn)
            return
        if _client_gone(job.conn):
            _close_quietly(job.conn)
            return
        budget = _JOB_BUDGET_S.get(job.request.get("op"), tpm_ops.SEAL_DEADLINE_S)
        with self._current_job_lock:
            # Measured from chain execution start, never from queue time; fires only if the
            # chain's own per-request subprocess deadline failed to actually return.
            self._current_job_deadline = time.monotonic() + budget + STUCK_GUARD_MARGIN_S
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
    data = b""
    while len(data) < n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise protocol.ProtocolError("Frame not received within the deadline.")
        conn.settimeout(remaining)
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise protocol.ProtocolError("Connection closed before a full frame arrived.")
        data += chunk
    return data


def _reader_thread(server: Server, conn: socket.socket, uid: int) -> None:
    """Reads, validates and queues exactly one request frame, then exits.

    Ownership rule: the in-flight slot the accept loop acquired via rate_limiter.try_enter(uid)
    is released by whoever ANSWERS the connection - the worker thread once the job it dequeued
    is done, or this thread on every path that answers (or drops) the connection itself. A
    single structured exit path (below) does that, instead of one hand-written cleanup per
    early return: the first version of this function had a leak per early-return path (the
    in-flight slot) and, worse, no handler at all for a non-ProtocolError exception out of
    validate_request (a TypeError from an unhashable field, found in review) - that killed
    this thread with the slot leaked AND the connection never answered, so the client hung
    until its own timeout."""
    deadline = time.monotonic() + FRAME_READ_DEADLINE_S
    response = None
    submitted = False
    try:
        try:
            prefix = _read_exact(conn, 4, deadline)
            length = protocol.read_length_prefix(prefix)
            body = _read_exact(conn, length, deadline) if length else b""
            request = protocol.unpack_frame(body)
            protocol.validate_request(request)
        except protocol.ProtocolError as ex:
            response = _error_response("bad_request", str(ex))
        except OSError:
            response = None  # peer went away / read timed out: nothing to answer
        except Exception:
            response = _error_response("bad_request", "Malformed request.")
        else:
            if request.get("v") not in protocol.PROTOCOL_VERSIONS:
                response = {"v": protocol.CURRENT_PROTOCOL_VERSION, "ok": False,
                            "error": "unsupported_version",
                            "supported": sorted(protocol.PROTOCOL_VERSIONS)}
            elif server.submit(conn, uid, request):
                submitted = True  # the worker now owns conn and the in-flight slot
            else:
                response = _error_response("busy", "Queue is full.")
    finally:
        if not submitted:
            if response is not None:
                _send_response(conn, response)
            _close_quietly(conn)
            server.rate_limiter.leave(uid)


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
    # Non-blocking, and NOTHING may set it back: an earlier `listener.settimeout(None)` right
    # after this line silently re-enabled blocking mode (settimeout(None) IS blocking mode in
    # Python's socket API), so after the first accepted connection the inner accept() loop
    # below blocked forever waiting for the next client - the idle exit and the stuck guard
    # were both unreachable from then on (found in review, reproduced against the installed
    # layout: READY=1 came, hello answered, STOPPING=1 never).
    listener.setblocking(False)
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
            if server.is_wedged() or not server.worker_thread.is_alive():
                # A wedged tpm2-tools child that ignored its own subprocess timeout, or a
                # worker thread that died outright: exit hard rather than let one stuck worker
                # silently wedge every future request (a dead worker would otherwise leave every
                # queued client unanswered forever, with idle exit never able to fire). systemd
                # restarts a fresh instance on the next connection.
                sd_notify("STOPPING=1")
                os._exit(1)
            if time.monotonic() - last_activity > idle_timeout and not server.pending_work():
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
