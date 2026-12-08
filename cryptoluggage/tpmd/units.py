"""Pure text generation for cryptoluggage-tpmd's systemd units, sysusers config, and the
install/uninstall shell scripts (ROADMAP.md Workstream E). This module NEVER executes anything
itself - not subprocess.run, not os.system, nothing - it only builds strings. The CLI commands
in __main__.py (key tpm install/info/uninstall) are the only callers that ever run
anything this module produces, and only after an explicit typed confirmation.

The installer TOCTOU fix (ROADMAP.md): earlier sketches referenced the payload .py files by
PATH inside the root-run script, resolved at sudo-execution time into wherever cryptoluggage's
own files happen to live (a user-writable venv) - a real window in which the artifact the user
reviewed was not the artifact that ended up running with tss access. Fixed here in two parts:
  1. The generated install script embeds the three payload .py files' ACTUAL CONTENTS as quoted
     heredocs (a random per-generation delimiter), each followed by an in-script `sha256sum -c`
     check before the corresponding `install` line - what is reviewed IS what is installed, by
     construction. No line in the generated script ever references a live path outside the
     fixed install locations.
  2. The bootstrap that RUNS the script (build_root_bootstrap) never does `sudo sh
     <user-owned-tempfile>` (itself swappable in the same window) - it pipes the script's bytes
     directly over the sudo boundary, has root write them to a root-made location, verifies
     THAT COPY's hash against the hash computed before privilege escalation, and only then
     executes the copy.
"""

import hashlib
import os
import platform
import re
import secrets
import shlex

try:
    import grp
    import pwd
except ImportError:                    # Windows: there is no TPM service there, but this module is still read to say so
    grp = pwd = None
import shutil

_HERE = os.path.dirname(os.path.abspath(__file__))
_PAYLOAD_SOURCE_FILES = {
    "tpmd.py": "server.py",
    "protocol.py": "protocol.py",
    "tpm_ops.py": "tpm_ops.py",
}

INSTALL_DIR = "/usr/local/lib/cryptoluggage-tpmd"
SOCKET_PATH = "/run/cryptoluggage-tpmd.sock"
DAEMON_USER = "cryptoluggage-tpmd"
CLIENT_GROUP = "cryptoluggage-tpm"
# systemd's RuntimeDirectory= creates this under /run, owned by DAEMON_USER, mode 0700, and
# removes it on stop - a writable scratch dir that exists regardless of PrivateTmp support (see
# below). RUNTIME_DIR_NAME is the bare name systemd wants (relative to /run); RUNTIME_DIR is the
# resulting absolute path, exported to the daemon so tpm_ops._runtime_tmp_base() never falls
# back to a sandboxed-away /tmp.
RUNTIME_DIR_NAME = "cryptoluggage-tpmd"
RUNTIME_DIR = f"/run/{RUNTIME_DIR_NAME}"

_DEBIAN_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_GROUPNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

INSTALL_CONFIRM_TEXT = "INSTALL"
# The first thing every root-run text does: the programs they call by name (cat, install, systemctl, the package
# manager, ...) are looked up in the system directories only, whatever PATH sudo passes on (not every sudo resets it).
ROOT_PATH_LINE = "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH"


class UnitsError(Exception):
    """Refused to generate text - e.g. an invalid username/group, or running as euid 0."""


def _read_payload_files() -> dict:
    """:return: {installed_filename: bytes}, read from this package's own real source files
    (never a caller-supplied path). Validates each is UTF-8, NUL-free, newline-terminated -
    the same discipline the generated script's own heredoc embedding relies on."""
    payload = {}
    for installed_name, source_name in _PAYLOAD_SOURCE_FILES.items():
        path = os.path.join(_HERE, source_name)
        with open(path, "rb") as f:
            data = f.read()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as ex:
            raise UnitsError(f"{source_name} is not valid UTF-8: {ex}") from ex
        if "\x00" in text:
            raise UnitsError(f"{source_name} contains a NUL byte.")
        if not text.endswith("\n"):
            data += b"\n"
        payload[installed_name] = data
    return payload


def payload_sha256(payload: dict = None) -> str:
    """One hash over the broker's payload files as the install script writes them. The generated unit hands it to the
    daemon, which reports it in `hello`: `cl tpm info` compares it with the files of this installation of cryptoluggage,
    since a broker installed earlier keeps its own root-owned copy until `cl tpm install` is run again."""
    payload = _read_payload_files() if payload is None else payload
    digest = hashlib.sha256()
    for name, data in sorted(payload.items()):
        digest.update(f"{name}\0{len(data)}\0".encode("ascii"))
        digest.update(data)
    return digest.hexdigest()


def invoking_username() -> str:
    """The user who will actually use the TPM keyslot - via pwd.getpwuid(os.getuid()), NEVER
    getpass.getuser() (which reads USER/LOGNAME before the password database - an
    attacker-influenceable string that would otherwise go straight into a root script) and
    NEVER os.geteuid() (refused separately below - this must be the real invoking user, not
    whatever sudo already elevated to)."""
    if os.geteuid() == 0:
        raise UnitsError(
            "Refusing: this was invoked as root (euid 0). Run this as the user who will use "
            "the TPM keyslot - cryptoluggage asks for sudo itself, only for the one privileged "
            "step, via the generated script's own bootstrap.")
    if pwd is None:
        raise UnitsError("This system has no user database to look up (Windows).")
    name = pwd.getpwuid(os.getuid()).pw_name
    if not _DEBIAN_USERNAME_RE.match(name):
        raise UnitsError(f"Username {name!r} does not look like a valid Debian username.")
    return name


def device_group_name(device_path: str = "/dev/tpmrm0") -> str:
    """The group that actually owns /dev/tpmrm0 on this machine - never assumed to be literally
    'tss'."""
    if grp is None:
        raise UnitsError("This system has no groups to look up (Windows).")
    try:
        gid = os.stat(device_path).st_gid
        name = grp.getgrgid(gid).gr_name
    except (OSError, KeyError) as ex:
        raise UnitsError(f"Could not determine the group owning {device_path}: {ex}") from ex
    if not _GROUPNAME_RE.match(name):
        raise UnitsError(f"Device group name {name!r} does not look like a valid group name.")
    return name


SERVICE_UNIT_TEMPLATE = """\
[Unit]
Description=cryptoluggage TPM access broker
Requires=cryptoluggage-tpmd.socket
After=cryptoluggage-tpmd.socket

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/bin/python3 -I -B {install_dir}/tpmd.py
User={daemon_user}
SupplementaryGroups={device_group}
Environment=CRYPTOLUGGAGE_TPMD_IDLE_TIMEOUT=30
Environment=CRYPTOLUGGAGE_TPMD_TOKEN_BUCKET_BURST=60
Environment=CRYPTOLUGGAGE_TPMD_TOKEN_BUCKET_REFILL_PER_S=5.0
Environment=CRYPTOLUGGAGE_TPMD_IN_FLIGHT_CAP_PER_UID=4
Environment=CRYPTOLUGGAGE_RUNTIME_DIR={runtime_dir}
Environment=CRYPTOLUGGAGE_TPMD_PAYLOAD_SHA256={payload_hash}
RuntimeDirectory={runtime_dir_name}
RuntimeDirectoryMode=0700
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=no
DeviceAllow=/dev/tpmrm0 rw
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
LimitCORE=0
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @reboot @swap @raw-io
"""

SOCKET_UNIT_TEMPLATE = """\
[Unit]
Description=cryptoluggage TPM access broker socket

[Socket]
ListenStream={socket_path}
SocketMode=0660
SocketUser=root
SocketGroup={client_group}
RemoveOnStop=yes
Accept=no

[Install]
WantedBy=sockets.target
"""

SYSUSERS_TEMPLATE = """\
u {daemon_user} - "cryptoluggage TPM access broker" -
g {client_group} -
m {invoking_user} {client_group}
"""


def render_units(invoking_user: str, device_group: str, payload: dict = None) -> dict:
    return {
        "cryptoluggage-tpmd.service": SERVICE_UNIT_TEMPLATE.format(
            install_dir=INSTALL_DIR, daemon_user=DAEMON_USER, device_group=device_group,
            runtime_dir=RUNTIME_DIR, runtime_dir_name=RUNTIME_DIR_NAME, payload_hash=payload_sha256(payload)),
        "cryptoluggage-tpmd.socket": SOCKET_UNIT_TEMPLATE.format(
            socket_path=SOCKET_PATH, client_group=CLIENT_GROUP),
        "cryptoluggage-tpmd.conf": SYSUSERS_TEMPLATE.format(
            daemon_user=DAEMON_USER, client_group=CLIENT_GROUP, invoking_user=invoking_user),
    }


def _fresh_delimiter(text: str) -> str:
    """A heredoc delimiter that provably does not occur anywhere in text (a line equal to the
    delimiter would end the heredoc early and turn the rest of the payload into shell commands
    run as root). Derived from the text's own SHA-256, so the same payload always gives the same
    script (its hash can be compared with `cl tpm install --print-only`); the check makes a
    collision impossible rather than unlikely."""
    counter = 0
    while True:
        delimiter = "CL_TPMD_" + hashlib.sha256(f"{counter}:{text}".encode("utf-8")).hexdigest()[:32].upper()
        if delimiter not in text:
            return delimiter
        counter += 1


def _heredoc_block(delimiter: str, dest_var: str, content_bytes: bytes) -> str:
    text = content_bytes.decode("utf-8")
    if delimiter in text:
        raise UnitsError("Heredoc delimiter collides with the payload - refusing.")
    digest = hashlib.sha256(content_bytes).hexdigest()
    return (
        f"{dest_var}=$(mktemp)\n"
        f"cat > \"${dest_var}\" <<'{delimiter}'\n"
        f"{text}"
        f"{delimiter}\n"
        f"echo '{digest}  '\"${dest_var}\" | sha256sum -c - >/dev/null || {{ "
        f"echo 'Payload hash mismatch for {dest_var} - refusing to install.' >&2; exit 1; }}"
    )


# distro id (os-release ID / ID_LIKE token) -> (package manager binary, install argv). Only
# Debian/Ubuntu (apt-get) is tested; the others are best-effort.
_PACKAGE_MANAGERS = (
    (("debian", "ubuntu", "raspbian"), (("apt-get", ["apt-get", "install", "-y", "tpm2-tools"]),)),
    (("fedora", "rhel", "centos", "rocky", "almalinux"),
     (("dnf", ["dnf", "install", "-y", "tpm2-tools"]), ("yum", ["yum", "install", "-y", "tpm2-tools"]))),
    (("opensuse", "sles", "suse"),
     (("zypper", ["zypper", "--non-interactive", "install", "tpm2-tools"]),)),
    (("arch", "manjaro"), (("pacman", ["pacman", "-S", "--noconfirm", "tpm2-tools"]),)),
    (("alpine",), (("apk", ["apk", "add", "tpm2-tools"]),)),
)


def _os_release_ids(os_release: "dict | None" = None) -> list:
    """os-release ID then each ID_LIKE token, lowercase. Falls back to /etc/issue text."""
    if os_release is None:
        try:
            os_release = platform.freedesktop_os_release()
        except (OSError, AttributeError):
            os_release = None
    ids = []
    if os_release:
        ids = [str(os_release.get("ID", "")).lower()] + str(os_release.get("ID_LIKE", "")).lower().split()
    else:
        try:
            with open("/etc/issue", encoding="utf-8", errors="replace") as f:
                text = f.read().lower()
        except OSError:
            text = ""
        ids = [name for names, _ in _PACKAGE_MANAGERS for name in names if name in text]
    return [i for i in ids if i]


def tpm_tools_missing(tool_dir: str = "/usr/bin") -> list:
    """The allow-listed tpm2-tools programs the daemon runs (tpm_ops) that are not in tool_dir
    (the daemon runs them by absolute path under /usr/bin)."""
    from cryptoluggage.tpmd import tpm_ops
    return sorted(t for t in tpm_ops._TOOLS if not os.path.exists(os.path.join(tool_dir, t)))


def tools_install_command(os_release: "dict | None" = None, which=None) -> "list | None":
    """The argv that installs the tpm2-tools package here, or None for an unknown distro or when
    no matching package manager is on PATH (never guessed). Runs nothing."""
    which = which or shutil.which
    for ident in _os_release_ids(os_release):
        for names, managers in _PACKAGE_MANAGERS:
            if ident in names or (ident.startswith("opensuse") and "opensuse" in names):
                for binary, argv in managers:
                    if which(binary):
                        return list(argv)
    return None


# Run by the install script just before it changes the first of the broker's files. The broker is stopped first, so that
# an old daemon never runs beside new files and its socket cannot start one half-way through; from here on, a failure
# must not leave the socket down without saying so.
_STOP_BEFORE_INSTALL = """\
# The broker is stopped before its files change. If anything fails from here on, this script says so, starts the socket
# again if it was running, and says whether it is running now.
SOCKET_WAS_ACTIVE=no
FILES_MAY_BE_MIXED=no
if systemctl is-active --quiet cryptoluggage-tpmd.socket; then SOCKET_WAS_ACTIVE=yes; fi
report_failure() {
    status=$?
    trap - EXIT
    set +e    # every step below runs even if one fails (a message to a terminal that is gone, say)
    if [ "$status" -ne 0 ]; then
        echo "cryptoluggage-tpmd: the installation FAILED (exit status $status)." >&2
        if [ "$SOCKET_WAS_ACTIVE" = yes ]; then
            systemctl daemon-reload || true
            systemctl start cryptoluggage-tpmd.socket || true
        fi
        if [ "$FILES_MAY_BE_MIXED" = yes ]; then
            echo "The installation is incomplete: the broker's files may be partly old and partly new." >&2
        else
            echo "None of the broker's files were changed." >&2
        fi
        if systemctl is-active --quiet cryptoluggage-tpmd.socket; then
            echo "The broker socket is running." >&2
        else
            echo "WARNING: the broker socket is NOT running, so TPM keyslots cannot be opened through it." >&2
        fi
        echo "Fix the error above and run 'cl tpm install' again." >&2
    fi
    exit "$status"
}
trap report_failure EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# Both in one command, so that the socket cannot start the old daemon again in between. On a first install there is
# nothing to stop and this command fails, which is fine: what matters is that neither unit is active afterwards.
systemctl stop cryptoluggage-tpmd.socket cryptoluggage-tpmd.service 2>/dev/null || true
if systemctl is-active --quiet cryptoluggage-tpmd.socket cryptoluggage-tpmd.service; then
    echo "Could not stop the running broker." >&2
    exit 1
fi
FILES_MAY_BE_MIXED=yes    # the next lines replace them
"""


def build_install_script(invoking_user: str, device_group: str,
                         tools_install_argv: "list | None" = None) -> str:
    """The full root-run install script - one string, no live path reference outside the fixed
    install locations, every payload byte embedded and hash-checked in place.
    :raises UnitsError: on an invalid invoking_user/device_group (defense in depth - callers
      should already have validated these via invoking_username()/device_group_name()).
    """
    if not _DEBIAN_USERNAME_RE.match(invoking_user):
        raise UnitsError(f"Invalid invoking_user: {invoking_user!r}")
    if not _GROUPNAME_RE.match(device_group):
        raise UnitsError(f"Invalid device_group: {device_group!r}")

    payload = _read_payload_files()
    units = render_units(invoking_user, device_group, payload)      # the hash is of exactly the bytes embedded below

    lines = [
        "#!/bin/sh", "set -eu", ROOT_PATH_LINE,
        "# Generated by `cl key tpm install` - see cryptoluggage/tpmd/units.py.",
        f"# Installs cryptoluggage-tpmd, granting it (and ONLY it) membership of the "
        f"{shlex.quote(device_group)} group.",
        # The two, and only two, interpolation sites for the invoking username/group in this
        # entire script - both produced via shlex.quote, pinned by test.
        f"INVOKING_USER={shlex.quote(invoking_user)}",
        f"DEVICE_GROUP={shlex.quote(device_group)}",
        "",
    ] + ([
        # Only present when the tpm2-tools programs the service runs are missing (see
        # tools_install_command); the same text is shown by --print-only and hashed.
        "# The service needs the tpm2-tools programs, which are not installed.",
        shlex.join(tools_install_argv),
        "",
    ] if tools_install_argv else []) + [
        # umask pinned and the directory mode set explicitly: with a plain `mkdir -p` the
        # install directory inherited the invoking user's umask through sudo (sudo's default
        # is the union of both), so a 077 umask produced a root-only 0700 directory the daemon
        # user could not read - a crash-looping service, indistinguishable from "not
        # installed" (found in review).
        "umask 022",
        f"install -d -m 0755 {shlex.quote(INSTALL_DIR)}",
        # Debian ships /usr/lib/sysusers.d but not /etc/sysusers.d, and `install` (unlike
        # `install -D`) does not create missing parent directories - the first real run
        # failed here with "No such file or directory". Every directory a later line installs
        # into is created explicitly, up front.
        "install -d -m 0755 /etc/sysusers.d /etc/systemd/system",
        "",
        # After the tpm2-tools step, which can take long or fail: the running broker is left alone until here.
        *_STOP_BEFORE_INSTALL.splitlines(),
        "",
    ]

    for installed_name, content in payload.items():
        var = "PAYLOAD_" + re.sub(r"\W", "_", installed_name).upper()
        delimiter = _fresh_delimiter(content.decode("utf-8"))
        lines.append(_heredoc_block(delimiter, var, content))
        lines.append(f"install -m 0755 \"${var}\" {shlex.quote(os.path.join(INSTALL_DIR, installed_name))}")
        lines.append(f"rm -f \"${var}\"")
        lines.append("")

    for filename, content in units.items():
        var = "UNIT_" + re.sub(r"\W", "_", filename).upper()
        delimiter = _fresh_delimiter(content)
        content_bytes = content.encode("utf-8")
        dest = ("/etc/systemd/system/" + filename if filename.endswith((".service", ".socket"))
                else "/etc/sysusers.d/" + filename)
        lines.append(_heredoc_block(delimiter, var, content_bytes))
        lines.append(f"install -m 0644 \"${var}\" {shlex.quote(dest)}")
        lines.append(f"rm -f \"${var}\"")
        lines.append("")

    lines += [
        "systemd-sysusers /etc/sysusers.d/cryptoluggage-tpmd.conf",
        "systemctl daemon-reload",
        "systemctl enable cryptoluggage-tpmd.socket",
        # Both units were stopped above (on a reinstall `enable --now` would have left the active socket and a running
        # daemon as they were): the next request starts the new code under the new units.
        "systemctl start cryptoluggage-tpmd.socket",
        "echo 'Installed. Log out and back in (or run: newgrp "
        + shlex.quote(CLIENT_GROUP) + ") before using the TPM keyslot.'",
    ]
    return "\n".join(lines) + "\n"


def build_uninstall_script() -> str:
    """Removes the service; touches no users, groups, or enrolled keyslots (per ROADMAP.md -
    they simply stop working until reinstalled)."""
    return "\n".join([
        "#!/bin/sh", "set -eu", ROOT_PATH_LINE,
        "# Generated by `cl key tpm uninstall` - see cryptoluggage/tpmd/units.py.",
        "systemctl disable --now cryptoluggage-tpmd.socket 2>/dev/null || true",
        "systemctl stop cryptoluggage-tpmd.service 2>/dev/null || true",
        f"rm -f /etc/systemd/system/cryptoluggage-tpmd.service "
        f"/etc/systemd/system/cryptoluggage-tpmd.socket /etc/sysusers.d/cryptoluggage-tpmd.conf",
        f"rm -rf {shlex.quote(INSTALL_DIR)}",
        "systemctl daemon-reload",
        "echo 'cryptoluggage-tpmd uninstalled. Enrolled TPM keyslots stop working until "
        "reinstalled; passphrase/hardware-key keyslots are unaffected.'",
    ]) + "\n"


def build_root_bootstrap(script: str, dest_path: str = "/root/.cryptoluggage-tpm-install.sh") -> list:
    """The fixed one-line(ish) sudo invocation that RUNS `script` without ever trusting a path
    across the privilege boundary: the script's hash is computed here, BEFORE privilege
    escalation, then a single sudo call has root write the piped bytes to dest_path, verify
    THAT WRITTEN COPY's hash against the pre-escalation hash, and only then execute it.

    :return: a subprocess.run()-style argv list; the caller passes `script` (encoded) as
      `input=`. Never executed by this module itself - see the module docstring.
    """
    script_bytes = script.encode("utf-8")
    digest = hashlib.sha256(script_bytes).hexdigest()
    dest = shlex.quote(dest_path)
    remote = (
        f"set -eu; {ROOT_PATH_LINE}; umask 077; "
        f"cat > {dest}; "
        f"echo '{digest}  '{dest} | sha256sum -c - >/dev/null; "
        # `|| status=$?` rather than a bare `sh ...; status=$?`: under `set -e` a failing
        # script would otherwise abort this line before the rm, leaving the copy behind.
        f"status=0; sh {dest} || status=$?; rm -f {dest}; exit $status"
    )
    return ["/usr/bin/sudo", "/bin/sh", "-c", remote]
