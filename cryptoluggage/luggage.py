#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cryptoluggage for python 3

"""
__author__ = "Miguel Hernández-Cabronero <miguel.hernandez@uab.cat>"
__date__ = "08/02/2020"

import base64
import binascii
import collections
import contextlib
import datetime
import fnmatch
import hashlib
import hmac
import io
import json
import errno
import os
import pickle
import platform
import platformdirs
import posixpath
import portalocker
import re
import secrets
import shutil
import sortedcontainers
import sqlite3
import stat
import struct
import sys
import tempfile
import types
import threading
import time
import urllib.parse
import uuid
import warnings
import weakref
from typing import Union
# Cryptography specific imports
import cryptography.fernet
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hmac import HMAC
from portalocker.exceptions import AlreadyLocked

from . import gui_place
from . import hostos
from . import model

# A passphrase can be a plain str (as always), or an already-bytes-like buffer (bytes/
# bytearray) obtained without ever forming an immutable str, so the caller can zero it after
# use - see README's memory-hygiene notes and cryptoluggage.__main__.getpass_bytes.
Passphrase = Union[str, bytes, bytearray]


def _readonly_sqlite_uri(path) -> str:
    """A `file:` URI that opens the sqlite database at path read-only. The path must be percent-encoded: in a URI '?'
    starts the query, '#' a fragment and '%' an escape, so a raw one lost its mode=ro and made sqlite open (and create)
    a different, shorter path read-write."""
    return "file:" + urllib.parse.quote(os.fsencode(os.path.abspath(path))) + "?mode=ro"


class BadPathException(Exception):
    """Raised when a path is not correct.
    """
    pass


class OverwriteRefuseError(Exception):
    """Raised when an insertion is refused because it would overwrite
    an existing file."""

    def __init__(self, name, path):
        super().__init__(f"Insertion of '{name}' into '{path}' refused: "
                         f"a file or directory with that name already exists.")
        self.name, self.path = name, path


class SymlinkRefusedError(Exception):
    """Raised when plaintext would be written at a path whose last component is a symbolic link. Nothing was written.
    `path` is the path given, `resolved` the absolute real path the link leads to: the caller may offer to write there
    (and then writes it with the same no-follow rule)."""

    def __init__(self, path, resolved):
        super().__init__(f"{path!r} is a symbolic link to {resolved!r}; nothing was written through it. "
                         f"Give {resolved!r} as the destination if that is where it should go.")
        self.path, self.resolved = path, resolved


class NotRegularFileError(OSError):
    """Raised when plaintext would be written over something that is not a regular file (a FIFO, a device, a socket).
    Nothing was written to it. `filename` is its path."""

    def __init__(self, path, code: int = errno.EINVAL):
        super().__init__(code, "not a regular file", path)


def _refuse_special_file(path) -> None:
    """NotRegularFileError if something that is neither a regular file nor a directory is at `path` (links followed)."""
    try:
        mode = os.stat(path).st_mode
    except OSError:                 # nothing there, or nothing to be learnt: what comes next reports it
        return
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        raise NotRegularFileError(path)


def open_plaintext_for_write(path, overwrite: bool = False, mode: int = 0o600, regular_only: bool = False) -> int:
    """Open `path` for writing plaintext and return the file descriptor. The file lands exactly at `path`, never where a
    symbolic link planted there points: a link as the LAST component is refused (SymlinkRefusedError), also when it
    appears between our check and the open (O_NOFOLLOW). Without `overwrite` the open is O_EXCL, so the existence check and
    the creation are one step (OverwriteRefuseError if the path exists). A link in a parent directory is followed as usual.

    With `regular_only`, writing over anything but a regular file is refused (NotRegularFileError) without waiting:
    opening a FIFO for writing otherwise blocks until somebody reads it."""
    if os.path.islink(path):
        raise SymlinkRefusedError(path, os.path.realpath(path))
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | (os.O_TRUNC if overwrite else os.O_EXCL)
    if regular_only:
        flags |= getattr(os, "O_NONBLOCK", 0)              # no effect on a regular file
    try:
        fd = os.open(path, flags, mode)
        if regular_only and not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise NotRegularFileError(path)
        return fd
    except FileExistsError:
        try:
            planted = stat.S_ISLNK(os.lstat(path).st_mode)      # O_EXCL also fails on a link planted after the check
        except OSError:
            planted = False
        if planted:
            raise SymlinkRefusedError(path, os.path.realpath(path))
        raise OverwriteRefuseError(os.path.basename(path), path)
    except OSError as ex:
        if ex.errno == errno.ELOOP:
            raise SymlinkRefusedError(path, os.path.realpath(path))
        if regular_only and ex.errno == errno.ENXIO:       # a FIFO that nobody is reading
            raise NotRegularFileError(path, errno.ENXIO) from ex
        raise


def _write_new_plaintext_file(path, data: bytes, overwrite: bool = False):
    """Write data to path with 0o600 permissions (see open_plaintext_for_write for the symbolic link rule).
    Only a regular file is ever written over (NotRegularFileError otherwise).
    :param overwrite: if False (the default) and path already exists, raise
      OverwriteRefuseError instead of overwriting it.
    """
    with _disk_file(path, writing=True):
        fd = open_plaintext_for_write(path, overwrite=overwrite, mode=0o600, regular_only=True)
        with os.fdopen(fd, "wb") as output_file:
            output_file.write(data)


# what this thread asks before it reads or writes a file of the user's choice (see _guard_disk_files)
_disk_guards = threading.local()


@contextlib.contextmanager
def _guard_disk_files(guard):
    """While this is entered, `guard(path, writing)`, a context manager, is held around every file of the disk that this
    thread reads to import it, or writes plaintext into. It raises for a file that must not be touched. For a caller that
    knows of such files (`cl gui`: the ones its threads hold open as Luggages). None: no guard."""
    previous = getattr(_disk_guards, "guard", None)
    _disk_guards.guard = guard
    try:
        yield
    finally:
        _disk_guards.guard = previous


def _disk_file(path, writing: bool = False):
    guard = getattr(_disk_guards, "guard", None)
    return contextlib.nullcontext() if guard is None else guard(path, writing)


# --- new Luggage files: nothing that exists is ever replaced -------------------------------------

# the files sqlite keeps next to a database, and applies to (or deletes for) whatever database has that name
_SQLITE_SIDE_SUFFIXES = ("-journal", "-wal", "-shm")


def _occupied_for_a_new_file(path: str) -> "str | None":
    """What is in the way of a new Luggage at `path`: the path itself (a file, a directory, a FIFO, a symbolic link,
    also one that leads nowhere) or a leftover sqlite side file of it. None when the place is free."""
    for suffix in ("",) + _SQLITE_SIDE_SUFFIXES:
        if os.path.lexists(path + suffix):
            return path + suffix
    return None


def _refuse_occupied_for_new_luggage(path: str) -> None:
    taken = _occupied_for_a_new_file(path)
    if taken is None:
        return
    if taken == path:
        raise FileExistsError(f"Luggage file {path} already exists. Refusing to overwrite it - delete it "
                              f"manually first if you want to proceed.")
    raise FileExistsError(f"{taken} exists: a leftover of an earlier file at that place, which sqlite would apply "
                          f"to a new one. Nothing was created. Remove it first, after making sure no program uses it.")


def _replace_with_finished_copy(draft: str, path: str, aside: str, keep: str) -> None:
    """The forced move of a finished database to `path`, replacing what is there. A journal, -wal or -shm left at that
    name belongs to what is being replaced, and sqlite would apply it to the new file, so it goes too: moved into the
    directory `aside` before the replacement, and put back if that fails. The caller then disposes of `aside` with
    _discard_replacement_directory, never otherwise: it may be what still holds a side file that could not be put back.

    :raises ValueError: if a side file's name is taken by a directory, or by the file `keep`. Nothing is changed.
    :raises SideFilesNotRestoredError: if the replacement failed and not every side file could be put back; it says
        where each of those is."""
    moved = []
    try:
        for suffix in _SQLITE_SIDE_SUFFIXES:
            side = path + suffix
            try:
                info = os.lstat(side)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(info.st_mode):
                raise ValueError(f"{side} is a directory, in the way of a sqlite file of {path}.")
            if os.path.exists(side) and os.path.samefile(side, keep):
                raise ValueError(f"{side} is this Luggage's own file.")
            away = os.path.join(aside, _REPLACED_NAME + suffix)
            moved.append((away, side))          # noted first, so that an interruption cannot lose track of it
            os.rename(side, away)
        os.replace(draft, path)
    except BaseException as ex:
        if os.path.lexists(draft):              # nothing was replaced: what was moved belongs where it was
            stranded, interruption = _restore_side_files(moved)
            if stranded:
                error = SideFilesNotRestoredError(path, stranded)
                if interruption is None and isinstance(ex, Exception):
                    raise error from ex
                print(str(error), file=sys.stderr)      # an interruption goes on, so this is said here
            if interruption is not None:
                raise interruption
        raise


_REPLACED_NAME = "replaced"


def _restore_side_files(moved: list) -> tuple:
    """Move each (where it is now, where it was) back, each by itself: one that cannot go back must not keep the others
    from going. Nothing is written over. Returns (those still away, an interruption that came meanwhile or None)."""
    stranded, interruption = [], None
    for away, side in moved:
        try:
            if os.path.lexists(away):
                if os.path.lexists(side):
                    raise FileExistsError(f"another {side} is there now")
                os.rename(away, side)
        except OSError:
            stranded.append((away, side))
        except BaseException as ex:
            interruption = ex
            if os.path.lexists(away):
                stranded.append((away, side))
    return stranded, interruption


class SideFilesNotRestoredError(OSError):
    """A forced replacement failed, and not every sqlite side file of the file that was to be replaced could be put
    back. Nothing was deleted: `kept` is a list of (where it is now, where it was)."""

    def __init__(self, path, kept):
        self.path, self.kept = path, list(kept)
        where = "".join(f"\n  {away}  (was {side})" for away, side in self.kept)
        super().__init__(f"{path} was not replaced, and these files that belong to it could not be put back. They are "
                         f"kept here; move each back by hand before using {path}:{where}")


def _discard_replacement_directory(directory: str, draft: str) -> None:
    """Remove the private directory of a forced move (see _replace_with_finished_copy) - unless nothing was replaced
    and it still holds a side file that belongs at the destination: then only the unused copy goes, and it stays."""
    stranded = os.path.lexists(draft) and any(
        os.path.lexists(os.path.join(directory, _REPLACED_NAME + suffix)) for suffix in _SQLITE_SIDE_SUFFIXES)
    if not stranded:
        shutil.rmtree(directory, ignore_errors=True)
        return
    for suffix in ("",) + _SQLITE_SIDE_SUFFIXES:
        try:
            os.remove(draft + suffix)
        except OSError:
            pass


class _PublishedFile:
    """What publish_new_file is making, filled in before that file can get its name, so that a clean-up covers an
    interruption at any later point. It holds a descriptor to the file: while that is open no other file can get the
    same (device, inode), so `identity` cannot come to stand for a file another program made after removing ours.
    (Not on Windows, where an open descriptor would keep the draft's directory from being removed.)"""

    def __init__(self):
        self.identity = None                    # (device, inode)
        self._descriptor = None

    def hold(self, descriptor: int) -> None:
        """Takes the descriptor over, in place of any held before."""
        self.close()
        self._descriptor = descriptor
        info = os.fstat(descriptor)
        self.identity = (info.st_dev, info.st_ino)
        if os.name != "posix":
            self._descriptor = None
            os.close(descriptor)

    def close(self) -> None:
        """Only after the last clean-up decision: `identity` proves nothing any more."""
        descriptor, self._descriptor, self.identity = self._descriptor, None, None
        if descriptor is not None:
            os.close(descriptor)


def publish_new_file(draft: str, path: str, record: "_PublishedFile | None" = None) -> tuple:
    """Give the finished file `draft` (on the same file system) the name `path`, never replacing anything: a hard link
    fails when the name is taken, in one step. Where that is not possible (no hard links on this file system) the
    content is copied into a file created exclusively (0600).

    :param record: told which file is being made before that one can be at `path` (see _PublishedFile).
    :return: (device, inode) of the file made at `path`.
    :raises FileExistsError: if anything is at `path`; it is left as it is."""
    if record is not None:
        record.hold(os.open(draft, os.O_RDONLY))            # a hard link is this same file
    try:
        os.link(draft, path)
    except FileExistsError:
        raise FileExistsError(f"{path} already exists; it is never overwritten.") from None
    except OSError:
        pass
    else:
        made = os.lstat(draft)
        return made.st_dev, made.st_ino
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        raise FileExistsError(f"{path} already exists; it is never overwritten.") from None
    made = None
    try:
        made = os.fstat(descriptor)
        if record is not None:
            record.hold(os.dup(descriptor))
        with open(draft, "rb") as source, os.fdopen(descriptor, "wb", closefd=False) as target:
            shutil.copyfileobj(source, target)
        os.fsync(descriptor)
    except BaseException:
        if made is not None:                    # `descriptor` is still open: the inode number is still this file's
            _remove_if_same_file(path, (made.st_dev, made.st_ino), lambda: _is_start_of(path, draft))
        raise
    finally:
        os.close(descriptor)
    return made.st_dev, made.st_ino


def _is_start_of(path: str, whole: str) -> bool:
    """Whether what `path` holds is the beginning of `whole` (or all of it): what an unfinished copy of it holds."""
    with open(path, "rb") as part, open(whole, "rb") as source:
        while True:
            chunk = part.read(1024 * 1024)
            if not chunk:
                return True
            if source.read(len(chunk)) != chunk:
                return False


def _remove_if_same_file(path: str, identity: "tuple | None", content_is_ours) -> None:
    """Remove `path` only while it is still the regular file `identity` (device, inode) stands for AND
    content_is_ours() says it holds what was put there. The caller must hold a descriptor to that file, else the inode
    number may since have been given to another one. The content is asked too because another program can write into
    the same file, and not every file system has dependable inode numbers. What cannot be shown to be ours stays."""
    try:
        there = os.lstat(path)
        if not stat.S_ISREG(there.st_mode) or (there.st_dev, there.st_ino) != identity:
            return
        try:
            ours = content_is_ours()
        except Exception:
            ours = False
        if ours:
            os.remove(path)
    except FileNotFoundError:
        pass


# who wants to know the luggage_id of a Luggage this thread is about to publish (see _witness_new_luggage_ids)
_new_luggage_witnesses = threading.local()


@contextlib.contextmanager
def _witness_new_luggage_ids(ids: list):
    """While this is entered, every new Luggage this thread makes has its luggage_id appended to `ids` BEFORE its file
    can exist at its path. A caller that must clean up after an interruption then knows which file is its own at any
    point, also between the creation's last step and the moment the new Luggage object is in the caller's hands."""
    previous = getattr(_new_luggage_witnesses, "lists", ())
    _new_luggage_witnesses.lists = previous + (ids,)
    try:
        yield ids
    finally:
        _new_luggage_witnesses.lists = previous


def public_luggage_id(path: str, ignore_side_files: bool = False) -> "str | None":
    """The luggage_id in the file's public parameters (no passphrase needed), read only; None for a format that has
    none. Raises when the file cannot be read as a Luggage.

    :param ignore_side_files: read the file by itself, without locks and whatever journal or -wal lies next to it
      (for a file that nothing is supposed to be writing)."""
    uri = _readonly_sqlite_uri(path) + ("&immutable=1" if ignore_side_files else "")
    conn = sqlite3.connect(uri, uri=True, timeout=1)
    try:
        row = conn.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,)).fetchone()
    finally:
        conn.close()
    return LuggageParams.loads(row[0], legacy=False).luggage_id


class InvalidLuggageParamsError(Exception):
    """Raised when a Luggage's stored KDF parameters (salt, iteration count) are missing,
    malformed, or out of the accepted range."""
    pass


class LowMemoryKdfWarning(UserWarning):
    """Issued when a Luggage is created with the low-memory Argon2id preset (create_new(low_memory=True)): the file then
    costs an attacker far less memory per passphrase guess than a default one, so its passphrase has to be stronger."""



def _luggage_lock(path: str) -> "portalocker.Lock":
    """The lock (not yet acquired) that says "a process has the Luggage at `path` open".

    On Linux it is a lock on the Luggage file itself, as always. Elsewhere that does not work: Windows locks are mandatory,
    so sqlite's own reads and writes of the same file fail ("disk I/O error"), and on macOS the BSD flock and the fcntl
    locks sqlite takes conflict ("database is locked"). There the lock is on a small file of its own, in the cache folder
    of the user (not next to the Luggage: nothing is left beside it), named after the identity of the Luggage file (device
    and inode, so a link or another path to the same file is the same lock). CRYPTOLUGGAGE_LOCK_FILE=1 uses it on Linux
    too (the tests do, to check that it behaves like the lock on the file)."""
    if sys.platform.startswith("linux") and os.environ.get("CRYPTOLUGGAGE_LOCK_FILE") != "1":
        return portalocker.Lock(filename=path, mode="r")
    info = os.stat(path)
    identity = f"{info.st_dev}:{info.st_ino}" if info.st_ino else os.path.realpath(path)
    name = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:40] + ".lock"
    folder = os.path.join(platformdirs.user_cache_dir("cryptoluggage"), "locks")
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
    except OSError:
        folder = os.path.join(tempfile.gettempdir(), "cryptoluggage-locks-" + str(os.getuid() if hasattr(os, "getuid") else 0))
        os.makedirs(folder, mode=0o700, exist_ok=True)
    lock = portalocker.Lock(filename=os.path.join(folder, name), mode="a")
    lock.luggage_identity = (info.st_dev, info.st_ino)               # which file this Luggage has open (compact checks it)
    return lock

class LuggageInUseError(Exception):
    """A luggage is being accessed, but it is already being
    open by another instance.
    """
    pass


class LuggageUnfinishedWriteError(RuntimeError):
    """An earlier write on this open Luggage neither finished nor was rolled back, so its changes are still pending in
    the database connection. Nothing else is written, because that would save them too. Close the Luggage (which
    discards them) and open it again."""


class LuggageClosedError(Exception):
    """A luggage was used after being closed
    """


class BadPasswordOrCorruptedException(Exception):
    """Attempted opening a luggage with the wrong password, or the file is
    corrupted.

    ``tpm_failure_reason`` (set when an unlock was tried with a TPM factor): a short,
    secret-free line saying why the TPM keyslot did not open (None otherwise).
    """
    tpm_failure_reason = None


def _derive_master_key_bytes(password, luggage_params: "LuggageParams", length: int) -> bytes:
    """Derive length raw key bytes from password, using whichever KDF luggage_params.kdf
    selects ("pbkdf2" or "argon2id"). Shared by LuggageFernet and LuggageAEAD so both formats
    can use either KDF (the two are independent axes - see LuggageParams.kdf).

    :param password: a str (encoded to UTF-8 bytes here, as before), or an already-bytes-like
      object (bytes/bytearray) which is passed straight to the KDF with no extra copy. Passing
      bytes/bytearray (e.g. from a caller that captured the passphrase without ever forming an
      immutable str, so it can be explicitly zeroed afterward - see README's memory-hygiene
      notes) is what makes that zeroing meaningful: encoding a str here would defeat it by
      creating a fresh, unscrubbable copy anyway.
    """
    password_bytes = password.encode("utf-8") if isinstance(password, str) else password
    if luggage_params.kdf == "argon2id":
        kdf = Argon2id(
            salt=luggage_params.master_key_salt,
            length=length,
            iterations=luggage_params.argon2_time_cost,
            lanes=luggage_params.argon2_parallelism,
            memory_cost=luggage_params.argon2_memory_cost_kib)
    else:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=luggage_params.master_key_salt,
            iterations=luggage_params.master_key_iterations,
            backend=default_backend())
    return kdf.derive(password_bytes)


class LuggageFernet:
    """The token format of cryptography's Fernet (version byte, timestamp, IV, AES-128-CBC, HMAC-SHA256), tweaked for
    privacy, compactness and speed (no going back and forth to and from base64).

    It used to subclass `cryptography.fernet.Fernet` and read its private `_signing_key` / `_encryption_key`; since
    cryptography implemented Fernet in Rust (and removed the `backend` argument) that no longer works, and nothing of
    the base class was used. A Fernet key is 32 bytes: the first 16 sign, the last 16 encrypt.
    """

    def __init__(self, key, backend=None):
        # The raw (pre-base64) 32-byte master key, mirroring LuggageAEAD.key - lets
        # format-version-agnostic features (e.g. the signing primitive) derive their own
        # domain-separated sub-keys via HKDF the same way regardless of format_version.
        try:
            raw = base64.urlsafe_b64decode(key.encode("utf-8") if isinstance(key, str) else key)
        except (binascii.Error, ValueError) as ex:
            raise ValueError("Fernet key must be 32 url-safe base64-encoded bytes.") from ex
        if len(raw) != 32:
            raise ValueError("Fernet key must be 32 url-safe base64-encoded bytes.")
        self.raw_key = raw
        self._signing_key = raw[:16]
        self._encryption_key = raw[16:]

    def encrypt_binary(self, data, erase_time=True):
        """Encrypt data and return bytes, without converting to Base64.
        """
        current_time = time.time() if not erase_time else 0
        iv = secrets.token_bytes(16)
        return self._encrypt_from_parts_no_base64(data, current_time, iv)

    def decrypt_binary(self, token):
        """Decrypt token and return the plaintext bytes. Nothing in this class compresses
        data before encrypting it - "compressed" here was stale/inaccurate wording left over
        from elsewhere; there is no compression step in this path at all.
        """
        if not isinstance(token, bytes):
            raise TypeError("token must be bytes.")

        # (No base64 decryption)
        data = token
        if not data or data[0] != 0x80:
            raise BadPasswordOrCorruptedException()

        h = HMAC(self._signing_key, hashes.SHA256())

        h.update(data[:-32])
        try:
            h.verify(data[-32:])
        except InvalidSignature:
            raise BadPasswordOrCorruptedException()

        iv = data[9:25]
        ciphertext = data[25:-32]
        decryptor = Cipher(
            algorithms.AES(self._encryption_key), modes.CBC(iv)).decryptor()
        plaintext_padded = decryptor.update(ciphertext)
        try:
            plaintext_padded += decryptor.finalize()
        except ValueError:
            raise BadPasswordOrCorruptedException()
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()

        unpadded = unpadder.update(plaintext_padded)
        try:
            unpadded += unpadder.finalize()
        except ValueError:
            raise BadPasswordOrCorruptedException()
        return unpadded

    @classmethod
    def key_from_password(cls, password: "Passphrase", luggage_params: "LuggageParams") -> bytes:
        return base64.urlsafe_b64encode(_derive_master_key_bytes(password, luggage_params, 32))

    def _encrypt_from_parts_no_base64(self, data, current_time, iv):
        """Copy-and-paste from fernet.Fernet, save for the return
        """
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes.")

        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded_data = padder.update(data) + padder.finalize()
        encryptor = Cipher(
            algorithms.AES(self._encryption_key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        basic_parts = (
                b"\x80" + struct.pack(">Q", current_time) + iv + ciphertext
        )

        h = HMAC(self._signing_key, hashes.SHA256())
        h.update(basic_parts)
        hmac = h.finalize()

        return basic_parts + hmac


class LuggageAEAD:
    """AES-256-GCM based encryption used by format_version >= 2 Luggages.

    Unlike LuggageFernet (format_version 1), every token is authenticated with associated
    data (AAD) binding it to the specific row id, role (secrets/root/manifest/file) and
    format_version it was written for. Decrypting a token under a different id/role/version
    than the one it was encrypted with fails authentication instead of silently succeeding -
    this is what stops swap, role-confusion and id-reuse attacks that format_version 1's
    per-token-only MAC cannot detect (see ROADMAP.md item 7 / SECURITY-REVIEW finding 2).
    """
    key_length_bytes = 32
    nonce_length_bytes = 12

    def __init__(self, key: bytes):
        if not isinstance(key, (bytes, bytearray)) or len(key) != self.key_length_bytes:
            raise ValueError(f"key must be {self.key_length_bytes} bytes.")
        self.key = bytes(key)
        self._aesgcm = AESGCM(self.key)

    def encrypt_binary(self, data: bytes, aad: bytes, nonce: bytes = None) -> bytes:
        """Encrypt data (bytes) authenticated with aad (bytes) and return nonce || ciphertext.

        :param nonce: if None (the default), a fresh random nonce is generated - safe as long
          as this key is not used for an extremely large number of encryptions (see
          ROADMAP.md's nonce-safety item). Callers that maintain their own never-repeating,
          durably-persisted counter for this key (core content encryption, the signing
          primitive) should pass an explicit nonce derived from it instead, removing the
          random-nonce volume ceiling entirely for that use. Never reuse a (key, nonce) pair.
        """
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes.")
        if nonce is None:
            nonce = secrets.token_bytes(self.nonce_length_bytes)
        elif len(nonce) != self.nonce_length_bytes:
            raise ValueError(f"nonce must be {self.nonce_length_bytes} bytes, got {len(nonce)}.")
        ciphertext = self._aesgcm.encrypt(nonce, data, aad)
        return nonce + ciphertext

    def decrypt_binary(self, token: bytes, aad: bytes) -> bytes:
        """Decrypt a token produced by encrypt_binary, verifying it against aad (bytes).
        :raises BadPasswordOrCorruptedException: if the token is malformed, the passphrase is
          wrong, or the token was not encrypted with this exact aad (wrong id/role/version).
        """
        if not isinstance(token, bytes):
            raise TypeError("token must be bytes.")
        if len(token) < self.nonce_length_bytes:
            raise BadPasswordOrCorruptedException()
        nonce, ciphertext = token[:self.nonce_length_bytes], token[self.nonce_length_bytes:]
        try:
            return self._aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise BadPasswordOrCorruptedException()

    @staticmethod
    def make_aad(token_id: int, role: str, format_version: int) -> bytes:
        return f"{token_id}|{role}|{format_version}".encode("utf-8")

    @classmethod
    def key_from_password(cls, password: "Passphrase", luggage_params: "LuggageParams") -> bytes:
        return _derive_master_key_bytes(password, luggage_params, cls.key_length_bytes)


class KeyslotError(Exception):
    """Raised when a keyslot operation cannot be carried out as asked - e.g. enrolling a
    factor that is already enrolled, revoking a slot that does not exist, or revoking the
    last remaining slot (which would brick the Luggage). Never used for "this factor does
    not open this Luggage": a wrong passphrase/absent device surfaces as
    BadPasswordOrCorruptedException, exactly as it does for a non-envelope Luggage."""
    pass


# --- Envelope encryption / keyslots ---------------------------------------------------------
#
# LUKS-style envelope encryption (see ROADMAP.md's "Hardware-key-backed master secret" item).
# An envelope Luggage's master key is a genuinely random, independent symmetric key - NOT
# derived from the passphrase - and is stored, wrapped, once per enrolled "keyslot". Each
# keyslot supplies its own key-encryption key (KEK) from some independent factor: a passphrase
# today, a FIDO2 device's hmac-secret response or a TPM-unsealed blob in later workstreams.
# Any single enrolled keyslot unlocks the same Luggage on its own, and enrolling/revoking one
# never touches the content rows, because the master key itself never changes.
#
# Everything below is deliberately factor-agnostic: adding a hardware keyslot type later means
# writing one more KeyslotFactor subclass and registering it, with no change to the wrapping,
# storage, unlock-trial, or integrity machinery.

# Domain-separation constants for the two independently-encrypted fields of a keyslot. They
# are hashed into fixed-length AAD blocks (never raw-concatenated with variable-length values -
# see _identity_signature_payload for the same reasoning).
_KEYSLOT_WRAP_DOMAIN = b"cryptoluggage-keyslot-wrap-v1"
_KEYSLOT_LABEL_DOMAIN = b"cryptoluggage-keyslot-label-v1"


def _keyslot_wrap_aad(luggage_id, slot_id: str) -> bytes:
    """AAD binding a wrapped master key to this Luggage and this slot.

    Deliberately does NOT include format_version (unlike the label's AAD below): a future
    on-disk format upgrade must never invalidate an existing wrap, or upgrading the format
    would mean "revoke and re-enroll every hardware/TPM keyslot whose device isn't physically
    at hand right now" just to keep them working - a lockout footgun for exactly the keyslot
    types this design exists to support. Nothing is lost by leaving it out: the wrapped value
    is a raw key, with no format-dependent interpretation of its own.

    It does not include the slot's factor type either, for a more basic reason: a slot no
    longer carries one in plaintext at all (see Luggage.keyslots_id). The type lives only in
    the slot's encrypted label, which is not readable at unlock time, so binding the wrap to
    it would mean binding it to a value the unwrap cannot know yet.
    """
    return (hashlib.sha256(_KEYSLOT_WRAP_DOMAIN).digest()
            + hashlib.sha256((luggage_id or "").encode("utf-8")).digest()
            + hashlib.sha256(slot_id.encode("utf-8")).digest())


# A keyslot's "private_info" (formerly called "label" - old files are still read) is padded to
# at least this many plaintext bytes, and above that to a multiple of the bucket, so its
# ciphertext length is the same for every factor type: the slot's type must not show through how
# long its (encrypted) description is. Unpadded old ones stay readable.
_PRIVATE_INFO_MIN_SIZE = 512
_PRIVATE_INFO_BUCKET = 256


def _encode_private_info(fields: dict) -> bytes:
    """The JSON plaintext of a slot's private_info, padded (with a "pad" filler field) to
    _PRIVATE_INFO_MIN_SIZE bytes, or the next multiple of _PRIVATE_INFO_BUCKET if the fields
    alone are bigger than that."""
    overhead = len(json.dumps({**fields, "pad": ""}).encode("utf-8"))
    target = max(_PRIVATE_INFO_MIN_SIZE,
                 -(-overhead // _PRIVATE_INFO_BUCKET) * _PRIVATE_INFO_BUCKET)
    return json.dumps({**fields, "pad": "0" * (target - overhead)}).encode("utf-8")


def _decode_private_info(plaintext: bytes) -> dict:
    """Parse a private_info plaintext (padded or not) back to its fields, dropping the pad."""
    fields = json.loads(plaintext)
    if not isinstance(fields, dict):
        raise BadPasswordOrCorruptedException("A keyslot's private_info is not a JSON object.")
    fields.pop("pad", None)
    return fields


def _slot_private_info_token(slot: dict) -> bytes:
    """The (base64-decoded) encrypted private_info of a slot dict: the current field name, or
    "label" - what files written before the rename call it."""
    encoded = slot["private_info"] if "private_info" in slot else slot["label"]
    return base64.b64decode(encoded, validate=True)


def _keyslot_label_aad(luggage_id, slot_id: str, format_version: int) -> bytes:
    """AAD for a keyslot's label (encrypted under the master key, readable only once the
    Luggage is already unlocked by any slot). Unlike the wrap AAD, this one DOES include
    format_version, exactly like every content row's AAD: the label is ordinary
    master-key-encrypted data, rewritten by the same format upgrade that rewrites every other
    row, so binding it to the format costs nothing and keeps it consistent with the rest."""
    return (hashlib.sha256(_KEYSLOT_LABEL_DOMAIN).digest()
            + hashlib.sha256((luggage_id or "").encode("utf-8")).digest()
            + hashlib.sha256(slot_id.encode("utf-8")).digest()
            + hashlib.sha256(str(format_version).encode("utf-8")).digest())


class KeyslotFactor:
    """An independent way of supplying one keyslot's key-encryption key (KEK), or - more
    generally - of wrapping/unwrapping one keyslot's copy of the master key.

    Subclasses exist per keyslot type: PassphraseFactor today; FIDO2 (hmac-secret) and TPM
    factors are separate, later workstreams that plug in here without touching anything else.
    A factor is a *capability*, not an identity - it is never matched against a slot by any
    plaintext identifier, because a slot carries none: unlocking tries wrap()/unwrap() against
    EVERY enrolled slot in turn and takes whichever one authenticates (the same trial approach
    LUKS uses). There is deliberately no plaintext "type" tag to pre-filter on - the set of
    factor types this cryptoluggage version can even attempt is fixed and known, so trying them
    all costs a handful of derivations and keeps the pre-unlock, publicly-visible part of a slot
    as close to opaque as it can be.

    Most factors do not need to implement wrap()/unwrap() directly - see AEADKeyslotFactor,
    which implements both in terms of a simpler kek() method for any factor that can produce a
    key-encryption key (a passphrase, FIDO2's hmac-secret). A factor with a native "wrap this
    for me" primitive (a TPM seal) implements wrap()/unwrap() itself instead.

    Subclasses must provide:
      - slot_type: the string recorded inside the slot's ENCRYPTED label (never in plaintext).
      - wrap(master_key, luggage_id, slot_id, slot_params): encrypt master_key for a new slot
        being enrolled with this factor, returning the opaque bytes to store (base64-encoded by
        the caller for JSON storage). slot_params is whatever new_slot_params() returned for
        this same enrollment.
      - unwrap(wrapped, luggage_id, slot_id, slot_params): the inverse, given an existing slot's
        wrapped_key bytes and its stored slot_params. Returns the master key bytes on success,
        or None for any *ordinary* failure (wrong factor type, corrupted slot, wrong passphrase,
        device absent, hardware refuses) - since every factor is now tried against every slot,
        this is reached routinely and legitimately for slots that do not belong to it. Whatever
        it raises instead of returning None is caught by the unlock trial loop
        (Luggage._master_key_from_keyslots) and treated as None too, except for PassphraseFactor,
        whose exceptions stay loud (a passphrase-path bug must not be silently swallowed).
      - new_slot_params(): the per-slot public parameters to store when enrolling THIS factor.
      - device_id(): a stable fingerprint of the physical device behind this factor, or None
        for factors with no device (a passphrase). For a challenge-response device this is the
        empty-challenge response - the same PRF as the KEK, domain-separated purely by the
        challenge, so it is constant across every Luggage that device ever touches while the
        KEK differs per Luggage. It is stored ONLY inside the encrypted label, never in
        plaintext.
      - label_extra(): extra fields merged into the slot's ENCRYPTED label at enrollment (e.g.
        a FIDO2 slot's rp_id/uv policy). Defaults to none.
      - verify_post_unlock(slot_id, label): called once, right after this factor's unwrap()
        produced the winning slot's master key AND that slot's label has been decrypted - the
        one hook that can see both. Most factors need nothing here (the default is a no-op);
        FIDO2 uses it for its mandatory UV-consistency post-check, which needs the label (only
        decryptable once the master key is already known) to compare against what unwrap()
        itself observed. Raise BadPasswordOrCorruptedException to fail the open anyway.

    last_error: set by a factor that caught its own ordinary failure during an unwrap() it
    raised out of instead of returning None from; read by the CLI to explain why an automatic,
    non-passphrase unlock attempt (FIDO2, TPM) did not work.
    """
    slot_type = None
    last_error = None

    def wrap(self, master_key: bytes, luggage_id, slot_id: str, slot_params: dict) -> bytes:
        raise NotImplementedError

    def unwrap(self, wrapped: bytes, luggage_id, slot_id: str, slot_params: dict):
        raise NotImplementedError

    def new_slot_params(self) -> dict:
        raise NotImplementedError

    def device_id(self):
        return None

    def label_extra(self) -> dict:
        return {}

    def verify_post_unlock(self, slot_id: str, label: dict) -> None:
        pass


class AEADKeyslotFactor(KeyslotFactor):
    """A KeyslotFactor that wraps/unwraps via an ordinary LuggageAEAD token, given only a
    key-encryption key (KEK) - the shape every factor with no native "wrap this for me"
    primitive needs (a passphrase, FIDO2's hmac-secret). A factor that can seal/unseal directly
    (a TPM) implements KeyslotFactor.wrap()/unwrap() itself instead of subclassing this.

    Subclasses provide kek(luggage_id, slot_params) -> bytes instead of wrap()/unwrap()
    directly. wrap()/unwrap() are implemented here in terms of it.

    Caches derived KEKs per instance, keyed by (luggage_id, slot_params): several slots can
    share identical parameters (most commonly the same slot tried twice, once from wrap() at
    enrollment and once from unwrap() at the immediate post-enrollment verification, or several
    unrelated slots that happen to use the same KDF settings), and an expensive derivation
    (Argon2id) must not be paid for twice for the same parameters.
    """

    def __init__(self):
        self._kek_cache = {}

    def kek(self, luggage_id, slot_params: dict) -> bytes:
        raise NotImplementedError

    def _cached_kek(self, luggage_id, slot_params: dict) -> bytes:
        try:
            cache = self._kek_cache
        except AttributeError:
            # A subclass __init__ that skipped super().__init__(). Created lazily rather than
            # raising: for a non-passphrase factor, an AttributeError here would be swallowed
            # by the unlock trial loop and misreported as "this device does not open any slot".
            cache = self._kek_cache = {}
        try:
            cache_key = (luggage_id, json.dumps(slot_params, sort_keys=True))
        except (TypeError, ValueError):
            # Not JSON-serializable at all - too malformed to be worth caching; just derive.
            return self.kek(luggage_id, slot_params)
        if cache_key not in cache:
            cache[cache_key] = self.kek(luggage_id, slot_params)
        return cache[cache_key]

    def wrap(self, master_key: bytes, luggage_id, slot_id: str, slot_params: dict) -> bytes:
        kek = self._cached_kek(luggage_id, slot_params)
        return LuggageAEAD(kek).encrypt_binary(
            master_key, aad=_keyslot_wrap_aad(luggage_id, slot_id))

    def unwrap(self, wrapped: bytes, luggage_id, slot_id: str, slot_params: dict):
        """Returns None - per KeyslotFactor.unwrap's contract - when this factor's KEK is simply
        not the one the slot was wrapped with (AEAD tag mismatch, or a malformed token): the
        routine outcome for every slot that belongs to another factor. Whatever kek() raises
        (KeyslotError for parameters it cannot work from, or a genuine failure) propagates."""
        kek = self._cached_kek(luggage_id, slot_params)
        try:
            master_key = LuggageAEAD(kek).decrypt_binary(
                wrapped, aad=_keyslot_wrap_aad(luggage_id, slot_id))
        except BadPasswordOrCorruptedException:
            return None
        if len(master_key) != LuggageAEAD.key_length_bytes:
            return None
        return master_key


class PassphraseFactor(AEADKeyslotFactor):
    """The passphrase keyslot: KEK = KDF(passphrase, this slot's own KDF parameters).

    Every passphrase slot carries its own salt and KDF settings, independent of the Luggage's
    plaintext params row (which, for a format_version >= 2 Luggage, no longer derives anything
    by itself) and of every other slot - so two passphrase slots can even use different KDFs.
    """
    slot_type = "passphrase"

    def __init__(self, passphrase: "Passphrase", params: "LuggageParams" = None):
        """:param params: the KDF settings to use when ENROLLING this factor (a fresh salt is
          generated unless params carries one). Ignored when unwrapping an existing slot,
          which always uses the parameters stored in that slot. Defaults to this
          cryptoluggage version's strongest KDF settings (LuggageParams' own defaults)."""
        super().__init__()
        self.passphrase = passphrase
        self.params = params if params is not None else LuggageParams()

    @staticmethod
    def _params_from_slot(slot_params: dict) -> "LuggageParams":
        """Rebuild a LuggageParams from a slot's stored KDF parameters.

        These are stored as a verbatim subset of LuggageParams.dumps()'s own output (salt,
        iteration count, kdf, argon2 settings) and read back through LuggageParams.loads(),
        rather than via a hand-picked, per-field copy: a hand-rolled subset is exactly how a
        pbkdf2 slot's iteration count (or an argon2 slot's memory cost) silently goes missing
        and derives the wrong KEK, surfacing as an unexplainable "wrong passphrase".

        Raises KeyslotError - and nothing else - for anything that does not look like a
        passphrase slot's parameters. Since slots carry no plaintext type tag, this is reached
        routinely and legitimately: the unlock trial hands this factor every enrolled slot,
        including (in a later version) hardware/TPM slots whose params have an entirely
        different shape, and a corrupted row's params too. KeyslotError is what the trial loop
        treats as "not this slot, try the next one".
        """
        if not isinstance(slot_params, dict):
            raise KeyslotError("Keyslot parameters are not a JSON object.")
        try:
            return LuggageParams.loads(json.dumps(slot_params))
        except (InvalidLuggageParamsError, TypeError, ValueError) as ex:
            raise KeyslotError(f"Not a passphrase keyslot's KDF parameters: {ex}") from ex

    def kek(self, luggage_id, slot_params: dict) -> bytes:
        return _derive_master_key_bytes(
            self.passphrase, self._params_from_slot(slot_params), LuggageAEAD.key_length_bytes)

    def new_slot_params(self) -> dict:
        # A verbatim subset of LuggageParams' own serialization - see _params_from_slot.
        # format_version/luggage_id are dropped: they say nothing about key derivation, and
        # keeping a stale copy of either inside a slot would only invite confusion with the
        # real (params row) values.
        params_dict = json.loads(self.params.dumps())
        params_dict.pop("format_version", None)
        params_dict.pop("luggage_id", None)
        return params_dict

    def device_id(self):
        # A passphrase has no physical device - the "device" is whoever remembers it. A fixed,
        # MAC-address-styled marker rather than None, so `key list`'s DEVICE column always has
        # something to show and every factor type is visually consistent there (spells
        # "wetbrain" once the colons are dropped).
        return "we:tb:ra:in"


# Keyslot types this cryptoluggage version can build a factor for, by the "type" string
# recorded in a slot's encrypted label. Never used to decide which slot to TRY (slots carry no
# plaintext type at all - every factor is tried against every slot, see
# Luggage._master_key_from_keyslots); this only names what this version knows how to build.
# "fido2" (cryptoluggage.fido2_keyslot.FIDO2_SLOT_TYPE) is a recognized slot type too, but
# deliberately not listed here: adding Fido2Factor to this dict would need a module-level
# import of fido2_keyslot (and therefore, indirectly, of the `fido2` package) that every
# other path through this file would then pay for - see fido2_keyslot.py's own docstring.
KEYSLOT_FACTOR_TYPES = {PassphraseFactor.slot_type: PassphraseFactor}


def _fresh_kdf_params_like(params: "LuggageParams") -> "LuggageParams":
    """A LuggageParams carrying the same KDF choice and cost settings as params, but with a
    brand-new random salt.

    Used when a keyslot is enrolled as part of a larger operation that already resolved which
    KDF settings the caller asked for (create_new, upgrade_format): the slot must honour those
    settings rather than PassphraseFactor's own defaults, but must NOT reuse the params row's
    salt - every slot gets its own, independent of the row and of every other slot.
    """
    return LuggageParams(
        kdf=params.kdf, master_key_iterations=params.master_key_iterations,
        argon2_memory_cost_kib=params.argon2_memory_cost_kib,
        argon2_time_cost=params.argon2_time_cost,
        argon2_parallelism=params.argon2_parallelism)


class LuggageIntegrityError(Exception):
    """Raised (format_version >= 2 only) when the authenticated manifest does not match the
    Luggage's actual on-disk rows - e.g. a row was deleted, or an extra row was injected,
    by someone with write access to the file but not the passphrase - or when the ID in the
    unauthenticated parameters row is not the public identity key of the master key."""
    pass


class PossibleRollbackDetected(Exception):
    """Raised (format_version >= 2 only, and only once this Luggage has a luggage_id - see
    item 16) when this Luggage's current manifest generation is LOWER than the generation
    recorded in this machine's local, signed rollback-detector record for this luggage_id
    (see _check_and_update_rollback_detector) - and that record still verifies under the
    current passphrase.

    Unlike LuggageIntegrityError (an in-file authenticated fact - always a hard failure),
    this is a LOCAL trust anchor, not a cryptographic guarantee: it only catches the whole
    .lug file being replaced with an older, complete, validly-encrypted backup, and only if
    this machine has genuinely recorded a newer generation before - which happens at open
    time (and right after a re-key), not on every write, so a rollback to a generation
    between two writes of the same still-open session is only caught on the NEXT open, not
    immediately. A MISSING or unverifiable local record (new machine, cleared local state, or
    a legitimate passphrase change since it was last written) never raises this - there is
    simply nothing reliable to compare against, so a fresh record is written silently and
    becomes the new baseline; only a record that verifies AND reports a higher generation
    does. There are legitimate reasons to see this (the user intentionally restored an old
    backup) as well as illegitimate ones (someone with write access to the file, but not the
    passphrase, rolled it back) - callers that can ask a human should do so (see cl open's
    confirmation prompt) rather than treating this as unconditionally fatal.
    """

    def __init__(self, path, current_generation, recorded_generation):
        super().__init__(
            f"Possible rollback detected for {path}: this Luggage's current generation "
            f"({current_generation}) is behind the generation previously seen on this "
            f"machine ({recorded_generation}). This could mean the file was replaced "
            f"with an older backup - intentionally, or by someone with write access to it "
            f"but not the passphrase.")
        self.path = path
        self.current_generation = current_generation
        self.recorded_generation = recorded_generation


class LuggageParams:
    """Parameters employed in a Luggage
    """
    default_salt_legth_bytes = 24
    min_salt_length_bytes = 16
    max_salt_length_bytes = 64
    min_iterations = 1
    max_iterations = 10_000_000
    # format_version 1: the original format (Fernet-derived AES-128-CBC+HMAC, no id/role
    #   binding, pickled secrets/tree). A file with no format_version field at all (every
    #   Luggage predating this field) is treated as v1 too. Permanently supported for reading
    #   and writing - see ROADMAP.md's backward-compatibility strategy: the guarantee is that
    #   a file created today keeps opening forever, not that create_new's own default stays
    #   pinned to whatever the newest format happened to be when it shipped.
    # The ORIGINAL format_version 2 (AES-256-GCM with an authenticated manifest and
    #   envelope-wrapped keyslots) was REMOVED entirely on 2026-10-10 (owner's explicit
    #   decision - "we dont want version 2 anymore - remove as part of the plan", after
    #   migrating their own real, in-daily-use Luggage to what was then format_version 4 by
    #   hand first). That original format_version 2 can no longer be created OR opened by
    #   this library at all. The structural-privacy redesign below (then format_version 4)
    #   was renumbered to format_version 2 on 2026-10-13, three days later, for numbering
    #   continuity - so TODAY's
    #   format_version 2 is NOT the one just described above; see "format_version 2 (current)"
    #   below for what it actually is. 2 joins 1 as the only remaining target (and 1 -> 2 is
    #   upgrade_format()'s only supported upgrade now). Removing the original format_version 2
    #   was a deliberate, one-way exception to the "a file created today keeps opening
    #   forever" guarantee above: it was made with eyes open, for a format that never shipped
    #   in a real release (see ROADMAP.md's "remove format_version 2" entry for the full
    #   reasoning and blast radius).
    # format_version 2 (current): the structural-privacy redesign - random/reshuffled node
    #   ids, decoy writes, a structured Secret model, an ML-DSA-87 identity as luggage_id -
    #   see CentralIndex and the module-level docstring/ROADMAP.md for the full design. This
    #   is what format_version 4 was renamed to on 2026-10-13 (owner's explicit instruction,
    #   "rename format version from 4 to 2, keeping continuity in the format numbering") -
    #   purely a renumbering, no behavior change: everything below that says "format_version
    #   2" from this point on means THIS format, never the original, removed one above.
    # NOTE: format_version itself, like master_key_salt/master_key_iterations, lives in the
    # plaintext, unauthenticated params row ("Parameters are public - no password", see
    # _save_params). For a format_version 2 Luggage this is closed by binding format_version
    # into every token's AAD (see LuggageAEAD.make_aad): flipping format_version back to 1 on
    # a v2 file's params row makes every v2 token fail to decrypt (AAD mismatch) rather than
    # silently falling back to unauthenticated v1 semantics.
    # current_format_version/default_kdf are the strongest format/KDF this cryptoluggage
    # version supports - what create_new()/cl create use when the caller doesn't ask for a
    # specific one. Intentionally a moving target across releases - nothing about opening an
    # existing Luggage depends on this constant, only on supported_format_versions/
    # supported_kdfs staying a superset of every format ever shipped.
    current_format_version = 2
    # Promoted from 2 to 4 on 2026-10-10 (owner's explicit, direct instruction - "make version
    # 4 the default, now") - create_new()/cl create with no explicit format_version produce a
    # format_version 2 Luggage. print_luggage_info/print_upgrade_recommendation_if_needed/
    # Main.change_password in __main__.py key their "is this the best format" nudge off
    # current_format_version directly (never off max(supported_format_versions)).
    supported_format_versions = (1, 2)

    # Key derivation function. Independent of format_version (it only affects how the master
    # key is derived from the passphrase, not how tokens are subsequently encrypted), so an
    # existing format_version 1 Luggage can move to Argon2id via change_passphrase without
    # also moving to format_version 2, and vice versa.
    # "pbkdf2" (absent = every Luggage predating this field): PBKDF2-HMAC-SHA256, time-hard
    #   only - cheap to parallelize on GPU/ASIC hardware. Permanently supported; no longer
    #   create_new's default (see default_kdf below) - opt into it explicitly via
    #   create_new(..., kdf="pbkdf2") if you specifically want it (e.g. a constrained device).
    # "argon2id": memory-hard (see LuggageAEAD/LuggageFernet.key_from_password), resists
    #   parallel brute force much better. Defaults (2 GiB / t=1 / p=4) follow RFC 9106's
    #   "first recommended option" (the profile for when memory is not constrained) rather
    #   than OWASP's Password Storage Cheat Sheet numbers, which are calibrated for a server
    #   handling many concurrent logins under a bounded RAM budget - cryptoluggage has no such
    #   constraint (one local, interactive, single operation), and offline attacker resistance
    #   for long-lived secrets benefits more from higher memory cost than from more iterations.
    #   Deliberately NOT tuned for constrained platforms (Raspberry Pi, embedded, mobile) right
    #   now - revisit these defaults if such a platform becomes an actual target.
    default_kdf = "argon2id"
    supported_kdfs = ("pbkdf2", "argon2id")
    default_argon2_memory_cost_kib = 2 * 1024 * 1024  # 2 GiB
    default_argon2_time_cost = 1
    default_argon2_parallelism = 4
    # The low-memory preset, for devices that cannot spare the default 2 GiB (create_new(low_memory=True),
    # `cl create --low-memory`): RFC 9106 section 4's second recommended Argon2id option, 64 MiB and 3 passes. It costs an
    # attacker about 11 times less per guess than the default (2 GiB x 1 pass), so it is never the default.
    low_memory_argon2_memory_cost_kib = 64 * 1024
    low_memory_argon2_time_cost = 3
    min_argon2_memory_cost_kib = 8 * 1024  # 8 MiB: RFC 9106's stated absolute minimum
    max_argon2_memory_cost_kib = 8 * 1024 * 1024  # 8 GiB: generous ceiling, bounds DoS on open
    min_argon2_time_cost = 1
    max_argon2_time_cost = 10
    min_argon2_parallelism = 1
    max_argon2_parallelism = 8

    # Two accepted shapes, never anything else - this value is used to build a local
    # filesystem path (the rollback-anchor file, item 16, and the signing-state/TPM
    # auth-secret paths - see _luggage_id_filename_token, which hashes it before it ever
    # reaches a filename, so a permissive pattern here still can't open a path-traversal
    # hole for a tampered, unauthenticated luggage_id field):
    #   - 32 lowercase hex chars: a plain uuid4().hex (format_version 1).
    #   - 5184 lowercase hex chars: a raw ML-DSA-87 public key, hex-encoded (2592 bytes * 2
    #     hex chars/byte - format_version 2, see luggage_id_is_identity_key below).
    luggage_id_pattern = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{5184})$")

    def __init__(self, master_key_salt=None, master_key_iterations=1000000, format_version=None,
                 kdf=None, argon2_memory_cost_kib=None, argon2_time_cost=None,
                 argon2_parallelism=None, luggage_id=None, generation=None):
        """
        :param master_key_salt: salt used for deriving the master key. If none, secrets.token_bytes is called
        :param master_key_iterations: number of iterations used to derive the master key from a
          password when kdf is "pbkdf2".
        :param format_version: on-disk format version. If None, defaults to
          current_format_version (the strongest format this cryptoluggage version supports).
          Only present to let later format changes distinguish old Luggages (format_version
          absent or 1) from new ones.
        :param kdf: "pbkdf2" or "argon2id" (default). Independent of format_version.
        :param argon2_memory_cost_kib: Argon2id memory cost in KiB. Only used (and defaulted)
          when kdf is "argon2id"; ignored otherwise.
        :param argon2_time_cost: Argon2id iteration count. Only used (and defaulted) when kdf
          is "argon2id"; ignored otherwise.
        :param argon2_parallelism: Argon2id lane count. Only used (and defaulted) when kdf is
          "argon2id"; ignored otherwise.
        :param luggage_id: a stable identity for this Luggage, independent of its file path
          (item 16's rollback anchor: a file path alone isn't a stable identity across sync/
          rename/multi-machine use). None for every format_version 1 Luggage (the rollback
          anchor is v2-only). A format_version 2 Luggage has the public identity key of its
          master key, assigned by create_new and upgrade_format and preserved by
          change_passphrase; opening refuses any other value, or none. If not None,
          must look like uuid.uuid4().hex (format_version 1) or be a hex-encoded ML-DSA-87
          public key (format_version 2, see luggage_id_is_identity_key) - see
          luggage_id_pattern.
        :param generation: a PLAINTEXT, best-effort mirror of CentralIndex.generation
          (format_version 2 only; None for format_version 1, which has no central index at
          all), kept in sync by CentralIndex.write() on every mutating operation so it can be
          read without the master key (see Luggage.inspect()/`cl info`). Advisory ONLY: this
          field lives in the unauthenticated params row, so anyone with write access to the
          file - no master key needed - can edit it freely; the one thing that number alone
          can never do is defend against the whole file being restored from an older, still
          validly-signed backup (the backup's own copy of this field was valid too, at the
          time it was taken). It is useful for an external, passphrase-less observer who
          keeps their OWN prior reading of this same field, to notice if it ever goes
          backward since they last looked - never a substitute for the authoritative,
          encrypted CentralIndex.generation the real rollback check
          (_check_and_update_rollback_detector) always uses instead. 2026-10-13, owner's
          explicit decision - see ROADMAP.md's rollback-detector entry for the full
          reasoning, including why a cheaper "just expose the raw number" design was chosen
          over embedding a fresh signature of it on every write.
        :raises InvalidLuggageParamsError: if any parameter is missing, malformed, or out of
          the accepted range.
        """
        self.master_key_salt = secrets.token_bytes(self.default_salt_legth_bytes) if master_key_salt is None else master_key_salt
        if not isinstance(self.master_key_salt, (bytes, bytearray)):
            raise InvalidLuggageParamsError(
                f"master_key_salt must be bytes, got {type(self.master_key_salt).__name__}")
        if not (self.min_salt_length_bytes <= len(self.master_key_salt) <= self.max_salt_length_bytes):
            raise InvalidLuggageParamsError(
                f"master_key_salt must be between {self.min_salt_length_bytes} and "
                f"{self.max_salt_length_bytes} bytes long, got {len(self.master_key_salt)}")

        if not isinstance(master_key_iterations, int) or isinstance(master_key_iterations, bool):
            raise InvalidLuggageParamsError(
                f"master_key_iterations must be an int, got {type(master_key_iterations).__name__}")
        if not (self.min_iterations <= master_key_iterations <= self.max_iterations):
            raise InvalidLuggageParamsError(
                f"master_key_iterations must be between {self.min_iterations} and "
                f"{self.max_iterations}, got {master_key_iterations}")
        self.master_key_iterations = master_key_iterations

        if format_version is None:
            format_version = self.current_format_version
        if not isinstance(format_version, int) or isinstance(format_version, bool):
            raise InvalidLuggageParamsError(
                f"format_version must be an int, got {type(format_version).__name__}")
        if format_version not in self.supported_format_versions:
            raise InvalidLuggageParamsError(
                f"Unsupported format_version {format_version!r}. This version of cryptoluggage "
                f"supports: {self.supported_format_versions}. Upgrade cryptoluggage to open "
                f"this Luggage.")
        self.format_version = format_version

        if kdf is None:
            kdf = self.default_kdf
        if kdf not in self.supported_kdfs:
            raise InvalidLuggageParamsError(
                f"Unsupported kdf {kdf!r}. This version of cryptoluggage supports: "
                f"{self.supported_kdfs}. Upgrade cryptoluggage to open this Luggage.")
        self.kdf = kdf

        if self.kdf == "argon2id":
            if argon2_memory_cost_kib is None:
                argon2_memory_cost_kib = self.default_argon2_memory_cost_kib
            if argon2_time_cost is None:
                argon2_time_cost = self.default_argon2_time_cost
            if argon2_parallelism is None:
                argon2_parallelism = self.default_argon2_parallelism
            for name, value, lo, hi in (
                    ("argon2_memory_cost_kib", argon2_memory_cost_kib,
                     self.min_argon2_memory_cost_kib, self.max_argon2_memory_cost_kib),
                    ("argon2_time_cost", argon2_time_cost,
                     self.min_argon2_time_cost, self.max_argon2_time_cost),
                    ("argon2_parallelism", argon2_parallelism,
                     self.min_argon2_parallelism, self.max_argon2_parallelism)):
                if not isinstance(value, int) or isinstance(value, bool):
                    raise InvalidLuggageParamsError(f"{name} must be an int, got {type(value).__name__}")
                if not (lo <= value <= hi):
                    raise InvalidLuggageParamsError(f"{name} must be between {lo} and {hi}, got {value}")
            self.argon2_memory_cost_kib = argon2_memory_cost_kib
            self.argon2_time_cost = argon2_time_cost
            self.argon2_parallelism = argon2_parallelism
        else:
            self.argon2_memory_cost_kib = None
            self.argon2_time_cost = None
            self.argon2_parallelism = None

        if luggage_id is not None and not self.luggage_id_pattern.match(luggage_id):
            raise InvalidLuggageParamsError(
                f"luggage_id must be either a 32-character lowercase hex string "
                f"(uuid4().hex, format_version 1) or a 5184-character lowercase hex "
                f"string (a raw ML-DSA-87 public key, format_version 2), got {luggage_id!r}.")
        self.luggage_id = luggage_id

        if generation is not None:
            if not isinstance(generation, int) or isinstance(generation, bool) or generation < 0:
                raise InvalidLuggageParamsError(
                    f"generation must be a non-negative int, got {generation!r}.")
        self.generation = generation

    @property
    def is_low_memory(self) -> bool:
        """True iff these are the low-memory preset's Argon2id settings (LuggageParams.low_memory_argon2_*)."""
        return (self.kdf == "argon2id"
                and self.argon2_memory_cost_kib == self.low_memory_argon2_memory_cost_kib
                and self.argon2_time_cost == self.low_memory_argon2_time_cost)

    @property
    def luggage_id_is_identity_key(self) -> bool:
        """True iff luggage_id is a format_version 2 ML-DSA-87 public key (5184 hex chars)
        rather than a plain uuid4().hex identity string (32 hex chars, format_version 1) -
        inferred from length alone, so this keeps working even if a future algorithm reuses
        the convention with a different encoded length."""
        return self.luggage_id is not None and len(self.luggage_id) == 5184

    def dumps(self) -> str:
        """Return a serialized, plain-text version of the parameters.
        """
        params_dict = {
            # Convert the byte string (salt) to a Base64-encoded text string
            "master_key_salt": base64.b64encode(self.master_key_salt).decode("utf-8"),
            "master_key_iterations": self.master_key_iterations,
            "format_version": self.format_version,
            "kdf": self.kdf,
        }
        if self.kdf == "argon2id":
            params_dict.update({
                "argon2_memory_cost_kib": self.argon2_memory_cost_kib,
                "argon2_time_cost": self.argon2_time_cost,
                "argon2_parallelism": self.argon2_parallelism,
            })
        if self.luggage_id is not None:
            params_dict["luggage_id"] = self.luggage_id
        # No plaintext "generation" is written any more (2026-11-02): it told anyone holding the file how
        # many times it had been written. Files that still carry one lose it the next time this row is saved.
        return json.dumps(params_dict).encode("utf-8")

    @staticmethod
    def loads(s: str, legacy: bool = False) -> "LuggageParams":
        """Return a LuggageParams instance from a serialized output produced by dumps().
        :param s: serialized parameter string as stored in the Luggage database.
        :param legacy: if True, the string is unpickled instead of json-decoded (unsafe for tampered
            Luggages, but required for Luggages created with cryptoluggage < 3.1.0)."""

        if not legacy:
            try:
                param_dict = json.loads(s)
                # argon2_* fields are only ever absent legitimately when kdf is not
                # "argon2id" (every file predating the field, or any pbkdf2 file). If kdf IS
                # "argon2id", dumps() always wrote them explicitly, so a missing one here means
                # corruption/tampering, not an old file - require them (KeyError -> the
                # InvalidLuggageParamsError below) rather than silently substituting a default
                # that would derive the wrong key and surface as a confusing "wrong password"
                # failure instead of a clear "corrupted params" one.
                if param_dict.get("kdf") == "argon2id":
                    try:
                        argon2_kwargs = dict(
                            argon2_memory_cost_kib=param_dict["argon2_memory_cost_kib"],
                            argon2_time_cost=param_dict["argon2_time_cost"],
                            argon2_parallelism=param_dict["argon2_parallelism"])
                    except KeyError as ex:
                        raise InvalidLuggageParamsError(
                            f"Luggage parameters declare kdf='argon2id' but are missing "
                            f"{ex}. The Luggage may be corrupted or tampered with.") from ex
                else:
                    argon2_kwargs = dict(
                        argon2_memory_cost_kib=param_dict.get("argon2_memory_cost_kib"),
                        argon2_time_cost=param_dict.get("argon2_time_cost"),
                        argon2_parallelism=param_dict.get("argon2_parallelism"))
                params = LuggageParams(
                    master_key_salt=base64.b64decode(param_dict["master_key_salt"]),
                    master_key_iterations=param_dict["master_key_iterations"],
                    # Absent on every file predating these fields: ALWAYS means format_version
                    # 1 / kdf "pbkdf2" - a structural, permanent fact about what an old file
                    # actually is on disk, not "whatever's currently strongest". Explicit
                    # fallbacks here (not None) are load-bearing: None would instead resolve
                    # through LuggageParams.__init__ to current_format_version/default_kdf,
                    # which are a MOVING TARGET across releases (see their own docstrings) -
                    # letting that leak into how an old file's absent field is interpreted
                    # would silently reinterpret it as a newer format/KDF it was never written
                    # with, breaking decryption (wrong AAD / wrong derived key) the next time
                    # current_format_version or default_kdf changes, exactly the kind of
                    # regression the "every file that opens today keeps opening forever"
                    # guarantee (ROADMAP.md) exists to prevent.
                    format_version=param_dict.get("format_version", 1),
                    kdf=param_dict.get("kdf", "pbkdf2"),
                    luggage_id=param_dict.get("luggage_id"),
                    **argon2_kwargs,
                )
            except InvalidLuggageParamsError:
                raise
            except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError,
                     binascii.Error) as ex:
                raise InvalidLuggageParamsError(
                    "Could not decode the Luggage parameters. If you are opening a Luggage "
                    "created with cryptoluggage < 3.1.0, and you are ENTIRELY SURE the Luggage "
                    "file has not been tampered with, run again with the --legacy option."
                ) from ex
        else:
            try:
                legacy_values = _load_pickled_params(s)
            except (pickle.UnpicklingError, EOFError, AttributeError) as ex:
                raise InvalidLuggageParamsError(
                    "Could not restricted-unpickle the legacy Luggage parameters.") from ex
            # Run through the constructor (rather than trusting the pickled values as-is)
            # so the same salt/iteration validation as the JSON path applies here too.
            # format_version/kdf explicit (not None) for the same reason as the JSON path
            # above: a pre-3.1.0 pickled params blob predates both fields entirely, and
            # always means format_version 1 / kdf "pbkdf2" - never "whatever's currently
            # strongest".
            params = LuggageParams(format_version=1, kdf="pbkdf2", **legacy_values)

        return params

    @classmethod
    def benchmark_argon2id_seconds(cls) -> float:
        """Time how long deriving a key with THIS class's current strongest Argon2id settings
        (default_argon2_memory_cost_kib/time_cost/parallelism - the ones create_new/
        upgrade_format/change_passphrase resolve to by default) takes on this machine, right
        now. A real, concrete number for a human deciding whether to accept an upgrade
        recommendation (see cl open's "not fully upgraded" notice), rather than an abstract
        "this may be slow" warning - particularly useful on a memory-constrained device where
        the default 2 GiB memory cost might be a lot more than a few seconds.

        Uses a throwaway random salt and password - Argon2id's timing does not depend on
        their content, and no real secret is ever touched, so this is safe to call at any
        time, including before ever opening a real Luggage.
        """
        params = cls(kdf="argon2id")
        t0 = time.monotonic()
        _derive_master_key_bytes(secrets.token_bytes(16), params, 32)
        return time.monotonic() - t0


# --- Local, per-machine state (rollback detector + signing nonces) ---------------------------
#
# Local (NOT roaming) per-user state directory: a roamed file here could itself be rolled back
# by the same class of attacker (one with write access to synced storage but not the
# passphrase) the rollback detector below defends against. XDG_CONFIG_HOME (2026-10-17, owner's
# explicit choice, moved from XDG_STATE_HOME/user_state_dir) - the owner is aware this directory
# is commonly backed up/synced by config-sync tools where XDG_STATE_HOME typically is not, and
# wants it there anyway; nothing above still assumes it is unreachable to a sync-capable
# attacker, only that it is never written by cryptoluggage itself over a network/roaming path.

# The identities of the web UI luggage of `cl gui` that this process has seen at its place (see gui_place): the local
# records about it are kept beside it, whatever the environment says.
_gui_luggage_ids = set()


def _note_gui_luggage(path, luggage_id: "str | None") -> None:
    """Called with a file's path and public identity before any local record about it is looked for."""
    if luggage_id and gui_place.holds(path):
        _gui_luggage_ids.add(luggage_id)


def _local_state_dir(luggage_id: str = None) -> str:
    """The directory of the local records about the luggage `luggage_id`. For the web UI luggage it is that luggage's
    own directory (see gui_place), which no environment variable moves. For every other one it honors
    CRYPTOLUGGAGE_ANCHOR_DIR when set, so tests (and anyone who deliberately wants a non-default location) don't
    read/write the real per-user state directory."""
    if luggage_id in _gui_luggage_ids:
        path = gui_place.directory()
    else:
        path = os.environ.get("CRYPTOLUGGAGE_ANCHOR_DIR") or platformdirs.user_config_dir(
            "cryptoluggage", appauthor=False, roaming=False)
    os.makedirs(path, exist_ok=True)
    return path


def _write_local_state_atomic(path: str, data: dict) -> None:
    """Write data to path as 0o600 JSON, atomically (write to a sibling temp file, then
    os.replace) so a crash/interrupt mid-write can never leave a torn/corrupted file behind -
    it is always either the previous valid content or the new valid content. sort_keys=True
    throughout this module's local-state files purely for human readability when someone
    inspects them directly - never load-bearing for anything cryptographic (canonical bytes
    for signing/verification are always re-derived independently, see _rollback_detector_info/
    _canonical_record_bytes)."""
    tmp_path = f"{path}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.remove(tmp_path)
        except FileNotFoundError:
            pass
        raise


def _luggage_id_filename_token(luggage_id: str) -> str:
    """Fixed-length (64 hex char), filesystem-safe token derived from luggage_id, for use
    in a LOCAL STATE FILENAME only - never the raw value, regardless of its length/
    generation. A format_version 1 luggage_id (32 hex chars) was always short enough to
    use raw, but a format_version 2 luggage_id (an ML-DSA-87 public key, 5184 hex chars)
    WOULD overflow a filename on every common filesystem (NAME_MAX is 255 bytes on ext4/
    most Linux filesystems) - sha256 keeps every local-state filename the same short length
    no matter how large a future identity key gets, and keeps the path-traversal safety
    argument length-independent. Do NOT use this for an AAD/payload builder
    (_keyslot_wrap_aad, _keyslot_label_aad, _identity_signature_payload, fido2_keyslot.py's
    _kek_salt/_derive_kek) - those already hash luggage_id themselves for their own
    (different) reasons.

    Consequence accepted, not fixed: any already-existing local-state file for a Luggage
    created before this landed becomes unreachable under this new hashed filename -
    harmless, matching this project's existing "missing/unverifiable local state is never
    an error, just a fresh baseline" design (same as the rollback detector's own handling
    of a missing record)."""
    return hashlib.sha256((luggage_id or "").encode("utf-8")).hexdigest()


# --- Rollback detector (item 16, format_version >= 2 only) ------------------------------------
#
# Even format_version 2's authenticated manifest only proves internal consistency: it cannot
# detect the WHOLE .lug file being replaced with an older, complete, validly-encrypted backup
# (that backup was genuinely valid when it was made - just stale). The rollback detector is a
# small, local, best-effort mitigation for that specific gap: sign a small "cl info"-shaped
# snapshot of this Luggage's own state (via the ML-DSA-87 identity signing primitive below -
# sign_identity()/verify_identity_signature(), NOT a symmetric key), including the manifest
# generation, and compare the recorded generation against the current one on every open. The
# signed generation is what makes the comparison meaningful: the record's signature only
# proves the bytes are authentic and unmodified since they were written; it is the generation
# NUMBER inside those bytes, compared against the Luggage's current generation, that actually
# answers "is what's open right now the same branch of history as what this record saw" -
# the signature alone, without that comparison, would detect tampering but not a rollback.
#
# A single record, kept only as the latest - not a growing chain. An earlier design chained
# records together (prev_record_hash linking each one to its predecessor), but nothing ever
# re-verified more than the last link anyway (only entries[-1]/entries[-2] were ever read
# back), so the chain wasn't buying any tamper-evidence a single fresh record doesn't already
# give. This reasoning predates the switch to asymmetric identity signing (2026-10-13) and
# still holds, for a different reason than it used to: the OLD symmetric MAC made "anyone who
# can verify can forge" true by construction (verifying needed the same shared secret that
# produced it); today's ML-DSA-87 signature makes verification itself public-key-only - a
# genuine improvement (e.g. a future external verifier could check a record's authenticity
# without ever touching the passphrase) - but it does NOT stop an attacker who already holds
# the passphrase from forging a fresh "clean" record, because the identity's PRIVATE key is
# deterministically derived from the same raw master key the passphrase unlocks
# (_derive_identity_seed) - whoever can open the Luggage can always re-derive it and sign
# anything. So chaining still adds nothing against that specific attacker (a human with the
# passphrase intentionally hiding a rollback from their own future opens - an unusual threat
# to begin with), while a single record's signature already fully detects tampering by the
# actual attacker this defends against: one with write access to synced/backed-up storage but
# not the passphrase (see the module comment above _local_state_dir).
#
# Deliberately permissive about a MISSING or unverifiable record (this machine has never
# opened this Luggage before, local state was cleared, or the passphrase changed since - all
# ordinary, human-explainable situations): none of those raise anything - there is simply
# nothing reliable to compare against yet, so a fresh record is written and this becomes the
# new locally-trusted baseline. The ONLY thing that raises PossibleRollbackDetected is a
# record that VERIFIES successfully and reports a HIGHER generation than what's here now - a
# real, clumsy rollback signal.

def _rollback_detector_path_for(luggage_id: str) -> str:
    # luggage_id is validated against LuggageParams.luggage_id_pattern (32 or 5184
    # lowercase hex chars) before it can ever reach here, so this is never a
    # path-traversal risk even though luggage_id itself lives in the Luggage's
    # unauthenticated plaintext params - hashed via _luggage_id_filename_token regardless,
    # since a 5184-char format_version 2 luggage_id would overflow a filename raw.
    return os.path.join(
        _local_state_dir(luggage_id), f"rollback-detector-{_luggage_id_filename_token(luggage_id)}.json")


def _file_sha256(path: str) -> str:
    """Hex SHA-256 of path's whole-file bytes, read in chunks. Shared by Luggage.inspect()
    (the "sha256" row `cl info` shows) and the rollback detector's local record (see
    _rollback_detector_info/_check_and_update_rollback_detector) so both always mean exactly
    the same thing by "this file's hash" - a record's "lug_hash" is directly comparable
    against a later inspect()'s own "sha256" without either side needing to know how the
    other computed it."""
    hasher = hashlib.sha256()
    # Without blocking, and regular files only: a FIFO put at an open Luggage's path would hang its close().
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(descriptor, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError(f"{path} is not a regular file.")
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _rollback_detector_info(path: str, luggage_id: str, lug_hash: str, generation: int) -> dict:
    """The message signed for the rollback detector's local record (simplified 2026-10-17,
    owner's explicit request, to exactly these four fields):
      - "path": this Luggage's path at the time it was signed - purely for a human reading
        the raw local-state file directly; never compared against anything (a Luggage
        legitimately moving/renaming on disk is not a rollback).
      - "luggage_id": this Luggage's public identity (also the key the record is signed
        under - see _check_and_update_rollback_detector).
      - "lug_hash": the whole-file SHA-256 (_file_sha256) this machine saw at the moment it
        safely opened this Luggage - the same value Luggage.inspect()'s "sha256" row shows.
        Comparing a LATER inspect() call's "sha256" against this needs no passphrase at all:
        if they match, the file is byte-for-byte identical to what was last safely seen, so
        there is nothing to find either way (a real rollback always changes the file's
        bytes) - that's the password-less "green"/"blue" signal (see
        Luggage.inspect()'s "rollback_quick_status"). It is deliberately NOT, by itself, proof of
        anything cryptographically - matching bytes just means nothing happened, and
        differing bytes is the ordinary, expected result of ANY legitimate write, not a
        rollback signal either. Telling an ordinary write apart from an actual rollback
        still needs "generation" below, which needs the master key.
      - "generation": the encrypted central index's generation counter at that same moment -
        the one field this whole record exists for; comparing it is check_rollback_detector's
        job, and always needs the passphrase (see LuggageParams.generation's own docstring
        for why the file's own plaintext mirror of this field is not a substitute).
    Keys typed alphabetically here for readability; the actual ordering guarantee that
    matters is sort_keys=True wherever this becomes signing bytes (see
    _canonical_record_bytes), not remembering to type them in order."""
    return {"generation": generation, "lug_hash": lug_hash, "luggage_id": luggage_id,
           "path": path}


def _read_rollback_record_unauthenticated(luggage_id: str) -> "tuple[bool, dict | None]":
    """Password-less counterpart to Luggage._read_rollback_detector: reads this machine's
    local rollback record for luggage_id (if any) and verifies its signature using ONLY the
    public luggage_id - no master key, no open Luggage, nothing beyond luggage_id itself
    (itself unauthenticated plaintext, but validated against LuggageParams.luggage_id_pattern
    before it can ever reach here - see _rollback_detector_path_for). Shared by
    Luggage._read_rollback_detector (which adds its own authenticated "generation" on top)
    and Luggage.inspect()'s "rollback_quick_status" field (which stays entirely passphrase-free).

    :return: (verified, stored_info) - stored_info is the record's "info" dict (see
      _rollback_detector_info) if, and only if, its signature verifies; None otherwise
      (missing, corrupted, or signed under a different/stale key - all treated identically,
      see the module-level comment above _rollback_detector_path_for for why that's
      deliberate rather than an oversight)."""
    path = _rollback_detector_path_for(luggage_id)
    stored_info, record = None, None
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                loaded = json.load(f)
            candidate_info, candidate_record = loaded["info"], loaded["record"]
            if isinstance(candidate_info, dict) and isinstance(candidate_record, dict):
                stored_info, record = candidate_info, candidate_record
        except (json.JSONDecodeError, KeyError, TypeError, OSError):
            stored_info, record = None, None

    verified = False
    if stored_info is not None:
        try:
            verified = verify_identity_signature(
                luggage_id, _canonical_record_bytes(stored_info), record)
        except (KeyError, TypeError):
            verified = False
    return verified, (stored_info if verified else None)


# --- PQ identity signing (format_version 2 only, Change A) -------------------------------------
#
# Design/convention note - "two derived keys, one job each" (2026-10-13, owner's explicit
# decision): a format_version 2 Luggage derives exactly TWO working keys from its one random
# master secret, via HKDF-SHA256 (no salt), each with its own fixed info string so neither can
# ever collide with the other or with the master key itself:
#   1. The master key itself (self.master_aead.key / _raw_master_key_bytes()) - CONFIDENTIALITY
#      only. Used to encrypt every content row (secrets, tree, file content, the central index,
#      keyslot private_info). Never used to produce anything verifiable by a third party.
#   2. The ML-DSA-87 identity seed (_derive_identity_seed, immediately below) - INTEGRITY/
#      AUTHENTICITY only. Used ONLY to sign (sign_identity()/the rollback detector) - never to
#      encrypt or decrypt a single byte of Luggage content. Its public half IS this Luggage's
#      luggage_id, so anyone can verify a signature without ever touching key 1 or the
#      passphrase at all.
# This is a deliberate split, not an accident of implementation: mixing "the key that decrypts
# your secrets" and "the key that proves something was signed by you" into one role is exactly
# the kind of key-reuse cryptographic hygiene warns against (a bug or side-channel in one
# capability's use of the key could leak information useful against the other). An earlier
# design had a THIRD derived key here - a symmetric signing key (_derive_signature_key,
# removed 2026-10-13) backing a separate sign()/verify_signature() primitive (a keyed MAC: any
# party who could verify a record could equally have forged it, since verifying needed the
# same master secret that produced it) - that key is gone now: its only real capability
# (authenticate something tied to this Luggage) is strictly subsumed by the asymmetric
# identity above, which does the same job AND verifies without the passphrase, so keeping a
# second, strictly-weaker signing key around bought nothing. format_version 1 has neither
# concept (no luggage_id, no envelope) and therefore no signing capability at all - this was
# always true for format_version 1 even before this cleanup, which only removed the
# format-version-agnostic symmetric primitive format_version 1 Luggages used to also reach.
#
# One-way: recovering raw_master_key (or the identity seed) from the other is as hard as
# inverting HKDF - compromising the ML-DSA-87 identity private key never exposes the master
# key, and vice versa. The identity private key is NEVER stored on disk - always recomputed
# here, on demand, from _raw_master_key_bytes().

_IDENTITY_SEED_INFO = b"cryptoluggage-pq-identity-mldsa87-v1"
_IDENTITY_SIGNATURE_VERSION = "cryptoluggage-identity-signature-v1"


def _derive_identity_seed(raw_master_key: bytes) -> bytes:
    """HKDF-expand a 32-byte ML-DSA-87 seed from the raw master key - see the module comment
    above ("two derived keys, one job each"). mldsa.MLDSA87PrivateKey.from_seed_bytes takes
    exactly a 32-byte seed, the same length HKDF produces here."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=_IDENTITY_SEED_INFO, backend=default_backend()).derive(raw_master_key)


def _identity_private_key(raw_master_key: bytes) -> "mldsa.MLDSA87PrivateKey":
    """Deterministically recompute this Luggage's ML-DSA-87 identity private key from its raw
    master key - never stored, always recomputed on demand (see the module comment above)."""
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(_derive_identity_seed(raw_master_key))


_REFUSED_ID_ADVICE = ("Its parameters row, which is neither encrypted nor authenticated, has been replaced or tampered "
                      "with. Refusing to open it; the file was not changed. Restore a copy of the file from before.")


def _refuse_non_identity_luggage_id(params: "LuggageParams") -> None:
    """A format_version 2 Luggage always has an identity public key as its luggage_id. Looked at before anything is
    unlocked: it needs no key.

    :raises LuggageIntegrityError: if the ID is missing or is not shaped like one.
    """
    if params.luggage_id_is_identity_key:
        return
    found = ("it has no ID" if params.luggage_id is None else
             f"its ID is {len(params.luggage_id)} characters long, not an identity key")
    raise LuggageIntegrityError(
        f"This is a format_version 2 Luggage, whose ID is the public key of its own identity, but {found}. "
        f"{_REFUSED_ID_ADVICE}")


def _check_luggage_id_belongs_to_key(luggage_id, raw_master_key: bytes) -> None:
    """A format_version 2 luggage_id IS the public half of the identity derived from the master key; run after every
    unlock. Not every keyslot depends on the stored value (a TPM slot bound to PCRs alone does not), and the rollback
    detector looks its record up by it: an older copy of the file under another ID would open without a warning.

    :raises LuggageIntegrityError: if luggage_id is not that key.
    """
    derived = _identity_private_key(raw_master_key).public_key().public_bytes_raw().hex()
    if not hmac.compare_digest(derived.encode("ascii"), str(luggage_id).encode("utf-8")):
        raise LuggageIntegrityError(
            f"This Luggage's ID does not belong to its master key. {_REFUSED_ID_ADVICE}")


def _identity_signature_payload(version: str, luggage_id: str, timestamp: str,
                                message: bytes) -> bytes:
    """Build the signed payload for one identity-signature record: sha256(version) ||
    sha256(luggage_id) || sha256(timestamp) || sha256(message). Each variable-length field is
    hashed to a fixed 32 bytes before concatenation - never raw-concatenate variable-length
    strings, which opens a canonicalization-ambiguity hole (e.g. a naive concatenation of
    "ab"+"c" colliding with "a"+"bc")."""
    return (hashlib.sha256(version.encode("utf-8")).digest()
            + hashlib.sha256((luggage_id or "").encode("utf-8")).digest()
            + hashlib.sha256(timestamp.encode("utf-8")).digest()
            + hashlib.sha256(message).digest())


def verify_identity_signature(public_key_hex: str, message: "Passphrase", record: dict) -> bool:
    """Verify a record produced by Luggage.sign_identity() using ONLY a public key - no
    passphrase, no open Luggage, no .lug file required at all. Deliberately a module-level
    function, not a Luggage method: this is the concrete mechanism behind an external,
    low-trust verifier process/device that only ever holds a bare hex public-key string
    (e.g. printed by `cl info <luggage> --identity`), persisted however it likes, never a
    Luggage's passphrase or any of its secrets.

    :param public_key_hex: the identity's raw ML-DSA-87 public key, hex-encoded (5184 hex
      chars - the same string as the signing Luggage's params.luggage_id). Does NOT need to
      match record["luggage_id"] for this call to run - a caller that wants to also check
      "this was signed by the specific identity I expect" should compare public_key_hex ==
      record.get("luggage_id") itself; this function only answers "does this signature
      verify against this public key", on purpose, so a future second-algorithm record
      (see sign_identity's "algorithms" list) could still be checked against a different
      key without this function needing to change.
    :param message: the same bytes (or str) originally passed to sign_identity().
    :param record: the record returned by sign_identity().
    :return: True for a valid signature; False for an invalid one, a tampered/malformed
      record, or any other error (never raises).
    """
    try:
        if "mldsa87" not in record.get("algorithms", []):
            return False
        signature = bytes.fromhex(record["signatures"]["mldsa87"])
        message = message.encode("utf-8") if isinstance(message, str) else bytes(message)
        payload = _identity_signature_payload(
            record["version"], record["luggage_id"], record["timestamp"], message)
        public_key = mldsa.MLDSA87PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        public_key.verify(signature, payload)
        return True
    except Exception:
        return False


def _canonical_record_bytes(record: dict) -> bytes:
    """Deterministic serialization of a dict, used as the `message` the rollback detector
    signs/verifies (see _check_and_update_rollback_detector/_read_rollback_detector) - never
    sent through the AEAD cipher itself."""
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _tree_to_jsonable(node):
    """Recursively convert a model.Dir/model.File tree into a JSON-serializable
    structure. Used only for format_version >= 2 luggages (v1 keeps pickling
    the tree forever, via RestrictedUnpickler)."""
    if isinstance(node, model.Dir):
        return {"type": "dir", "name": node.name,
                "children": [_tree_to_jsonable(c) for c in node.children.values()]}
    else:
        return {"type": "file", "name": node.name, "token_id": node.token_id}


def _tree_from_jsonable(obj, parent=None):
    """Inverse of _tree_to_jsonable: rebuild a model.Dir/model.File tree (with
    .parent links) from the JSON structure produced by it."""
    try:
        node_type = obj["type"]
    except (TypeError, KeyError) as ex:
        raise ValueError("Corrupted tree JSON: missing 'type' field") from ex
    if node_type == "dir":
        d = model.Dir(name=obj["name"], parent=parent, children=[])
        for child_obj in obj["children"]:
            child = _tree_from_jsonable(child_obj, parent=d)
            d.children[child.name] = child
        return d
    elif node_type == "file":
        return model.File(name=obj["name"], parent=parent, token_id=obj["token_id"])
    else:
        raise ValueError(f"Corrupted tree JSON: unknown node type {node_type!r}")


# --- format_version 2 only: node/block wire format -----------------------------------------
#
# A "node" is one physical token_store row. A "block" is one logical header+payload unit; a
# node holds either several packed (non-chained) blocks, or exactly one chained block (see
# FLAG_CHAINED below) - never a mix. This is purely a plaintext-layout concern: everything
# here operates on already-decrypted bytes, so it has no bearing on what format_version 2/1
# luggages do (they never produce or consume this layout at all).
#
# content_type values (ROADMAP.md "structural privacy redesign"):
BLOCK_CONTENT_TYPE_KEYSLOTS = 1
BLOCK_CONTENT_TYPE_INDEX = 2
BLOCK_CONTENT_TYPE_SECRETS = 3
BLOCK_CONTENT_TYPE_TREE = 4
BLOCK_CONTENT_TYPE_FILE = 5
BLOCK_CONTENT_TYPE_DECOY = 6
BLOCK_CONTENT_TYPE_JUMBO_FILE = 7

# flags bit 0: this block is one link of a doubly-linked chain (next_block_id/prev_block_id
# immediately follow the common header) and never shares its node with anything else.
FLAG_CHAINED = 0x01

BLOCK_HEADER_VERSION = 1

# Every node's total decrypted plaintext size (all packed blocks' headers+payloads+padding,
# or one chained block's header+pointers+payload+padding) is always exactly this many bytes -
# empirically verified to stay on one sqlite page (page_size=4096) after AEAD's nonce+tag
# overhead, see ROADMAP.md. A node that needs more than this chains instead of growing.
#
# A node's decrypted bytes always start with one discriminator byte: 1-255 means "this is a
# packed node, and this many blocks are packed into it"; 0 means "this is a chained node" (a
# packed node always has >= 1 block, so 0 is otherwise unused and unambiguous) - the common
# header for its one block, FLAG_CHAINED set, follows immediately.
MAX_BLOCK_SIZE = 4032

# version(1B) + flags(1B) + content_type(1B) + payload_length(4B) + padding_length(4B) +
# reserved(2B), no native struct padding (">").
_BLOCK_COMMON_HEADER = struct.Struct(">BBBIIH")
# next_block_id(8B signed) + prev_block_id(8B signed), present only when FLAG_CHAINED is set.
_BLOCK_CHAIN_POINTERS = struct.Struct(">qq")


class BlockSpec:
    """One logical block, as given to/returned from _pack_node_blocks/_unpack_node_blocks -
    not yet associated with any physical node id."""

    __slots__ = ("content_type", "payload", "chained", "next_block_id", "prev_block_id")

    def __init__(self, content_type: int, payload: bytes, chained: bool = False,
                 next_block_id: int = 0, prev_block_id: int = 0):
        self.content_type = int(content_type)
        self.payload = bytes(payload)
        self.chained = bool(chained)
        self.next_block_id = int(next_block_id)
        self.prev_block_id = int(prev_block_id)

    def __repr__(self):
        return (f"BlockSpec(content_type={self.content_type}, payload=<{len(self.payload)} "
                f"bytes>, chained={self.chained}, next_block_id={self.next_block_id}, "
                f"prev_block_id={self.prev_block_id})")


def _pack_node_blocks(blocks: "list[BlockSpec]", target_total_size: int = MAX_BLOCK_SIZE) -> bytes:
    """Serialize one node's worth of blocks into target_total_size bytes of plaintext,
    padding with random bytes so every node's decrypted size is identical regardless of its
    real content (a decoy, a tiny secret, or a nearly-full block all look the same from
    outside, and even to whoever holds the master key but hasn't inspected content_type).

    Either exactly one chained block (occupying the node alone), or one or more non-chained
    blocks packed together (bounded by a single byte, so at most 255 per node - far above
    any realistic packing density at this block size). Raises ValueError if the real content
    does not fit in target_total_size; the caller is expected to use a chained block instead.
    """
    if not blocks:
        raise ValueError("_pack_node_blocks requires at least one block.")
    if any(b.chained for b in blocks):
        if len(blocks) != 1:
            raise ValueError("A chained block cannot share its node with anything else.")
        block = blocks[0]
        # Leading 0x00 sentinel (see _unpack_node_blocks): a packed node's leading byte is
        # its block_count, always >= 1, so 0 unambiguously marks "this node is chained"
        # instead - otherwise a chained node and a one-block packed node would both be
        # free to start with the same byte value and be indistinguishable.
        fixed_size = 1 + _BLOCK_COMMON_HEADER.size + _BLOCK_CHAIN_POINTERS.size + len(block.payload)
        padding_length = target_total_size - fixed_size
        if padding_length < 0:
            raise ValueError(f"{len(block.payload)}-byte chained block payload does not fit "
                              f"in a {target_total_size}-byte node.")
        header = _BLOCK_COMMON_HEADER.pack(BLOCK_HEADER_VERSION, FLAG_CHAINED, block.content_type,
                                            len(block.payload), padding_length, 0)
        pointers = _BLOCK_CHAIN_POINTERS.pack(block.next_block_id, block.prev_block_id)
        return b"\x00" + header + pointers + block.payload + secrets.token_bytes(padding_length)
    if len(blocks) > 255:
        raise ValueError("At most 255 blocks can be packed into one node.")
    payload_bytes = b"".join(b.payload for b in blocks)
    fixed_size = 1 + len(blocks) * _BLOCK_COMMON_HEADER.size + len(payload_bytes)
    padding_length = target_total_size - fixed_size
    if padding_length < 0:
        raise ValueError(f"{len(blocks)} blocks totalling {len(payload_bytes)} payload bytes "
                          f"do not fit in a {target_total_size}-byte node.")
    headers = bytearray([len(blocks)])
    for i, block in enumerate(blocks):
        this_padding = padding_length if i == len(blocks) - 1 else 0
        headers += _BLOCK_COMMON_HEADER.pack(BLOCK_HEADER_VERSION, 0, block.content_type,
                                              len(block.payload), this_padding, 0)
    return bytes(headers) + payload_bytes + secrets.token_bytes(padding_length)


def _unpack_node_blocks(data: bytes) -> "list[BlockSpec]":
    """Inverse of _pack_node_blocks: recover the real blocks (padding discarded)."""
    if not data:
        raise ValueError("Cannot unpack an empty node.")
    block_count = data[0]
    offset = 1
    headers = []
    chained = block_count == 0
    if chained:
        block_count = 1
    for _ in range(block_count):
        version, flags, content_type, payload_length, padding_length, _reserved = \
            _BLOCK_COMMON_HEADER.unpack_from(data, offset)
        if version != BLOCK_HEADER_VERSION:
            raise ValueError(f"Unsupported block header_version {version}.")
        offset += _BLOCK_COMMON_HEADER.size
        if flags & FLAG_CHAINED:
            next_block_id, prev_block_id = _BLOCK_CHAIN_POINTERS.unpack_from(data, offset)
            offset += _BLOCK_CHAIN_POINTERS.size
        else:
            next_block_id = prev_block_id = 0
        headers.append((content_type, payload_length, padding_length, bool(flags & FLAG_CHAINED),
                        next_block_id, prev_block_id))
    specs = []
    for content_type, payload_length, padding_length, is_chained, next_block_id, prev_block_id in headers:
        payload = data[offset:offset + payload_length]
        offset += payload_length + padding_length
        specs.append(BlockSpec(content_type, payload, chained=is_chained,
                                next_block_id=next_block_id, prev_block_id=prev_block_id))
    return specs


# format_version 2 only: chaining (JumboFile, and any other content_type that outgrows one
# block - see _write_chain). A chained block's payload capacity is MAX_BLOCK_SIZE minus the
# leading discriminator byte, the common header, and the chain pointers (padding_length may
# be 0 - nothing requires a chain link to waste any space). Same formula regardless of which
# content_type is being chained.
_CHAIN_LINK_CHUNK_SIZE = MAX_BLOCK_SIZE - 1 - _BLOCK_COMMON_HEADER.size - _BLOCK_CHAIN_POINTERS.size


def _walk_node_chain(cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", head_node_id: int,
                      format_version: int) -> "list[tuple[int, BlockSpec]]":
    """format_version 2 only: follow a chain starting at head_node_id, returning
    [(node_id, BlockSpec), ...] in order. Works uniformly for an ordinary (non-chained,
    single-block) item too - it just returns the one (head_node_id, spec) pair, since a
    non-chained block's own `chained` flag is False and the loop stops after one hop.

    Cycle-checked, but deliberately NOT length-capped (found live, 2026-10-10: a real file
    a few MB in size already needs more than the originally-added 1024-link cap, since each
    link holds only ~4 KB - that cap made every sufficiently large file import fail with a
    spurious "chain is too long" error): a forged `next_block_id` cycle here would need the
    master key to forge a validly-AEAD-authenticated block in the first place, so cycle
    detection alone (no `_MAX_CHAIN_LINKS`-style ceiling, unlike the necessarily
    unauthenticated keyslots row below, which has no such size guarantee) is enough - there
    is no legitimate upper bound on how large a file's content, and therefore its chain, may
    be."""
    result = []
    seen = set()
    current = head_node_id
    while current is not None:
        if current in seen:
            raise LuggageIntegrityError(f"Chain cycle detected at node {current}.")
        seen.add(current)
        cursor.execute("SELECT token FROM token_store WHERE id = ?", (current,))
        row = cursor.fetchone()
        if row is None:
            raise LuggageIntegrityError(f"Node {current} (part of a chain) is missing.")
        aad = LuggageAEAD.make_aad(current, "node", format_version)
        plaintext = master_aead.decrypt_binary(bytes(row[0]), aad=aad)
        blocks = _unpack_node_blocks(plaintext)
        if len(blocks) != 1:
            raise LuggageIntegrityError(f"Corrupted node {current}: expected exactly one block.")
        block = blocks[0]
        result.append((current, block))
        current = block.next_block_id if block.chained and block.next_block_id != 0 else None
    return result


def _write_chain(cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", link_content_type: int,
                  payload: bytes, format_version: int) -> "list[int]":
    """format_version 2 only: write payload as a chain (FLAG_CHAINED) of as many freshly-drawn
    nodes as needed, every link tagged with link_content_type - the same content_type on
    every link, the convention the plan uses for the central index/keyslots row ("no new
    content_type needed" for a chained Index/Keyslots block). Returns the node ids in chain
    order, head first.

    Each node id is reserved with an empty placeholder row immediately after being drawn -
    before any are filled in with real (linked) content - so a later draw in this same chain
    can never collide with an earlier, not-yet-finalized link (mirrors the existing
    draw-then-immediately-insert pattern _v2_write_item_with_decoys already uses for decoys).
    """
    chunks = [payload[i:i + _CHAIN_LINK_CHUNK_SIZE]
              for i in range(0, len(payload), _CHAIN_LINK_CHUNK_SIZE)] or [b""]
    node_ids = []
    for _ in chunks:
        node_ids.append(_draw_random_node_id(cursor))
        cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)", (node_ids[-1], b""))
    for i, (node_id, chunk) in enumerate(zip(node_ids, chunks)):
        next_id = node_ids[i + 1] if i + 1 < len(node_ids) else 0
        prev_id = node_ids[i - 1] if i > 0 else 0
        block = BlockSpec(link_content_type, chunk, chained=True,
                           next_block_id=next_id, prev_block_id=prev_id)
        plaintext = _pack_node_blocks([block])
        aad = LuggageAEAD.make_aad(node_id, "node", format_version)
        cursor.execute("UPDATE token_store SET token = ? WHERE id = ?",
                       (master_aead.encrypt_binary(plaintext, aad=aad), node_id))
    return node_ids


def _write_jumbo_chain(cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", payload: bytes,
                        format_version: int) -> "list[int]":
    """format_version 2 only: write payload as a JumboFile chain (BLOCK_CONTENT_TYPE_JUMBO_FILE
    on every link, not BLOCK_CONTENT_TYPE_FILE) - File is the one content_type with its own
    dedicated chained-variant name instead of reusing the plain type on chain links, per the
    plan's own naming. A thin wrapper around _write_chain, kept as its own name since
    existing code/tests call it directly."""
    return _write_chain(cursor, master_aead, BLOCK_CONTENT_TYPE_JUMBO_FILE, payload, format_version)


def _write_node_or_chain(cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", content_type: int,
                          payload: bytes, format_version: int) -> "list[int]":
    """format_version 2 only: write payload as a single packed block if it fits in one node,
    otherwise as a chain - BLOCK_CONTENT_TYPE_FILE chains as JumboFile (its own dedicated
    chained content_type, _write_jumbo_chain); every other content_type (Secrets, Tree, ...)
    chains with the SAME content_type on every link (_write_chain), matching how the plan
    says the central index/keyslots row chain. Found needed in practice, not just in theory:
    a real Luggage with hundreds of secrets blew past one block's 4032 bytes on an ordinary
    `secret import`, well before any file ever needed chaining. Returns the node id(s)
    written, head first."""
    try:
        plaintext = _pack_node_blocks([BlockSpec(content_type, payload)])
    except ValueError:
        if content_type == BLOCK_CONTENT_TYPE_FILE:
            return _write_jumbo_chain(cursor, master_aead, payload, format_version)
        return _write_chain(cursor, master_aead, content_type, payload, format_version)
    new_id = _draw_random_node_id(cursor)
    aad = LuggageAEAD.make_aad(new_id, "node", format_version)
    cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)",
                   (new_id, master_aead.encrypt_binary(plaintext, aad=aad)))
    return [new_id]


def _draw_random_node_id(cursor: sqlite3.Cursor) -> int:
    """Draw a fresh, unused token_store row id for format_version 2's random-everything-else
    scheme: the full signed 64-bit INTEGER PRIMARY KEY range, excluding the three reserved
    anchors -1 (params), 0 (keyslots) and 1 (index) - so |id| >= 2 is fair game, including
    2 and -2 themselves (explicitly not reserved). Collision-checked against what is actually
    on disk right now, not against any in-memory bookkeeping, since that is the only source
    of truth for which ids are taken."""
    while True:
        candidate = secrets.randbits(64) - 2 ** 63
        if candidate in (-1, 0, 1):
            continue
        cursor.execute("SELECT 1 FROM token_store WHERE id = ?", (candidate,))
        if cursor.fetchone() is None:
            return candidate


class CentralIndex:
    """format_version 2 only: owns node id=1, the central index - the root of the pointer
    chain to everywhere else. Absorbs the manifest fields format_version 2 used to have
    (generation/nonce_counter/last_compacted_generation/keyslots_digest - format_version 2
    and its own manifest row/helpers have since been removed entirely, see ROADMAP.md) plus
    the "items" map (a logical item id -> (node_id, block_index) resolution - see ROADMAP.md's
    structural privacy redesign) and all_node_ids (every id in token_store except -1/0/1, real
    content AND decoys - the full inventory _v2_verify_index_matches_disk checks, generalized
    to not reveal real/decoy status by omission).

    Wired into every real format_version 2 open/create/read/write path.

    Chains across additional, randomly-id'd nodes (FLAG_CHAINED, every link still
    content_type=Index, no separate "JumboIndex" type needed - same convention as the
    keyslots row's own chaining) if the JSON payload outgrows one MAX_BLOCK_SIZE node - the
    head always stays at the fixed id=1 anchor; only continuation links get random ids.
    Unlike the keyslots row (plaintext by necessity), every link here is AEAD-encrypted like
    any other node, since the index's own content (every item's location) is sensitive.
    Found genuinely needed in practice, not just in theory: importing enough files grows
    `items`/`all_node_ids` past one block well before Secrets or Tree typically would.
    """

    index_id = 1

    def __init__(self, generation: int = 0, nonce_counter: int = 0,
                 last_compacted_generation: int = 0, keyslots_digest: str = "",
                 all_node_ids: list = None, items: dict = None, decoy_node_ids: list = None,
                 pending_removals: int = 0):
        # Removals since the file was last rebuilt (see Luggage._compact_after_data_removal). Older versions drop it.
        self.pending_removals = pending_removals if type(pending_removals) is int and pending_removals > 0 else 0
        self.generation = generation
        self.nonce_counter = nonce_counter
        self.last_compacted_generation = last_compacted_generation
        self.keyslots_digest = keyslots_digest
        self.all_node_ids = list(all_node_ids) if all_node_ids is not None else []
        self.items = dict(items) if items is not None else {}
        # Which rows are decoys, so that a write can pick some without reading all the others. None: not known (the
        # Luggage was last written by a cryptoluggage without this list, which drops fields it does not know), and the
        # next content write works it out. Only a hint, never trusted: see Luggage._v2_delete_if_decoy.
        self.decoy_node_ids = ([node_id for node_id in decoy_node_ids if type(node_id) is int]
                               if isinstance(decoy_node_ids, list) else None)

    def to_jsonable(self) -> dict:
        result = {"format": "cryptoluggage-index-v1",
                  "generation": self.generation,
                  "nonce_counter": self.nonce_counter,
                  "last_compacted_generation": self.last_compacted_generation,
                  "keyslots_digest": self.keyslots_digest,
                  "all_node_ids": sorted(self.all_node_ids),
                  "items": self.items}
        if self.decoy_node_ids is not None:
            result["decoy_node_ids"] = sorted(self.decoy_node_ids)
        if self.pending_removals:
            result["pending_removals"] = self.pending_removals
        return result

    @classmethod
    def from_jsonable(cls, obj: dict) -> "CentralIndex":
        if not isinstance(obj, dict) or obj.get("format") != "cryptoluggage-index-v1":
            raise LuggageIntegrityError(
                f"Unrecognized central index format {obj.get('format') if isinstance(obj, dict) else obj!r}.")
        return cls(generation=obj["generation"], nonce_counter=obj["nonce_counter"],
                   last_compacted_generation=obj["last_compacted_generation"],
                   keyslots_digest=obj["keyslots_digest"], all_node_ids=obj["all_node_ids"],
                   items=obj["items"], decoy_node_ids=obj.get("decoy_node_ids"),
                   pending_removals=obj.get("pending_removals", 0))

    def dumps(self) -> bytes:
        return json.dumps(self.to_jsonable(), sort_keys=True).encode("utf-8")

    @classmethod
    def loads(cls, data: bytes) -> "CentralIndex":
        return cls.from_jsonable(json.loads(data.decode("utf-8")))

    @classmethod
    def _walk_chain(cls, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD",
                    format_version: int) -> "list[tuple[int, BlockSpec]]":
        """Like the module-level _walk_node_chain, but AAD-role-aware specifically for the
        index: the head (id=1) uses role "index" - unchanged from before chaining support
        existed, so an already-written single-block index (every format_version 2 Luggage
        created before this landed) stays readable - while any continuation link uses role
        "node", the same convention every other random-id node already uses. Cannot reuse
        _walk_node_chain directly: it hardcodes role "node" for every link, head included.

        Cycle-checked, but deliberately NOT length-capped - same reasoning as
        _walk_node_chain's own guard above (found live, 2026-10-10: a many-file import's
        index legitimately needs more links than a fixed cap would allow; cycle detection
        alone is enough since a forged cycle would need the master key to forge a validly-
        AEAD-authenticated block in the first place)."""
        result = []
        seen = set()
        current = cls.index_id
        first = True
        while current is not None:
            if current in seen:
                raise LuggageIntegrityError(f"Central index: chain cycle detected at node {current}.")
            seen.add(current)
            cursor.execute("SELECT token FROM token_store WHERE id = ?", (current,))
            row = cursor.fetchone()
            if row is None:
                raise LuggageIntegrityError(f"Central index node {current} is missing.")
            role = "index" if first else "node"
            aad = LuggageAEAD.make_aad(current, role, format_version)
            plaintext = master_aead.decrypt_binary(bytes(row[0]), aad=aad)
            blocks = _unpack_node_blocks(plaintext)
            if len(blocks) != 1:
                raise LuggageIntegrityError(f"Corrupted central index node {current}.")
            block = blocks[0]
            result.append((current, block))
            current = block.next_block_id if block.chained and block.next_block_id != 0 else None
            first = False
        return result

    @classmethod
    def _pack_chain(cls, cursor: sqlite3.Cursor, payload: bytes) -> dict:
        """Split payload across chained links, head FIXED at index_id (1), continuation
        links at freshly-drawn random ids - mirrors _pack_keyslots_row_chain's head-stays-
        fixed pattern, generalized to multiple links. Returns {node_id: plaintext_bytes}.

        Each continuation link's id is reserved with an empty placeholder row immediately
        after being drawn - before the next one is drawn - so a later draw in this same
        chain can never collide with an earlier, not-yet-finalized one (mirrors
        _write_chain's own draw-then-immediately-insert pattern; write() below always
        INSERT OR REPLACEs these placeholders with real content right after)."""
        chunks = [payload[i:i + _CHAIN_LINK_CHUNK_SIZE]
                  for i in range(0, len(payload), _CHAIN_LINK_CHUNK_SIZE)] or [b""]
        link_ids = [cls.index_id]
        for _ in chunks[1:]:
            new_id = _draw_random_node_id(cursor)
            cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)", (new_id, b""))
            link_ids.append(new_id)
        result = {}
        for i, (link_id, chunk) in enumerate(zip(link_ids, chunks)):
            next_id = link_ids[i + 1] if i + 1 < len(link_ids) else 0
            prev_id = link_ids[i - 1] if i > 0 else 0
            block = BlockSpec(BLOCK_CONTENT_TYPE_INDEX, chunk, chained=True,
                               next_block_id=next_id, prev_block_id=prev_id)
            result[link_id] = _pack_node_blocks([block])
        return result

    def write(self, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", format_version: int) -> None:
        """Encrypt and (re)write this index to node id=1 as a whole (never patched in place,
        same rule every node follows) - chaining across additional nodes if it no longer
        fits in one (see the class docstring). Any OLD chain's continuation links (if the
        index was previously bigger, or random ids differ) are deleted first - mirrors
        _v2_write_keyslots's own old-chain cleanup."""
        cursor.execute("SELECT 1 FROM token_store WHERE id = ?", (self.index_id,))
        old_chain_ids = ([node_id for node_id, _spec in
                         self._walk_chain(cursor, master_aead, format_version)]
                        if cursor.fetchone() is not None else [])
        payload = self.dumps()
        try:
            plaintexts_by_id = {self.index_id:
                                _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_INDEX, payload)])}
        except ValueError:
            plaintexts_by_id = self._pack_chain(cursor, payload)
        for old_id in old_chain_ids:
            if old_id not in plaintexts_by_id:
                cursor.execute("DELETE FROM token_store WHERE id = ?", (old_id,))
        for link_id, link_plaintext in plaintexts_by_id.items():
            role = "index" if link_id == self.index_id else "node"
            aad = LuggageAEAD.make_aad(link_id, role, format_version)
            token = master_aead.encrypt_binary(link_plaintext, aad=aad)
            cursor.execute("INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                           (link_id, token))

    @classmethod
    def read(cls, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", format_version: int) -> "CentralIndex":
        links = cls._walk_chain(cursor, master_aead, format_version)
        if any(spec.content_type != BLOCK_CONTENT_TYPE_INDEX for _node_id, spec in links):
            raise LuggageIntegrityError("Corrupted central index block.")
        payload = b"".join(spec.payload for _node_id, spec in links)
        return cls.loads(payload)


# format_version 2 only: the keyslots row (fixed node id 0 - see _v2_keyslots_id below) wrapped
# in the same node/block envelope as everything else, so its SIZE no longer reveals the slot
# count/shape the way format_version 1's bare JSON row does. Still fully unencrypted by
# necessity (the master key is not known yet when an unlock attempt starts) - only the row's
# size is hidden here, not its content.
def _pack_keyslots_row(slots: list, cursor: sqlite3.Cursor = None,
                       target_total_size: int = MAX_BLOCK_SIZE) -> bytes:
    """Pack slots into a single MAX_BLOCK_SIZE block if it fits. If it does not, chains
    across additional PLAINTEXT nodes (see _pack_keyslots_row_chain) - cursor is then
    required, to draw the continuation links' node ids; omitting it in that case raises
    ValueError exactly as before chaining existed (a caller with no cursor, e.g. a test
    exercising the pure single-block primitive, gets the same clean failure it always has).
    Returns the HEAD node's bytes only (what the caller stores at id=0); any continuation
    links are inserted into token_store directly, as a side effect, via cursor."""
    payload = json.dumps(slots).encode("utf-8")
    try:
        return _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_KEYSLOTS, payload)],
                                  target_total_size=target_total_size)
    except ValueError:
        if cursor is None:
            raise
        return _pack_keyslots_row_chain(cursor, payload, target_total_size)


def _pack_keyslots_row_chain(cursor: sqlite3.Cursor, payload: bytes,
                             target_total_size: int) -> bytes:
    """format_version 2 only: the chained case _pack_keyslots_row falls back to once the
    keyslot array no longer fits in one block - the same FLAG_CHAINED mechanism
    _write_jumbo_chain uses for file content, but entirely in the clear (no AEAD at all): a
    keyslots row must stay readable before the master key is known regardless of how many
    physical rows it spans (the whole reason it was ever plaintext in the first place).

    The chain-end sentinel (next_block_id == 0) stays unambiguous even though the HEAD link
    legitimately lives AT id 0: _draw_random_node_id never assigns 0 to a continuation link
    (it excludes -1/0/1), so a next_block_id of 0 can only ever mean "no further link."
    """
    chunk_size = target_total_size - 1 - _BLOCK_COMMON_HEADER.size - _BLOCK_CHAIN_POINTERS.size
    chunks = [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)]
    link_ids = [0] + [_draw_random_node_id(cursor) for _ in chunks[1:]]
    # Reserve each continuation link's row immediately after drawing its id (mirrors
    # _write_jumbo_chain's own draw-then-immediately-insert pattern), so a later draw in
    # this same chain can never collide with an earlier, not-yet-finalized one.
    for link_id in link_ids[1:]:
        cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)", (link_id, b""))
    head_bytes = None
    for i, (link_id, chunk) in enumerate(zip(link_ids, chunks)):
        next_id = link_ids[i + 1] if i + 1 < len(link_ids) else 0
        prev_id = link_ids[i - 1] if i > 0 else 0
        block = BlockSpec(BLOCK_CONTENT_TYPE_KEYSLOTS, chunk, chained=True,
                           next_block_id=next_id, prev_block_id=prev_id)
        link_bytes = _pack_node_blocks([block], target_total_size=target_total_size)
        if link_id == 0:
            head_bytes = link_bytes
        else:
            cursor.execute("UPDATE token_store SET token = ? WHERE id = ?",
                           (link_bytes, link_id))
    return head_bytes


def _unpack_keyslots_row(data: bytes) -> list:
    """Inverse of _pack_keyslots_row for the single-block (non-chained) case - data is one
    node's already-read bytes. For a row that may be chained, use
    _read_keyslots_row_chain/_unpack_keyslots_row_chain instead, which follow next_block_id
    via a cursor rather than assuming everything is in one block."""
    blocks = _unpack_node_blocks(data)
    if len(blocks) != 1 or blocks[0].content_type != BLOCK_CONTENT_TYPE_KEYSLOTS:
        raise LuggageIntegrityError("Corrupted format_version 2 keyslots row.")
    return json.loads(blocks[0].payload.decode("utf-8"))


# Used ONLY by the keyslots-row chain walker below - a generous but FINITE bound on how many
# links that one specific chain may have. Purely a defense-in-depth guard against a corrupted
# or maliciously crafted next_block_id cycle (or an absurdly long one) turning an unlock
# attempt into an infinite loop / unbounded memory growth - found live by an audit, reproduced
# against the keyslots row specifically, which is walked with NO passphrase at all (before any
# authentication happens), so a length ceiling is worth having there even though cycle
# detection alone already prevents an infinite loop. 1024 is far above any realistic keyslots
# chain (max_keyslots_row_bytes's own 1 MiB ceiling implies at most a few hundred links).
#
# Deliberately NOT used by _walk_node_chain or CentralIndex._walk_chain (both AEAD-protected,
# so a cycle there would need the master key to forge in the first place - cycle detection
# alone is enough for them): an earlier version of this constant WAS shared across all three,
# and immediately broke on a real multi-megabyte file import (2026-10-10, found live by the
# owner) - a JumboFile chain link holds only ~4 KB, so even a modest few-MB file needs more
# than 1024 links, and there is no legitimate upper bound on file/secrets/index content size
# to cap against. See ROADMAP.md.
_MAX_CHAIN_LINKS = 1024


def _read_keyslots_row_chain(cursor: sqlite3.Cursor,
                             head_node_id: int = 0) -> "list[tuple[int, BlockSpec]]":
    """format_version 2 only: walk the (optionally chained) PLAINTEXT keyslots row starting
    at head_node_id (0, the fixed anchor) and return [(node_id, BlockSpec), ...] in order -
    no AEAD, mirrors _walk_node_chain's structure exactly, minus the decrypt step (a
    keyslots row is always plaintext, chained or not).

    Bounded and cycle-checked (see _MAX_CHAIN_LINKS) - this walk happens with NO passphrase
    at all (e.g. `fido2_keyslots_present`/`tpm_keyslots_present`, tried automatically before
    ever prompting), so a `next_block_id` cycle or absurd chain length here is reachable by
    anyone with write access to the file but no passphrase, not just someone who already
    has it. Also rejects a non-head link with an EMPTY payload: the chunking logic that
    builds a legitimate chain never produces one (only a single-link chain's own head can
    legitimately be empty), so one appearing on a continuation link means a bogus link was
    appended - found live by an audit: appending such a link after the real chain leaves the
    reassembled JSON/digest unchanged (the empty payload contributes nothing), so the
    disk-tampering check's own chain-walk-based exclusion logic would otherwise treat the
    injected row as a legitimate part of the chain and never flag it as an \"extra row\"."""
    result = []
    seen = set()
    current = head_node_id
    first = True
    while current is not None:
        if current in seen:
            raise LuggageIntegrityError(
                f"format_version 2 keyslots row: chain cycle detected at node {current}.")
        if len(seen) >= _MAX_CHAIN_LINKS:
            raise LuggageIntegrityError(
                "format_version 2 keyslots row: chain is too long (possibly corrupted or "
                "tampered with).")
        seen.add(current)
        cursor.execute("SELECT token FROM token_store WHERE id = ?", (current,))
        row = cursor.fetchone()
        if row is None:
            raise LuggageIntegrityError(f"format_version 2 keyslots row (node {current}) is missing.")
        try:
            blocks = _unpack_node_blocks(bytes(row[0]))
        except struct.error as ex:
            raise LuggageIntegrityError(
                f"Corrupted format_version 2 keyslots row (node {current}): {ex}") from ex
        if len(blocks) != 1 or blocks[0].content_type != BLOCK_CONTENT_TYPE_KEYSLOTS:
            raise LuggageIntegrityError("Corrupted format_version 2 keyslots row.")
        block = blocks[0]
        if not first and not block.payload:
            raise LuggageIntegrityError(
                f"format_version 2 keyslots row: continuation link (node {current}) has an "
                f"empty payload - a legitimate chain never produces one; this row may have "
                f"been injected by someone with write access to the file but not the "
                f"passphrase.")
        result.append((current, block))
        current = block.next_block_id if block.chained and block.next_block_id != 0 else None
        first = False
    return result


def _read_keyslots_row_chain_ids(cursor: sqlite3.Cursor, head_node_id: int = 0) -> "list[int]":
    """The node ids alone (head plus any continuation links) - what a caller needs to clean
    up an old chain before overwriting it, or to exclude from a disk-tampering inventory
    check."""
    return [node_id for node_id, _spec in _read_keyslots_row_chain(cursor, head_node_id)]


def _unpack_keyslots_row_chain(cursor: sqlite3.Cursor, head_node_id: int = 0) -> list:
    """Cursor-based inverse of _pack_keyslots_row: walks the full chain (one link if not
    chained at all) and parses the reassembled JSON.

    Size-capped BEFORE json.loads (found live, 2026-10-10): _read_keyslots_row_chain's own
    _MAX_CHAIN_LINKS cap bounds this to a few MB, much looser than Luggage's own
    max_keyslots_row_bytes (1 MiB, enforced on the WRITE side by _v2_write_keyslots) - without
    this check here too, a tampered file with write access but no passphrase could still
    force a multi-MB JSON parse on every open attempt, the exact class of cheap-parse-first
    check max_keyslots_row_bytes exists for in the first place (see _parse_keyslots, the
    v1-era equivalent this mirrors)."""
    links = _read_keyslots_row_chain(cursor, head_node_id)
    payload = b"".join(spec.payload for _node_id, spec in links)
    if len(payload) > Luggage.max_keyslots_row_bytes:
        raise LuggageIntegrityError(
            f"This Luggage's keyslot row is {len(payload)} bytes, over the "
            f"{Luggage.max_keyslots_row_bytes}-byte limit - refusing to parse it. The file "
            f"may be corrupted or tampered with.")
    return json.loads(payload.decode("utf-8"))


class SecretsDict(sortedcontainers.SortedDict):
    def __init__(self, luggage, *args, **kwargs):
        # Held as a weakref so this back-reference does not form a reference cycle with the
        # owning Luggage (which would delay Luggage.__del__/close() until the next cyclic GC
        # pass instead of running deterministically via refcounting).
        self._luggage_ref = weakref.ref(luggage)
        super().__init__(*args, **kwargs)

    @property
    def luggage(self):
        luggage = self._luggage_ref()
        if luggage is None:
            raise ReferenceError("The Luggage owning this SecretsDict no longer exists.")
        return luggage

    def __repr__(self):
        # Contents (and even names) are redacted so an uncaught exception, log line, or
        # debugger printing a SecretsDict does not leak plaintext secrets into stderr/logs/
        # shell history - sortedcontainers.SortedDict's own __repr__ would otherwise show
        # every key/value pair verbatim.
        return f"<SecretsDict: {len(self)} secret{'s' if len(self) != 1 else ''}>"

    __str__ = __repr__

    def __setitem__(self, key, value):
        luggage = self.luggage
        # Refused here, before anything that would roll back: a rollback would take what is pending with it.
        luggage._refuse_unfinished_write()
        had_key = key in self
        old_value = self.get(key)
        super().__setitem__(key, value)
        luggage._forget_written()
        try:
            self.write_to_db(commit=True)
        except BaseException:
            # A failed or interrupted write must leave NOTHING changed, on disk or in memory (write_to_db has rolled
            # back; memory is undone here unless the write did reach the file).
            if luggage._discard_failed_write():
                if had_key:
                    super().__setitem__(key, old_value)
                else:
                    super().__delitem__(key)
            raise
        if had_key:
            luggage._compact_after_data_removal()
        else:
            luggage._maybe_auto_compact()

    def __delitem__(self, key):
        luggage = self.luggage
        luggage._refuse_unfinished_write()
        old_value = self[key]
        super().__delitem__(key)
        luggage._forget_written()
        try:
            self.write_to_db(commit=True)
        except BaseException:
            # Same reasoning as __setitem__ above.
            if luggage._discard_failed_write():
                super().__setitem__(key, old_value)
            raise
        luggage._compact_after_data_removal()

    def set_many(self, new_values: dict) -> None:
        """Set several secrets with ONE write, all or nothing. Setting them one at a time rewrites all the secrets and
        the central index once per secret, which for many secrets, or in a big Luggage, takes minutes or worse."""
        if not new_values:
            return
        luggage = self.luggage
        luggage._refuse_unfinished_write()
        previous = {name: self[name] for name in new_values if name in self}
        luggage._forget_written()
        try:
            for name, value in new_values.items():
                super().__setitem__(name, value)
            self.write_to_db(commit=True)
        except BaseException:
            if luggage._discard_failed_write():
                for name in new_values:
                    if name in previous:
                        super().__setitem__(name, previous[name])
                    elif name in self:
                        super().__delitem__(name)
            raise
        if previous:
            luggage._compact_after_data_removal()
        else:
            luggage._maybe_auto_compact()

    def write_to_db(self, commit=True):
        """Write all the secrets to the database.

        :param commit: if False, the transaction is the caller's: it is left open for the caller to commit, and until
          then every other write of this Luggage is refused. A failure here undoes only what this call did.
        """
        luggage = self.luggage
        if luggage.params.format_version == 2:
            luggage._v2_refuse_during_import()
        with (luggage._write_transaction() if commit else luggage._within_callers_transaction()) as cursor:
            if luggage.params.format_version == 2:
                luggage._v2_write_item("secrets", BLOCK_CONTENT_TYPE_SECRETS, self.dumps(), cursor=cursor)
            else:
                token = luggage.encrypt_row(luggage.secrets_id, self.dumps())
                luggage._v1_written = (luggage.secrets_id, token)
                cursor.execute("REPLACE INTO token_store (id, token) VALUES (?, ?)", (luggage.secrets_id, token))

    def dumps(self):
        # format_version >= 2 luggages store secrets as JSON instead of pickle (item 9):
        # decrypt_row already authenticates the ciphertext (AES-GCM), but avoiding pickle
        # for the plaintext payload removes a latent deserialization-RCE surface even in
        # the residual case where an attacker has recovered the master key out-of-band
        # (e.g. offline-cracked a weak passphrase) and plants a tampered file back for the
        # legitimate user to reopen. v1 keeps pickling forever, unconditionally.
        #
        # format_version 2: each value is a plain string, stored as a JSON object.
        if self.luggage.params.format_version == 2:
            for name, value in self.items():
                if not isinstance(value, str):
                    raise TypeError(
                        f"format_version 2 secrets must be strings, got "
                        f"{type(value).__name__} for {name!r}.")
            return json.dumps(dict(self)).encode("utf-8")
        return pickle.dumps(dict(self))

    @staticmethod
    def read_from_db(luggage):
        """Read the secrets dict from the luggage's encrypted database.
        Also update luggage._secrets."""
        try:
            cursor = luggage.db_conn.cursor()
        except AttributeError as ex:
            if luggage.db_conn is None:
                raise LuggageClosedError()
            else:
                raise ex

        if luggage.params.format_version == 2:
            luggage._secrets = SecretsDict(luggage=luggage)
            payload = luggage._v2_read_item("secrets", BLOCK_CONTENT_TYPE_SECRETS)
            try:
                raw_dict = json.loads(payload.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as ex:
                raise BadPasswordOrCorruptedException(
                    "Could not JSON-decode the secrets dict.") from ex
            if not isinstance(raw_dict, dict):
                raise BadPasswordOrCorruptedException("Loaded secrets is not a dict")
            try:
                if not all(isinstance(value, str) for value in raw_dict.values()):
                    raise TypeError("a secret is not a string")
                secrets_dict = dict(raw_dict)
            except TypeError as ex:
                raise BadPasswordOrCorruptedException(
                    "Could not decode the stored secrets as text.") from ex
            luggage._secrets.update(secrets_dict)
            return luggage._secrets

        # Load encrypted secrets (format_version 1 only - format_version 2 already returned
        # above).
        for secrets_token, in cursor.execute(r"SELECT token FROM token_store"
                                             f" WHERE id={luggage.secrets_id:d}"):
            luggage._secrets = SecretsDict(luggage=luggage)
            decrypted = luggage.decrypt_row(luggage.secrets_id, secrets_token)
            secrets_dict = restricted_loads(decrypted)
            if not isinstance(secrets_dict, dict):
                raise pickle.UnpicklingError("Loaded secrets is not a dict")
            luggage._secrets.update(secrets_dict)
            return luggage._secrets
        else:
            raise ValueError(f"Could not find parameter entry "
                             f"id#{luggage.secrets_id}. Corrupted Luggage?")


def _drop_empty_folders(created: list) -> None:
    """Take out of the tree in memory the folders listed as (parent, name, folder), in the order they were created (see
    EncryptedFS.dir_from_parents), that hold nothing."""
    for parent, name, folder in reversed(created):
        if not folder.children and parent.children.get(name) is folder:
            del parent.children[name]


# compact() builds its copy in a directory of this prefix next to the Luggage. A killed process leaves it there, a whole
# encrypted copy that can hold content deleted since. For Luggage._remove_compaction_leftovers to prove what it may
# delete, the directory holds a record, encrypted with the master key, that stays locked while its maker runs. It is
# there before the copy is, and goes after it. It names the directory by name, inode number and host: what a synced
# folder or a hand-made copy shows elsewhere is another directory (and a lock says nothing about other machines).
_COMPACT_DIR_PREFIX = ".cryptoluggage-compact-"
_COMPACT_RECORD_NAME = ".compaction-record"


def _compaction_record_aad() -> bytes:
    return LuggageAEAD.make_aad(0, "compaction-record", 2)


class _HeldDirectory:
    """One particular directory, for looking into and removing files from. Whoever can write to its parent can put a
    symbolic link or another directory under its name at any moment: so it is opened without following links, accepted
    only if it is the very directory expected, and everything is then done relative to what was opened, never by path.
    Where the platform cannot do that (Windows), the name is checked again before each use."""

    _BY_DESCRIPTOR = (hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW") and os.listdir in os.supports_fd
                      and {os.open, os.stat, os.unlink} <= os.supports_dir_fd)

    def __init__(self, path: str, expected: os.stat_result):
        """:raises OSError: if what is at path is not the directory `expected` (an lstat result) describes."""
        self.path, self.expected, self.fd = path, expected, None
        if self._BY_DESCRIPTOR:
            self.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            self._check(os.fstat(self.fd) if self.fd is not None else os.lstat(path))
        except BaseException:
            self.close()
            raise

    def _check(self, found: os.stat_result) -> None:
        if not stat.S_ISDIR(found.st_mode) or (found.st_dev, found.st_ino) != (self.expected.st_dev,
                                                                              self.expected.st_ino):
            raise OSError(f"{self.path} is no longer the same directory")

    def _where(self, name: str) -> dict:
        if self.fd is not None:
            return {"path": name, "dir_fd": self.fd}
        self._check(os.lstat(self.path))
        return {"path": os.path.join(self.path, name)}

    def names(self) -> list:
        if self.fd is not None:
            return os.listdir(self.fd)
        self._check(os.lstat(self.path))
        return os.listdir(self.path)

    def lstat(self, name: str) -> os.stat_result:
        return os.stat(follow_symlinks=False, **self._where(name))

    def open(self, name: str, flags: int) -> int:
        return os.open(flags=flags, **self._where(name))

    def unlink(self, name: str) -> None:
        os.unlink(**self._where(name))

    def remove_if_empty(self) -> None:
        """rmdir never follows a link and never takes anything with it; still, only while the name means this one."""
        self._check(os.lstat(self.path))
        os.rmdir(self.path)

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def _claim_new_compaction_dir(directory: str) -> os.stat_result:
    """What compact() records as the directory that mkdtemp has just made for it, and may later empty and remove. Whoever
    can write to the parent can put something else under the name at once: so the directory is opened right away, never
    through a link, and accepted only if it is empty and, where the system keeps owners, this user's. Its mode is not
    required: file systems without POSIX modes (FAT, some network mounts) do not show the 0700 mkdtemp asked for.

    :return: the stat result of what was opened.
    :raises LuggageIntegrityError: otherwise (OSError when it cannot even be opened so); nothing there is touched."""
    descriptor = None
    if _HeldDirectory._BY_DESCRIPTOR:
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        found = os.lstat(directory) if descriptor is None else os.fstat(descriptor)
        ours = os.name != "posix" or found.st_uid == os.geteuid()
        if not (stat.S_ISDIR(found.st_mode) and ours
                and not os.listdir(directory if descriptor is None else descriptor)):
            raise LuggageIntegrityError(
                f"{directory}, just made for the compacted copy, is not an empty directory of this user. Nothing was "
                f"compacted, and nothing there was touched.")
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return found


def _remove_own_compaction_dir(directory: str, made: os.stat_result) -> None:
    """Remove the directory compact() has just made (`made` is from _claim_new_compaction_dir), the record last, so that
    what is left if this is cut short can still be recognised. Nothing is touched if another one has taken its name.
    Errors are ignored."""
    try:
        held = _HeldDirectory(directory, made)
    except OSError:
        return
    try:
        for name in sorted(held.names(), key=lambda name: name == _COMPACT_RECORD_NAME):
            held.unlink(name)
        held.remove_if_empty()
    except OSError:
        pass
    finally:
        held.close()


class _ImportBatchState:
    """The pending part of an EncryptedFS._import_batch: files whose rows are in the open transaction."""

    def __init__(self, max_files: float, max_bytes: float):
        self.max_files, self.max_bytes = max_files, max_bytes
        self.reset()

    def reset(self):
        self.index = None           # the CentralIndex while rows are pending, not yet written
        self.rows = []              # the ids of the pending rows
        self.added = []             # (parent Dir, name) of each file added to the tree since the last commit
        self.new_folders = []       # (parent Dir, name, Dir) of each folder created in the tree since the last commit
        self.bytes = 0
        self.tree_changed = False   # the tree changed in memory without a file (an empty folder)


class EncryptedFS(model.Dir):
    """Provide access to the encrypted filesystem of a Luggage
    """

    def __init__(self, luggage: "Luggage", root: model.Dir = None):
        """
        :param luggage: open luggage
        :param root: root directory for this EncryptedFS
        """
        # Held as a weakref for the same reason as SecretsDict._luggage_ref above.
        self._luggage_ref = weakref.ref(luggage)
        cursor = self.luggage.db_conn.cursor()
        if root is None and self.luggage.params.format_version == 2:
            payload = self.luggage._v2_read_item("tree", BLOCK_CONTENT_TYPE_TREE)
            try:
                root_obj = _tree_from_jsonable(json.loads(payload.decode("utf-8")))
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as ex:
                raise BadPasswordOrCorruptedException(
                    "Could not JSON-decode the encrypted filesystem tree.") from ex
            if not isinstance(root_obj, model.Dir):
                raise pickle.UnpicklingError("Loaded root is not a Dir")
            self.root = root_obj
        elif root is None:
            # format_version 1 only - format_version 2 already returned above.
            for root_node_token, in cursor.execute(r"SELECT token FROM token_store"
                                                   f" WHERE id={self.luggage.root_folder_id:d}"):
                decrypted = self.luggage.decrypt_row(self.luggage.root_folder_id, root_node_token)
                root_obj = restricted_loads(decrypted)
                if not isinstance(root_obj, model.Dir):
                    raise pickle.UnpicklingError("Loaded root is not a Dir")
                self.root = root_obj
                break
            else:
                raise BadPasswordOrCorruptedException(f"Could not find parameter entry id{self.secrets_id}.")
        else:
            self.root = root

    @property
    def luggage(self):
        luggage = self._luggage_ref()
        if luggage is None:
            raise ReferenceError("The Luggage owning this EncryptedFS no longer exists.")
        return luggage

    @property
    def children(self):
        return self.root.children

    @property
    def name(self):
        return self.root.name

    @name.setter
    def name(self, new_value):
        self.root.name = new_value

    @property
    def parent(self):
        return self.root.parent

    @parent.setter
    def parent(self, new_value):
        self.root.parent = new_value

    def insert_disk_file(self, virtual_path, file_or_path, cursor=None):
        """Insert a file from disk into the luggage's encrypted filesystem.

        :param virtual_path: a str-like object that points to a file in the Luggage's
          virtual (encrypted) filesystem or an existing dir. Example paths are:
                /a.txt
                a.txt
          A file named a.txt at the luggage's root.
                /a/b/c.bin
                a/b/c.bin
          file named c.bin under b; b is a subdir of a;
          a is a subdir of the luggage's root.
        :param value: a str-like object with the input file's path, or an open file-like
            object that can be read()
        :param cursor: if None, a cursor is created from the current connection
          to the db, and changes are commited after insertion. If not None,
          this cursor is used and changes are NOT commited (until they are, every other
          write of this Luggage is refused; if this call fails, only what it did is undone).
        """
        if cursor is None and self.luggage._v2_batch is None:
            self.luggage._refuse_unfinished_write()
        new_folders = []        # those this call creates in memory: gone again if the file does not make it
        try:
            written = self._insert_disk_file(virtual_path, file_or_path, cursor, new_folders)
        except BaseException:
            _drop_empty_folders(new_folders)
            raise
        # Right AFTER (never inside) the try/except above - see _maybe_auto_compact's own
        # docstring: a failure here must never be mistaken for a failure of the write itself,
        # which has already committed by this point (found live by a security review,
        # 2026-10-11 - this call used to sit inside the try, so an exception escaping
        # compaction would wrongly roll back an already-committed write and desync the
        # in-memory tree from disk until the next close/reopen).
        if written and cursor is None and self.luggage._v2_batch is None:
            self.luggage._maybe_auto_compact()

    def _insert_disk_file(self, virtual_path, file_or_path, cursor, new_folders: list) -> bool:
        """insert_disk_file's work. new_folders gets the folders created for the file.

        :return: False if the file was skipped (a broken link)."""
        target_dir, target_name = self.get_target_dir_and_name(
            target_path=virtual_path, source_file_or_path=file_or_path, created=new_folders)

        # Delete previous file if existing
        if target_name in target_dir.children:
            raise OverwriteRefuseError(
                target_name,
                posixpath.join(target_dir.path, target_name))

        # Get file contents
        try:
            with _disk_file(file_or_path), open(file_or_path, "rb") as f:
                contents = f.read()
        except (TypeError, FileNotFoundError):
            try:
                contents = file_or_path.read()
            except AttributeError:
                if os.path.islink(file_or_path) and not os.path.exists(file_or_path):
                    print(f"Warning: found broken link {file_or_path!r} "
                          f"-> {os.path.realpath(file_or_path)!r}. Skipping.")
                    batch = self.luggage._v2_batch
                    if batch is None:
                        _drop_empty_folders(new_folders)
                    else:       # the link's folder is imported all the same
                        batch.new_folders += new_folders
                        batch.tree_changed = batch.tree_changed or bool(new_folders)
                    new_folders.clear()
                    return False
                else:
                    raise ValueError(f"right value of type {type(file_or_path)} not valid")
        except PermissionError:
            raise BadPathException(f"The target path {file_or_path!r} cannot be read due to permission errors.")
        assert contents is not None

        if self.luggage._v2_batch is not None and cursor is None:
            # From here on the batch answers for these folders, together with the file.
            self.luggage._v2_batch.new_folders += new_folders
            new_folders.clear()
            self._add_to_import_batch(target_dir, target_name, contents)
            return True

        owns_transaction = cursor is None
        self.luggage._forget_written()
        try:
            with (contextlib.nullcontext() if owns_transaction else self.luggage._within_callers_transaction()):
                file_cursor = self.luggage.db_conn.cursor() if cursor is None else cursor
                if self.luggage.params.format_version == 2:
                    # token_id is a logical item id (C.4), resolved through the central index -
                    # never a raw node id, so relocating the underlying node on a future
                    # decoy-shuffle only ever needs the index updated, never this tree entry.
                    new_token_id = self.luggage._v2_write_file_content(contents, cursor=file_cursor)
                else:
                    # Store new token. The row id is needed before encryption (it is part of the
                    # AAD for format_version >= 2, see Luggage.encrypt_row), so insert a placeholder
                    # first to claim the id, then overwrite it with the real encrypted token.
                    file_cursor.execute(r"INSERT INTO token_store (token) VALUES (?)", (b"",))
                    new_token_id = file_cursor.lastrowid
                    file_cursor.execute(r"UPDATE token_store SET token=? WHERE id=?",
                                        (self.luggage.encrypt_row(new_token_id, contents), new_token_id))
                new_file = model.File(name=target_name, parent=target_dir, token_id=new_token_id)
                target_dir.children[new_file.name] = new_file
                self._replace_root_dumps(cursor=file_cursor, commit=owns_transaction)
        except BaseException:
            # BaseException, not Exception: a Ctrl+C in the middle of a big write must leave
            # exactly the same clean state as any other failure (nothing half-written, nothing
            # in the in-memory tree), and the interrupt itself is re-raised below.
            # Found live (the exact bulk-import incident that prompted this): a failed
            # format_version 2 write (e.g. the central index outgrowing one block) could
            # leave partially-executed, uncommitted INSERT/DELETE statements on the shared
            # connection - the next SUCCESSFUL write's own commit() would then silently
            # persist that half-done mess alongside itself. Only roll back the whole
            # transaction when THIS call owns it (cursor is None): with a caller's cursor,
            # _within_callers_transaction has already undone this call's part, and no more,
            # and the caller decides about the rest. Memory is undone either way, unless
            # the write did reach the file.
            unchanged = True
            if owns_transaction:
                unchanged = self.luggage._discard_failed_write()
            if unchanged:
                target_dir.children.pop(target_name, None)
            raise
        return True

    def get_target_dir_and_name(self, target_path, source_file_or_path, create=True, created: list = None):
        """
        Given a target virtual path and a path or file-like objects,
        verify that they are valid (raises BadPathException otherwise),
        and return the :class:`model.Dir` where a file can be stored,
        and the name that file should have (target_path can point to a directory,
        and in that case source_file_or_path must be a path (otherwise a BadPathException is rised).
        :param target_path: a path within the luggage. It can point to existing files (its dir and name are returned),
          or to existing dirs. If it points to a dir, it is verified that that dir does not have a subfolder
          with the same name as source_file_or_path. If verification passes, the dir pointed at becomes
          the one being returned.
        :param source_file_or_path: a path to a disk file (existence not checked), or an open file-like object.
          If an open file is passed as argument, target path must point to a file or a BadPathException is risen.
        :param create: if True, parent folder are created as needed
        :param created: if given, a list that gets the folders created (see dir_from_parents)
        :return: target_dir, target_name; where target_dir is a :class:`model.Dir` instance
          and target_name is the name that should be used for the contents of insert source_file_or_path
        """
        # Initially assume that target_path points to a file in the luggage   
        virtual_parent_names, target_name = self.split_path(target_path)

        # If the target_path is the root, the target_dir and name are trivial
        if not target_name:
            return self.root, os.path.basename(source_file_or_path)

        # Initially set target dir to the parent of target_path (creating if necessary)
        target_dir = self.dir_from_parents(parent_names=virtual_parent_names, create=create, created=created)

        # If the target_path is an existing dir, set that to the target_dir but make the target_name 
        # The name of the source file or path
        try:
            if target_name in target_dir.children:
                target_dir = target_dir.children[target_name]
                target_name = os.path.basename(source_file_or_path)
        except AttributeError:
            # It is not a dir, no modification is needed
            raise OverwriteRefuseError(target_dir.name, target_dir.path)

        # Ensure the destination is a dir
        try:
            _ = target_dir.children
        except AttributeError:
            raise OverwriteRefuseError(target_dir.name, target_dir.path)

        return target_dir, target_name

    def insert_disk_dir(self, virtual_path, dir_path):
        """Recursively insert an external directory into the luggage.
        """
        if self.luggage._v2_batch is not None:      # whoever opened the batch handles an interrupt
            self._insert_disk_dir(virtual_path, dir_path)
            return
        before = {id(node) for node in self.root.get_descendents(get_files=True, get_dirs=True)}
        try:
            with self._import_batch():
                self._insert_disk_dir(virtual_path, dir_path)
        except KeyboardInterrupt:
            # Ctrl+C: what was already committed is removed again - a cancelled import leaves
            # the luggage exactly as it was.
            self._undo_partial_import(before)
            raise

    def _undo_partial_import(self, before_ids: set) -> None:
        """Delete every node that is not in before_ids (the ids of the nodes that existed
        before an import started): only the highest new ones, deleting a directory removes
        its content. One transaction. Used when an import is interrupted."""
        new_nodes = [node for node in self.root.get_descendents(get_files=True, get_dirs=True)
                     if id(node) not in before_ids]
        roots = [node for node in new_nodes
                 if node.parent is self.root or id(node.parent) in before_ids]
        if roots:
            self._delete_nodes(roots)

    # --- importing many files ----------------------------------------------------------

    @contextlib.contextmanager
    def _import_batch(self, single_transaction: bool = False):
        """format_version 2: group the file imports made inside into few transactions. Each carries up to
        Luggage.v2_import_batch_files files or v2_import_batch_bytes of content (no limit with single_transaction,
        for a copy that is of no use unless it is complete), with ONE write of the central index and of the file tree,
        instead of two and one per file: otherwise the cost of importing a folder grows with
        (files imported) x (files stored).

        If the block raises an Exception, the files imported before it stay (committed), as when each was committed on
        its own; if it is interrupted (Ctrl+C), the pending batch is rolled back; if the database itself fails, the
        pending batch is rolled back too. A killed process loses at most the pending batch. Only file imports may happen
        inside: other writes are refused while a batch is pending. Does nothing for format_version 1, or inside another
        batch."""
        luggage = self.luggage
        if luggage._v2_batch is not None:
            yield
            return
        luggage._refuse_unfinished_write()
        if luggage.params.format_version != 2:
            yield
            return
        luggage._v2_batch = _ImportBatchState(
            max_files=float("inf") if single_transaction else luggage.v2_import_batch_files,
            max_bytes=float("inf") if single_transaction else luggage.v2_import_batch_bytes)
        try:
            try:
                yield
            except Exception:
                self._flush_import_batch()
                raise
            self._flush_import_batch()
        except BaseException:
            self._drop_import_batch()
            raise
        finally:
            luggage._v2_batch = None
        luggage._maybe_auto_compact()

    def _add_to_import_batch(self, target_dir, target_name: str, contents: bytes) -> None:
        luggage = self.luggage
        batch = luggage._v2_batch
        luggage._forget_written()
        try:
            if batch.index is None:     # nothing of this batch is pending, so nothing else may be either
                luggage._refuse_unfinished_write()
            cursor = luggage.db_conn.cursor()
            if batch.index is None:
                batch.index = CentralIndex.read(cursor, luggage.master_aead, format_version=2)
            listed = len(batch.index.all_node_ids)
            item_id = luggage._v2_add_file_item(cursor, batch.index, contents)
            batch.rows += batch.index.all_node_ids[listed:]
            target_dir.children[target_name] = model.File(name=target_name, parent=target_dir, token_id=item_id)
            batch.added.append((target_dir, target_name))
            batch.bytes += len(contents)
        except BaseException:
            # Rows of this file may be pending without the index listing them: nothing of this batch may be committed.
            self._drop_import_batch()
            raise
        if len(batch.added) >= batch.max_files or batch.bytes >= batch.max_bytes:
            self._flush_import_batch()

    def _flush_import_batch(self) -> None:
        """Commit what is pending: the tree and the central index, in the transaction that holds the files."""
        luggage = self.luggage
        batch = luggage._v2_batch
        if batch.index is None and not batch.tree_changed:
            return
        luggage._forget_written()
        try:
            if batch.index is None:
                luggage._refuse_unfinished_write()
            cursor = luggage.db_conn.cursor()
            index = batch.index
            if index is None:
                index = CentralIndex.read(cursor, luggage.master_aead, format_version=2)
            # An index must never be committed listing rows that are not there (a rollback under the batch would do
            # that, and the Luggage would no longer open). Nothing should be able to cause one: look anyway.
            for node_id in batch.rows:
                if cursor.execute("SELECT 1 FROM token_store WHERE id = ?", (node_id,)).fetchone() is None:
                    raise LuggageIntegrityError("Rows of a pending import are gone: nothing of it is committed.")
            Luggage._v2_write_item_with_decoys(
                cursor, luggage.master_aead, index, "tree", BLOCK_CONTENT_TYPE_TREE,
                luggage.encrypted_fs.dumps(), decoy_count=luggage.v2_decoy_count)
            luggage._v2_written_generation = index.generation
            luggage.db_conn.commit()
        except BaseException:
            self._drop_import_batch()
            raise
        batch.reset()
        luggage._forget_written()       # the next failure is not about what has just been committed

    def _drop_import_batch(self) -> None:
        """Roll back what is pending and take its files and new folders out of the tree in memory (unless it did reach
        the file). A folder left in memory would be saved, empty, by the next write."""
        batch = self.luggage._v2_batch
        if batch is None or self.luggage.db_conn is None:     # closed meanwhile: sqlite has discarded it
            return
        if self.luggage._v2_discard_failed_write():
            for parent, name in batch.added:
                parent.children.pop(name, None)
            _drop_empty_folders(batch.new_folders)
        batch.reset()

    def _insert_disk_dir(self, virtual_path, dir_path):
        dir_path = os.path.abspath(dir_path)
        # os.walk(followlinks=True) does not itself guard against a directory symlink cycle
        # (e.g. a/link -> a), which would otherwise make this recurse forever. Track which
        # real (symlink-resolved) directories have already been visited and prune any
        # subdirectory that would revisit one.
        seen_real_dirs = {os.path.realpath(dir_path)}
        new_folders = []        # without a batch (format_version 1): the empty ones that no write has saved yet
        try:
            self._walk_disk_dir(virtual_path, dir_path, seen_real_dirs, new_folders)
        except BaseException:
            _drop_empty_folders(new_folders)
            raise
        if self.luggage._v2_batch is None:      # a batch writes the tree itself
            self._save_tree(new_folders)

    def _walk_disk_dir(self, virtual_path, dir_path, seen_real_dirs: set, new_folders: list) -> None:
        """_insert_disk_dir's walk."""
        for dirpath, dirnames, filenames in os.walk(dir_path, followlinks=True):
            pruned_dirnames = []
            for name in dirnames:
                real_subdir = os.path.realpath(os.path.join(dirpath, name))
                if real_subdir in seen_real_dirs:
                    continue
                seen_real_dirs.add(real_subdir)
                pruned_dirnames.append(name)
            dirnames[:] = pruned_dirnames

            dirpath = os.path.abspath(dirpath)
            # (the folders of the disk are told apart by os.sep, the stored ones always by "/")
            target_dir_path = posixpath.join(
                "/", virtual_path,
                dirpath.replace(os.path.dirname(os.path.abspath(dir_path)) + os.sep, "").replace(os.sep, "/"))

            for file_name in filenames:
                target_file_path = posixpath.join(target_dir_path, file_name)
                self.insert_disk_file(
                    virtual_path=target_file_path,
                    file_or_path=os.path.join(dirpath, file_name))
                if self.luggage._v2_batch is None:
                    new_folders.clear()     # a write saves the whole tree
            if not filenames:
                # Make sure that dirs without files are also created
                batch = self.luggage._v2_batch
                _ = self.dir_from_path(virtual_path=target_dir_path, create=True,
                                       created=new_folders if batch is None else batch.new_folders)
                if batch is not None:
                    batch.tree_changed = True

    def _save_tree(self, new_folders: list) -> None:
        """Write the tree as a whole write of its own. If that fails, new_folders (created in memory just before, see
        dir_from_parents) are removed again."""
        try:
            self.luggage._refuse_unfinished_write()
        except BaseException:
            _drop_empty_folders(new_folders)
            raise
        self.luggage._forget_written()
        try:
            self._replace_root_dumps(cursor=self.luggage.db_conn.cursor(), commit=True)
        except BaseException:
            if self.luggage._discard_failed_write():
                _drop_empty_folders(new_folders)
            raise

    def _make_dir(self, virtual_path) -> None:
        """Create the folder virtual_path, with its parents as needed, and save it."""
        self.luggage._refuse_unfinished_write()
        new_folders = []
        try:
            self.dir_from_path(virtual_path, create=True, created=new_folders)
        except BaseException:
            _drop_empty_folders(new_folders)
            raise
        self._save_tree(new_folders)

    def export(self, virtual_path, output_path, overwrite=False):
        """Export virtual_path (a file or directory) into output_path on disk.
        :param overwrite: if False (the default), refuse to overwrite any existing plaintext
          file this export would write to. Written files are created with mode 0o600.
        :raises NotRegularFileError: where something that is neither a file nor a folder (a FIFO, a
          device) is in the way. Nothing is written to it; what was extracted before it stays.
        """
        # abspath, not realpath: a symbolic link as the LAST component of the destination must stay visible, so that
        # open_plaintext_for_write can refuse it (a link in a parent directory is still followed as usual).
        output_path = os.path.abspath(os.path.expanduser(output_path))
        while virtual_path and virtual_path[0] == "/":
            virtual_path = virtual_path[1:]
        print(f"Exporting {virtual_path or '/'} into {output_path}...")
        try:
            contents = self[virtual_path]
            if hasattr(contents, "children"):
                # Export a dir
                _refuse_special_file(output_path)
                if os.path.isfile(output_path):
                    raise ValueError(f"Cannot export directory {virtual_path} to existing file {output_path}")
                else:
                    output_path = os.path.join(output_path, posixpath.basename(virtual_path))
                    _refuse_special_file(output_path)
                    os.makedirs(output_path, exist_ok=True)

                os.makedirs(output_path, exist_ok=True)
                # One read of the central index for all the files (format_version 2).
                read = self.luggage._v2_item_reader() if self.luggage.params.format_version == 2 else None
                remaining_elements = list(contents.children.values())
                while remaining_elements:
                    current_element = remaining_elements.pop()
                    current_path = current_element.path.replace(virtual_path, "")
                    while current_path and current_path[0] == "/":
                        current_path = current_path[1:]
                    try:
                        for child in current_element.children.values():
                            remaining_elements.append(child)
                        target = os.path.join(output_path, current_path)
                        _refuse_special_file(target)
                        os.makedirs(target, exist_ok=True)
                    except AttributeError:
                        target = os.path.join(output_path, current_path)
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        data = read(current_element.token_id) if read else self[current_element.path]
                        _write_new_plaintext_file(target, data, overwrite=overwrite)
            else:
                # Export a file
                if os.path.isdir(output_path):
                    target = os.path.join(output_path, posixpath.basename(virtual_path))
                    _write_new_plaintext_file(target, contents, overwrite=overwrite)
                else:
                    os.makedirs(os.path.dirname(output_path), exist_ok=True)
                    _write_new_plaintext_file(output_path, contents, overwrite=overwrite)

        except KeyError:
            raise BadPathException(f"Virtual path {virtual_path} does not exist.")

    def move(self, source_path, target_path):
        """Move source into target, creating target's parents recursively if necessary.
        source_path must exist prior to this call. Target path will be overwritten if both source and target
        are files. If target_path is an existing dir, source is simply moved into it.
        """
        self.luggage._refuse_unfinished_write()
        source_node = self.get_node(virtual_path=source_path)
        if source_node is self or source_node.parent is None:
            raise BadPathException("Cannot move the root folder")
        original_parent, original_name = source_node.parent, source_node.name
        new_folders = []
        self.luggage._forget_written()
        try:
            self._move_impl(source_node, source_path, target_path, new_folders)
            self._replace_root_dumps(cursor=self.luggage.db_conn.cursor(), commit=True)
        except BaseException:
            # Found live, same category as insert_disk_file/__delitem__'s own fix: a failed
            # write (format_version 2's own index/tree possibly outgrowing one block) can
            # leave partial, uncommitted statements on the shared connection - roll back so
            # the next successful write's commit() never silently persists them, and put
            # memory back as it was, unless the move did reach the file.
            if self.luggage._discard_failed_write():
                if source_node.parent is not original_parent or source_node.name != original_name:
                    current_siblings = getattr(source_node.parent, "children", {})
                    if current_siblings.get(source_node.name) is source_node:
                        del current_siblings[source_node.name]
                    source_node.parent, source_node.name = original_parent, original_name
                original_parent.children[original_name] = source_node
                _drop_empty_folders(new_folders)
            raise

    def _move_impl(self, source_node, source_path, target_path, new_folders: list):
        """Make the move in memory. new_folders gets the folders created for it."""
        try:
            target_node = self.get_node(virtual_path=target_path)
        except KeyError:
            # Moving into a new path;
            target_parents, target_name = self.split_path(virtual_path=target_path)
            target_node = self.dir_from_parents(parent_names=target_parents, create=True, created=new_folders)
            # Below itself, the folder would be cut off from the tree, and saved like that: gone with all in it.
            ancestor = target_node
            while ancestor is not None:
                if ancestor is source_node:
                    raise BadPathException(f"Cannot move {source_path!r} into its own subdirectory {target_path!r}")
                ancestor = ancestor.parent
            del source_node.parent.children[source_node.name]
            target_name = target_name if target_name else source_node.name
            source_node.parent = target_node
            source_node.name = target_name
            source_node.parent.children[source_node.name] = source_node
            return

        # Refuse to overwrite existing files and into its own subdirs
        try:
            _ = target_node.children
            if any(child == source_node.name for child in target_node.children):
                raise OverwriteRefuseError(source_path, os.path.join(target_path, source_node.name))
            current_node = target_node
            while current_node.parent is not None:
                if current_node.parent is source_node:
                    raise BadPathException(f"Cannot move {source_path!r} into its own subdirectory {target_path!r}")
                current_node = current_node.parent
        except AttributeError:
            raise OverwriteRefuseError(source_path, target_path)

        if source_node is target_node:
            raise BadPathException(f"Cannot move {source_path} to itself")
        # Moving into an existing dir, which has nothing of that name (checked above)
        del source_node.parent.children[source_node.name]
        source_node.parent = target_node
        source_node.parent.children[source_node.name] = source_node

    def get_node(self, virtual_path, load_contents=False):
        """Get the model.Node corresponding to a path, or raise KeyError if not found.
        (Note that both Files and Dirs can be returned).

        :param load_contents: if virtual_path exists and is a file, its contents
          are returned instead of the file node if load_contents is True
        """
        parent_names, file_name = self.split_path(virtual_path)
        if not parent_names and not file_name:
            return self

        target_dir = self.dir_from_parents(parent_names=parent_names, create=False)

        target_element = target_dir.children[file_name]
        try:
            target_element.children
        except AttributeError:
            if load_contents:
                if self.luggage.params.format_version == 2:
                    return self.luggage._v2_read_file_content(target_element.token_id)
                cursor = self.luggage.db_conn.cursor()
                for token_data, in cursor.execute("SELECT token FROM token_store "
                                                  f"WHERE id={target_element.token_id:d}"):
                    return self.luggage.decrypt_row(target_element.token_id, token_data)

        return target_element

    def dumps(self):
        """Return a serialized string that represents the root node of this encrypted
        filesystem. It does not contain encrypted data, only the filesystem structure
        and pointers to the token database. format_version >= 2 luggages use JSON
        (item 9); v1 keeps pickling forever, unconditionally.
        """
        if self.luggage.params.format_version >= 2:
            return json.dumps(_tree_to_jsonable(self.root)).encode("utf-8")
        return pickle.dumps(self.root)

    def split_path(self, virtual_path):
        """Split a virtual path into a list of parent names (first one, if present,
        is a subdirectory of the root), and file_name.
        No checks are made about number of parents of file_name contents
        :return: parent_name_list, file_name
        """
        # if any(c not in string.printable for c in virtual_path):
        #     raise ValueError(f"Virtual path '{virtual_path}' contains non-printable characters")
        parents, file_name = posixpath.split(virtual_path)
        parent_names = []
        # (nothing but slashes is the root: normpath keeps two leading ones, and "//" splits into itself)
        while parents and posixpath.normpath(parents).strip("/"):
            parents, parent_name = posixpath.split(posixpath.normpath(parents))
            parent_names.append(parent_name)
        if not file_name and parent_names:
            file_name = parent_names[0]
            parent_names = parent_names[1:]

        return list(reversed(parent_names)), file_name

    def dir_from_path(self, virtual_path, create=True, created: list = None):
        """Get a directory corresponding to virtual_path. Note that the last
        element of virtual_path is assumed to be the name of the deepest
        directory. "/" and "" are the root.

        :param create: if True, parent directories are created as needed. Otherwise,
          a KeyError is raised.
        """
        parent_names, file_name = self.split_path(virtual_path=virtual_path)
        if file_name:       # none: the root itself, which has no child called ""
            parent_names.append(file_name)
        return self.dir_from_parents(parent_names=parent_names, create=create, created=created)

    def dir_from_parents(self, parent_names, create=True, created: list = None):
        """Return the model.Dir instance pointed by a list of parent names,
        i.e., its path.

        :param create: if True, parent dirs are created as necessary.
          Otherwise, if any element before the last one does not exist
          in the luggage, a KeyError exception in raised.
        :param created: if given, a list that gets (parent, name, folder) for each folder
          created (in memory only), so that the caller can remove it if nothing saves it.
        """
        target_dir = self.root
        for name in parent_names:
            try:
                target_dir = target_dir.children[name]
            except KeyError as ex:
                if create:
                    # Parent dir did not exist - create it
                    new_dir = model.Dir(name=name, parent=target_dir)
                    if created is not None:     # listed first: an interrupt right after must not leave it unlisted
                        created.append((target_dir, name, new_dir))
                    target_dir.children[name] = new_dir
                    target_dir = new_dir
                else:
                    raise ex
            if not hasattr(target_dir, "children"):
                raise BadPathException(f"{target_dir} is not a directory")
        return target_dir

    def print_node_list(self, filter_string=None):
        """Print a list of all nodes contained in the filesystem"""
        nodes = self.root.get_descendents(get_files=True, get_dirs=True)

        try:
            # Get and show the root
            _ = next(nodes)
            print(f"[{self.luggage.path}]")
        except StopIteration:
            raise RuntimeError(f"Error getting the root of the encrypted filesystem of {self.luggage.path}. "
                               f"Something is very wrong )-:")

        match_found = False
        for node in nodes:
            if filter_string is None or fnmatch.fnmatch(node.path.lower(), f"*{filter_string.lower()}*"):
                match_found = True
                print(node.path + ("" if not hasattr(node, "children") else "/"))
        if not match_found and filter_string is not None:
            print(f"No secret file found matching filter '{filter_string}'.")

    def print_tree(self, filter_string=None):
        """Print the filesystem hierarchy as a tree
        """
        self._print_node(node=self.root, level=0, filter_string=filter_string)

    def _print_node(self, node, level, filter_string=None):
        s = " " * (3 * (level - 1)) + (" +-" if level > 0 else "")

        relevant_subfolder = hasattr(node, "children") and \
                             (filter_string is None
                              or any(filter_string in d.name for d in node.get_all_descendents()))

        if node is not self.root or self.luggage.encrypted_fs.root is not self.root:
            if filter_string is None or filter_string.lower() in node.path.lower() or relevant_subfolder:
                if hasattr(node, "children"):
                    lbracket, rbracket = "[", "/]"
                else:
                    lbracket, rbracket = "--", " "
                print(s + f"{lbracket}{node.name}{rbracket}")
        else:
            print(f"[{self.luggage.path}]")
        try:
            if relevant_subfolder:
                for name, node in node.children.items():
                    # print(" " * (3 * (level)) + " |")
                    self._print_node(node=node, level=level + 1,
                                     filter_string=filter_string if filter_string != name else None)
        except AttributeError:
            pass

    def _replace_root_dumps(self, cursor, commit=False):
        """Write the tree, as the end of a write that is under way (use _save_tree to start one with it). With commit,
        the transaction is committed, or rolled back whole if anything fails. Without, it is the caller's."""
        if self.luggage.params.format_version == 2:
            self.luggage._v2_refuse_during_import()
        try:
            with (contextlib.nullcontext() if commit else self.luggage._within_callers_transaction()):
                if self.luggage.params.format_version == 2:
                    self.luggage._v2_write_item(
                        "tree", BLOCK_CONTENT_TYPE_TREE, self.luggage.encrypted_fs.dumps(), cursor=cursor)
                else:
                    token = self.luggage.encrypt_row(
                        self.luggage.root_folder_id, self.luggage.encrypted_fs.dumps())
                    self.luggage._v1_written = (self.luggage.root_folder_id, token)
                    cursor.execute(r"REPLACE INTO token_store (id, token) VALUES (?, ?)",
                                   (self.luggage.root_folder_id, token))
            if commit:
                self.luggage.db_conn.commit()
        except BaseException:
            # See Luggage._write_transaction.
            if commit:
                self.luggage.db_conn.rollback()
            raise

    def __getitem__(self, virtual_path):
        """Return an EncryptedFS instance if a dir is pointed to,
        or the contents of a file if a file is pointed to.
        :param virtual_path: path to the element to be retrieved
        :return: if virtual_path points to a folder, an EncryptedFS instance
          is returned. If it points to a file, the contents (bytes) of the
          file are returned.
        """
        node = self.get_node(virtual_path=virtual_path, load_contents=True)
        if isinstance(node, model.Dir):
            return EncryptedFS(luggage=self.luggage, root=node)
        return node

    def __setitem__(self, virtual_path, value):
        """Save a file or directory to the virtual path, creating parent dirs as necessary.
        Virtual path splitting is based on posixpath: a virtual path always uses "/", on every system. Virtual paths may optionally include a leading "/".
        If a directory is inserted, its contents are inserted recursively.

        :param virtual_path: a str-like object that points to a file in the Luggage's
          virtual (encrypted) filesystem. Example paths are:
                /a.txt
                a.txt
          A file named a.txt at the luggage's root.
                /a/b/c.bin
                a/b/c.bin
          file named c.bin under b; b is a subdir of a;
          a is a subdir of the luggage's root.
        :param value: either:
          - a str-like object pointing to a directory
          - a str-like object pointing to a file path
          - an open file-like object that can be read()
        """
        if hasattr(value, "read") or os.path.isfile(value):
            self.insert_disk_file(virtual_path=virtual_path, file_or_path=value)
        elif os.path.isdir(value):
            self.insert_disk_dir(virtual_path=virtual_path, dir_path=value)
        elif not os.path.exists(value):
            raise BadPathException(f"Path {value!r} does not exist on disk")
        else:
            raise ValueError(f"Invalid assignment ({value}). Must be an existing file, filepath or dirpath")

    def __delitem__(self, key):
        """Delete a file or a dir, recursively in the latter case
        """
        parent_names, name = self.split_path(key)
        target_dir = self.dir_from_parents(parent_names=parent_names, create=False)
        if not name:
            if target_dir is self.luggage.encrypted_fs.root:
                raise BadPathException("Cannot delete_node the root")
            target = target_dir
        else:
            target = target_dir.children[name]
        self._delete_nodes([target])

    def _delete_nodes(self, targets: list) -> None:
        """Delete these files and folders (none inside another), with everything below them, in one transaction."""
        self.luggage._refuse_unfinished_write()
        cursor = self.luggage.db_conn.cursor()
        places = [(target, target.parent, target.name) for target in targets]
        files = []
        for target in targets:
            files += (list(target.get_descendents(get_files=True, get_dirs=False))
                      if hasattr(target, "children") else [target])
        self.luggage._forget_written()
        try:
            if self.luggage.params.format_version == 2:
                for _target, parent, name in places:
                    del parent.children[name]
                # No writer lets two entries of the tree name one file; were it so, the other one keeps it.
                still_named = {node.token_id for node in
                               self.luggage.encrypted_fs.root.get_descendents(get_files=True, get_dirs=False)}
                self.luggage._v2_delete_items(
                    [node.token_id for node in files if node.token_id not in still_named], cursor=cursor)
            else:
                for node in files:
                    cursor.execute(f"DELETE FROM token_store WHERE id={node.token_id:d}")
                for _target, parent, name in places:
                    del parent.children[name]

            self._replace_root_dumps(cursor, commit=True)
        except BaseException:
            # Same reasoning as insert_disk_file's own try/except: a failed format_version 2
            # delete/write can leave partial, uncommitted statements on the shared
            # connection - always roll back here (this call always owns its own transaction,
            # unlike insert_disk_file's cursor-passed-in case), and restore the in-memory
            # tree entry this call already removed, so a caught exception leaves nothing
            # changed, on disk or in memory.
            if self.luggage._discard_failed_write():
                for target, parent, name in places:
                    parent.children[name] = target
                    target.parent = parent
            raise
        # Right AFTER (never inside) the try/except above - see insert_disk_file's identical
        # fix and _maybe_auto_compact's own docstring (2026-10-11, found by a security review).
        self.luggage._compact_after_data_removal()

    def __contains__(self, virtual_path):
        """
        :return: True if and only if virtual_path points to an existing element
        in the encrypted filesystem
        """
        parent_names, name = self.split_path(virtual_path)
        try:
            target_dir = self.dir_from_parents(parent_names=parent_names, create=False)
            return not name or name in target_dir.children
        except KeyError:
            return False

    def __iter__(self):
        return self.root.__iter__()

    def __repr__(self):
        return f"{self.__class__.__name__}({repr(self.root)})"


class Luggage:
    """Luggage (encrypted database for secrets and files).

    An OPEN Luggage is fully trusted: its holder can read everything and change the keys (enrol or remove a keyslot,
    change the passphrase) without being asked for the passphrase or a key again. See enroll_keyslot,
    revoke_keyslot and change_passphrase. Rollback to an older file is detected only on this machine, at open time.
    """
    # Negative IDs are reserved for special entries. Non-negative IDs are for secret file contents.
    # (format_version 1 only now - the ORIGINAL format_version 2 used to share this same
    # scheme, plus its own manifest row at -4, but that original format_version 2 and its
    # manifest row have both been removed entirely, see ROADMAP.md. TODAY's format_version 2
    # - this redesign, renumbered from 4 on 2026-10-13, three days after the original
    # format_version 2 was removed - uses a completely different scheme instead: see
    # CentralIndex/v2_keyslots_id.)
    root_folder_id, secrets_id, params_id = range(-3, 0)
    # format_version 1 only (see KeyslotFactor): the keyslot row - a JSON array, one object
    # per enrolled keyslot, of the shape {"slot_id", "params", "wrapped_key", "private_info"}. Its
    # STRUCTURE is plaintext by necessity (the master key is not known yet when an unlock
    # attempt starts), but every field that carries meaning is independently encrypted inside
    # it: "wrapped_key" under that slot's own KEK, "private_info" under the master key. Its
    # integrity is covered by the central index via keyslots_digest, for format_version 2's own
    # keyslot row at v2_keyslots_id - this one (format_version 1's, inherited from the removed
    # format_version 2) is never actually written any more, kept only because format_version 1
    # itself never had keyslots in the first place, so nothing writes here regardless.
    #
    # Note there is deliberately no plaintext "type" tag saying which kind of factor a slot
    # belongs to: the factor type is recorded only inside the encrypted "private_info", and unlocking
    # simply tries whatever factor the caller actually has against every slot in turn (see
    # _master_key_from_keyslots). "params" is per-factor and its shape can still hint at the
    # likely factor category to an observer - an accepted, structurally unavoidable residue,
    # since a slot must carry enough public information to derive its own KEK from.
    keyslots_id = -5
    # format_version 2 only: the keyslots row's fixed id - 0, not -5, since format_version 2
    # reserves only -1 (params)/0 (keyslots)/1 (index), not a dedicated -2..-5 range.
    # format_version 1 keep using keyslots_id (-5) unchanged, forever.
    v2_keyslots_id = 0
    # Upper bound on the keyslot row's size, checked BEFORE it is parsed as JSON: a corrupted
    # or maliciously oversized row must fail cheaply instead of being handed to a parser.
    # Orders of magnitude above any realistic row (a slot is a few hundred bytes).
    max_keyslots_row_bytes = 1024 * 1024
    # format_version 2 only: how many OTHER existing nodes also get relocated as decoys on
    # every write (see _v2_write_item_with_decoys) - a placeholder default, NOT yet tuned:
    # the plan's own design explicitly defers the real default to empirical measurement
    # (block/timing counts on realistic data), not a number picked in the abstract. Revisit
    # before this is considered production-ready.
    v2_decoy_count = 2
    # format_version 2 only: how many genuinely-decoy nodes (content_type=DECOY, in
    # all_node_ids and decoy_node_ids, never in index.items) a brand-new Luggage is seeded
    # with at create_new time (see _create_new_v2_bootstrap), and the fewest a content write
    # leaves behind - without them v2_decoy_count would have nothing to draw from. Same
    # placeholder-default caveat as v2_decoy_count: not yet empirically tuned, and ONGOING
    # replenishment over a Luggage's lifetime is a separate, deliberately deferred future
    # workstream (see ROADMAP.md's own note on a background decoy-write service).
    v2_initial_decoy_count = 8
    # format_version 2 only: the most decoys a Luggage keeps (the "pool" the v2_decoy_count relocations of every write
    # are drawn from). Deleted content is removed from the file at once; up to this cap, one fresh decoy takes the place
    # of each row removed that way, so that small deletes do not change the number of rows, and beyond it the row count
    # drops. A pool larger than this (e.g. left by an earlier cryptoluggage, which never removed anything) is trimmed
    # to it. 32 is four times the seeded pool, so there is room for deletes to leave cover behind, while the space the
    # decoys take stays small and fixed (about one 4 KiB page each) and so does the work of reading them. A larger pool
    # would not hide a single write better: that is v2_decoy_count's job. Never smaller than v2_initial_decoy_count.
    v2_max_decoy_count = 32
    # format_version 2 only: how much one transaction of a many-file import carries (see EncryptedFS._import_batch).
    v2_import_batch_files = 1000
    v2_import_batch_bytes = 64 * 1024 * 1024
    _v2_batch = None            # the _ImportBatchState while such an import runs
    # What the write under way has done that shows whether it reached the file (see _discard_failed_write).
    _v2_written_generation = None
    _v1_written = None

    # Automatic compaction thresholds (see compact/_maybe_auto_compact, and ROADMAP.md's
    # "Database compaction" item). Both conditions must hold - AND, not OR: the generation
    # count is a cooldown gating how often a real, whole-file-rewriting compaction can even be
    # attempted, and the reclaimable fraction decides whether it is actually worth doing once
    # that cooldown has elapsed.
    compaction_cooldown_generations = 25
    compaction_min_reclaimable_fraction = 0.10
    # Set by a removal until a rebuilt file has replaced the one that may still hold pieces of it (_compact_after_removal).
    _removal_pending = False

    @staticmethod
    def _role_for_id(token_id: int) -> str:
        """Return the AAD role string for token_id (format_version 1 only - the only format
        that still reaches this path; format_version 2 uses its own node/block AAD roles,
        see CentralIndex/_walk_node_chain)."""
        if token_id == Luggage.secrets_id:
            return "secrets"
        if token_id == Luggage.root_folder_id:
            return "root"
        if token_id >= 0:
            return "file"
        raise ValueError(f"Unknown role for token id {token_id}")

    @staticmethod
    def _crypto_encrypt(format_version, master_fernet, master_aead, token_id, plaintext: bytes,
                        nonce: bytes = None) -> bytes:
        """Encrypt plaintext for token_id under the given format_version - format_version 1
        only (master_fernet) reaches this path today; format_version 2 writes through its
        own node/block machinery instead. A staticmethod (rather than an instance method) so
        create_new can use it before a Luggage instance exists, and upgrade_format can use it
        with the OLD key material being migrated away from, which is not (any longer) the
        instance's own self.master_fernet.
        """
        if format_version == 1:
            return master_fernet.encrypt_binary(plaintext)
        aad = LuggageAEAD.make_aad(token_id, Luggage._role_for_id(token_id), format_version)
        return master_aead.encrypt_binary(plaintext, aad=aad, nonce=nonce)

    @staticmethod
    def _crypto_decrypt(format_version, master_fernet, master_aead, token_id, token: bytes) -> bytes:
        """Inverse of _crypto_encrypt."""
        if format_version == 1:
            return master_fernet.decrypt_binary(token)
        aad = LuggageAEAD.make_aad(token_id, Luggage._role_for_id(token_id), format_version)
        return master_aead.decrypt_binary(token, aad=aad)

    def encrypt_row(self, token_id: int, plaintext: bytes, cursor=None) -> bytes:
        """Encrypt plaintext for token_id using this luggage's current format/key material.
        format_version 1 only - format_version 2 never calls this (see SecretsDict/
        EncryptedFS's own format_version == 2 branches, which go through _v2_write_item
        instead)."""
        return self._crypto_encrypt(
            self.params.format_version, self.master_fernet, self.master_aead, token_id,
            plaintext, nonce=None)

    def decrypt_row(self, token_id: int, token: bytes) -> bytes:
        """Inverse of encrypt_row."""
        return self._crypto_decrypt(
            self.params.format_version, self.master_fernet, self.master_aead, token_id, token)

    # --- transactions ------------------------------------------------------------------------
    # All writes share one sqlite connection, so whatever a failed write leaves pending is saved by the next commit,
    # half-made. Two rules prevent it: a write rolls back on ANY exception, its commit's included (Ctrl+C is not an
    # Exception), and no write starts while a transaction is open (should the rollback itself have been cut short).

    def _refuse_unfinished_write(self) -> None:
        """The one check every write makes before it changes anything, in memory or in the file.

        :raises LuggageClosedError: if the Luggage is closed.
        :raises RuntimeError: during an import that has rows pending.
        :raises LuggageUnfinishedWriteError: if a transaction is open, whoever left it.
        """
        if self.db_conn is None:
            raise LuggageClosedError(f"{self.path} is closed: nothing can be written. Open it again.")
        self._v2_refuse_during_import()
        if self.db_conn.in_transaction:
            raise LuggageUnfinishedWriteError(
                f"An earlier write to {self.path} did not finish, and its changes are still pending: nothing else can "
                f"be written, as that would save them too. Close this Luggage, which discards them, and open it again.")

    @contextlib.contextmanager
    def _write_transaction(self):
        """A whole write: refuses to start on top of an unfinished one, yields a cursor, commits at the end, and rolls
        back whatever the block or the commit raises."""
        self._refuse_unfinished_write()
        try:
            yield self.db_conn.cursor()
            self.db_conn.commit()
        except BaseException:
            self.db_conn.rollback()
            raise

    @contextlib.contextmanager
    def _within_callers_transaction(self):
        """For the write methods that can leave committing to their caller: yields a cursor inside a transaction that
        stays open. If the block raises, only what it did is undone, so that the caller's commit cannot save half of
        it."""
        conn = self.db_conn
        began = not conn.in_transaction
        if began:
            conn.execute("BEGIN")
        conn.execute("SAVEPOINT cryptoluggage_write")
        try:
            yield conn.cursor()
        except BaseException:
            if began:
                conn.rollback()
            elif conn.in_transaction:       # else sqlite has already rolled back all of it
                conn.execute("ROLLBACK TO cryptoluggage_write")
                conn.execute("RELEASE cryptoluggage_write")
            raise
        conn.execute("RELEASE cryptoluggage_write")

    def _forget_written(self) -> None:
        """A write is about to start: see _discard_failed_write."""
        self._v2_written_generation = self._v1_written = None

    def _discard_failed_write(self) -> bool:
        """Roll back after a write raised, and say whether the file is still as it was. It may not be: a Ctrl+C that
        arrives while sqlite is committing is raised once the commit is done. Callers undo their in-memory change only
        if this returns True, so memory and file keep saying the same. Requires _forget_written() before the write."""
        if self.params.format_version == 2:
            return self._v2_discard_failed_write()
        self.db_conn.rollback()
        if self._v1_written is None:
            return True
        row_id, token = self._v1_written
        try:
            row = self.db_conn.execute("SELECT token FROM token_store WHERE id = ?", (row_id,)).fetchone()
        except Exception:
            return True
        return row is None or row[0] != token

    @staticmethod
    def reclaimable_bytes_of(conn: sqlite3.Connection) -> int:
        """Bytes of this sqlite database that a VACUUM would give back, measured the cheap way:
        PRAGMA freelist_count * PRAGMA page_size. Both pragmas read the sqlite file header and
        freelist bookkeeping only - nothing encrypted, and no need to actually run a VACUUM
        just to find out how much it would save. That is also why `cl info` can report this
        figure without a passphrase, exactly like the rest of its unauthenticated fields.

        A staticmethod taking an explicit connection so Luggage.inspect() (a classmethod with
        no open Luggage, and no passphrase) can reuse it against its own read-only connection.
        """
        cursor = conn.cursor()
        freelist_count = cursor.execute("PRAGMA freelist_count").fetchone()[0]
        page_size = cursor.execute("PRAGMA page_size").fetchone()[0]
        return int(freelist_count) * int(page_size)

    def reclaimable_bytes(self) -> int:
        """Bytes this Luggage's file would give back if compacted. See reclaimable_bytes_of."""
        return self.reclaimable_bytes_of(self.db_conn)

    def _compaction_is_due(self) -> bool:
        """Whether an automatic compaction should run right now - both conditions, never
        either alone (see compaction_cooldown_generations/compaction_min_reclaimable_fraction
        and ROADMAP.md's "Database compaction" item):

        1. at least compaction_cooldown_generations mutating operations have happened since
           the last compaction actually ran, and
        2. at that point, reclaimable space is at least compaction_min_reclaimable_fraction of
           the current file size.

        If the cooldown has elapsed but there is still little to reclaim, nothing happens and
        last_compacted_generation is deliberately NOT moved forward - so the cheap check runs
        again on the very next operation rather than waiting another full cooldown. The cheap
        condition (two PRAGMA reads) is looked at first: the generations are in the central
        index, whose size grows with what is stored, and this runs after every write.

        Always False for format_version 1, which has no manifest and therefore no generation
        counter to measure a cooldown against - it never auto-compacts. compact(force=True)
        still works for it.
        """
        if hostos.is_windows():
            return False                    # compact() cannot swap the file in there (see its comment)
        if self.params.format_version == 1:
            return False
        file_size = os.path.getsize(self.path)
        if file_size <= 0:
            return False
        if self.reclaimable_bytes() < self.compaction_min_reclaimable_fraction * file_size:
            return False
        index = CentralIndex.read(self.db_conn.cursor(), self.master_aead, format_version=2)
        generation, last_compacted = index.generation, index.last_compacted_generation
        return generation - last_compacted >= self.compaction_cooldown_generations

    def _maybe_auto_compact(self) -> None:
        """Automatic-compaction hook. Call right AFTER (never inside) the commit of a mutating
        operation - VACUUM cannot run inside a transaction at all (sqlite3.OperationalError:
        cannot VACUUM from within a transaction), so compaction can never be folded into the
        same atomic unit as the write that triggered it; it always runs as a separate step,
        strictly after that write has already committed on its own. That is safe precisely
        because compact() is itself atomic (see its docstring): the triggering write is already
        durable, and the compaction either completes entirely or leaves the file untouched.

        Never propagates a compaction failure to the caller: the user's write already
        succeeded, and failing to reclaim some free pages must not turn a successful `set` into
        an error. A failed attempt simply leaves last_compacted_generation where it was, so the
        next mutating operation tries again.
        """
        try:
            if self._removal_pending and not hostos.is_windows():
                self.compact(force=True)
            elif self._compaction_is_due():
                self.compact()
        except Exception as ex:
            outcome = ("The Luggage itself is unaffected." if self.db_conn is not None else
                       "Everything written is saved, but the Luggage had to be closed: open it again.")
            if self._removal_pending:
                outcome += " Pieces of what was removed may stay in the file until a later compaction succeeds."
            warnings.warn(f"Automatic compaction of {self.path} failed and was skipped "
                          f"({type(ex).__name__}: {ex}). {outcome}", stacklevel=2)

    removal_compact_below_bytes = 50 * 1024 * 1024  # a smaller file is rebuilt after every removal
    removal_compact_count = 25                      # a bigger one, after this many of secrets or files

    def _compact_after_data_removal(self) -> None:
        """_compact_after_removal for a secret or a file, which in a big Luggage can wait: rebuilding copies the whole
        file. A file smaller than removal_compact_below_bytes is rebuilt at once (under a second). A bigger one counts
        the removal in its index and is rebuilt when removal_compact_count have piled up, or what is free in it reaches
        compaction_min_reclaimable_fraction. purge() does it on demand, and any other compaction does it too.
        Keyslots and passphrases never wait: a leftover could let an old one work."""
        due = True
        if not hostos.is_windows():
            try:
                due = self._removal_is_due()
            except Exception:       # it could not be counted: rebuild now rather than lose track of it
                due = True
        if due:
            self._compact_after_removal()
        else:
            self._maybe_auto_compact()

    def _removal_is_due(self) -> bool:
        """Count one removal, and say whether the file is to be rebuilt now (see _compact_after_data_removal)."""
        if self.params.format_version != 2:
            return True
        size = os.path.getsize(self.path)
        if size < self.removal_compact_below_bytes:
            return True
        self._refuse_unfinished_write()
        with self._write_transaction() as cursor:
            index = CentralIndex.read(cursor, self.master_aead, format_version=2)
            index.pending_removals += 1
            index.write(cursor, self.master_aead, format_version=2)
        return (index.pending_removals >= self.removal_compact_count
                or self.reclaimable_bytes() >= self.compaction_min_reclaimable_fraction * size)

    def pending_removals(self) -> int:
        """How many removals the file has not been rebuilt for yet: until it is, pieces of what they removed may still
        be in it, readable by whoever can open this Luggage. purge() rebuilds it."""
        if getattr(self, "db_conn", None) is None:
            raise LuggageClosedError("This Luggage is closed.")
        if self.params.format_version != 2:
            return 0
        return CentralIndex.read(self.db_conn.cursor(), self.master_aead, format_version=2).pending_removals

    def purge(self) -> bool:
        """Rebuild the file now if it has removals waiting for that, so that nothing of what they removed stays in it.

        :return: whether it was rebuilt (False: nothing was waiting, or on Windows, where it cannot be done)."""
        if not (self.pending_removals() or self._removal_pending):
            return False
        return self.compact(force=True)["compacted"]

    def _compact_after_removal(self) -> None:
        """Call right after the commit of an operation that removed or replaced something of the user's (a secret, a
        file, a keyslot, a passphrase): rebuilds the file at once, whatever _compaction_is_due says.

        secure_delete erases what sqlite frees, but not every copy: when sqlite rebalances its b-tree pages it can leave
        a piece of a row in the unused space of a page still in use, where it outlives the row (seen with plain sqlite3,
        about 1 % of layouts). Only a rebuilt file (VACUUM INTO) is free of them. Not done on Windows, where compact()
        cannot swap the file in."""
        self._removal_pending = True
        self._maybe_auto_compact()

    def compact(self, force: bool = False) -> dict:
        """Reclaim unused space in this Luggage's file (sqlite pages freed by deletes/updates
        and never returned to the filesystem), atomically.

        For format_version 2, when it goes ahead and the Luggage was last written by an earlier
        cryptoluggage, it first removes the content deleted back then, which is still in the
        file (_v2_full_pass), in a transaction of its own.

        :param force: if False (the default), compact only if it is actually due - see
          _compaction_is_due (both the operation cooldown and the reclaimable-space threshold,
          and never for format_version 1). If True, compact unconditionally, bypassing both
          checks; works for every format_version.
        :return: {"compacted": bool, "size_before": int, "size_after": int,
          "reclaimable_before": int} - size_after equals size_before when nothing was done
          (including when force=True and the rebuilt copy would not have been smaller: the file is kept).

        Atomicity (the whole point of doing it this way) uses this project's *other*
        established atomicity pattern - temp file + os.replace() - rather than a single sqlite
        transaction, since VACUUM cannot run inside a transaction at all:

        1. `VACUUM INTO <sibling tmp path>` on this same, already-open connection builds a
           fully compacted copy at a new path without touching the original file at all. A
           crash at any point up to here is a pure no-op for the real file.
        2. `PRAGMA integrity_check` on the copy, before trusting it enough to swap it in.
        3. `os.replace()` - atomic rename within one directory (hence one filesystem, by
           construction), so only the pre- or the post-swap file is ever visible at this path,
           never a partial one.
        4. Close self.db_conn and reconnect. This step is NOT optional: a connection held open
           across the swap still reads (through its now-unlinked old inode, which makes it look
           like it still works) but fails outright on the next write - it is silently stale.
           The advisory lock held on the old inode is likewise re-taken on the new file, so a
           second process cannot open this Luggage concurrently just because the inode it was
           locking got replaced underneath it.

        The temp copy is built inside a fresh 0700 directory next to the Luggage, so it is
        never briefly group/world-readable under the process umask - same reasoning as
        create_new/backup pre-creating their files 0600 - and is removed again whether or not
        the compaction succeeds. A killed process cannot remove it: see
        _remove_compaction_leftovers, which this calls first.

        Failures and Ctrl+C: the file is either the one from before or the compacted one, with
        no transaction left open. If the interrupt comes after the swap, the connection is
        moved to the new file all the same; if even that fails, the Luggage is closed.
        Recording that a compaction ran is the last step, and may be all that is lost.

        :raises LuggageUnfinishedWriteError: if an earlier write left a transaction open.
        """
        if getattr(self, "db_conn", None) is None:
            raise LuggageClosedError("Cannot compact a closed Luggage.")
        if hostos.is_windows():
            # Windows does not let a file be replaced while it is open, and this Luggage has it open (and locked): the
            # swap below would fail after the copy was built. Doing it would mean closing the Luggage's own lock for a
            # moment, which this design avoids on purpose. So nothing is done, and nothing is changed. (Deleted
            # content is still erased in place: secure_delete is on.)
            size = os.path.getsize(self.path)
            return {"compacted": False, "size_before": size, "size_after": size, "reclaimable_before": 0,
                    "unsupported": "Compacting is not available on Windows yet: the file keeps its size."}
        # Compaction commits (and VACUUM cannot run inside a transaction): it must never find someone else's changes.
        self._refuse_unfinished_write()

        size_before = os.path.getsize(self.path)
        reclaimable_before = self.reclaimable_bytes()
        if not force and not self._compaction_is_due():
            return {"compacted": False, "size_before": size_before, "size_after": size_before,
                    "reclaimable_before": reclaimable_before}

        if self.params.format_version == 2:
            self._v2_remove_unreferenced()

        self._remove_compaction_leftovers()
        for_removal = self._removal_pending or self.pending_removals() > 0

        target = self._compaction_target()
        self._refuse_to_replace_another_file(target)
        parent_dir = os.path.dirname(os.path.abspath(target))
        tmp_dir = tempfile.mkdtemp(prefix=_COMPACT_DIR_PREFIX, dir=parent_dir)
        made = _claim_new_compaction_dir(tmp_dir)
        tmp_path = os.path.join(tmp_dir, os.path.basename(target))
        record = None
        copy = None                 # (device, inode) of the finished copy, once it is about to be swapped in
        swapped = False
        try:
            record = self._write_compaction_record(tmp_dir)
            self.db_conn.execute("VACUUM INTO ?", (tmp_path,))

            check_conn = sqlite3.connect(tmp_path)
            try:
                integrity = check_conn.execute("PRAGMA integrity_check").fetchone()[0]
            finally:
                check_conn.close()
            if integrity != "ok":
                raise LuggageIntegrityError(
                    f"The compacted copy of {self.path} failed PRAGMA integrity_check "
                    f"({integrity!r}). Nothing was replaced - the original file is untouched.")

            # VACUUM rebuilds every b-tree and is not idempotent: on a file with nothing (or almost nothing) to
            # reclaim, the rebuilt copy can come out a page or two LARGER (seen: 12.5 MiB -> 12.5 MiB, -8192 B).
            # Swapping it in would make the file bigger, so keep the original when the copy is not smaller. Unless
            # something was removed: then the copy is wanted for what it no longer holds (_compact_after_removal).
            if os.path.getsize(tmp_path) >= size_before and not for_removal:
                return {"compacted": False, "size_before": size_before, "size_after": size_before,
                        "reclaimable_before": reclaimable_before}

            # Carry the original's permission bits over rather than whatever mkdtemp's 0700
            # parent plus sqlite's own umask handling happened to produce.
            os.chmod(tmp_path, stat.S_IMODE(os.stat(target).st_mode))
            self._refuse_to_replace_another_file(target)
            finished = os.lstat(tmp_path)
            copy = (finished.st_dev, finished.st_ino)
            os.replace(tmp_path, target)
            swapped = True
        finally:
            # An interrupt can arrive just after the rename: what counts is whether the copy is the file at the target
            # now. (That it left its own name proves nothing: a rename can fail because its directory was moved.)
            if not swapped and copy is not None:
                try:
                    there = os.lstat(target)
                    swapped = (there.st_dev, there.st_ino) == copy
                except OSError:             # cannot be told: reconnect, which closes the Luggage if it cannot
                    swapped = True
            try:
                _remove_own_compaction_dir(tmp_dir, made)
            finally:
                try:
                    if record is not None:
                        record.close()
                finally:
                    if swapped:
                        self._removal_pending = False       # the file is now the rebuilt one
                        self._reconnect_after_swap()

        # Record that a compaction actually ran, so the cooldown restarts from here (see
        # _compaction_is_due). format_version 1 has no manifest to record it in, and never
        # auto-compacts anyway. Nor after a removal: that rebuild leaves nothing to reclaim, so the cooldown has nothing to
        # hold back, and every removal would cost one more write.
        if self.params.format_version == 2 and (self.pending_removals() or not for_removal):
            with self._write_transaction() as cursor:
                index = CentralIndex.read(cursor, self.master_aead, format_version=2)
                index.last_compacted_generation = index.generation
                index.pending_removals = 0
                index.write(cursor, self.master_aead, format_version=2)

        return {"compacted": True, "size_before": size_before,
                "size_after": os.path.getsize(self.path),
                "reclaimable_before": reclaimable_before}

    def _refuse_to_replace_another_file(self, target: str) -> None:
        """compact() swaps its copy in for `target`: only while that is still the file this Luggage has open. Another
        one put there meanwhile (a synchronisation client, a restore) is not ours to replace."""
        identity = getattr(self.lock, "luggage_identity", None)         # set when the lock is on a file of its own
        opened = os.fstat(self.lock.fh.fileno()) if identity is None else types.SimpleNamespace(
            st_dev=identity[0], st_ino=identity[1])
        try:
            there = os.lstat(target)
        except FileNotFoundError:
            there = None
        if there is None or (there.st_dev, there.st_ino) != (opened.st_dev, opened.st_ino):
            raise LuggageIntegrityError(
                f"{target} is no longer the file this Luggage has open (it was moved, removed or replaced). It was "
                f"not compacted and nothing was replaced. Close this Luggage and open it again.")

    def _reconnect_after_swap(self) -> None:
        """Replace self.db_conn (and the advisory lock) with fresh ones against whatever file
        is now at self.path, after compact()'s os.replace(). See compact() step 4 for why the
        old connection cannot simply be kept.

        The new lock is acquired BEFORE the old one is released, so this process never briefly
        stops holding a lock on its own Luggage (the two locks sit on different inodes, so they
        cannot conflict with each other).

        If anything fails or interrupts this, the Luggage is closed: there is no usable
        connection to carry on with.
        """
        new_lock = new_conn = None
        try:
            self.db_conn.close()

            new_lock = _luggage_lock(self.path)
            new_lock.acquire(timeout=0.1)
            new_conn = sqlite3.connect(self.path)
            new_conn.cursor().execute("PRAGMA secure_delete = ON")

            old_lock = getattr(self, "lock", None)
            self.lock, self.db_conn = new_lock, new_conn
            if old_lock is not None:
                old_lock.release()
        except BaseException:
            self.db_conn = None
            if new_conn is not None:
                new_conn.close()
            if new_lock is not None:
                new_lock.release()
            self.close()
            raise

    def _write_compaction_record(self, directory: str):
        """Put in compact()'s new directory the record that says whose it is, and return the open, locked file: close it
        when the directory is done with. None for format_version 1, which gets no record (nothing about its leftovers
        can be proven later)."""
        if self.params.format_version != 2:
            return None
        fields = {"directory": os.path.basename(directory), "inode": os.stat(directory).st_ino,
                  "host": platform.node(), "file": os.path.basename(self._compaction_target()),
                  "generation": self._v2_current_generation()}
        token = self.master_aead.encrypt_binary(
            json.dumps(fields).encode("utf-8"), aad=_compaction_record_aad())
        descriptor = os.open(os.path.join(directory, _COMPACT_RECORD_NAME), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        handle = os.fdopen(descriptor, "wb")
        try:
            # Locked before it says anything: a record that cannot be read yet proves nothing.
            portalocker.lock(handle, portalocker.LOCK_EX | portalocker.LOCK_NB)
            handle.write(token)
            handle.flush()
        except BaseException:
            handle.close()
            raise
        return handle

    def _remove_compaction_leftovers(self) -> None:
        """Remove what killed compactions of this Luggage left next to it, as far as that can be proven; never raises
        an Exception. A directory is removed only if its record decrypts with this master key and names this file and
        this very directory (name, inode, host), nobody holds the record's lock, the Luggage is not behind the
        generation recorded (else the file may have been put back from an older backup, and the copy be the newer one),
        and the directory holds nothing else than the record and the copy. Anything else is left alone: the ones that
        may hold a copy of this Luggage are listed in self.compaction_leftovers_kept as (path, reason), with a
        warning, and the ones removed in self.compaction_leftovers_removed."""
        self.compaction_leftovers_removed, self.compaction_leftovers_kept = [], []
        try:
            parent_dir = os.path.dirname(os.path.abspath(self._compaction_target()))
            with os.scandir(parent_dir) as entries:
                found = sorted(entry.path for entry in entries if entry.name.startswith(_COMPACT_DIR_PREFIX))
        except OSError:
            return
        for directory in found:
            try:
                kept_because = self._remove_if_own_leftover(directory)
            except Exception as ex:
                kept_because = f"it could not be checked or removed ({type(ex).__name__}: {ex})"
            if kept_because is None:
                self.compaction_leftovers_removed.append(directory)
            elif kept_because:
                self.compaction_leftovers_kept.append((directory, kept_because))
                warnings.warn(
                    f"{directory} was left behind by a compaction that did not finish, or is in use by one elsewhere. "
                    f"It may hold a copy of {self.path}, including content deleted since. It was NOT removed: "
                    f"{kept_because}. Once you are sure nothing needs it, delete it yourself.", stacklevel=2)

    def _remove_if_own_leftover(self, directory: str) -> "str | None":
        """See _remove_compaction_leftovers.

        :return: None if the directory has been removed; "" if it is left alone and there is nothing to report (in use,
          or nothing says it has to do with this Luggage); otherwise why it is kept.
        """
        directory_info = os.lstat(directory)
        if not stat.S_ISDIR(directory_info.st_mode):
            return ""
        held = _HeldDirectory(directory, directory_info)
        try:
            return self._remove_if_own_held_leftover(directory, directory_info, held)
        finally:
            held.close()

    def _remove_if_own_held_leftover(self, directory: str, directory_info: os.stat_result,
                                     held: _HeldDirectory) -> "str | None":
        copy_name = os.path.basename(self._compaction_target())
        names = set(held.names())

        def unproven(reason: str) -> str:
            return reason if copy_name in names else ""

        if _COMPACT_RECORD_NAME not in names:
            return unproven("nothing in it says what made it (an earlier cryptoluggage, or format_version 1)")
        if self.params.format_version != 2:
            return unproven("this Luggage cannot prove that the directory is its own")
        if hasattr(os, "getuid") and directory_info.st_uid != os.getuid():
            return unproven("it belongs to another user")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(held.open(_COMPACT_RECORD_NAME, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return unproven("its record is not a file")
            try:
                portalocker.lock(handle, portalocker.LOCK_EX | portalocker.LOCK_NB)
            except portalocker.exceptions.LockException:
                return ""       # whoever made it is still running
            try:
                fields = json.loads(self.master_aead.decrypt_binary(handle.read(4096), aad=_compaction_record_aad()))
                made_as, of_file = fields["directory"], fields["file"]
                generation, inode, host = int(fields["generation"]), fields["inode"], fields["host"]
            except Exception:
                return unproven("its record is not one this Luggage wrote, or is incomplete")
            if of_file != copy_name:
                # A copy of this Luggage under another name in this folder looks after its own, while it is there.
                other = os.path.join(os.path.dirname(directory), os.path.basename(str(of_file)))
                return "" if os.path.exists(other) else f"it was made for {of_file!r}, which is not there"
            if host != platform.node():
                return ("another machine made it, and may still be using it (opening the Luggage there removes it once "
                        "that is safe)")
            if made_as != os.path.basename(directory) or inode != directory_info.st_ino:
                return ("it is not the very directory a compaction made here: it has been renamed, copied or brought "
                        "over by a file synchronization")
            if generation > self._v2_current_generation():
                return ("it is newer than the Luggage, which looks put back from an older copy: it may hold what the "
                        "Luggage has lost")
            copies = [name for name in (copy_name, copy_name + "-journal") if name in names]
            if names != set(copies) | {_COMPACT_RECORD_NAME}:
                return "it holds files that compaction does not make"
            if not all(stat.S_ISREG(held.lstat(name).st_mode) for name in copies):
                return "it holds something that is not a plain file"
            for name in copies + [_COMPACT_RECORD_NAME]:
                held.unlink(name)
        held.remove_if_empty()
        return None

    def _compaction_target(self) -> str:
        """The file compact() rewrites, next to which it works and where leftovers are looked for: of a Luggage opened
        through a symbolic link, the file it leads to (the link stays a link)."""
        return os.path.realpath(self.path) if os.path.islink(self.path) else self.path

    # --- Envelope encryption / keyslots ------------------------------------------------------

    @property
    def envelope_active(self) -> bool:
        """Whether this Luggage's master key is a random key wrapped in keyslots (True), or
        derived straight from the passphrase as it always was (False). See KeyslotFactor.

        Purely derived from format_version: envelope encryption IS part of what format_version
        2 means (always, no opt-out), and format_version 1 never has one. Kept as a named
        property rather than spelling `format_version >= 2` out at each site because the two
        say different things to a reader - "how is the master key stored" vs "which on-disk
        format is this" - even though today they cannot disagree.
        """
        return self.params.format_version >= 2

    @classmethod
    def _public_keyslots_raw_from(cls, conn: sqlite3.Connection) -> "bytes | None":
        """Read-only, no-passphrase: the keyslots row's raw (still-plaintext) JSON bytes -
        the slots array itself, with format_version 2's padding/block-wrapper already
        stripped if that's what this file is - or None if nothing usable is there (missing
        params row, unparseable params, missing keyslots row, or a format_version 2 row
        that doesn't even unwrap). Reads the params row first specifically to find out
        WHICH fixed id actually holds the keyslots (-5 for format_version 1, 0 for
        format_version 2) - a check none of this file's three public, pre-passphrase
        keyslot-inspection methods (tpm_keyslots_present/public_keyslot_counts/
        fido2_keyslots_present) used to do, which meant each one silently looked at the
        wrong (empty) id and reported "none" for an actual format_version 2 Luggage, even
        though real keyslots exist and are fully manageable via the Python API (see
        ROADMAP.md). A format_version 1 Luggage (no keyslots at all, by design) still
        correctly yields None here, the same as before this existed - it just never finds a
        params-declared format_version worth paired with a real keyslots row for one.
        """
        cursor = conn.cursor()
        cursor.execute("SELECT token FROM token_store WHERE id=?", (cls.params_id,))
        params_row = cursor.fetchone()
        if params_row is None:
            return None
        try:
            format_version = json.loads(params_row[0]).get("format_version")
        except (json.JSONDecodeError, UnicodeDecodeError, AttributeError, TypeError):
            return None
        if format_version == 2:
            try:
                return json.dumps(
                    _unpack_keyslots_row_chain(cursor, cls.v2_keyslots_id)).encode("utf-8")
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError, LuggageIntegrityError):
                return None
        cursor.execute("SELECT token FROM token_store WHERE id=?", (cls.keyslots_id,))
        row = cursor.fetchone()
        return bytes(row[0]) if row is not None else None

    @classmethod
    def public_passkeys(cls, path: str) -> list:
        """The passkey keyslots' PUBLIC parts, read without a passphrase (the page needs the credential ids and salts
        to ask the browser for the right credential before anything is unlocked):
        [{"credential_id": base64, "salt": base64, "uv": bool | None}], in file order, bounded. Nothing here is
        authenticated; a tampered file can only make an unlock fail. [] when there are none or the file cannot be read.
        Never raises."""
        try:
            from .passkey_keyslot import public_passkeys_of
            conn = sqlite3.connect(_readonly_sqlite_uri(path), uri=True)
            try:
                raw = cls._public_keyslots_raw_from(conn)
                slots = json.loads(raw) if raw is not None else []
            finally:
                conn.close()
            if not isinstance(slots, list):
                return []
            return [{k: v for k, v in item.items() if k != "slot"} for item in public_passkeys_of(slots)]
        except Exception:
            return []

    @classmethod
    def public_fido2_uv_hints(cls, path: str) -> set:
        """The public `uv` hints ("required" / "discouraged", or None when a slot has none, as in files written
        before the hint existed) of the file's FIDO2-shaped keyslots. Only a hint for the order in which an open
        tries the two modes; an empty set when there are none or the file cannot be read. Never raises."""
        try:
            conn = sqlite3.connect(_readonly_sqlite_uri(path), uri=True)
            try:
                raw = cls._public_keyslots_raw_from(conn)
                slots = json.loads(raw) if raw is not None else []
            finally:
                conn.close()
            hints = set()
            for slot in slots:
                if not isinstance(slot, dict) or slot.get("params"):
                    continue
                try:
                    container = json.loads(base64.b64decode(slot.get("wrapped_key", ""), validate=True).decode("utf-8"))
                except Exception:
                    container = None
                if isinstance(container, dict) and container.get("t") in ("tpm2-sealed", "passkey"):
                    continue
                hints.add(slot.get("uv") if slot.get("uv") in ("discouraged", "required") else None)
            return hints
        except Exception:
            return set()

    @classmethod
    def tpm_keyslots_present(cls, path: str) -> bool:
        """Read-only, no-lock, no-passphrase peek at path: does it have at least one keyslot
        that LOOKS like a TPM container? Used as a gate BEFORE constructing any Luggage at all
        (see the CLI's cl open integration) - a v1/missing/corrupt file never reaches a TPM
        attempt. Inferred structurally, since a slot carries no plaintext type tag (see
        keyslots_id): a slot is TPM-shaped iff its wrapped_key, base64-decoded, parses as a JSON
        object with "t" == "tpm2-sealed" (cryptoluggage.tpmd.protocol.CONTAINER_TYPE). A
        mis-classified slot costs at most one pointless (and, with no TPM access, instantly
        skipped) attempt later - never a correctness problem, since nothing here is trusted
        before the manifest is verified; it only decides whether to try.

        :return: False on ANY error (missing file, not a Luggage, no keyslot row, malformed
          JSON, ...) - never raises.
        """
        try:
            from cryptoluggage.tpmd import protocol as _tpm_protocol
            conn = sqlite3.connect(_readonly_sqlite_uri(path), uri=True)
            try:
                raw = cls._public_keyslots_raw_from(conn)
                if raw is None:
                    return False
                slots = json.loads(raw)
                if not isinstance(slots, list):
                    return False
                for slot in slots:
                    try:
                        wrapped = base64.b64decode(slot.get("wrapped_key", ""), validate=True)
                        container = json.loads(wrapped.decode("utf-8"))
                    except Exception:
                        continue
                    if (isinstance(container, dict)
                            and container.get("t") == _tpm_protocol.CONTAINER_TYPE):
                        return True
                return False
            finally:
                conn.close()
        except Exception:
            return False

    @classmethod
    def public_keyslot_counts(cls, path: str) -> "dict | None":
        """What the file's PUBLIC structure says about its keyslots, without any passphrase:
        {type: count}, inferred exactly like tpm_keyslots_present does (a slot carries no
        plaintext type tag, and nothing here is authenticated - the real types live in each
        slot's encrypted label, see list_keyslots). A slot with non-empty KDF params is
        "passphrase"-shaped; one whose wrapped_key parses as a TPM container is "tpm2"; any
        other slot (empty params, opaque wrapped key) is "fido2" - the only such factor today.
        Anyone who can read the file can already see all of this; this only reports it.

        :return: None if the file cannot be read as a format_version >= 2 Luggage (missing,
          not a Luggage, no keyslot row, malformed JSON); never raises.
        """
        try:
            from cryptoluggage.tpmd import protocol as _tpm_protocol
            conn = sqlite3.connect(_readonly_sqlite_uri(path), uri=True)
            try:
                raw = cls._public_keyslots_raw_from(conn)
                if raw is None:
                    return None
                slots = json.loads(raw)
                if not isinstance(slots, list):
                    return None
                counts = {}
                for slot in slots:
                    if not isinstance(slot, dict):
                        return None
                    if slot.get("params"):
                        kind = "passphrase"
                    else:
                        try:
                            wrapped = base64.b64decode(slot.get("wrapped_key", ""), validate=True)
                            container = json.loads(wrapped.decode("utf-8"))
                        except Exception:
                            container = None
                        kind = ("tpm2" if isinstance(container, dict)
                                and container.get("t") == _tpm_protocol.CONTAINER_TYPE
                                else "passkey" if isinstance(container, dict) and container.get("t") == "passkey"
                                else "fido2")
                    counts[kind] = counts.get(kind, 0) + 1
                return counts
            finally:
                conn.close()
        except Exception:
            return None

    @classmethod
    def public_keyslots(cls, path: str) -> "list | None":
        """One dict per keyslot from the file's PUBLIC structure, in file order, without any
        passphrase: {"kind": "passphrase" | "fido2" | "tpm2", "needs_pin": True | False | None}.
        The kind is inferred exactly like public_keyslot_counts. needs_pin comes from the slot's
        unauthenticated `uv` hint: True if the slot was enrolled with a PIN, False if without, None
        when the hint is missing (older files) - and always False for passphrase and TPM slots
        (their secret is not a FIDO2 PIN). It is only a hint: a tampered file can lie about it,
        which at worst makes a caller ask for a PIN first; the real unlock never trusts it.

        :return: None if the file cannot be read as a format_version >= 2 Luggage; never raises.
        """
        try:
            from cryptoluggage.tpmd import protocol as _tpm_protocol
            conn = sqlite3.connect(_readonly_sqlite_uri(path), uri=True)
            try:
                raw = cls._public_keyslots_raw_from(conn)
                if raw is None:
                    return None
                slots = json.loads(raw)
                if not isinstance(slots, list):
                    return None
                result = []
                for slot in slots:
                    if not isinstance(slot, dict):
                        return None
                    if slot.get("params"):
                        result.append({"kind": "passphrase", "needs_pin": False})
                        continue
                    try:
                        wrapped = base64.b64decode(slot.get("wrapped_key", ""), validate=True)
                        container = json.loads(wrapped.decode("utf-8"))
                    except Exception:
                        container = None
                    if isinstance(container, dict) and container.get("t") == _tpm_protocol.CONTAINER_TYPE:
                        result.append({"kind": "tpm2", "needs_pin": False})
                        continue
                    if isinstance(container, dict) and container.get("t") == "passkey":
                        result.append({"kind": "passkey", "needs_pin": container.get("uv") is True})
                        continue
                    uv = slot.get("uv")
                    result.append({"kind": "fido2",
                                   "needs_pin": True if uv == "required"
                                   else False if uv == "discouraged" else None})
                return result
            finally:
                conn.close()
        except Exception:
            return None

    @staticmethod
    def _keyslots_digest_of(raw: bytes) -> str:
        """sha256 (hex) of the keyslot row's exact on-disk bytes - what the manifest records so
        that deleting or corrupting a slot is detected at the next open, exactly like any other
        row's presence is."""
        return hashlib.sha256(raw).hexdigest()

    @classmethod
    def _parse_keyslots(cls, raw: bytes) -> list:
        """Parse the keyslot row's bytes into a list of slot dicts, size-capped first."""
        if len(raw) > cls.max_keyslots_row_bytes:
            raise LuggageIntegrityError(
                f"This Luggage's keyslot row is {len(raw)} bytes, over the "
                f"{cls.max_keyslots_row_bytes}-byte limit - refusing to parse it. The file may "
                f"be corrupted or tampered with.")
        try:
            slots = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as ex:
            raise LuggageIntegrityError(
                f"Could not parse this Luggage's keyslot row: {ex}") from ex
        if not isinstance(slots, list) or not all(isinstance(slot, dict) for slot in slots):
            raise LuggageIntegrityError(
                "This Luggage's keyslot row is not a JSON array of objects.")
        return slots

    @staticmethod
    def _slot_looks_like_fido2(slot: dict) -> bool:
        """Structural guess at whether slot is FIDO2-shaped - never trusted for anything but
        deciding whether it is worth even TRYING a FIDO2 factor against it (see
        fido2_keyslots_present). A FIDO2 slot's params are always {} (see Fido2Factor.
        new_slot_params) - so is a malformed/corrupted slot's, so this alone cannot tell them
        apart, and does not need to: trying a factor against a slot it does not belong to is
        always safe, just wasted work (see KeyslotFactor's own docstring)."""
        params = slot.get("params")
        if params not in (None, {}):
            return False
        try:
            wrapped = base64.b64decode(slot["wrapped_key"], validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error):
            return False
        # Exclude anything that parses as a TPM container (a JSON object with a "t" key) -
        # a TPM slot's params are also {}, so this is what actually tells the two apart.
        try:
            decoded = json.loads(wrapped)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return True
        return not (isinstance(decoded, dict) and "t" in decoded)

    @classmethod
    def fido2_keyslots_present(cls, path: str) -> bool:
        """Whether the Luggage at path has at least one keyslot that is structurally
        FIDO2-shaped - a cheap, read-only, no-passphrase gate `cl open` checks BEFORE
        constructing any Luggage at all, so a v1/missing/corrupt file (or one with only
        passphrase slots) never reaches a FIDO2 attempt. Opens the file read-only, with no
        advisory lock, exactly like Luggage.inspect() - any error at all (missing file, not
        a sqlite database, no keyslot row, format_version 1, ...) simply returns False,
        never raises: this is a hint deciding whether to try, not a trusted fact - the
        cryptographic trial itself is what actually decides.
        """
        try:
            conn = sqlite3.connect(_readonly_sqlite_uri(path), uri=True)
        except sqlite3.Error:
            return False
        try:
            try:
                raw = cls._public_keyslots_raw_from(conn)
                if raw is None:
                    return False
            except sqlite3.Error:
                return False
            try:
                slots = cls._parse_keyslots(raw)
            except LuggageIntegrityError:
                return False
            return any(cls._slot_looks_like_fido2(slot) for slot in slots)
        finally:
            conn.close()

    @classmethod
    def _unwrap_master_key(cls, slot: dict, factor: KeyslotFactor, luggage_id):
        """Try to unwrap slot's master key with factor.unwrap(). Returns the master key bytes,
        or None if the slot is malformed (missing/invalid wrapped_key or slot_id) or
        factor.unwrap() itself returned None (an ordinary "this factor does not open this
        slot" outcome - e.g. wrong KEK, AEAD tag mismatch). Whatever factor.unwrap() raises
        instead of returning None propagates to the caller - the trial loop in
        _master_key_from_keyslots decides how to treat it (see KeyslotFactor.unwrap)."""
        try:
            wrapped = base64.b64decode(slot["wrapped_key"], validate=True)
            slot_id = slot["slot_id"]
            if not isinstance(slot_id, str):
                return None
        except (KeyError, TypeError, ValueError, binascii.Error):
            return None
        master_key = factor.unwrap(wrapped, luggage_id, slot_id, slot.get("params", {}))
        if master_key is None:
            return None
        if not isinstance(master_key, (bytes, bytearray)) \
                or len(master_key) != LuggageAEAD.key_length_bytes:
            return None
        return bytes(master_key)

    @classmethod
    def _master_key_from_keyslots(cls, slots: list, factors: list, luggage_id) -> tuple:
        """Unlock: try each factor, in order, against EVERY enrolled slot, and return the
        first master key that authenticates.

        No plaintext identifier is ever consulted to pick a slot - the trial IS the lookup (the
        same approach LUKS uses for its own passphrase keyslots), which is what lets a keyslot
        store no identifying information in the clear at all, not even which kind of factor it
        belongs to. A slot a factor cannot make sense of (another factor type's params, or a
        corrupted slot) is skipped exactly like a slot whose tag simply does not match. Cheap in
        practice: a Luggage realistically has a handful of slots, and identical parameters are
        derived only once per factor instance (see AEADKeyslotFactor's KEK cache).

        :param factors: an ORDERED list of factors to try (e.g. [PassphraseFactor(passphrase)]
          today; a future CLI open might try [PassphraseFactor(...), Tpm2Factor(), Fido2Factor(...)]
          - passphrase first, so an API caller who supplied one never pays for a hardware
          attempt unless it turns out to be wrong). Outer loop over factors, inner over slots.
        :return: (master_key, slot_id, slot_type) - which slot actually opened, and the winning
          factor's slot_type as a plain STRING, never the factor object itself (a retained
          PassphraseFactor would keep the passphrase and its cached KEK alive for the whole
          session - see Luggage._open).
        :raises BadPasswordOrCorruptedException: if no enrolled slot accepts any of the given
          factors - the same exception a wrong passphrase produces on a non-envelope Luggage,
          so every caller's existing error handling keeps working unchanged.
        """
        for factor in factors:
            for slot in slots:
                try:
                    master_key = cls._unwrap_master_key(slot, factor, luggage_id)
                except (KeyslotError, BadPasswordOrCorruptedException):
                    master_key = None
                except Exception as ex:
                    if isinstance(factor, PassphraseFactor):
                        raise
                    factor.last_error = (
                        f"{type(ex).__name__}: {str(ex).splitlines()[0] if str(ex) else ''}")
                    master_key = None
                if master_key is not None:
                    return master_key, slot.get("slot_id"), factor.slot_type
        # Any non-passphrase factor's last_error (set when it caught its own ordinary
        # failure - e.g. a FIDO2 device present but returning an unexpected error) is
        # folded into the message here, since a caller that only sees this exception (not
        # the factor instance, which - for a passphrase-less automatic attempt - it may
        # never have held a reference to at all) still deserves to know why.
        # A factor with a short failure_reason (the TPM) is shown as "TPM: <reason>".
        details = "; ".join(
            (f"TPM: {factor.failure_reason}" if getattr(factor, "failure_reason", None)
             else f"{factor.slot_type}: {factor.last_error}")
            for factor in factors if getattr(factor, "last_error", None))
        message = "No enrolled keyslot accepted any of the given factors."
        if details:
            message += f" ({details})"
        ex = BadPasswordOrCorruptedException(message)
        # For the CLI's one-line "why the automatic (TPM/hardware-key) attempt did not
        # work": the first line of the LAST non-passphrase factor's own last_error, a short
        # fixed string set by the factor itself, never raw tool output. An attribute (not
        # part of the message) so every existing caller's handling stays byte-identical.
        factor_details = [str(f.last_error).splitlines()[0] for f in factors
                          if not isinstance(f, PassphraseFactor) and f.last_error]
        ex.factor_detail = factor_details[-1] if factor_details else None
        # The TPM's own short, secret-free reason (None when no TPM factor failed).
        reasons = [f.failure_reason for f in factors if getattr(f, "failure_reason", None)]
        ex.tpm_failure_reason = reasons[-1] if reasons else None
        raise ex

    @staticmethod
    def _factor_has_post_check(factor: KeyslotFactor) -> bool:
        """Whether factor overrides KeyslotFactor.verify_post_unlock - the one extra label
        decrypt it costs is skipped entirely for a factor that does not (PassphraseFactor,
        today), so the ubiquitous passphrase-only path pays nothing for the hook."""
        return type(factor).verify_post_unlock is not KeyslotFactor.verify_post_unlock

    def _run_post_unlock_check(self, factor: KeyslotFactor, slot: dict,
                               master_key: bytes) -> None:
        """Decrypt slot's label with master_key (just unwrapped from that very slot by
        factor) and hand it to factor.verify_post_unlock(). Shared by _open and
        find_keyslot_for_factor, so "this factor opens this slot" means the same thing
        wherever it is asked (unlock, `keys --identify`, the already-enrolled check) - a
        factor the post-check rejects opens nothing, anywhere.

        A label that does not decrypt/parse (corrupted, or - if the manifest check that
        follows every open does not already catch it - tampered with) skips the check
        rather than failing it: the label only carries what the post-check compares
        against, so with none there is nothing to compare, and refusing here would turn a
        master key that WAS just recovered into a permanent lockout of a device-only Luggage
        over one damaged, non-secret, non-load-bearing row - list_keyslots reports such a
        private_info as private_info_error for the same reason. Any exception verify_post_unlock itself
        raises propagates untouched.

        :raises BadPasswordOrCorruptedException: from verify_post_unlock, on a mismatch.
        """
        try:
            label_plaintext = self._label_aead(master_key).decrypt_binary(
                _slot_private_info_token(slot), aad=_keyslot_label_aad(
                    self.params.luggage_id, slot.get("slot_id"), self.params.format_version))
            label = _decode_private_info(label_plaintext)
        except (BadPasswordOrCorruptedException, KeyError, TypeError, ValueError,
                binascii.Error, json.JSONDecodeError):
            return
        factor.verify_post_unlock(slot.get("slot_id"), label)

    @staticmethod
    def _label_aead(master_key: bytes) -> LuggageAEAD:
        """The cipher for a keyslot's label: AES-256-GCM under the Luggage's master key.
        Labels are therefore readable by, and only by, whoever has already unlocked the Luggage
        through some slot - which is what makes it safe for the label, and nothing outside it,
        to record which kind of factor the slot belongs to."""
        return LuggageAEAD(master_key)

    @classmethod
    def _new_keyslot(cls, master_key: bytes, factor: KeyslotFactor, luggage_id,
                     format_version: int, label_nonce: bytes = None) -> dict:
        """Build a complete, ready-to-store keyslot object wrapping master_key under factor.

        :param label_nonce: the nonce for the private_info's encryption under the master key. Callers
          holding a nonce counter for this key MUST pass a value drawn from it - and, while
          content rows are being (re-)encrypted under a brand-new master key, from that same
          local, fresh counter, NOT from the Luggage's persisted nonce_counter: that persisted
          value still belongs to the old key's nonce space, and on a file that never had one it
          would hand the label nonce 1 - the very nonce the first re-encrypted content row is
          about to use under the same new key, i.e. a genuine AES-GCM (key, nonce) reuse.
          None falls back to a random nonce.
        """
        slot_id = secrets.token_hex(16)
        slot_params = factor.new_slot_params()
        # wrap() (which, for an AEADKeyslotFactor, derives the KEK) is called BEFORE
        # device_id(): a challenge-response factor's device_id() may depend on state that only
        # this call populates (e.g. a per-luggage_id assertion cache), so this order must not
        # change.
        wrapped_key = base64.b64encode(
            factor.wrap(master_key, luggage_id, slot_id, slot_params)).decode("utf-8")
        label_fields = {
            # The ONLY place a slot's factor type is recorded - deliberately inside the
            # master-key-encrypted label, never in the plaintext structure (see keyslots_id).
            "type": factor.slot_type,
            # Automatically computed at enrollment, never typed by a human: a stable
            # description of "what backs this key" (a fixed marker for a passphrase, a hostname for the TPM, a device fingerprint for FIDO2) - see each factor's
            # own device_id(). Stored ONLY here, inside the master-key-encrypted label.
            "device_id": factor.device_id(),
            "creation_date": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            # The node that created this keyslot (cryptoluggage >= 4.0.0; absent on older slots).
            # Informational only, never consulted to unlock: tells where the key might apply.
            "hostname": platform.node(),
        }
        label_fields.update(factor.label_extra())
        entry = {
            "slot_id": slot_id,
            "params": slot_params,
            "wrapped_key": wrapped_key,
            "private_info": cls._encrypt_private_info(
                master_key, luggage_id, slot_id, format_version, label_fields, label_nonce),
        }
        if factor.slot_type == "fido2" and label_fields.get("uv") in ("discouraged", "required"):
            # A PUBLIC hint (the type of a FIDO2 slot is already inferable from the row's shape): whether unlocking
            # it needs the key's PIN. Only decides which mode an open tries first (so a PIN slot costs one touch,
            # not two); the authoritative value stays in the encrypted label and its post-check.
            entry["uv"] = label_fields["uv"]
        return entry

    @classmethod
    def _encrypt_private_info(cls, master_key: bytes, luggage_id, slot_id: str,
                              format_version: int, fields: dict, nonce: bytes = None) -> str:
        """A slot's private_info as stored: the padded JSON of fields, AES-GCM under the master
        key, base64. nonce must come from the same counter as every other ciphertext under this
        master key (None: random)."""
        return base64.b64encode(cls._label_aead(master_key).encrypt_binary(
            _encode_private_info(fields),
            aad=_keyslot_label_aad(luggage_id, slot_id, format_version),
            nonce=nonce)).decode("utf-8")

    def _decrypt_keyslot_label(self, slot: dict) -> dict:
        """Decrypt one slot's private_info with this Luggage's master key (the padding is
        dropped). Also reads slots written before the field was renamed from "label".
        :raises BadPasswordOrCorruptedException: if it does not authenticate."""
        plaintext = self._label_aead(self._raw_master_key_bytes()).decrypt_binary(
            _slot_private_info_token(slot), aad=_keyslot_label_aad(
                self.params.luggage_id, slot["slot_id"], self.params.format_version))
        return _decode_private_info(plaintext)

    def list_keyslots(self) -> list:
        """Describe every enrolled keyslot of this (already unlocked) Luggage.

        :return: a list of {"slot_id", "type", ...} dicts, in on-disk order. Every field
          beyond "slot_id" comes straight from the slot's label, decrypted with the master
          key - they exist nowhere else, least of all in the plaintext structure, so they are
          authenticated rather than merely read. At minimum "type"/"device_id"/"creation_date"
          (every factor's _new_keyslot always sets these); a factor's own label_extra() may
          add more (e.g. a FIDO2 slot's "uv"/"uv_capability"/"product"/"aaguid"/"rp_id" -
          see Fido2Factor.label_extra) - passed through verbatim, whatever they are, so a
          later factor type never needs a change here just to have its own fields shown. A
          slot whose label does not decrypt (corrupted, or tampered with) is still listed,
          with "type": None and "private_info_error" instead, rather than failing the whole listing:
          the point of this command is often to find out what is wrong with a Luggage.
        :raises KeyslotError: if this Luggage has no envelope (format_version 1 - nothing to
          list).

        Every entry also carries "params": the slot's plaintext KDF settings (kdf, salt,
        argon2_memory_cost_kib/time_cost/parallelism, or master_key_iterations for pbkdf2) -
        {} for a factor with no KDF concept at all (FIDO2/TPM). Nothing new is revealed by
        this: the plaintext structure (see keyslots_id) already carries it, unauthenticated,
        before any passphrase is even tried - public_keyslot_counts reads the exact same
        field pre-unlock. Used by `cl key list`'s difficulty/PQ columns.
        """
        if not self.envelope_active:
            raise KeyslotError(
                "This is a format_version 1 Luggage, so it has no keyslots - its master key is "
                "derived directly from its passphrase. Upgrade it to format_version 2 "
                "(upgrade_format) to give it keyslots.")
        listed = []
        for slot in self._v2_read_keyslots():
            entry = {"slot_id": slot.get("slot_id"), "type": None,
                    "params": slot.get("params") or {}}
            try:
                label = self._decrypt_keyslot_label(slot)
            except (BadPasswordOrCorruptedException, KeyError, TypeError, ValueError,
                    binascii.Error, json.JSONDecodeError) as ex:
                entry["private_info_error"] = str(ex) or type(ex).__name__
            else:
                # Verbatim pass-through of every label field - except that the plaintext
                # structure's own slot_id/params (the ones already set above) are never
                # shadowed by a same-named label field.
                entry.update({key: value for key, value in label.items()
                             if key not in ("slot_id", "params")})
            listed.append(entry)
        return listed

    def find_keyslot_for_factor(self, factor: KeyslotFactor):
        """Return the slot_id of the keyslot this factor opens, or None if it opens none.

        Used to answer "is this passphrase/device already enrolled?", and to confirm "this
        physical device is the one behind slot N" without trusting any plaintext identifier.
        The unwrapped key is compared against this Luggage's actual master key in constant
        time, so this never leaks, by timing, how much of a candidate key matched.

        For a security-key factor, one call is one operation of its PIN-rejection memory (see
        Fido2Interaction): a rejection that an earlier open left on a reused interaction does not
        refuse this call. A caller that tries a second factor for the same look-up (the other
        FIDO2 mode) makes it with after=<the first factor>, and then a PIN the key has just
        rejected is not offered again.
        """
        if not self.envelope_active:
            raise KeyslotError(
                "This is a format_version 1 Luggage: it has no keyslots to match a factor "
                "against.")
        interaction = getattr(factor, "interaction", None)
        if interaction is not None and getattr(factor, "after", None) is None:
            from .fido2_keyslot import start_pin_attempts      # imports nothing of the fido2 package
            start_pin_attempts(interaction)
        current = self._raw_master_key_bytes()
        has_post_check = self._factor_has_post_check(factor)
        slots = self._v2_read_keyslots()
        for slot in slots:
            # Every slot is tried, not just ones of a matching type: a slot carries no
            # plaintext type at all (see keyslots_id). Parameters/slots this factor cannot work
            # from raise KeyslotError/BadPasswordOrCorruptedException and are skipped, exactly
            # as in _master_key_from_keyslots.
            try:
                candidate = self._unwrap_master_key(slot, factor, self.params.luggage_id)
            except (KeyslotError, BadPasswordOrCorruptedException):
                continue
            if candidate is not None and hmac.compare_digest(candidate, current):
                if has_post_check:
                    # The same post-check _open applies (see _run_post_unlock_check): a
                    # factor that would be refused at unlock time must not count as
                    # "opening" this slot here either - otherwise `keys --identify` would
                    # vouch for a key that cannot actually open the Luggage, and
                    # enroll_keyslot's already-enrolled check would block re-enrolling a
                    # drifted key, the very fix the post-check's own message prescribes.
                    try:
                        self._run_post_unlock_check(factor, slot, current)
                    except BadPasswordOrCorruptedException:
                        continue
                return slot.get("slot_id")
        return None

    def _find_all_keyslots_for_factor(self, factor: KeyslotFactor) -> list:
        """Every slot_id factor can unwrap (matching the current master key) - not just the
        first, unlike find_keyslot_for_factor. Needed for the "already enrolled" check below: a
        factor that legitimately unwraps SEVERAL distinct slots (e.g. a TPM factor, whose
        unwrap() succeeds against every TPM slot whose local auth secret is still present on
        this machine, regardless of which PCR level it is itself configured for) must have every
        one of those candidates checked against label_extra(), not just whichever one
        find_keyslot_for_factor happened to reach first in slot order."""
        current = self._raw_master_key_bytes()
        matches = []
        slots = self._v2_read_keyslots()
        for slot in slots:
            try:
                candidate = self._unwrap_master_key(slot, factor, self.params.luggage_id)
            except (KeyslotError, BadPasswordOrCorruptedException):
                continue
            except Exception:
                # Same rule as the unlock trial loop (_master_key_from_keyslots): a
                # non-passphrase factor's unexpected exception is an ordinary miss for THIS
                # slot; a passphrase-path bug must stay loud.
                if isinstance(factor, PassphraseFactor):
                    raise
                continue
            if candidate is not None and hmac.compare_digest(candidate, current):
                matches.append(slot.get("slot_id"))
        return matches

    def enroll_keyslot(self, factor: KeyslotFactor) -> str:
        """Add a new keyslot that unlocks this Luggage with factor (a passphrase today; a
        FIDO2/TPM factor once those workstreams land).

        The master key itself is untouched - it is simply wrapped one more time - so no content
        row is rewritten, every existing keyslot keeps working, and this is cheap regardless of
        how large the Luggage is. One transaction, like every other multi-part update here: the
        keyslot row and the manifest bump either both land or neither does.

        :return: the new slot's slot_id.
        :raises KeyslotError: if this Luggage has no envelope (format_version 1), or factor is
          already enrolled (silently adding a second slot for the same passphrase would just be
          a footgun).

        NO RE-AUTHENTICATION: whoever holds this OPEN Luggage object can enrol a keyslot of its own - the passphrase
        or key that opened it is not asked for again. A program that lets someone else drive an open Luggage (a web
        page, a server, an agent) has to decide who may do that: this library will not stop them.
        """
        if not self.envelope_active:
            raise KeyslotError(
                "This is a format_version 1 Luggage, so keyslots cannot be enrolled on it - its "
                "master key is derived directly from its passphrase. Upgrade it to "
                "format_version 2 (upgrade_format) first.")
        self._refuse_unfinished_write()
        read_keyslots = self._v2_read_keyslots
        # ROADMAP.md's "already enrolled" fix: the naive "refuse if ANY existing slot unwraps
        # under this factor" breaks a factor whose unwrap() legitimately opens several distinct
        # slots (e.g. TPM slots at different PCR levels, looked up by slot_id in local per-user
        # state - any Tpm2Factor instance can unseal every TPM slot whose local auth secret
        # still exists on this machine, regardless of which PCR level IT is about to enroll). So
        # "already enrolled" means: an existing slot this factor unwraps AND whose decrypted
        # label matches this factor's OWN label_extra() exactly - checked against EVERY slot the
        # factor can unwrap, not just the first (find_keyslot_for_factor would only find the
        # first, which may be a different slot with a different label than the one that
        # actually matches). For PassphraseFactor (label_extra() == {}) this reduces to exactly
        # today's behavior: any single unwrap success is already a duplicate.
        wanted_label_extra = factor.label_extra()
        for existing_slot_id in self._find_all_keyslots_for_factor(factor):
            try:
                existing_slot = next(
                    s for s in read_keyslots() if s.get("slot_id") == existing_slot_id)
                existing_label = self._decrypt_keyslot_label(existing_slot)
            except (StopIteration, BadPasswordOrCorruptedException, KeyError, TypeError,
                    ValueError, binascii.Error, json.JSONDecodeError):
                continue
            if all(existing_label.get(k) == v for k, v in wanted_label_extra.items()):
                raise KeyslotError(
                    "That passphrase (or device) already opens one of this Luggage's keyslots "
                    "with this exact configuration - nothing to do. Enroll a different one, or "
                    "revoke the existing slot first.")

        slots = read_keyslots()
        with self._write_transaction() as cursor:
            # format_version 2 has no manifest/nonce_counter concept at all - every write
            # (content or label alike) uses a fresh random nonce, same as
            # _create_new_v2_bootstrap already does. format_version 1 has no keyslots to
            # begin with (envelope_active is False), so this is only ever None there too.
            slot = self._new_keyslot(
                master_key=self._raw_master_key_bytes(), factor=factor,
                luggage_id=self.params.luggage_id, format_version=self.params.format_version,
                label_nonce=None)
            self._v2_write_keyslots(slots + [slot], cursor)
        return slot["slot_id"]

    def revoke_keyslot(self, slot_id: str) -> None:
        """Remove the keyslot with this slot_id, so its factor no longer opens this Luggage.

        Refuses to remove the last remaining slot: a Luggage with an envelope and no keyslot is
        permanently unopenable, and there is no passphrase fallback to drop back to (the master
        key is random, and the only copies of it are the wrapped ones). Note that revoking a
        slot does NOT change the master key - anyone who already extracted it keeps it; this
        removes a way IN, it does not re-key the contents (see ROADMAP.md on why a "deep"
        master-key rotation is deliberately not offered).

        :raises KeyslotError: if there is no envelope (format_version 1), no such slot, or it is
          the last one.

        NO RE-AUTHENTICATION: whoever holds this OPEN Luggage object can remove yours - the passphrase or key that
        opened it is not asked for again. A program that lets someone else drive an open Luggage (a web page, a
        server, an agent) has to decide who may do that: this library will not stop them.
        """
        if not self.envelope_active:
            raise KeyslotError(
                "This is a format_version 1 Luggage: it has no keyslots to revoke.")
        self._refuse_unfinished_write()
        slots = self._v2_read_keyslots()
        remaining = [slot for slot in slots if slot.get("slot_id") != slot_id]
        if len(remaining) == len(slots):
            raise KeyslotError(f"This Luggage has no keyslot with slot_id {slot_id!r}.")
        if not remaining:
            raise KeyslotError(
                "Refusing to revoke the last remaining keyslot: that would leave this Luggage "
                "with no way to unlock it at all, permanently. Enroll another keyslot first.")
        # Decrypted BEFORE the row commits (the label must still be decryptable to know which
        # local-state entry belongs to this slot) - see the TPM local auth secret cleanup below.
        revoked_slot = next(s for s in slots if s.get("slot_id") == slot_id)
        try:
            revoked_label = self._decrypt_keyslot_label(revoked_slot)
        except (BadPasswordOrCorruptedException, KeyError, TypeError, ValueError,
                binascii.Error, json.JSONDecodeError):
            revoked_label = {}
        with self._write_transaction() as cursor:
            self._v2_write_keyslots(remaining, cursor)
        if revoked_label.get("type") == "tpm2":
            # Best-effort, after the row commit (never before), never raises - a leftover
            # orphan local-state entry is inert, never a correctness issue (ROADMAP.md).
            from cryptoluggage.tpm_keyslot import forget_local_auth_secret
            forget_local_auth_secret(self.params.luggage_id, slot_id)
        # A piece of the old keyslot row would still open with what was just revoked.
        self._compact_after_removal()

    def _cleanup_expired_session_tpm_keyslots(self) -> list:
        """Automatic, best-effort: permanently remove any of THIS Luggage's own session-scoped
        TPM keyslots that were enrolled on THIS machine but have expired since (a different
        boot than the one that created them). A session-scoped TPM auth secret lives only in
        tmpfs (tpm_keyslot.write_local_auth_secret) - once the boot that created it is gone, the
        secret is gone forever and the keyslot can never be unsealed again on this or any other
        machine: it is permanently dead weight, not "temporarily unavailable", so removing it
        (rather than leaving it to clutter `key list` forever) is safe to do unconditionally.

        Never touches a session-scoped TPM keyslot enrolled on a DIFFERENT machine, even if it
        is equally unreachable here: a synced .lug file may carry another machine's still-
        perfectly-valid session keyslot (it only expires on ITS OWN next reboot), and mistaking
        "I don't recognize this one" for "this one is expired" would destroy it. The device_id
        recorded in the slot's own label (Tpm2Factor.device_id(), f"tpm:{hostname}") is what
        tells the two cases apart.

        Never removes the last remaining keyslot (revoke_keyslot's own guard - left alone, not
        an error, if that's the only thing blocking removal). Never raises.

        :return: the slot_ids actually removed (possibly empty).
        """
        if not self.envelope_active:
            return []
        try:
            import platform as _platform
            from cryptoluggage.tpm_keyslot import Tpm2Factor, _current_boot_id_hash
        except ImportError:
            return []
        current_boot = _current_boot_id_hash()
        if current_boot is None:
            return []
        this_device_id = f"tpm:{_platform.node()}"
        try:
            listed = self.list_keyslots()
        except KeyslotError:
            return []
        removed = []
        for entry in listed:
            if (entry.get("type") != Tpm2Factor.slot_type
                    or entry.get("auth_scope") != "session"
                    or entry.get("device_id") != this_device_id):
                continue
            creation_boot_hash = entry.get("creation_boot_hash")
            if creation_boot_hash is None or creation_boot_hash == current_boot:
                continue
            slot_id = entry.get("slot_id")
            try:
                self.revoke_keyslot(slot_id)
            except KeyslotError:
                continue  # the last remaining keyslot, or already gone - leave it alone
            removed.append(slot_id)
        return removed

    def _check_tpm_os_compatibility(self) -> list:
        """Automatic, read-only, best-effort: for every enrolled TPM keyslot bound to the OS
        PCR bank (bind="os") that still has a local auth secret on this machine, verify it can
        actually be unsealed RIGHT NOW, and return the slot_ids of any that cannot - almost
        always because a kernel/bootloader update (or a Secure Boot state change) moved the
        measured PCR values since enrollment (see Tpm2Factor.unwrap). A slot with no local auth
        secret here is skipped, not reported: that just means it was enrolled on a different
        machine, which says nothing about OS compatibility on THIS one.

        This performs a real (but harmless, read-only - it only ever unseals, never writes)
        extra TPM broker round-trip per OS-bound slot that has a local secret here, on top of
        whatever factor actually ended up opening the Luggage. Never raises; returns [] if
        there is nothing to check (format_version 1, no envelope, no such slot).
        """
        if not self.envelope_active:
            return []
        try:
            from cryptoluggage.tpm_keyslot import Tpm2Factor, read_local_auth_secret
        except ImportError:
            return []
        try:
            raw_slots = self._v2_read_keyslots()
            listed_by_id = {entry.get("slot_id"): entry for entry in self.list_keyslots()}
        except KeyslotError:
            return []
        incompatible = []
        for slot in raw_slots:
            slot_id = slot.get("slot_id")
            entry = listed_by_id.get(slot_id)
            if (entry is None or entry.get("type") != Tpm2Factor.slot_type
                    or entry.get("pcr_binding") != "os"):
                continue
            if read_local_auth_secret(self.params.luggage_id, slot_id) is None:
                continue
            try:
                wrapped = base64.b64decode(slot["wrapped_key"], validate=True)
            except (KeyError, TypeError, ValueError, binascii.Error):
                continue
            factor = Tpm2Factor()
            factor.unwrap(wrapped, self.params.luggage_id, slot_id, slot.get("params", {}))
            incompatible.extend(factor.os_incompatible_slot_ids)
        return incompatible

    def _rewrap_keyslot_for_new_passphrase(self, new_passphrase: "Passphrase",
                                           params: "LuggageParams") -> None:
        """change_passphrase for an envelope Luggage: rewrap one keyslot under the new
        passphrase, leaving the master key - and therefore every content row, and every other
        enrolled keyslot - completely untouched.

        This is the only re-keying operation an envelope Luggage has, deliberately: a "deep"
        rotation that generated a brand-new master key and rewrapped every slot under it was
        designed and then explicitly cancelled (see ROADMAP.md), because any slot whose factor
        is not physically present at rotation time - a hardware key that happens not to be
        plugged in - would be silently dropped rather than carried forward. Rewrapping one slot
        cannot lose anything.

        Which slot: the one this session actually unlocked with, when that was a passphrase
        slot (the intuitive "change MY passphrase"). If this session was unlocked by some other
        factor, the single existing passphrase slot is rewrapped, or - if there is none - a new
        passphrase slot is enrolled; several passphrase slots with no way to tell which one was
        meant is the one ambiguous case, and it raises rather than guessing.

        Which slots ARE passphrase slots is read from each slot's encrypted label (the only
        place a slot's factor type is recorded at all - see keyslots_id), which this session
        can decrypt because it is already unlocked. A slot whose label does not decrypt is
        treated as "not a passphrase slot": it is left strictly alone rather than being
        rewrapped on a guess.
        """
        self._refuse_unfinished_write()
        slots = self._v2_read_keyslots()
        passphrase_slot_indices = []
        for i, slot in enumerate(slots):
            try:
                label = self._decrypt_keyslot_label(slot)
            except (BadPasswordOrCorruptedException, KeyError, TypeError, ValueError,
                    binascii.Error, json.JSONDecodeError):
                continue
            if label.get("type") == PassphraseFactor.slot_type:
                passphrase_slot_indices.append(i)
        target_index = next(
            (i for i in passphrase_slot_indices
             if slots[i].get("slot_id") == getattr(self, "_unlocked_slot_id", None)), None)
        if target_index is None:
            if len(passphrase_slot_indices) > 1:
                raise KeyslotError(
                    "This Luggage has several passphrase keyslots and this session was not "
                    "unlocked with any of them, so there is no way to tell which one should be "
                    "changed. Revoke the ones you do not want, or enroll/revoke explicitly.")
            target_index = passphrase_slot_indices[0] if passphrase_slot_indices else None

        factor = PassphraseFactor(new_passphrase, params=params)
        master_key = self._raw_master_key_bytes()

        cursor = self.db_conn.cursor()
        old_params, old_keyslots_digest = self.params, self._keyslots_digest
        new_slot = None

        def switch_to_new_key():
            self.params = params
            self._unlocked_slot_id = new_slot["slot_id"]
            self._unlocked_slot_type = PassphraseFactor.slot_type

        self._forget_written()
        try:
            # format_version 2 has no manifest/nonce_counter concept at all - every write
            # uses a fresh random nonce (see enroll_keyslot's own identical reasoning).
            new_slot = self._new_keyslot(
                master_key=master_key, factor=factor, luggage_id=params.luggage_id,
                format_version=params.format_version, label_nonce=None)
            new_slots = list(slots)
            if target_index is None:
                new_slots.append(new_slot)
            else:
                new_slots[target_index] = new_slot

            self._save_params(luggage_params=params, db_conn=self.db_conn, db_cursor=cursor)
            self._v2_write_keyslots(new_slots, cursor)
            self.db_conn.commit()
        except BaseException:
            if self._discard_failed_write():
                self.params, self._keyslots_digest = old_params, old_keyslots_digest
            else:
                switch_to_new_key()
            raise
        switch_to_new_key()
        # The master key did not change, so the signing key the rollback record is signed with
        # did not either - unlike the non-envelope path, there is nothing to re-sign here.
        # A piece of the old keyslot row would still open with the old passphrase.
        self._compact_after_removal()

    def _read_rollback_detector(self):
        """Read this machine's local rollback-detector record for this Luggage (if any), and
        check whether it still verifies. Never writes anything.

        format_version 2 only - the only caller-reachable case now that format_version 2 (the
        only other format this ever applied to) has been removed entirely; both callers
        (check_rollback_detector's format_version < 2 guard, and
        _check_and_update_rollback_detector's luggage_id-is-None guard, since format_version 1
        never has one) already ensure format_version == 2 before reaching here. The record is
        signed with this Luggage's ML-DSA-87 identity (see
        _check_and_update_rollback_detector) and verified here via the module-level
        verify_identity_signature() - needs only the public luggage_id, never the master
        secret.

        :return: (verified, stored_info, current_generation) - stored_info is the record's
          "info" dict (see _rollback_detector_info) if, and only if, its signature verifies;
          None otherwise (missing, corrupted, or signed under a different/stale key - all
          treated identically, see the module-level comment above _rollback_detector_path_for
          for why that's deliberate rather than an oversight). The read-and-verify part is
          the same password-less primitive Luggage.inspect()'s "rollback_quick_status" uses (see
          _read_rollback_record_unauthenticated) - this method only adds the authenticated
          "current_generation", which needs the master key.
        """
        current_generation = self._v2_current_generation()
        verified, stored_info = _read_rollback_record_unauthenticated(self.params.luggage_id)
        return verified, stored_info, current_generation

    def _v2_current_generation(self) -> int:
        """format_version 2 only: the central index's own generation counter, read fresh
        from disk - what the rollback detector compares against (see
        _read_rollback_detector)."""
        cursor = self.db_conn.cursor()
        return CentralIndex.read(cursor, self.master_aead, format_version=2).generation

    def check_rollback_detector(self) -> dict:
        """Non-mutating primitive: checks this machine's local rollback-detector record
        against this Luggage's current state, without writing anything - safe to call any
        number of times, e.g. `cl info --check`. See PossibleRollbackDetected for exactly
        what "rollback" means here.

        :return: {"rollback_detected": bool, "current_generation": int|None,
          "recorded_generation": int|None}. "recorded_generation" is None whenever there is
          no verifiable local record at all (new machine, cleared local state, or a
          passphrase change since it was last written - all treated as "nothing to compare",
          never as a rollback signal by themselves) - "rollback_detected" is then always
          False too. Both generation fields are None, and rollback_detected is always False,
          for format_version 1, which has no ID to keep a record under - there is nothing to
          check.
        """
        if self.params.format_version < 2:
            return {"rollback_detected": False, "current_generation": None,
                   "recorded_generation": None}
        verified, stored_info, current_generation = self._read_rollback_detector()
        recorded_generation = stored_info["generation"] if verified else None
        rollback_detected = (recorded_generation is not None
                             and current_generation < recorded_generation)
        return {"rollback_detected": rollback_detected,
               "current_generation": current_generation,
               "recorded_generation": recorded_generation}

    def _check_rollback_detector_at_open(self, accept_rollback: bool = False) -> None:
        """format_version 2 only (both callers see to that): the only format with a luggage_id,
        which opening has checked against the master key. See PossibleRollbackDetected for
        exactly what this does and does not guarantee.

        Only the READ-and-compare half of what used to be one method (still named
        _check_and_update_rollback_detector - see there): this raises (or not) but never
        writes the refreshed local record itself - see _finalize_rollback_detector_record
        for why that write is deliberately deferred to the very end of __init__.

        :param accept_rollback: if a rollback is detected and this is True, do not raise -
          the caller (currently only __init__, right after this returns) is responsible for
          then calling _finalize_rollback_detector_record() to make the current (lower)
          generation the new locally-trusted baseline. Only pass True once a human (or an
          equivalently informed caller) has explicitly confirmed the rollback is intentional.
        :raises PossibleRollbackDetected: if the current generation is behind the generation
          recorded in a still-verifying local record, and accept_rollback is False.

        Also sets self.rollback_check_at_open to the same shape check_rollback_detector()
        returns.
        """
        # NOTE on granularity: this runs at __init__ time (and right after a re-key), not on
        # every individual write - it records the generation seen when the Luggage was
        # OPENED, not necessarily the latest one reached by writes made during that same
        # session. A rollback to a generation between two writes of the same still-open
        # session will not be caught until the NEXT open. This is a deliberate simplicity/
        # cost tradeoff (avoids a local-state write on every secret/file mutation), fits the
        # "local trust anchor, not a cryptographic guarantee" framing, and is documented in
        # the README.
        verified, stored_info, current_generation = self._read_rollback_detector()
        recorded_generation = stored_info["generation"] if verified else None
        rollback_detected = (recorded_generation is not None
                             and current_generation < recorded_generation)
        # Captured here, BEFORE anything else this open might still do (TPM session-keyslot
        # cleanup, etc. - see _finalize_rollback_detector_record), so a caller reporting this
        # right after open (the interactive shell's auto-display/`info` command) shows what
        # was actually found - "not present"/"invalid" - rather than whatever the local
        # record is eventually rewritten to.
        self.rollback_check_at_open = {
            "rollback_detected": rollback_detected,
            "current_generation": current_generation,
            "recorded_generation": recorded_generation,
        }

        # An earlier version of this method, written for the ORIGINAL format_version 2
        # (since removed, see ROADMAP.md), folded in a large random nonce_counter jump here
        # on an accepted rollback, to guard against two branches sharing a counter sequence
        # after a rollback. TODAY's format_version 2 (this redesign, renumbered from 4 on
        # 2026-10-13, three days after the original format_version 2 was removed) has no
        # counter-based nonce scheme at all (every node write uses a fresh random AEAD nonce, see
        # _v2_write_item_with_decoys/LuggageAEAD) - the hazard that jump existed for simply
        # does not apply here, so an accepted rollback needs no action beyond not raising.
        if (recorded_generation is not None and current_generation < recorded_generation
                and not accept_rollback):
            raise PossibleRollbackDetected(self.path, current_generation, recorded_generation)

    def _finalize_rollback_detector_record(self) -> None:
        """Write/refresh this machine's local rollback-detector record for this Luggage,
        against the file's state at the moment this is called - called TWICE in the normal
        lifecycle of one open (2026-10-17, both found live by the owner, same underlying
        theme: sign against the file's FINAL state, not an intermediate one):

        1. Once at the very end of __init__ (after every open-time self-heal write, like TPM
           session-keyslot cleanup - signing right after the rollback check, instead, showed
           "blue" immediately on an ordinary, rollback-free open, because __init__ still ran
           writes after that point that changed the file before __init__ even returned).
        2. Once again in close() (guarded by _rollback_detector_record_may_finalize - see
           __init__), against whatever the SESSION itself wrote (a secret, a file...) between
           open and close. Without this second call, any session that writes anything leaves
           `rollback_quick_status` stuck on "blue" until the NEXT open re-signs it - correct
           (the file genuinely changed), but needlessly surprising, since closing right after
           a write is exactly the moment this machine itself last legitimately touched the
           file, and so is also the right moment to make that the new trusted baseline.

        Calling this redundantly (session opened, nothing written, both calls fire) is
        harmless - the second call just re-signs the same bytes again.

        No-op if this open never ran the rollback check in the first place (format_version 1,
        or update_rollback_detector=False) - gated on self.rollback_check_at_open, which only
        _check_rollback_detector_at_open sets.
        """
        if self.rollback_check_at_open is None:
            return
        current_generation = self._v2_current_generation()
        new_info = _rollback_detector_info(
            path=self.path, luggage_id=self.params.luggage_id,
            lug_hash=_file_sha256(self.path), generation=current_generation)
        # Signed with the Luggage's ML-DSA-87 identity, not a symmetric primitive - see
        # _read_rollback_detector's own docstring for why (verifying needs only the public
        # luggage_id, never the master secret).
        new_record = self.sign_identity(_canonical_record_bytes(new_info))
        _write_local_state_atomic(_rollback_detector_path_for(self.params.luggage_id),
                                  {"info": new_info, "record": new_record})

    def _check_and_update_rollback_detector(self, accept_rollback: bool = False) -> None:
        """Convenience combination of _check_rollback_detector_at_open and
        _finalize_rollback_detector_record, back-to-back - correct for any caller other than
        __init__ itself (e.g. upgrade_format, right after assigning a brand-new luggage_id),
        where nothing else is going to touch the file afterward in the same operation, so
        there is no intermediate state for the signed record to go stale against. See
        _finalize_rollback_detector_record's own docstring for why __init__ specifically
        calls the two halves separately instead, with other work in between.

        :param accept_rollback: see _check_rollback_detector_at_open.
        :raises PossibleRollbackDetected: see _check_rollback_detector_at_open.
        """
        self._check_rollback_detector_at_open(accept_rollback=accept_rollback)
        self._finalize_rollback_detector_record()

    def __init__(self, path: str, passphrase: "Passphrase" = None, legacy: bool = False,
                accept_rollback: bool = False, update_rollback_detector: bool = True,
                try_fido2: bool = True, fido2_interaction=None, fido2_device=None,
                fido2_device_source=None, try_tpm: bool = True, extra_factors: list = None,
                _rewrite_legacy_params: bool = True):
        """Open a luggage for the given passphrase.
        :param path: path to the luggage file
        :param passphrase: master passphrasse for the luggage (utf8 string). None is only
          valid for a format_version >= 2 (envelope) Luggage being opened through a
          non-passphrase factor (see try_fido2/fido2_interaction) - a format_version 1
          Luggage always needs one, and _open raises a clear ValueError if it is missing.
        :param try_fido2: format_version >= 2 only. Whether to also try an enrolled FIDO2
          keyslot. Has no effect at all unless fido2_interaction is not None - see below.
        :param fido2_interaction: a Fido2Interaction (or duck-type-compatible object) to
          drive PIN/UV prompts if a touch-only FIDO2 key's own alwaysUv policy demands one.
          **None (the default) means no Fido2Factor is even constructed** - no `fido2`
          import, no device I/O at all - rather than relying on a refusing default
          interaction, since even reaching that default still enumerates hidraw devices and
          calls GET_INFO, and a key with built-in UV could still block on a biometric prompt
          regardless of what the interaction object would have returned. Only the CLI/TUI
          ever injects a real one; disabled everywhere via CRYPTOLUGGAGE_NO_FIDO2=1.
        :param fido2_device: an already-resolved fido2 CtapDevice to use for the FIDO2
          attempt, skipping enumeration (the --fido2-device CLI flag; also how a test
          reaches a fake authenticator through this constructor). Ignored if
          fido2_interaction is None.
        :param fido2_device_source: callable returning an iterable of candidate CtapDevices
          for the FIDO2 attempt - see Fido2Factor's own device_source parameter. Ignored if
          fido2_device is given, or if fido2_interaction is None.
        :param try_tpm: format_version >= 2 only. Also try an enrolled TPM keyslot
          (cryptoluggage.tpm_keyslot.Tpm2Factor), imported lazily so nothing imports it on a
          path with no TPM slot involved at all. CRYPTOLUGGAGE_NO_TPM=1 disables this for every
          caller regardless of this parameter, including tests.
        :param extra_factors: format_version >= 2 only. Ready-made KeyslotFactor objects to try in addition to
          the ones above, after them (e.g. a PasskeyFactor holding a WebAuthn PRF output the browser computed:
          see cryptoluggage.passkey_keyslot). A Luggage opened only through them needs no passphrase.
        :param legacy: DEPRECATED. Only needed once, for a Luggage created with
          cryptoluggage < 3.1.0 whose parameters are still pickled instead of JSON-encoded.
          The pickle is loaded through a RestrictedUnpickler (same allowlist used for secrets/
          tree tokens) and, on a successful open, the parameters are immediately rewritten as
          JSON so this flag is never needed again for that file. Passing legacy=True on an
          already-migrated (JSON) Luggage will raise. New code should not need this parameter.
        :param accept_rollback: format_version >= 2 only (item
          16). If a possible rollback is detected (see PossibleRollbackDetected) and this is
          False (the default), the open raises. Pass True only once a human (or an
          equivalently informed caller) has explicitly confirmed an older generation is
          expected here - this then becomes the new locally-trusted baseline. Moot if
          update_rollback_detector is False.
        :param update_rollback_detector: format_version >= 2 only. If False, skip the rollback detector's check-and-update entirely (no
          PossibleRollbackDetected can be raised, accept_rollback is moot, and nothing is
          written to the local record) - for callers that want to inspect it afterwards via
          check_rollback_detector() (a non-mutating, read-only primitive) without this open
          itself updating it, e.g. `cl info --check`, which is meant to stay read-only even
          when it asks for a passphrase.
        :param _rewrite_legacy_params: internal, for `cl open --legacy`. False leaves the pickled parameters on disk
          after a legacy open, for a caller that goes straight on to upgrade_format(): that replaces them in the same
          transaction as everything else, so an upgrade that is refused or fails has changed nothing.
        :raises FileNotFoundError: if path does not exist. Use Luggage.create_new() to create a new luggage.
        :raises LuggageIntegrityError: among other integrity failures, if a format_version 2 Luggage's ID (in its
          unauthenticated parameters row) is not the public identity key derived from the master key, be it missing,
          of another shape or another key's. Checked after every unlock; the file is left as it was.
        :raises PossibleRollbackDetected: see accept_rollback above.
        """
        if legacy:
            warnings.warn(
                "legacy=True is deprecated: it is only meant for a one-time migration of a "
                "Luggage created with cryptoluggage < 3.1.0. The file will be upgraded to the "
                "non-legacy format immediately upon a successful open, and legacy=True should "
                "not be needed again for it.", DeprecationWarning, stacklevel=2)

        self.path = path
        # Populated by _check_rollback_detector_at_open (format_version >= 2,
        # update_rollback_detector=True only) with the check as observed at open time, before
        # any self-heal write - see its docstring. None otherwise (format_version 1, or
        # update_rollback_detector=False).
        self.rollback_check_at_open = None
        # Guards close()'s own call to _finalize_rollback_detector_record (see there) - stays
        # False (so close() never finalizes anything) unless the rollback check above is
        # reached AND returns without raising PossibleRollbackDetected. Without this guard, a
        # DETECTED-BUT-NOT-YET-CONFIRMED rollback would get silently "healed" the moment
        # close() runs in the except handler right below that raise, overwriting the local
        # record's trusted baseline to the lower, unconfirmed generation - defeating the
        # entire point of requiring a typed confirmation first.
        self._rollback_detector_record_may_finalize = False
        if not os.path.exists(self.path):
            raise FileNotFoundError(
                f"Luggage file {self.path} does not exist. Use Luggage.create_new() to create one.")

        try:
            self.db_conn, self.master_fernet, self.master_aead = self._open(
                passphrase=passphrase, legacy=legacy, try_fido2=try_fido2,
                fido2_interaction=fido2_interaction, fido2_device=fido2_device,
                fido2_device_source=fido2_device_source, try_tpm=try_tpm, extra_factors=extra_factors)
        except BaseException as ex:
            # Any failure in _open - malformed params (as before), and now also a keyslot
            # trial-unwrap that no enrolled slot accepted, or an envelope/params inconsistency -
            # must still release the advisory file lock this instance took. Catching only one
            # specific exception type here used to leak the lock for every other failure, so
            # simply retrying an open after a wrong passphrase could then fail with a spurious
            # LuggageInUseError instead of a clean "wrong passphrase". Widened from Exception to
            # BaseException so a second Ctrl-C during a FIDO2/TPM touch- or hardware-wait
            # (KeyboardInterrupt) releases the lock too, instead of leaking it.
            self.close()
            raise ex

        try:
            # Ensure the secrets and the fs can be decrypted with the provided password
            _ = self.secrets
            _ = self.encrypted_fs
            # format_version 2's own disk-tampering integrity check and rollback detector
            # (see _v2_verify_index_matches_disk/_check_rollback_detector_at_open). Only the
            # read-and-raise half runs here - the local record itself is (re)signed once, at
            # the very end of __init__, by _finalize_rollback_detector_record (see its own
            # docstring for why: other self-heal writes below, like TPM session-keyslot
            # cleanup, can still change the file after this point). format_version 1 never
            # had either check, unchanged.
            if self.params.format_version == 2:
                self._v2_verify_index_matches_disk()
                if update_rollback_detector:
                    self._check_rollback_detector_at_open(accept_rollback=accept_rollback)
        except (BadPasswordOrCorruptedException, LuggageIntegrityError,
                PossibleRollbackDetected) as ex:
            self.close()
            raise ex
        # Reached only if the block above (including the rollback check, if it ran) did NOT
        # raise - see this flag's own comment above, and _finalize_rollback_detector_record.
        self._rollback_detector_record_may_finalize = True

        # What a killed compaction left next to the file goes now, if it can be proven to be that (nothing in the
        # Luggage is written). Not by an open meant to change nothing (update_rollback_detector=False).
        self.compaction_leftovers_removed, self.compaction_leftovers_kept = [], []
        if update_rollback_detector:
            self._remove_compaction_leftovers()

        # Automatic TPM keyslot hygiene, right after a fully successful open - never run if the
        # caller disabled TPM for this open at all (try_tpm=False, or CRYPTOLUGGAGE_NO_TPM=1):
        # honoring that consistently matters more than catching every stale/incompatible slot
        # on every single open. Both are best-effort and never raise - see their own docstrings.
        self.tpm_session_keyslots_cleaned = []
        self.tpm_os_incompatible_slot_ids = []
        if (self.params.format_version == 2 and try_tpm
                and os.environ.get("CRYPTOLUGGAGE_NO_TPM") != "1"):
            # Cleanup first (removes dead session slots), then the compatibility check (on
            # whatever is left) - so a slot just cleaned up never also gets reported as
            # "incompatible": it is gone, not degraded.
            self.tpm_session_keyslots_cleaned = self._cleanup_expired_session_tpm_keyslots()
            self.tpm_os_incompatible_slot_ids = self._check_tpm_os_compatibility()

        # If opened in legacy mode, immediately save to upgrade to the new format
        if legacy and _rewrite_legacy_params:
            self._save_params(self.params, self.db_conn, db_cursor=None)
            print("The Luggage has been updated to use the non-legacy format. "
                  "You won't need to use the --legacy option again for this Luggage.")

        # Last thing __init__ does, deliberately - see _finalize_rollback_detector_record's
        # own docstring: the signed record must capture the file exactly as THIS open leaves
        # it, after every self-heal write above, or it goes stale (showing "blue") the
        # instant this open finishes even when nothing was actually wrong. No-op unless the
        # check above actually ran (format_version 2, update_rollback_detector=True).
        self._finalize_rollback_detector_record()

    @classmethod
    def create_new(cls, path, passphrase: "Passphrase", format_version: int = None, kdf: str = None,
                   argon2_memory_cost_kib: int = None, argon2_time_cost: int = None,
                   argon2_parallelism: int = None, low_memory: bool = False) -> "Luggage":
        """Create a new Luggage (encrypted DB) at target_path for the given master password.
        :param low_memory: for a device that cannot spare the default 2 GiB of RAM: use the Argon2id low-memory preset
          (LuggageParams.low_memory_argon2_memory_cost_kib / _time_cost: 64 MiB and 3 passes, RFC 9106's second
          recommended option). It costs an attacker about 11 times less per passphrase guess, so a LowMemoryKdfWarning is
          issued and the passphrase should be longer. Cannot be combined with explicit argon2_* values.
        :param format_version: on-disk format to create. Defaults to
          LuggageParams.current_format_version - the strongest format this cryptoluggage
          version supports (AES-256-GCM + authenticated manifest + envelope encryption, see
          LuggageAEAD and KeyslotFactor - a format_version >= 2 Luggage ALWAYS gets a random
          master key wrapped under one initial passphrase keyslot, which is what later lets a
          hardware key or the TPM be enrolled as an additional, independent way in, and what
          makes a passphrase change a cheap per-slot rewrap instead of a full re-encryption).
          format_version=1 can no longer be created (see the raise below) - an EXISTING
          format_version 1 Luggage still opens, re-keys, and upgrades normally; only creating a
          brand-new one is refused.
        :param kdf: "pbkdf2" or "argon2id" (default, memory-hard - see LuggageParams.kdf).
          Independent of format_version. Creating a NEW Luggage with kdf="pbkdf2" is no longer
          supported at all (see the raise below) - only affects creating a brand-new Luggage:
          simply opening an EXISTING pbkdf2 Luggage always keeps working, unaffected.
          (change_passphrase/upgrade_format now also default to this version's strongest kdf,
          same reasoning as here - not "preserve whatever this Luggage had before" - see their
          own docstrings; pass their own escape hatches if you need to keep an existing Luggage
          on pbkdf2 across a re-key/format upgrade.)
        :param argon2_memory_cost_kib: only used when kdf is "argon2id"; see LuggageParams.
        :param argon2_time_cost: only used when kdf is "argon2id"; see LuggageParams.
        :param argon2_parallelism: only used when kdf is "argon2id"; see LuggageParams.
        :raises InvalidLuggageParamsError: if kdf="pbkdf2" or format_version=1 is requested.
        :return: the newly created Luggage instance
        """
        if format_version == 1:
            raise InvalidLuggageParamsError(
                "Creating a new Luggage at format_version 1 is no longer supported - it has "
                "no envelope encryption, no authenticated manifest, and derives its key "
                "straight from the passphrase. Omit format_version (the current strongest "
                "format is always used by default) to get it. An EXISTING format_version 1 "
                "Luggage can still be opened, re-keyed, and upgraded in place via "
                "upgrade_format() without restriction - only CREATING a brand-new one is "
                "refused.")
        if kdf == "pbkdf2":
            raise InvalidLuggageParamsError(
                "Creating a new Luggage with kdf=\"pbkdf2\" is no longer supported - Argon2id "
                "(the default) resists offline brute-forcing far better and is cheap enough "
                "on any regular PC/laptop. If this is for a genuinely memory-constrained "
                "device, pass smaller explicit argon2_memory_cost_kib/argon2_time_cost/"
                "argon2_parallelism values sized to it instead. An existing pbkdf2 Luggage can "
                "still be opened, re-keyed, or format-upgraded without restriction - only "
                "CREATING a brand-new pbkdf2 Luggage is refused.")
        if low_memory:
            if argon2_memory_cost_kib is not None or argon2_time_cost is not None:
                raise InvalidLuggageParamsError(
                    "low_memory=True sets the Argon2id memory and time cost itself: do not also pass "
                    "argon2_memory_cost_kib or argon2_time_cost.")
            argon2_memory_cost_kib = LuggageParams.low_memory_argon2_memory_cost_kib
            argon2_time_cost = LuggageParams.low_memory_argon2_time_cost
            warnings.warn(
                f"Low-memory luggage: Argon2id will use {argon2_memory_cost_kib // 1024} MiB and {argon2_time_cost} passes "
                f"instead of {LuggageParams.default_argon2_memory_cost_kib // 1024} MiB and "
                f"{LuggageParams.default_argon2_time_cost}, which makes each passphrase guess about 11 times cheaper for "
                f"anyone holding the file. Use it only on a device that cannot spare the memory, with a longer passphrase "
                f"or a FIDO2 / TPM key.", LowMemoryKdfWarning, stacklevel=2)
        return cls._create_new_impl(path, passphrase, format_version, kdf,
                                    argon2_memory_cost_kib, argon2_time_cost, argon2_parallelism)

    @classmethod
    def _create_new_for_tests(cls, path, passphrase: "Passphrase", format_version: int = None,
                              kdf: str = None, argon2_memory_cost_kib: int = None,
                              argon2_time_cost: int = None, argon2_parallelism: int = None,
                              allow_pbkdf2: bool = False) -> "Luggage":
        """Test-only bypass of create_new()'s B.1/B.2 refusals (format_version=1, kdf="pbkdf2"
        without allow_pbkdf2) - this is what the pre-refusal create_new() used to accept, kept
        ONLY so the test suite can still build format_version=1/pbkdf2 fixtures to verify
        opening/re-keying/upgrading an EXISTING old Luggage keeps working. Never call this from
        `cl` or any shipped code path - creating a brand-new pbkdf2/format_version=1 Luggage is
        a deliberately refused, deprecated combination for anything other than tests."""
        if kdf == "pbkdf2" and not allow_pbkdf2:
            raise InvalidLuggageParamsError(
                "Creating a new Luggage with kdf=\"pbkdf2\" is deprecated and refused by "
                "default - pass allow_pbkdf2=True to this test-only bypass if the test "
                "genuinely needs a pbkdf2 fixture.")
        return cls._create_new_impl(path, passphrase, format_version, kdf,
                                    argon2_memory_cost_kib, argon2_time_cost, argon2_parallelism)

    @classmethod
    def _create_new_impl(cls, path, passphrase: "Passphrase", format_version: int,
                         kdf: str, argon2_memory_cost_kib: int, argon2_time_cost: int,
                         argon2_parallelism: int) -> "Luggage":
        """Shared body of create_new()/_create_new_for_tests(), after whichever kdf/
        format_version validation the caller already did."""
        # Real bug, found immediately after promoting current_format_version from the
        # original format_version 2 (since removed, see ROADMAP.md) to what was then
        # format_version 4 - since renumbered to format_version 2 for numbering continuity,
        # so every value below is in TODAY's numbering, not the numbering at the time this
        # bug was found (2026-10-10): this dispatch used to run on the UNRESOLVED
        # format_version (None, meaning "use the default") before LuggageParams.__init__ ever
        # got a chance to resolve None to cls.current_format_version - so a bare create_new()/
        # `cl create` (format_version=None) fell all the way through to the format_version
        # 1-shaped code below, which then labeled its (v1-shaped!) on-disk structure as
        # format_version 2 in the params row - a Luggage that claimed to be the structural
        # redesign but physically wasn't one, failing the moment it was reopened
        # ("format_version 2 keyslots row (node 0) is missing."). This was always latent
        # here; it was simply unreachable while the default was the original format_version
        # 2, since the v1 branch below IS correct for that original format_version 2 too.
        # Resolve None the same way LuggageParams.__init__ does, BEFORE the dispatch, so both
        # halves of this method agree on what "the default" actually resolved to.
        if format_version is None:
            format_version = LuggageParams.current_format_version
        if format_version == 2:
            return cls._create_new_v2_file(path, passphrase, kdf, argon2_memory_cost_kib,
                                           argon2_time_cost, argon2_parallelism)
        # format_version 1 only - format_version 2 already dispatched away above, and any
        # other value raises cleanly from LuggageParams' own validation below
        # (supported_format_versions is (1, 2) - nothing else was ever a valid target).
        def write(draft):
            conn = sqlite3.connect(draft)
            try:
                c = conn.cursor()
                c.execute("PRAGMA secure_delete = ON")
                c.execute(r"CREATE TABLE token_store ("
                          r"    id INTEGER PRIMARY KEY, "
                          r"    token BLOB)")
                c.execute(r"CREATE UNIQUE INDEX index_token_store ON token_store (id)")

                # Parameters are public - no password
                luggage_params = LuggageParams(
                    format_version=format_version, kdf=kdf,
                    argon2_memory_cost_kib=argon2_memory_cost_kib, argon2_time_cost=argon2_time_cost,
                    argon2_parallelism=argon2_parallelism)

                cls._save_params(luggage_params, db_conn=conn, db_cursor=c)

                # format_version 1's master key is derived straight from the passphrase, exactly as
                # it always has been - no envelope, no keyslots.
                master_fernet = LuggageFernet(key=LuggageFernet.key_from_password(
                    password=passphrase, luggage_params=luggage_params))

                empty_root = model.Dir(name="__root__")
                for db_id, plaintext in ((cls.root_folder_id, pickle.dumps(empty_root)),
                                         (cls.secrets_id, pickle.dumps({}))):
                    token = cls._crypto_encrypt(1, master_fernet, None, db_id, plaintext, nonce=None)
                    c.execute(r"INSERT INTO token_store (id, token) VALUES (?, ?)", (db_id, token))

                conn.commit()
            finally:
                conn.close()
            return luggage_params.luggage_id

        return cls._create_new_published(path, passphrase, write)

    @classmethod
    def _create_new_published(cls, path, passphrase: "Passphrase", write_draft, finish=None) -> "Luggage":
        """Make a new Luggage file at `path` without replacing, deleting or writing into anything that is there.

        write_draft(draft) writes the database in a new private directory next to `path` and returns its luggage_id.
        Only the finished file is then given the name `path` (publish_new_file, which cannot replace anything). So
        what sqlite does while writing - it follows links, and deletes journals it finds - never happens at `path`.
        A failure leaves nothing behind; only a file proven to be the one made here is ever removed. That includes a
        failure of finish(luggage), the caller's last step on the opened new Luggage.

        :raises FileExistsError: if anything is at `path`, or a sqlite side file of it, or appears there meanwhile.
        """
        name = os.fspath(path)
        _refuse_occupied_for_new_luggage(name)
        staging = tempfile.mkdtemp(prefix=".cryptoluggage-new-", dir=os.path.dirname(name) or ".")
        made, luggage_id, luggage = _PublishedFile(), None, None
        try:
            draft = os.path.join(staging, os.path.basename(name))
            # 0600 from the start, so it is never briefly readable by others under the process umask
            os.close(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            luggage_id = write_draft(draft)
            for ids in getattr(_new_luggage_witnesses, "lists", ()):
                ids.append(luggage_id)
            _refuse_occupied_for_new_luggage(name)
            publish_new_file(draft, name, record=made)
            shutil.rmtree(staging, ignore_errors=True)       # a directory made just above, with only the draft
            for suffix in _SQLITE_SIDE_SUFFIXES:     # opening would apply (or delete) one that appeared just now
                if os.path.lexists(name + suffix):
                    raise FileExistsError(f"{name + suffix} appeared while the Luggage was being created. Nothing "
                                          f"was created.")
            luggage = Luggage(path=path, passphrase=passphrase)
            if luggage.params.luggage_id != luggage_id:
                raise FileExistsError(f"{name} was replaced by another file while being created; that file is left "
                                      f"as it is.")
            if finish is not None:
                finish(luggage)
        except BaseException:
            try:
                if luggage is not None:
                    luggage.close()
            finally:        # also when closing fails too (a second Ctrl+C): the file must not stay behind
                # covers an interruption right after publication too; does nothing when the name was never given
                _remove_if_same_file(name, made.identity,
                                     lambda: public_luggage_id(name, ignore_side_files=True) == luggage_id)
            raise
        finally:
            made.close()
            shutil.rmtree(staging, ignore_errors=True)
        return luggage

    @classmethod
    def _create_new_v2_file(cls, path, passphrase: "Passphrase", kdf: str = None,
                            argon2_memory_cost_kib: int = None, argon2_time_cost: int = None,
                            argon2_parallelism: int = None) -> "Luggage":
        """format_version 2's create_new()/_create_new_impl dispatch target: writes the
        file/table like format_version 1 (see _create_new_impl just above), bootstrapping
        the node/block state via _create_new_v2_bootstrap and saving the plaintext
        params row, through _create_new_published. kdf is always None or "argon2id" here - create_new()'s own guard already
        refuses kdf="pbkdf2" for every format_version before this is ever reached."""
        def write(draft):
            conn = sqlite3.connect(draft)
            try:
                c = conn.cursor()
                c.execute("PRAGMA secure_delete = ON")
                c.execute(r"CREATE TABLE token_store ("
                          r"    id INTEGER PRIMARY KEY, "
                          r"    token BLOB)")
                c.execute(r"CREATE UNIQUE INDEX index_token_store ON token_store (id)")

                luggage_id = cls._create_new_v2_bootstrap(
                    c, passphrase, argon2_memory_cost_kib, argon2_time_cost, argon2_parallelism)

                luggage_params = LuggageParams(
                    format_version=2, kdf=kdf, argon2_memory_cost_kib=argon2_memory_cost_kib,
                    argon2_time_cost=argon2_time_cost, argon2_parallelism=argon2_parallelism,
                    luggage_id=luggage_id, generation=0)
                cls._save_params(luggage_params, db_conn=conn, db_cursor=c)

                conn.commit()
            finally:
                conn.close()
            return luggage_id

        def report_first_witness(luggage):
            # A brand-new Luggage has no history: the local record the constructor has just written for it
            # IS the first witness of its current generation, so report the rollback check as what it is -
            # valid - instead of the "not present" an ordinary first open of someone else's file shows.
            generation = luggage._v2_current_generation()
            luggage.rollback_check_at_open = {
                "rollback_detected": False, "current_generation": generation, "recorded_generation": generation}

        return cls._create_new_published(path, passphrase, write, finish=report_first_witness)

    @classmethod
    def _create_new_v2_bootstrap(cls, cursor: sqlite3.Cursor, passphrase: "Passphrase",
                                 argon2_memory_cost_kib: int = None, argon2_time_cost: int = None,
                                 argon2_parallelism: int = None) -> str:
        """format_version 2 only: bootstrap a brand-new, empty Luggage's node/block state onto
        an already-created token_store (the keyslots row at id=0, the central index at id=1,
        and one content node each for an empty secrets dict and an empty tree). Reached from
        create_new(format_version=2) via _create_new_v2_file.

        :return: the generated luggage_id - the hex-encoded raw ML-DSA-87 public key (5184
          hex chars, see LuggageParams.luggage_id_is_identity_key) derived from the master
          key generated here (see _identity_private_key), NOT a uuid4().hex like
          format_version 1 - Change A's whole point: the identity keypair must be derived
          from the master key, so the master key has to exist first, which is why this
          flips the format_version 1 ordering (there, luggage_id - a plain random uuid,
          independent of the master key - is assigned before the master key is even
          generated; see _create_new_impl).
        """
        format_version = 2
        master_key = secrets.token_bytes(LuggageAEAD.key_length_bytes)
        master_aead = LuggageAEAD(key=master_key)
        luggage_id = _identity_private_key(master_key).public_key().public_bytes_raw().hex()

        slot_kdf_params = LuggageParams(argon2_memory_cost_kib=argon2_memory_cost_kib,
                                        argon2_time_cost=argon2_time_cost,
                                        argon2_parallelism=argon2_parallelism)
        slot = cls._new_keyslot(master_key=master_key,
                                factor=PassphraseFactor(passphrase, params=slot_kdf_params),
                                luggage_id=luggage_id, format_version=format_version)
        # The digest covers the raw JSON slots array, not the padded on-disk bytes (whose
        # padding is fresh random data on every single write, by design - hashing it would
        # make the digest useless for integrity checking).
        keyslots_digest = cls._keyslots_digest_of(json.dumps([slot]).encode("utf-8"))
        cursor.execute("INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                       (cls.v2_keyslots_id, _pack_keyslots_row([slot], cursor=cursor)))

        secrets_node_id = _draw_random_node_id(cursor)
        tree_node_id = _draw_random_node_id(cursor)
        empty_tree_jsonable = _tree_to_jsonable(model.Dir(name="__root__"))
        for node_id, content_type, plaintext in (
                (secrets_node_id, BLOCK_CONTENT_TYPE_SECRETS, json.dumps({}).encode("utf-8")),
                (tree_node_id, BLOCK_CONTENT_TYPE_TREE,
                 json.dumps(empty_tree_jsonable).encode("utf-8"))):
            node_plaintext = _pack_node_blocks([BlockSpec(content_type, plaintext)])
            aad = LuggageAEAD.make_aad(node_id, "node", format_version)
            cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)",
                           (node_id, master_aead.encrypt_binary(node_plaintext, aad=aad)))

        # Seed the decoy pool (see v2_initial_decoy_count's own docstring): without this, a
        # brand-new Luggage has zero genuinely-decoy nodes, so v2_decoy_count's relocate-on-
        # write mechanism would have nothing to draw from until some real item is deleted.
        # Each seeded node is listed in all_node_ids and in decoy_node_ids, never in items.
        decoy_node_ids = [cls._v2_insert_decoy(cursor, master_aead) for _ in range(cls.v2_initial_decoy_count)]

        index = CentralIndex(
            generation=0, nonce_counter=0, last_compacted_generation=0,
            keyslots_digest=keyslots_digest,
            all_node_ids=[secrets_node_id, tree_node_id] + decoy_node_ids,
            items={"secrets": {"node_id": secrets_node_id, "block_index": 0},
                   "tree": {"node_id": tree_node_id, "block_index": 0}},
            decoy_node_ids=decoy_node_ids)
        index.write(cursor, master_aead, format_version)
        return luggage_id

    @classmethod
    def _v2_read_keyslots_via_cursor(cls, cursor: sqlite3.Cursor) -> list:
        """format_version 2 only: read and parse the padded keyslots row (id=0), chained or
        not, using an already-open cursor alone - the building block _v2_unlock (and
        _open()'s v2 branch, before self.db_conn even exists yet) use. _v2_read_keyslots (an
        already-open Luggage's own instance method, used by enroll_keyslot/list_keyslots/
        revoke_keyslot) is a thin wrapper around this."""
        return _unpack_keyslots_row_chain(cursor, cls.v2_keyslots_id)

    @classmethod
    def _v2_unlock(cls, cursor: sqlite3.Cursor, factors: list, luggage_id: str) -> tuple:
        """format_version 2 only: read the keyslots row (id=0) and unwrap the master key by
        trying each of factors in order - the v2 equivalent of _open()'s keyslot-trial step
        for v1 (_master_key_from_keyslots itself was already fully format-version-
        agnostic; passphrase, TPM, and FIDO2 factors are all supported now - previously this
        only ever tried a single PassphraseFactor, a known, explicitly scoped gap, see
        ROADMAP.md).

        :param factors: an ORDERED list of factors to try, same convention as
          _master_key_from_keyslots (e.g. [PassphraseFactor(passphrase), Tpm2Factor(),
          Fido2Factor(...)]).
        :return: (master_key, slot_id, slot_type) - same shape as _master_key_from_keyslots,
          so callers (e.g. _open(), for _rewrap_keyslot_for_new_passphrase's own slot lookup)
          know exactly which slot was actually unlocked, not just that unlocking succeeded.
        """
        slots = cls._v2_read_keyslots_via_cursor(cursor)
        unlocked = cls._master_key_from_keyslots(slots, factors, luggage_id)
        _check_luggage_id_belongs_to_key(luggage_id, unlocked[0])
        return unlocked

    @classmethod
    def _v2_read_item_payload(cls, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD",
                              index: "CentralIndex", item_name: str,
                              expected_content_type: int) -> bytes:
        """format_version 2 only: resolve item_name through index and return its decrypted,
        unpacked payload bytes (caller decodes - JSON for secrets/tree today), transparently
        reassembling a chain if the item is too big for one block. BLOCK_CONTENT_TYPE_FILE is
        the one special case: a chained head node then carries BLOCK_CONTENT_TYPE_JUMBO_FILE,
        not FILE itself (see _write_node_or_chain) - every other content_type's chain links
        keep the SAME content_type as a non-chained item would (Secrets, Tree, ...)."""
        item = index.items.get(item_name)
        if item is None:
            raise LuggageIntegrityError(f"Central index is missing its {item_name!r} item.")
        links = _walk_node_chain(cursor, master_aead, item["node_id"], format_version=2)
        head_content_type = links[0][1].content_type
        is_jumbo = (expected_content_type == BLOCK_CONTENT_TYPE_FILE
                    and head_content_type == BLOCK_CONTENT_TYPE_JUMBO_FILE)
        if head_content_type != expected_content_type and not is_jumbo:
            raise LuggageIntegrityError(f"Corrupted {item_name} block.")
        link_expected_type = BLOCK_CONTENT_TYPE_JUMBO_FILE if is_jumbo else expected_content_type
        if any(spec.content_type != link_expected_type for _node_id, spec in links):
            raise LuggageIntegrityError(f"Corrupted {item_name} chain.")
        return b"".join(spec.payload for _node_id, spec in links)

    @classmethod
    def _open_v2_bootstrap(cls, cursor: sqlite3.Cursor, passphrase: "Passphrase", luggage_id: str) -> dict:
        """Inverse of _create_new_v2_bootstrap: unlock a format_version 2 Luggage's keyslots
        and read back its full node/block state. Same standalone caveat as above.

        :return: {"master_key": bytes, "secrets": dict, "tree": model.Dir}, exactly the
          in-memory shapes format_version 1 already use.
        """
        master_key, _slot_id, _slot_type = cls._v2_unlock(
            cursor, [PassphraseFactor(passphrase)], luggage_id)
        master_aead = LuggageAEAD(key=master_key)
        index = CentralIndex.read(cursor, master_aead, format_version=2)
        result = {"master_key": master_key}
        for item_name, expected_content_type, decode in (
                ("secrets", BLOCK_CONTENT_TYPE_SECRETS, json.loads),
                ("tree", BLOCK_CONTENT_TYPE_TREE,
                 lambda raw: _tree_from_jsonable(json.loads(raw)))):
            payload = cls._v2_read_item_payload(cursor, master_aead, index, item_name,
                                                expected_content_type)
            result[item_name] = decode(payload.decode("utf-8"))
        return result

    @classmethod
    def _v2_referenced_node_ids(cls, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD",
                                index: "CentralIndex", skip_item: str = None) -> set:
        """format_version 2 only: the id of every token_store row that something refers to. A row not in this set is
        part of no content; a row in it must never be deleted by a cleanup.

        There are exactly four ways to a row, and each is followed here with the same function its reader uses, so
        "referenced" and "read" cannot differ:

        - the three fixed anchors (params -1, keyslots 0, central index 1);
        - the keyslots chain from id 0 (_read_keyslots_row_chain), whose links the index does not list;
        - the central index's own chain from id 1 (CentralIndex._walk_chain), not listed in it either;
        - for every entry of index.items, the chain from its node_id (_walk_node_chain, which is what
          _v2_read_item_payload concatenates). The file tree refers to files by item id, never by row id, so every
          item counts, whether or not the tree still names it.

        :param skip_item: leave this item's chain out (it is about to be replaced).
        :raises Exception: (LuggageIntegrityError, InvalidTag, ValueError, struct.error, ...) if any of these chains
          cannot be followed to its end. What it refers to is then unknown, so the caller must delete nothing.
        """
        format_version = 2
        referenced = {cls.params_id, cls.v2_keyslots_id, CentralIndex.index_id}
        referenced.update(_read_keyslots_row_chain_ids(cursor, cls.v2_keyslots_id))
        referenced.update(node_id for node_id, _spec in
                          CentralIndex._walk_chain(cursor, master_aead, format_version))
        for name, item in index.items.items():
            if name == skip_item:
                continue
            referenced.update(node_id for node_id, _spec in
                              _walk_node_chain(cursor, master_aead, item["node_id"], format_version))
        return referenced

    @staticmethod
    def _v2_insert_decoy(cursor: sqlite3.Cursor, master_aead: "LuggageAEAD") -> int:
        """format_version 2 only: add one fresh decoy row at a random id and return the id. The caller lists it in the
        index's all_node_ids."""
        node_id = _draw_random_node_id(cursor)
        plaintext = _pack_node_blocks(
            [BlockSpec(BLOCK_CONTENT_TYPE_DECOY, secrets.token_bytes(secrets.randbelow(200)))])
        aad = LuggageAEAD.make_aad(node_id, "node", 2)
        cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)",
                       (node_id, master_aead.encrypt_binary(plaintext, aad=aad)))
        return node_id

    @staticmethod
    def _v2_read_row_block(cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", node_id: int) -> "BlockSpec | None":
        """format_version 2 only: the one block row node_id holds, or None if there is no such row, it does not
        decrypt under this id, or it does not parse as exactly one block."""
        row = cursor.execute("SELECT token FROM token_store WHERE id = ?", (node_id,)).fetchone()
        if row is None:
            return None
        try:
            blocks = _unpack_node_blocks(master_aead.decrypt_binary(
                bytes(row[0]), aad=LuggageAEAD.make_aad(node_id, "node", 2)))
        except Exception:
            return None
        return blocks[0] if len(blocks) == 1 else None

    @classmethod
    def _v2_delete_if_decoy(cls, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", node_id: int) -> bool:
        """format_version 2 only: the one way a row named by the decoy list leaves the file. It is decrypted, and
        deleted only if it holds an unchained block of content type Decoy. That block type is never part of anything:
        every reader refuses it, chain links have their item's type, and the type is inside the authenticated
        ciphertext, bound to the row id. So the list may be stale or wrong in any way without a referenced row being
        at risk.

        :return: whether the row was a decoy, and has been deleted. Otherwise it is untouched.
        """
        block = cls._v2_read_row_block(cursor, master_aead, node_id)
        if block is None or block.chained or block.content_type != BLOCK_CONTENT_TYPE_DECOY:
            return False
        cursor.execute("DELETE FROM token_store WHERE id = ?", (node_id,))
        return True

    @staticmethod
    def _v2_listed_decoys(index: "CentralIndex") -> list:
        """format_version 2 only: index.decoy_node_ids without what cannot be right: repeats, ids that are not in
        all_node_ids (the fixed anchors never are, nor the links of the keyslot and index chains) and the head of any
        item. This does not make the rest decoys: _v2_delete_if_decoy finds that out, row by row."""
        inventory = set(index.all_node_ids)
        heads = {item["node_id"] for item in index.items.values()}
        return [node_id for node_id in dict.fromkeys(index.decoy_node_ids or [])
                if node_id in inventory and node_id not in heads]

    @staticmethod
    def _v2_chain_is_own(links: list, content_type: int, inventory: set, heads: "collections.Counter") -> bool:
        """format_version 2 only: whether the chain of an item about to be deleted or replaced, as walked from its
        head, has exactly the shape a writer gives a chain: one unchained block of the item's type, or links all of
        that type (JumboFile for a File) each pointing back at the one before; every row in the inventory; and no row
        that is another item's head (nor the head shared with another item).

        This is checked instead of following every other item's chain. It cannot see another item's chain running
        into the middle of this one, which no writer can produce: a chain is only ever written whole, to fresh ids.

        :param heads: how many index entries start at each node id, this one included.
        """
        ids = [node_id for node_id, _spec in links]
        if len(links) == 1 and not links[0][1].chained:
            if links[0][1].content_type != content_type:
                return False
        else:
            link_type = BLOCK_CONTENT_TYPE_JUMBO_FILE if content_type == BLOCK_CONTENT_TYPE_FILE else content_type
            if not all(spec.chained and spec.content_type == link_type and spec.prev_block_id == before
                       for (_node_id, spec), before in zip(links, [0] + ids[:-1])):
                return False
        return all(node_id in inventory and heads[node_id] == (1 if node_id == ids[0] else 0) for node_id in ids)

    @classmethod
    def _v2_full_pass(cls, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", index: "CentralIndex") -> None:
        """format_version 2 only: follow every chain and decrypt every other row, once, to remove deleted content that
        is still in the file and to work out the decoy list. Needed only when the index has no list: a Luggage last
        written by an earlier cryptoluggage (which also never removed the rows of deleted files), or after a delete met
        a chain that is not as writers leave it. Part of the caller's transaction, which must write index.

        Only rows listed in index.all_node_ids and not referenced (see _v2_referenced_node_ids) are looked at. Those
        holding file content (File or JumboFile) are deleted, all of them: that is what is left of deleted files.
        Unchained Decoy blocks make up the new list. A row that does not decrypt or parse, or that holds anything else,
        is left as it is: not understanding a row is no reason to destroy it. For each row removed, one fresh decoy is
        added while the pool is below the cap; the caller trims a pool that is over it.

        :raises Exception: as _v2_referenced_node_ids, before anything is deleted.
        """
        referenced = cls._v2_referenced_node_ids(cursor, master_aead, index)
        stale, decoys = [], []
        for node_id in index.all_node_ids:
            if node_id in referenced:
                continue
            block = cls._v2_read_row_block(cursor, master_aead, node_id)
            if block is None:
                continue
            if block.content_type in (BLOCK_CONTENT_TYPE_FILE, BLOCK_CONTENT_TYPE_JUMBO_FILE):
                stale.append(node_id)
            elif block.content_type == BLOCK_CONTENT_TYPE_DECOY and not block.chained:
                decoys.append(node_id)
        cursor.executemany("DELETE FROM token_store WHERE id = ?", [(node_id,) for node_id in stale])
        added = [cls._v2_insert_decoy(cursor, master_aead)
                 for _ in range(min(len(stale), max(0, cls.v2_max_decoy_count - len(decoys))))]
        removed = set(stale)
        index.all_node_ids = [node_id for node_id in index.all_node_ids if node_id not in removed] + added
        index.decoy_node_ids = decoys + added

    @classmethod
    def _v2_turn_over_decoys(cls, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD", index: "CentralIndex",
                             relocate: int) -> None:
        """format_version 2 only: what every content write does to the pool, in its transaction: bring it down to
        v2_max_decoy_count, replace `relocate` decoys chosen at random by fresh ones at new ids, and keep at least
        v2_initial_decoy_count. Every listed row is checked before it is deleted (_v2_delete_if_decoy); one that is not
        a decoy is only struck off the list. Updates index.all_node_ids and index.decoy_node_ids."""
        pool = cls._v2_listed_decoys(index)
        secrets.SystemRandom().shuffle(pool)
        deleted = set()
        while len(pool) > cls.v2_max_decoy_count:
            node_id = pool.pop()
            if cls._v2_delete_if_decoy(cursor, master_aead, node_id):
                deleted.add(node_id)
        relocated = 0
        while pool and relocated < relocate:
            node_id = pool.pop()
            if cls._v2_delete_if_decoy(cursor, master_aead, node_id):
                deleted.add(node_id)
                relocated += 1
        added = [cls._v2_insert_decoy(cursor, master_aead)
                 for _ in range(max(relocated, cls.v2_initial_decoy_count - len(pool)))]
        index.all_node_ids = [node_id for node_id in index.all_node_ids if node_id not in deleted] + added
        index.decoy_node_ids = pool + added

    def _v2_remove_unreferenced(self) -> None:
        """format_version 2 only, for compact(): if the index has no decoy list, do the full pass in a transaction of
        its own. Otherwise there is nothing to look for (rows are removed as they are replaced or deleted) and nothing
        is written."""
        cursor = self.db_conn.cursor()
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)
        if index.decoy_node_ids is not None:
            return
        try:
            self._v2_full_pass(cursor, self.master_aead, index)
            self._v2_turn_over_decoys(cursor, self.master_aead, index, relocate=0)
            index.generation += 1
            index.write(cursor, self.master_aead, format_version=2)
            self.db_conn.commit()
        except BaseException:
            self.db_conn.rollback()
            raise

    def _v2_discard_failed_write(self) -> bool:
        """format_version 2 only: roll back after a write raised, and say whether the file is still as it was. It may
        not be: a Ctrl+C that arrives while sqlite is committing is raised once the commit is done. Callers undo their
        in-memory change only if this returns True, so memory and file keep saying the same. Requires
        self._v2_written_generation to have been set to None before the write began."""
        self.db_conn.rollback()
        written = self._v2_written_generation
        if written is None:
            return True
        try:
            return self._v2_current_generation() != written
        except Exception:
            return True

    @classmethod
    def _v2_write_item_with_decoys(cls, cursor: sqlite3.Cursor, master_aead: "LuggageAEAD",
                                   index: "CentralIndex", item_name: str, content_type: int,
                                   payload: bytes, decoy_count: int) -> None:
        """format_version 2 only: write (or overwrite) the node(s) backing logical item
        item_name with payload, relocating it to freshly drawn random node id(s) - never
        patched in place - plus decoy_count existing decoys, each deleted and replaced by a
        fresh one at a new random id. A write therefore touches at least decoy_count + 1
        total nodes (more if item_name's own payload needs a chain), real and decoy alike
        indistinguishable from outside (same AAD role "node", same padded size, same
        relocate-on-write treatment - see ROADMAP.md's structural privacy redesign).

        In the same transaction, the rows of item_name's previous content are deleted.

        Critical correctness rule: a row that backs some OTHER real item, including any
        non-head link of its chain, must never be deleted or turned into a decoy. No other
        item's chain is read for that (the cost of a write must not grow with what is
        stored): a decoy is deleted only after its own row has been found to be one
        (_v2_delete_if_decoy), and the replaced chain only if it looks exactly as a writer
        leaves one (_v2_chain_is_own); if it does not, every other chain is followed after
        all, and only what none of them reaches is deleted. If the index has no decoy list,
        the full pass comes first (_v2_full_pass).

        Mutates and re-writes index (caller still owns committing the transaction). Wired
        into every real format_version 2 write path (SecretsDict and EncryptedFS go through
        this).

        :param decoy_count: how many existing decoys to also relocate in this write, capped to
          how many there are. A new Luggage is seeded with v2_initial_decoy_count of them, and
          deletes add more up to v2_max_decoy_count. Replenishment beyond that is a separate,
          deliberately deferred workstream - see ROADMAP.md's note on a background
          decoy-write service.
        """
        format_version = 2
        if index.decoy_node_ids is None:
            cls._v2_full_pass(cursor, master_aead, index)

        replaced_ids = set()
        old_node_id = index.items.get(item_name, {}).get("node_id")
        if old_node_id is not None:
            links = _walk_node_chain(cursor, master_aead, old_node_id, format_version)
            replaced_ids = {node_id for node_id, _spec in links}
            heads = collections.Counter(item["node_id"] for item in index.items.values())
            if not cls._v2_chain_is_own(links, content_type, set(index.all_node_ids), heads):
                replaced_ids -= cls._v2_referenced_node_ids(cursor, master_aead, index, skip_item=item_name)

        cls._v2_turn_over_decoys(cursor, master_aead, index, relocate=decoy_count)

        new_real_ids = _write_node_or_chain(cursor, master_aead, content_type, payload,
                                            format_version)
        cursor.executemany("DELETE FROM token_store WHERE id = ?", [(node_id,) for node_id in replaced_ids])

        index.items[item_name] = {"node_id": new_real_ids[0], "block_index": 0}
        index.all_node_ids = [node_id for node_id in index.all_node_ids
                              if node_id not in replaced_ids] + new_real_ids
        index.generation += 1
        index.write(cursor, master_aead, format_version)

    def _v2_read_item(self, item_name: str, expected_content_type: int) -> bytes:
        """format_version 2 only: instance-level convenience wrapper around
        _v2_read_item_payload, for an already-open Luggage (self.db_conn/self.master_aead)."""
        cursor = self.db_conn.cursor()
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)
        return self._v2_read_item_payload(cursor, self.master_aead, index, item_name,
                                          expected_content_type)

    def _v2_item_reader(self):
        """format_version 2 only: a read(item_id) function for reading many files with ONE read of the central index,
        which in a big Luggage takes a noticeable fraction of a second each time. Valid until the next write."""
        cursor = self.db_conn.cursor()
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)

        def read(item_id: str) -> bytes:
            return self._v2_read_item_payload(cursor, self.master_aead, index, item_id, BLOCK_CONTENT_TYPE_FILE)
        return read

    def _v2_stored_sizes(self, item_ids: list) -> dict:
        """format_version 2 only: {item id: bytes its rows take in the file, encrypted and padded} (0 for an unknown
        id). Counting a file's rows means decrypting its chain, but a file's content never changes under its id, so
        this open Luggage follows each chain only once."""
        sizes = self.__dict__.setdefault("_v2_size_cache", {})
        unknown = [item_id for item_id in item_ids if item_id not in sizes]
        if unknown:
            cursor = self.db_conn.cursor()
            index = CentralIndex.read(cursor, self.master_aead, format_version=2)
            row_size = LuggageAEAD.nonce_length_bytes + MAX_BLOCK_SIZE + 16         # nonce, block, AES-GCM tag
            for item_id in unknown:
                item = index.items.get(item_id)
                if item is not None:
                    sizes[item_id] = row_size * len(
                        _walk_node_chain(cursor, self.master_aead, item["node_id"], format_version=2))
        return {item_id: sizes.get(item_id, 0) for item_id in item_ids}

    def _v2_refuse_during_import(self) -> None:
        """While an import batch has rows pending, another write would be committed together with them, without the
        index that lists them."""
        if self._v2_batch is not None and self._v2_batch.index is not None:
            raise RuntimeError("An import is in progress on this Luggage: nothing else can be written until it ends.")

    def _v2_write_item(self, item_name: str, content_type: int, payload: bytes,
                       cursor: sqlite3.Cursor = None) -> None:
        """format_version 2 only: instance-level convenience wrapper around
        _v2_write_item_with_decoys, for an already-open Luggage. Does not commit - same
        convention as encrypt_row's own cursor parameter."""
        self._v2_refuse_during_import()
        cursor = self.db_conn.cursor() if cursor is None else cursor
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)
        self._v2_write_item_with_decoys(cursor, self.master_aead, index, item_name, content_type,
                                        payload, decoy_count=self.v2_decoy_count)
        self._v2_written_generation = index.generation

    @staticmethod
    def _v2_new_item_id(index: "CentralIndex") -> str:
        """format_version 2 only: a stable, randomly-generated logical item id (C.4) for a
        file - resolved through the central index's items map, never
        a raw node/block coordinate, so relocating the underlying node on a future
        decoy-shuffle only ever needs the index updated. Collision-checked against the
        index's own items map (vanishingly unlikely to ever collide at 128 bits of
        randomness, checked anyway for defense in depth)."""
        while True:
            item_id = secrets.token_hex(16)
            if item_id not in index.items:
                return item_id

    def _v2_add_file_item(self, cursor: sqlite3.Cursor, index: "CentralIndex", payload: bytes) -> str:
        """format_version 2 only, for an import batch: write payload's rows as a new file item and enter it in index,
        which the caller writes (with the tree) in the same transaction."""
        node_ids = _write_node_or_chain(cursor, self.master_aead, BLOCK_CONTENT_TYPE_FILE, payload, format_version=2)
        item_id = self._v2_new_item_id(index)
        index.items[item_id] = {"node_id": node_ids[0], "block_index": 0}
        index.all_node_ids.extend(node_ids)
        return item_id

    def _v2_write_file_content(self, payload: bytes, cursor: sqlite3.Cursor = None) -> str:
        """format_version 2 only: write payload as a new file-content item, returning its
        logical item id. Transparently chains across several nodes (JumboFile, see
        _write_node_or_chain) if payload does not fit in one MAX_BLOCK_SIZE block - the
        caller never needs to know which case applies. Chaining the central index itself
        or the keyslots row is a separate, still-unaddressed gap - see ROADMAP.md."""
        self._v2_refuse_during_import()
        cursor = self.db_conn.cursor() if cursor is None else cursor
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)
        item_id = self._v2_new_item_id(index)
        self._v2_write_item_with_decoys(cursor, self.master_aead, index, item_id, BLOCK_CONTENT_TYPE_FILE,
                                        payload, decoy_count=self.v2_decoy_count)
        self._v2_written_generation = index.generation
        return item_id

    def _v2_read_file_content(self, item_id: str) -> bytes:
        """format_version 2 only: inverse of _v2_write_file_content."""
        return self._v2_read_item(item_id, BLOCK_CONTENT_TYPE_FILE)

    def _v2_delete_item(self, item_id: str, cursor: sqlite3.Cursor = None) -> None:
        """format_version 2 only: _v2_delete_items for one file."""
        self._v2_delete_items([item_id], cursor=cursor)

    def _v2_delete_items(self, item_ids: list, cursor: sqlite3.Cursor = None) -> None:
        """format_version 2 only: delete file contents: their index entries and their rows, with one read and one
        write of the index however many there are. Does not commit, matching encrypt_row's own cursor convention.
        Unknown ids are ignored, and so are "secrets" and "tree", which are not files.

        Only the chains of the deleted files are read. A chain's rows are deleted if it looks exactly as a writer
        leaves it (_v2_chain_is_own). One that cannot be followed to its end, or looks different, is left to the full
        pass: the decoy list is dropped, so that the next content write (the caller's tree write) follows every
        remaining chain and removes only what none of them reaches. So a damaged file can still be deleted. Without a
        decoy list to begin with, all of it is left to that pass.
        """
        self._v2_refuse_during_import()
        cursor = self.db_conn.cursor() if cursor is None else cursor
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)
        names = [name for name in dict.fromkeys(item_ids)
                 if name in index.items and name not in ("secrets", "tree")]
        if index.decoy_node_ids is not None:
            inventory = set(index.all_node_ids)
            heads = collections.Counter(item["node_id"] for item in index.items.values())
            removed, as_written = set(), True
            for name in names:
                try:
                    links = _walk_node_chain(cursor, self.master_aead, index.items[name]["node_id"], 2)
                except sqlite3.Error:
                    raise
                except Exception:
                    as_written = False
                    continue
                if not self._v2_chain_is_own(links, BLOCK_CONTENT_TYPE_FILE, inventory, heads):
                    as_written = False
                    continue
                ids = [node_id for node_id, _spec in links]
                cursor.executemany("DELETE FROM token_store WHERE id = ?", [(node_id,) for node_id in ids])
                removed.update(ids)
            index.all_node_ids = [node_id for node_id in index.all_node_ids if node_id not in removed]
        for name in names:
            del index.items[name]
        if index.decoy_node_ids is not None:
            if as_written:
                # One fresh decoy for each row removed, while the pool is below the cap.
                pool = self._v2_listed_decoys(index)
                added = [self._v2_insert_decoy(cursor, self.master_aead)
                         for _ in range(min(len(removed), max(0, self.v2_max_decoy_count - len(pool))))]
                index.all_node_ids += added
                index.decoy_node_ids = pool + added
            else:
                index.decoy_node_ids = None
        index.generation += 1
        index.write(cursor, self.master_aead, format_version=2)
        self._v2_written_generation = index.generation

    def _v2_read_keyslots(self) -> list:
        """format_version 2 only: read and parse the padded keyslots row (id=0) - the v2
        equivalent of _read_keyslots (which assumes v1's keyslots_id, -5, and a bare,
        unpadded JSON row). Thin wrapper around _v2_read_keyslots_via_cursor, for an
        already-open Luggage (self.db_conn)."""
        slots = self._v2_read_keyslots_via_cursor(self.db_conn.cursor())
        if not isinstance(slots, list) or not all(isinstance(slot, dict) for slot in slots):
            raise LuggageIntegrityError("This Luggage's keyslot row is not a JSON array of objects.")
        return slots

    def _v2_write_keyslots(self, slots: list, cursor: sqlite3.Cursor) -> None:
        """format_version 2 only: write the padded keyslots row (id=0) and update the
        central index's keyslots_digest to match - the v2 equivalent of _write_keyslots
        (which updates the v2 manifest's own keyslots_digest field instead). The digest
        covers the raw JSON slots array, not the padded on-disk bytes (whose padding is
        fresh random data on every write - see _create_new_v2_bootstrap). Does not commit,
        same convention as every other v2 write helper.

        If the OLD row was chained (see _pack_keyslots_row_chain), every one of its
        continuation links is deleted first - the head (id=0) is always overwritten via
        INSERT OR REPLACE below regardless, but a stale continuation link from a since-
        shrunk keyslot array would otherwise be left dangling, outside the central index's
        own accounting (keyslot-chain links are never part of all_node_ids - see
        _v2_verify_index_matches_disk)."""
        self._v2_refuse_during_import()
        raw = json.dumps(slots).encode("utf-8")
        if len(raw) > self.max_keyslots_row_bytes:
            raise KeyslotError(
                f"The resulting keyslot row would be {len(raw)} bytes, over the "
                f"{self.max_keyslots_row_bytes}-byte limit. Revoke an unused keyslot first.")
        old_chain_ids = _read_keyslots_row_chain_ids(cursor, self.v2_keyslots_id)
        for old_link_id in old_chain_ids:
            if old_link_id != self.v2_keyslots_id:
                cursor.execute("DELETE FROM token_store WHERE id = ?", (old_link_id,))
        cursor.execute("INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                       (self.v2_keyslots_id, _pack_keyslots_row(slots, cursor=cursor)))
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)
        index.keyslots_digest = self._keyslots_digest_of(raw)
        index.generation += 1
        index.write(cursor, self.master_aead, format_version=2)
        self._v2_written_generation = index.generation

    def _v2_verify_index_matches_disk(self) -> None:
        """format_version 2 only: the central-index equivalent of
        _verify_manifest_matches_disk - raise LuggageIntegrityError if the set of node ids
        actually present in token_store (excluding the three reserved anchors) does not
        match the authenticated central index's own all_node_ids inventory, or if the
        keyslots row's current content does not match the digest the index recorded at the
        last write. Catches a row deleted or injected out-of-band, or the keyslot row
        swapped out, by someone with write access to the file but not the passphrase - same
        threat model as format_version 2's check, added here per ROADMAP.md's hardening pin
        (format_version 2 previously had NO disk-tampering check at all)."""
        cursor = self.db_conn.cursor()
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)
        # Keyslot-chain continuation links (if the row is big enough to need one - see
        # _pack_keyslots_row_chain) are never part of all_node_ids, same as the fixed id=0
        # head itself: they are discovered by walking the keyslots row's own chain, not
        # through the central index, so all of them (not just id=0) must be excluded here
        # too, or a real continuation link would be misreported as an "extra row injected".
        # The central index's OWN continuation links (if the index itself is big enough to
        # need chaining - see CentralIndex.write) need the identical treatment, for the
        # identical reason: they are discovered by walking the index's own chain, never
        # listed inside all_node_ids (which the index's own payload describes).
        keyslots_chain_ids = set(_read_keyslots_row_chain_ids(cursor, self.v2_keyslots_id))
        index_chain_ids = {node_id for node_id, _spec in
                          CentralIndex._walk_chain(cursor, self.master_aead, format_version=2)}
        actual_ids = {row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()
                      if row[0] not in keyslots_chain_ids
                      and row[0] not in index_chain_ids
                      and row[0] not in (self.params_id, CentralIndex.index_id)}
        expected_ids = set(index.all_node_ids)
        if actual_ids != expected_ids:
            raise LuggageIntegrityError(
                "This Luggage's central index does not match what is actually stored on "
                "disk (a row may have been deleted, or an extra one injected, by someone "
                "with write access to the file but not the passphrase). Refusing to "
                "continue.")
        actual_keyslots_digest = self._keyslots_digest_of(
            json.dumps(_unpack_keyslots_row_chain(cursor, self.v2_keyslots_id)).encode("utf-8"))
        if index.keyslots_digest and actual_keyslots_digest != index.keyslots_digest:
            raise LuggageIntegrityError(
                "This Luggage's keyslot row does not match the digest recorded in its "
                "central index - it may have been tampered with. Refusing to continue.")

    def change_passphrase(self, new_passphrase: "Passphrase", params: LuggageParams = None):
        """Change the luggage's master passphrase to new_passphrase.
        :param new_passphrase: the new master passphrase
        :param params: if not None, use these luggage parameters for the new passphrase -
          e.g. to explicitly keep the current kdf/argon2 settings instead of the default
          below, or to tune argon2 for a constrained device. Otherwise, a fresh salt is
          generated and this Luggage's kdf/argon2 settings are reset to
          LuggageParams.default_kdf and its own defaults - the strongest this cryptoluggage
          version currently defines - REGARDLESS of what kdf this Luggage used before (owner's
          request: a routine passphrase change should also try to bring an old/weaker kdf up
          to today's best, not silently preserve it forever). format_version is always
          preserved (never changed by this method, with or without params - see ROADMAP.md
          item 10 for the real v1->v2 migration path); passing params with a different
          format_version than the current one raises.

        NO RE-AUTHENTICATION: whoever holds this OPEN Luggage object can change the passphrase - the passphrase or
        key that opened it is not asked for again. A program that lets someone else drive an open Luggage (a web
        page, a server, an agent) has to decide who may do that: this library will not stop them.
        """
        # Update the params and re-encrypt every token inside a single transaction, so that a
        # crash/interrupt between the two never leaves new params committed with old
        # ciphertext (or vice versa): either both land on disk, or neither does.
        if params is None:
            # format_version is pinned to the current one (this method never changes it - see
            # docstring); kdf/argon2_* are deliberately left unset so LuggageParams.__init__
            # resolves them to default_kdf/its own argon2 defaults - the library's current
            # strongest - rather than preserving whatever this Luggage used before.
            # The one exception: a low-memory luggage stays low-memory. Raising it to 2 GiB would make the file
            # unopenable on the very device it was made for.
            if self.params.is_low_memory:
                params = LuggageParams(format_version=self.params.format_version,
                                       argon2_memory_cost_kib=LuggageParams.low_memory_argon2_memory_cost_kib,
                                       argon2_time_cost=LuggageParams.low_memory_argon2_time_cost)
            else:
                params = LuggageParams(format_version=self.params.format_version)
        elif params.format_version != self.params.format_version:
            raise InvalidLuggageParamsError(
                "change_passphrase cannot change format_version (migrating between formats "
                "is not yet supported here). Omit params, or pass one with the same "
                "format_version as the current Luggage, to re-key without changing format.")

        # luggage_id (item 16's rollback anchor identity, and format_version 2's ML-DSA-87
        # identity public key - Change A) is always preserved across a re-key, whatever a
        # passed-in params says: a format_version 2 Luggage's master key never changes on a
        # passphrase change (only its wrapping keyslot is rewrapped - see
        # _rewrap_keyslot_for_new_passphrase below), and opening it has already checked that
        # the ID is that key's own. format_version 1 has none (the anchor feature is v2-only).
        if params.format_version >= 2:
            params.luggage_id = self.params.luggage_id
        else:
            params.luggage_id = None

        # format_version >= 2 always means an envelope (see LuggageParams), so a re-key is a
        # cheap per-slot rewrap: the master key is random and never changes, so not one content
        # row is rewritten and every other enrolled keyslot keeps working. format_version 1
        # falls through to the original full re-encryption loop below, unchanged.
        if self.envelope_active:
            self._rewrap_keyslot_for_new_passphrase(new_passphrase, params)
            return

        # Everything from here on is the format_version 1 path only: its master key IS derived
        # from the passphrase, so a new passphrase means a genuinely new key and therefore a
        # full re-encryption of every row. format_version >= 2 returned above.
        self._refuse_unfinished_write()
        old_master_fernet = self.master_fernet
        # Derived (which takes a while) before anything is written.
        new_master_fernet = LuggageFernet(
            key=LuggageFernet.key_from_password(password=new_passphrase, luggage_params=params))

        def switch_to_new_key():
            self.params = params
            self.master_fernet = new_master_fernet
            self.master_aead = None

        # Re-encrypt all entries except for the params_id (stored in plain text). format_version
        # 1 has no manifest row and no nonce counter to carry across the re-key.
        self._forget_written()
        try:
            cursor = self.db_conn.cursor()
            self._save_params(luggage_params=params, db_conn=self.db_conn, db_cursor=cursor)
            ids = [row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()]
            for token_id in ids:
                if token_id == self.params_id:
                    continue

                # Load existing blob
                cur = self.db_conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
                row = cur.fetchone()
                if row is None:
                    continue
                old_blob = row[0]

                # Decrypt with the old key material
                try:
                    decrypted = self._crypto_decrypt(
                        1, old_master_fernet, None, token_id, old_blob)
                except Exception as ex:
                    # If decryption fails, surface a clear error
                    raise BadPasswordOrCorruptedException(f"Failed to decrypt token id {token_id}: {ex}")

                # Encrypt with the new key material
                new_blob = self._crypto_encrypt(1, new_master_fernet, None, token_id, decrypted)

                # Update the token in the DB
                self._v1_written = (token_id, new_blob)
                cursor.execute("UPDATE token_store SET token=? WHERE id=?", (new_blob, token_id))
            self.db_conn.commit()
        except BaseException:
            # Roll back so the params write above is undone too, leaving the luggage exactly as
            # it was before this call - unless it did reach the file, and then the key in
            # memory has to be the new one: anything written with the old one would be lost.
            if not self._discard_failed_write():
                switch_to_new_key()
            raise
        switch_to_new_key()
        # No rollback-detector record to rewrite: that anchor is format_version >= 2 only (it
        # keys off luggage_id and the manifest generation, neither of which format_version 1
        # has), and the format_version >= 2 re-key path returned long before here.
        # Pieces of the old rows are under the old passphrase's key.
        self._compact_after_removal()

    def upgrade_format(self, passphrase: "Passphrase", new_format_version: int = 2,
                       kdf: str = None, argon2_memory_cost_kib: int = None,
                       argon2_time_cost: int = None, argon2_parallelism: int = None,
                       allow_pbkdf2: bool = False):
        """Upgrade this Luggage's on-disk format in place, keeping the same passphrase.

        This is the only supported way an existing Luggage's on-disk format changes - it
        never happens as a side effect of open(), change_passphrase(), or any read. Only
        format_version 1 -> 2 is supported - the original format_version 2 no longer exists
        at all (removed 2026-10-10, see ROADMAP.md's "remove format_version 2" entry); this
        redesign (then format_version 4) was renumbered to 2 three days later, on 2026-10-13,
        for numbering continuity. This is ONE operation that moves the Luggage to everything
        format_version 2 means:

          - a brand-new, genuinely RANDOM master key, wrapped under exactly ONE fresh initial
            passphrase keyslot - format_version 1 never had one derived-and-storable at all;
          - `luggage_id` becomes the ML-DSA-87 identity public key derived from that new
            master key (Change A), exactly as a brand-new format_version 2 Luggage gets one;
          - every row rebuilt under the new master key in format_version 2's own node/block/
            central-index wire format (see "PQ identity signing +
            structural privacy redesign" in ROADMAP.md);
          - a freshly-seeded decoy pool (the same v2_initial_decoy_count a brand-new
            format_version 2 Luggage gets), so the upgraded Luggage has the same privacy
            properties as one created fresh, not zero decoys;
          - the central index format_version 1 never had.

        ANY OTHER keyslot the source Luggage has enrolled is NOT carried over (format_version
        1 never has any keyslot of its own - its master key is derived straight from the
        passphrase) - whatever TPM/FIDO2/extra keyslot setup is wanted on the format_version 2
        result must be enrolled fresh afterwards (enroll_keyslot / `cl key add`). The upgraded
        Luggage has EXACTLY ONE keyslot (the passphrase given here).

        Secrets are carried over unchanged: both formats store `secrets[name] = "a plain string"`.

        Wrapped in a single sqlite transaction with rollback on any failure, so a crash or
        interrupt midway leaves the original format_version 1 file completely intact.

        :param passphrase: this Luggage's current (unchanged) passphrase. Re-deriving the old
          key material from it here - rather than trusting self.master_fernet from whenever
          this Luggage was opened - means a wrong/mistyped passphrase fails cleanly with
          BadPasswordOrCorruptedException on the first row, before anything is written (the
          whole operation is one transaction), instead of silently upgrading under the wrong
          key. Unlike change_passphrase's new_passphrase, no double-entry confirmation is
          needed here: a wrong value simply aborts safely and can be retried, it never risks
          locking the Luggage under a passphrase the user didn't intend.
        :param new_format_version: target format_version. Only 2 is accepted, and only when
          this Luggage is currently at format_version 1.
        :param kdf, argon2_memory_cost_kib, argon2_time_cost, argon2_parallelism: the KDF
          settings the upgraded Luggage's initial passphrase keyslot derives its
          key-encryption key with (its params row derives nothing itself once it is
          format_version 2); default (kdf=None) to
          LuggageParams.default_kdf and its own argon2 defaults - the strongest this
          cryptoluggage version currently defines - REGARDLESS of this Luggage's current kdf
          (owner's request: an explicit format upgrade is also an opportunity to bring an
          old/weaker kdf up to today's best, same reasoning as change_passphrase). Pass
          kdf="pbkdf2" explicitly (this raises unless allow_pbkdf2=True is also passed - see
          allow_pbkdf2 below) to keep the current kdf/settings instead. A fresh salt is
          always generated.
        :param allow_pbkdf2: the only remaining way to get a new pbkdf2-derived keyslot
          anywhere in this library - create_new() has no such escape hatch any more (creating
          a brand-new pbkdf2 Luggage is refused outright); this one is "pbkdf2 only for the
          upgrade migration" - preserving an EXISTING pbkdf2 Luggage's kdf across a format
          upgrade, not minting new pbkdf2 key material from scratch. Must be True for
          kdf="pbkdf2" to be accepted at all. Emits a DeprecationWarning when used.
        :raises InvalidLuggageParamsError: if this Luggage is not at format_version 1,
          new_format_version is not a supported upgrade target, kdf="pbkdf2" is requested
          without allow_pbkdf2=True, or a secret's name or value is not a str (possible only
          through the library; nothing is written, see _refuse_non_text_secrets).
        :raises BadPasswordOrCorruptedException: if passphrase does not match this Luggage.
        """
        if self.params.format_version != 1:
            raise InvalidLuggageParamsError(
                f"upgrade_format only supports migrating from format_version 1; this Luggage "
                f"is already at format_version {self.params.format_version}.")
        if new_format_version != 2:
            # Deliberately NOT derived from LuggageParams.supported_format_versions: that
            # tuple's job is "which format_versions can be OPENED" - this method's own target
            # is pinned to exactly 2, matching everything the body below actually builds.
            raise InvalidLuggageParamsError(
                f"Unsupported upgrade target format_version {new_format_version!r}. Only "
                f"upgrading format_version 1 -> 2 is supported.")
        if kdf == "pbkdf2":
            if not allow_pbkdf2:
                raise InvalidLuggageParamsError(
                    "upgrade_format with kdf=\"pbkdf2\" is deprecated and refused by default - "
                    "Argon2id resists offline brute-forcing far better and is cheap enough on "
                    "any regular PC/laptop. Pass allow_pbkdf2=True if you specifically need to "
                    "keep PBKDF2 through this upgrade (this does not affect the Luggage's "
                    "format_version 1 -> 2 upgrade itself, only its kdf).")
            warnings.warn(
                "kdf=\"pbkdf2\" via upgrade_format is deprecated: Argon2id (the default) "
                "resists offline brute-forcing far better and is cheap enough on any regular "
                "PC/laptop. allow_pbkdf2=True continues to work for now.",
                DeprecationWarning, stacklevel=2)
        self._upgrade_to_v2(
            passphrase=passphrase, kdf=kdf, argon2_memory_cost_kib=argon2_memory_cost_kib,
            argon2_time_cost=argon2_time_cost, argon2_parallelism=argon2_parallelism)

    def _refuse_non_text_secrets(self, cursor, old_master_fernet) -> None:
        """format_version 2 stores secret names and values as text, and its reader refuses anything else. A
        format_version 1 Luggage can hold other types (written through the 3.x library; the CLI only ever stored text),
        and converting such a Luggage would leave a file that no longer opens (or silently rename a secret whose name is
        not text). Nothing is converted: the upgrade is refused, naming the secrets. A missing secrets row is left to the
        upgrade itself to report. Reads only.

        :raises BadPasswordOrCorruptedException: if the secrets row does not decrypt (wrong passphrase).
        :raises InvalidLuggageParamsError: if a secret's name or value is not a str.
        """
        row = cursor.execute("SELECT token FROM token_store WHERE id=?", (self.secrets_id,)).fetchone()
        if row is None:
            return
        try:
            decrypted = self._crypto_decrypt(1, old_master_fernet, None, self.secrets_id, row[0])
        except Exception as ex:
            raise BadPasswordOrCorruptedException(
                f"Failed to decrypt token id {self.secrets_id} - is the passphrase correct? ({ex})")
        secrets_dict = restricted_loads(decrypted)
        if not isinstance(secrets_dict, dict):
            raise BadPasswordOrCorruptedException(f"Loaded secrets (id {self.secrets_id}) is not a dict")
        # Names and type names only: never a value.
        offending = []
        for name, value in secrets_dict.items():
            if not isinstance(name, str):
                offending.append(f"{name!r} (its name is of type {type(name).__name__})")
            elif not isinstance(value, str):
                offending.append(f"{name!r} (its value is of type {type(value).__name__})")
        if offending:
            shown = ", ".join(offending[:20]) + (f" and {len(offending) - 20} more" if len(offending) > 20 else "")
            raise InvalidLuggageParamsError(
                f"This Luggage cannot be upgraded: format_version 2 stores secret names and values as text only, and "
                f"these are not text: {shown}. The Python library still reads and writes this format_version 1 "
                f"Luggage: store them as text (or delete them), then upgrade")

    def _upgrade_to_v2(self, passphrase: "Passphrase", kdf: str = None,
                       argon2_memory_cost_kib: int = None, argon2_time_cost: int = None,
                       argon2_parallelism: int = None) -> None:
        """upgrade_format()'s only body - source format_version 1 only. Builds a
        format_version 2 Luggage's node/block state the same way _create_new_v2_bootstrap
        does for a brand-new one (direct node/keyslot/index writes, no pre-existing central
        index to read yet), except every item is seeded from this Luggage's EXISTING secrets/
        tree/files instead of empty ones, and the whole thing runs as one transaction on top
        of the already-open database rather than a fresh file.

        Called only from upgrade_format(), which has already validated the (source, target)
        pair and the kdf="pbkdf2" guard - nothing here re-checks either.
        """
        assert self.params.format_version == 1
        self._refuse_unfinished_write()

        # Re-derive the OLD key material from the passphrase given here - never trust
        # self.master_fernet from whenever this Luggage happened to be opened (see
        # upgrade_format's own docstring on this point). format_version 1 has no keyslot to
        # check the passphrase against up front; a wrong passphrase is only caught once the
        # loop below tries to decrypt the first row.
        old_master_fernet = LuggageFernet(key=LuggageFernet.key_from_password(
            password=passphrase, luggage_params=self.params))

        new_master_key = secrets.token_bytes(LuggageAEAD.key_length_bytes)
        new_master_aead = LuggageAEAD(key=new_master_key)
        # format_version 2's luggage_id IS the ML-DSA-87 identity public key derived from the
        # (brand-new) master key - never a plain uuid4().hex. The master key must therefore
        # exist before luggage_id can be computed, same ordering _create_new_v2_bootstrap uses.
        new_luggage_id = _identity_private_key(new_master_key).public_key().public_bytes_raw().hex()
        new_params = LuggageParams(
            format_version=2, kdf=kdf, argon2_memory_cost_kib=argon2_memory_cost_kib,
            argon2_time_cost=argon2_time_cost, argon2_parallelism=argon2_parallelism,
            luggage_id=new_luggage_id, generation=0)

        cursor = self.db_conn.cursor()
        # Everything that could make the result unreadable is refused here, before the first write.
        self._refuse_non_text_secrets(cursor, old_master_fernet)

        slot = None

        def switch_to_new_format():
            """What memory has to say once the upgraded file is committed."""
            self.params = new_params
            self.master_fernet = None
            self.master_aead = new_master_aead
            # format_version 2 never caches a keyslots digest the way format_version 2 used to -
            # it always reads the central index fresh instead (see _open's format_version 2
            # branch).
            self._keyslots_digest = None
            self._unlocked_slot_id = slot["slot_id"]
            self._unlocked_slot_type = PassphraseFactor.slot_type
            # The in-memory secrets/tree caches (if this session had already loaded either) hold
            # the OLD shapes (plain strings; int token_ids) - format_version 2's are structurally
            # different (model.Secret; string item ids), so they must be reloaded from disk under
            # the new key/format rather than kept as stale, wrongly-typed objects.
            for cached_attr in ("_secrets", "_encrypted_fs"):
                try:
                    delattr(self, cached_attr)
                except AttributeError:
                    pass

        try:
            self._save_params(luggage_params=new_params, db_conn=self.db_conn, db_cursor=cursor)
            # --- Step 1: decrypt every existing row under the OLD key, classify it, and
            # delete it - nothing of the source's own on-disk shape (its secrets_id/
            # root_folder_id rows, or its plain-integer file ids) belongs in a format_version
            # 4 Luggage, whose id space is the fixed anchors -1/0/1 plus random 64-bit node
            # ids (see _draw_random_node_id).
            all_ids = [row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()]

            secrets_dict = None
            old_root = None
            file_payloads = {}
            for token_id in all_ids:
                if token_id == self.params_id:
                    continue
                row = cursor.execute(
                    "SELECT token FROM token_store WHERE id=?", (token_id,)).fetchone()
                if row is None:
                    continue
                old_blob = row[0]
                try:
                    decrypted = self._crypto_decrypt(
                        1, old_master_fernet, None, token_id, old_blob)
                except Exception as ex:
                    raise BadPasswordOrCorruptedException(
                        f"Failed to decrypt token id {token_id} - is the passphrase correct? "
                        f"({ex})")

                role = self._role_for_id(token_id)
                if role == "secrets":
                    secrets_dict = restricted_loads(decrypted)
                    if not isinstance(secrets_dict, dict):
                        raise BadPasswordOrCorruptedException(
                            f"Loaded secrets (id {token_id}) is not a dict")
                elif role == "root":
                    old_root = restricted_loads(decrypted)
                    if not isinstance(old_root, model.Dir):
                        raise BadPasswordOrCorruptedException(
                            f"Loaded root (id {token_id}) is not a Dir")
                else:
                    # File content rows are stored as raw bytes in every format - copy as-is.
                    file_payloads[token_id] = decrypted
                cursor.execute("DELETE FROM token_store WHERE id=?", (token_id,))

            if secrets_dict is None:
                raise BadPasswordOrCorruptedException(
                    "Could not find this Luggage's secrets row.")
            if old_root is None:
                raise BadPasswordOrCorruptedException(
                    "Could not find this Luggage's root row.")

            # --- Step 2: secrets - plain strings, carried over unchanged.
            secrets_payload = json.dumps(dict(secrets_dict)).encode("utf-8")

            # --- Step 3: rebuild the file tree with the exact same names/paths/hierarchy as
            # the source, writing each file's content into v2's node/block storage under a
            # fresh, randomly-drawn logical item id (C.4) - never the source's own plain
            # integer token_id, which means nothing in format_version 2's id space.
            all_node_ids = []
            items = {}
            used_item_ids = set()

            def _draw_item_id():
                while True:
                    candidate = secrets.token_hex(16)
                    if candidate not in used_item_ids and candidate not in ("secrets", "tree"):
                        used_item_ids.add(candidate)
                        return candidate

            def _clone_node(old_node, new_parent):
                if isinstance(old_node, model.Dir):
                    new_dir = model.Dir(name=old_node.name, parent=new_parent, children=[])
                    for child in old_node.children.values():
                        new_child = _clone_node(child, new_dir)
                        new_dir.children[new_child.name] = new_child
                    return new_dir
                if old_node.token_id not in file_payloads:
                    # Found by an Opus-model audit (2026-10-10): the original version of this
                    # helper silently created an empty file here instead of raising, for any
                    # file whose content row went missing (a corrupted/tampered source) -
                    # silent data loss, not a clean failure. A missing content row is a
                    # structural problem with the SOURCE Luggage, same category as a missing
                    # secrets/root row above - raise, never synthesize empty content.
                    raise BadPasswordOrCorruptedException(
                        f"File {old_node.path!r} (token id {old_node.token_id}) has no "
                        f"corresponding content row - the source Luggage may be corrupted.")
                content = file_payloads[old_node.token_id]
                item_id = _draw_item_id()
                node_ids = _write_node_or_chain(
                    cursor, new_master_aead, BLOCK_CONTENT_TYPE_FILE, content, format_version=2)
                all_node_ids.extend(node_ids)
                items[item_id] = {"node_id": node_ids[0], "block_index": 0}
                return model.File(name=old_node.name, parent=new_parent, token_id=item_id)

            new_root = _clone_node(old_root, None)
            tree_payload = json.dumps(_tree_to_jsonable(new_root)).encode("utf-8")

            secrets_node_ids = _write_node_or_chain(
                cursor, new_master_aead, BLOCK_CONTENT_TYPE_SECRETS, secrets_payload,
                format_version=2)
            tree_node_ids = _write_node_or_chain(
                cursor, new_master_aead, BLOCK_CONTENT_TYPE_TREE, tree_payload, format_version=2)
            all_node_ids.extend(secrets_node_ids)
            all_node_ids.extend(tree_node_ids)
            items["secrets"] = {"node_id": secrets_node_ids[0], "block_index": 0}
            items["tree"] = {"node_id": tree_node_ids[0], "block_index": 0}

            # --- Step 4: seed the decoy pool exactly like a brand-new format_version 2
            # Luggage does (v2_initial_decoy_count) - without this, the result would have
            # zero decoys, unlike one created fresh (see _create_new_v2_bootstrap).
            decoy_node_ids = [self._v2_insert_decoy(cursor, new_master_aead)
                              for _ in range(self.v2_initial_decoy_count)]
            all_node_ids.extend(decoy_node_ids)

            # --- Step 5: EXACTLY ONE fresh passphrase keyslot wrapping the new master key -
            # regardless of how many keyslots the source Luggage had (see upgrade_format's
            # docstring: TPM/FIDO2/any other passphrase is never carried over here; the
            # caller only ever hands this method one passphrase, never arbitrary factors).
            slot = self._new_keyslot(
                master_key=new_master_key,
                factor=PassphraseFactor(passphrase, params=_fresh_kdf_params_like(new_params)),
                luggage_id=new_params.luggage_id, format_version=2)
            keyslots_digest = self._keyslots_digest_of(json.dumps([slot]).encode("utf-8"))
            cursor.execute(
                "INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                (self.v2_keyslots_id, _pack_keyslots_row([slot], cursor=cursor)))

            # --- Step 6: the central index tying every node above together.
            index = CentralIndex(
                generation=0, nonce_counter=0, last_compacted_generation=0,
                keyslots_digest=keyslots_digest, all_node_ids=all_node_ids, items=items,
                decoy_node_ids=decoy_node_ids)
            index.write(cursor, new_master_aead, format_version=2)
            self.db_conn.commit()
        except BaseException:
            # Roll back so the params write (and every delete/insert above) is undone too,
            # leaving the original source-format Luggage exactly as it was - unless it did
            # reach the file (a Ctrl+C during the commit), and then memory has to follow it.
            self.db_conn.rollback()
            row = self.db_conn.execute("SELECT token FROM token_store WHERE id = ?", (self.params_id,)).fetchone()
            if row is not None and row[0] == new_params.dumps():
                switch_to_new_format()
            raise

        switch_to_new_format()

        # Record the initial rollback-detector state for this newly-assigned luggage_id,
        # right away rather than waiting for the next open (same as _create_new_v2_bootstrap/
        # create_new do for a brand-new format_version 2 Luggage).
        self._check_and_update_rollback_detector(accept_rollback=True)

    def backup(self, dest_path: str, overwrite: bool = False):
        """Write a consistent copy of this Luggage's on-disk database to dest_path.

        Uses sqlite3's own online backup API (Connection.backup()) rather than a raw file
        copy (e.g. shutil.copy2): a byte-level copy of a database file that is open - even by
        this same process, even between commands, with no pending write - is not guaranteed
        consistent (it could land mid-write, on a torn page, if anything touches the file
        during the copy). The backup API is built specifically to produce a correct,
        point-in-time-consistent snapshot of a live connection.

        :param overwrite: if False (the default), refuse when anything is at dest_path (a
          file, a directory, a FIFO, a symbolic link, also a dangling one) or a sqlite side
          file of it is. If True, the file at dest_path is removed first and the copy is then
          written in its place (of a symbolic link the link itself is removed, never what it
          points at), so a copy that fails leaves no good file there.
        :raises OverwriteRefuseError: if something is there and overwrite is False.
        """
        # A copy made on top of a pending write would hold changes this file does not have.
        self._refuse_unfinished_write()
        dest_path = os.fspath(dest_path)
        if overwrite:
            try:
                os.remove(dest_path)
            except FileNotFoundError:
                pass
            # 0600 from the start, as create_new: never briefly readable by others under the process umask
            os.close(os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            # sqlite opens an EMPTY database here, and so discards a journal or -wal left over at that name
            # instead of applying it to the copy (as it would to a finished file given the name afterwards)
            dest_conn = sqlite3.connect(dest_path)
            try:
                self.db_conn.backup(dest_conn)
            finally:
                dest_conn.close()
            return
        taken = _occupied_for_a_new_file(dest_path)
        if taken is not None:
            raise OverwriteRefuseError(os.path.basename(taken), taken)
        staging = tempfile.mkdtemp(prefix=".cryptoluggage-backup-", dir=os.path.dirname(dest_path) or ".")
        try:
            draft = os.path.join(staging, "backup.lug")
            # 0600 from the start, as create_new: never briefly readable by others under the process umask
            os.close(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            dest_conn = sqlite3.connect(draft)
            try:
                self.db_conn.backup(dest_conn)
            finally:
                dest_conn.close()
            try:
                publish_new_file(draft, dest_path)
            except FileExistsError:
                raise OverwriteRefuseError(os.path.basename(dest_path), dest_path) from None
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    def clone_to(self, dest_path: str, new_passphrase: "Passphrase", overwrite: bool = False) -> None:
        """Write an INDEPENDENT copy of this Luggage's contents (every secret and every stored
        file and folder) to dest_path, as a brand-new Luggage: its own luggage_id, its own
        random master key, and a single passphrase keyslot for new_passphrase.

        Unlike backup() - an exact snapshot of the database - nothing about this Luggage's key
        setup carries over: TPM and hardware-key keyslots are bound to this Luggage's id, so they
        do not exist on the copy (enroll them again there), and this machine's rollback and
        signing records belong to this Luggage only. The copy is built in a temporary sibling
        file and moved into place only once complete, so a failure never leaves a half-written
        file (or destroys an existing one) at dest_path. With overwrite=True, a
        dest_path-journal, -wal or -shm goes with the file that is replaced: sqlite would apply
        it to the copy.

        :raises OverwriteRefuseError: if overwrite is False and anything is at dest_path (a
          symbolic link included, also a dangling one), or a sqlite side file of it is, or
          something appears there while the copy is being made.
        :raises ValueError: if dest_path is this Luggage's own file, or overwrite is True and a
          directory has the name of one of dest_path's sqlite side files.
        :raises SideFilesNotRestoredError: if a forced replacement failed and not every side
          file of dest_path could be put back; the error says where they are kept.
        """
        self._refuse_unfinished_write()
        dest_path = os.path.abspath(dest_path)
        if os.path.exists(dest_path) and os.path.samefile(dest_path, self.path):
            raise ValueError("The destination is this Luggage's own file.")
        if not overwrite:
            taken = _occupied_for_a_new_file(dest_path)
            if taken is not None:
                raise OverwriteRefuseError(os.path.basename(taken), taken)
        # The copy is made inside a directory of its own, the only thing removed on failure.
        staging = tempfile.mkdtemp(dir=os.path.dirname(dest_path) or ".", prefix=".clone-")
        temp_path = os.path.join(staging, "clone.lug")
        try:
            # format_version is explicitly carried over from THIS Luggage, never left to
            # create_new()'s own default: omitting it would silently clone a format_version
            # 1 Luggage's plain-string secrets into a format_version-2-shaped copy (or vice
            # versa) the moment the two defaults ever differ - exactly the kind of bug found
            # the day current_format_version was promoted from the original format_version 2
            # to what was then format_version 4, in this exact method. EXCEPT for
            # format_version 1: create_new() refuses to CREATE a brand-new format_version 1
            # Luggage at all (B.2's own policy), so a format_version 1 source is cloned as
            # format_version 2 instead (the only other format_version there is now that the
            # original format_version 2 is gone and 1 can't be freshly created) - preserved
            # explicitly here rather than falling through to whatever the default happens to
            # be now.
            copy_format_version = 2 if self.params.format_version == 1 else self.params.format_version
            with Luggage.create_new(path=temp_path, passphrase=new_passphrase,
                                    format_version=copy_format_version) as copy:
                # Written in bulk: one item at a time, the time to copy a big Luggage grows with the square of
                # what it holds.
                copy.secrets.set_many({name: self.secrets[name] for name in self.secrets})
                nodes = list(self.encrypted_fs.root.get_descendents(get_files=True,
                                                                    get_dirs=True))
                read = self._v2_item_reader() if self.params.format_version == 2 else None
                with copy.encrypted_fs._import_batch(single_transaction=True):
                    for node in sorted(nodes, key=lambda n: n.path):
                        if node is self.encrypted_fs.root:     # the copy has its own
                            continue
                        if hasattr(node, "children"):
                            # Folders are recreated even when empty (deleting a folder's last file
                            # leaves it behind); files below create their parents anyway.
                            copy.encrypted_fs.dir_from_path(node.path, create=True)
                        else:
                            content = read(node.token_id) if read else self.encrypted_fs[node.path]
                            copy.encrypted_fs.insert_disk_file(node.path, io.BytesIO(content))
                copy.encrypted_fs._replace_root_dumps(
                    cursor=copy.db_conn.cursor(), commit=True)
            if overwrite:
                _replace_with_finished_copy(temp_path, dest_path, staging, keep=self.path)
            else:
                try:
                    publish_new_file(temp_path, dest_path)
                except FileExistsError:
                    raise OverwriteRefuseError(os.path.basename(dest_path), dest_path) from None
        finally:
            _discard_replacement_directory(staging, temp_path)

    @classmethod
    def inspect(cls, path: str, fingerprint: bool = True) -> dict:
        """Return publicly-visible information about the Luggage at path, without needing
        (or asking for) a passphrase - everything here comes from the plaintext parameters
        row (id=-1, "Parameters are public - no password" - see create_new) and the raw
        structure of the sqlite token_store table, never from anything encrypted. Safe to
        call on an untrusted or corrupted file: never unpickles anything, even to recognize
        a legacy (pre-3.1.0) file - that's inferred only from the params row failing to
        parse as JSON (LuggageParams.loads(..., legacy=False)'s own error already explains
        this possibility), without ever attempting to unpickle it.

        :return: a dict, always containing "name" (the file's base name, not its full path -
          this is public information about the Luggage itself, not about where it happens to
          be stored on this particular machine), "file_size_bytes", and "sha256" (hex digest
          of the whole file's bytes - a fingerprint useful for comparing copies without
          opening either one). If the file could not even be read as a token_store database,
          adds "error" (str) and stops there. Otherwise adds "file_row_count" (how many
          files are stored - not their names, sizes, or contents; None for format_version 2,
          which cannot report this without the master key - see its own comment above). If
          the params row is missing, or present but doesn't parse/validate, adds
          "params_error" (str) and stops there. Also adds "reclaimable_bytes" (how much
          space `cl compact` would give back - see reclaimable_bytes_of) alongside
          "file_row_count".
          Otherwise adds "format_version", "kdf", and (kdf == "argon2id" only)
          "argon2_memory_cost_kib"/"argon2_time_cost"/"argon2_parallelism", plus (format_version
          >= 2 only) "luggage_id" (may be None on a v2 file predating item 16),
          "rollback_record_present" - whether THIS machine has any local rollback-detector
          record for this luggage_id at all (False if luggage_id is None); "generation", a
          PLAINTEXT, best-effort mirror of the encrypted central index's own generation
          counter (see LuggageParams.generation's own docstring for exactly what this does
          and does not guarantee: useful for an external, passphrase-less observer comparing
          against their OWN prior reading of this same field, never a substitute for the
          authoritative value the real rollback check uses); and "rollback_quick_status" -
          "green", "blue", or "unknown" (None if luggage_id is None). This is a password-less
          SIGNAL, not the authoritative rollback check (that's always
          Luggage.check_rollback_detector(), which needs the master key): it verifies the
          local record's signature (public luggage_id only, same as check_rollback_detector)
          and then compares the record's "lug_hash" against THIS call's own "sha256" above -
          "green" means they match (the file is byte-for-byte identical to what this machine
          last safely saw - nothing has changed, so there is nothing to find either way, no
          passphrase needed to be confident of that); "blue" means they differ (the file HAS
          changed since then - the ordinary result of any legitimate write, but also what an
          actual rollback would show; this status alone cannot tell them apart, which is
          exactly what check_rollback_detector()/`--check` is for); "unknown" means there is
          no verifiable local record to compare against at all (new machine, cleared local
          state, or a passphrase change since - same permissive framing
          check_rollback_detector() uses, never a verdict on the Luggage itself).
        :param fingerprint: False leaves out "sha256" (and "rollback_quick_status" stays
          None, since it compares it). The file is then read through sqlite only, which is
          safe beside a connection this process has open on it. Hashing opens and closes
          the file itself, and closing any descriptor of a file drops the process's POSIX
          locks on it, which are the ones sqlite takes.
        :raises FileNotFoundError: if path does not exist.
        """
        if not os.path.exists(path):
            raise FileNotFoundError(f"Luggage file {path} does not exist.")

        info = {"name": os.path.basename(path), "file_size_bytes": os.path.getsize(path)}
        if fingerprint:
            info["sha256"] = _file_sha256(path)
        elif not stat.S_ISREG(os.stat(path).st_mode):      # what hashing refuses too: sqlite would wait on a FIFO
            raise OSError(f"{path} is not a regular file.")
        conn = sqlite3.connect(path)
        try:
            cursor = conn.cursor()
            try:
                row_ids = sorted(row[0] for row in
                                 cursor.execute("SELECT id FROM token_store").fetchall())
            except sqlite3.DatabaseError as ex:
                info["error"] = f"Could not read this file as a cryptoluggage database: {ex}"
                return info
            info["row_ids"] = row_ids
            # format_version 1's own convention: file content rows get sequential
            # non-negative ids, every special row a small negative one - so counting
            # non-negative ids alone used to BE the file count, no passphrase needed.
            # Overwritten below, once format_version is known, for format_version 2 (see
            # there): every id other than the three fixed anchors is drawn from the FULL
            # signed 64-bit range (Change C), so a row's sign says nothing about whether
            # it is a file, a decoy, the secrets/tree item, or anything else - deliberately,
            # that indistinguishability without the master key is the whole point.
            info["file_row_count"] = sum(1 for i in row_ids if i >= 0)
            # How much `cl compact` would give back. Two pragmas over the sqlite header and
            # freelist bookkeeping - nothing encrypted, hence no passphrase needed, same as
            # every other field here. See reclaimable_bytes_of.
            info["reclaimable_bytes"] = cls.reclaimable_bytes_of(conn)

            cursor.execute("SELECT token FROM token_store WHERE id=?", (cls.params_id,))
            row = cursor.fetchone()
            if row is None:
                info["params_error"] = ("No parameters entry found - not a valid "
                                        "cryptoluggage file.")
                return info

            try:
                params = LuggageParams.loads(row[0], legacy=False)
            except InvalidLuggageParamsError as ex:
                info["params_error"] = str(ex)
                return info

            info["format_version"] = params.format_version
            info["kdf"] = params.kdf
            if params.format_version == 2:
                # The non-negative-id heuristic above is meaningless here (see its own
                # comment) - format_version 2 genuinely cannot report a file count without
                # the master key, by design. None, not 0 or a bogus random-looking number.
                info["file_row_count"] = None
            # Nothing about the envelope/keyslots is reported here, deliberately. Whether the
            # master key is wrapped in keyslots is no longer an independent fact worth its own
            # field: it is exactly what format_version >= 2 means, so "format_version": 2
            # already says it. How MANY keyslots there are is a property of who can open the
            # Luggage, which belongs behind a passphrase (Luggage.list_keyslots / `cl key list`, and
            # Luggage.check()'s "keyslot_count"), not in this deliberately unauthenticated view.
            if params.kdf == "argon2id":
                info["argon2_memory_cost_kib"] = params.argon2_memory_cost_kib
                info["argon2_time_cost"] = params.argon2_time_cost
                info["argon2_parallelism"] = params.argon2_parallelism
            if params.format_version >= 2:
                info["luggage_id"] = params.luggage_id
                _note_gui_luggage(path, params.luggage_id)
                info["rollback_record_present"] = (
                    params.luggage_id is not None
                    and os.path.exists(_rollback_detector_path_for(params.luggage_id)))
                # Advisory only - see LuggageParams.generation's own docstring for exactly
                # what this does and does not guarantee (never the authoritative value a
                # real rollback check uses, which always needs the master key instead).
                # Password-less green/blue/unknown signal - see this method's own docstring
                # for exactly what each means. Reuses the "sha256" already computed above -
                # never hashes the file twice.
                info["rollback_quick_status"] = None
                if params.luggage_id is not None and fingerprint:
                    verified, stored_info = _read_rollback_record_unauthenticated(
                        params.luggage_id)
                    if verified:
                        info["rollback_quick_status"] = (
                            "green" if stored_info.get("lug_hash") == info["sha256"]
                            else "blue")
                    else:
                        info["rollback_quick_status"] = "unknown"
            return info
        finally:
            conn.close()

    def check(self) -> dict:
        """Decrypt and validate every entry in this Luggage, without modifying anything.

        :return: {"format_version": int, "checked_rows": int, "manifest_verified": bool,
          "keyslot_count": None} - format_version 1 has no manifest and no keyslots at all,
          so this is a best-effort check: every row that exists is decrypted and validated,
          but a row having been deleted outright cannot be detected (there is nothing on
          disk to compare against). format_version 2 has its own, stronger check - see
          _v2_check.
        :raises BadPasswordOrCorruptedException: if any row fails to decrypt or parse.
        """
        # format_version 2 only: a completely different on-disk shape (no manifest row, no
        # fixed secrets_id/root_folder_id, a central index instead) - found broken live
        # (every v2 Luggage, however healthy, raised LuggageIntegrityError from the manifest
        # check below) the day format_version 2 became the default, by an audit looking for
        # bugs the same category as the chaining gaps, not by any existing test.
        if self.params.format_version == 2:
            return self._v2_check()

        cursor = self.db_conn.cursor()
        ids = [row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()]
        checked = 0
        for token_id in ids:
            if token_id == self.params_id:
                continue
            cur = self.db_conn.cursor()
            cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
            row = cur.fetchone()
            if row is None:
                continue

            try:
                decrypted = self.decrypt_row(token_id, row[0])
            except Exception as ex:
                raise BadPasswordOrCorruptedException(
                    f"Failed to decrypt token id {token_id} during check: {ex}")

            role = self._role_for_id(token_id)
            try:
                if role == "secrets":
                    secrets_dict = restricted_loads(decrypted)
                    if not isinstance(secrets_dict, dict):
                        raise BadPasswordOrCorruptedException(
                            f"Secrets row (id {token_id}) is not a dict")
                elif role == "root":
                    root_obj = restricted_loads(decrypted)
                    if not isinstance(root_obj, model.Dir):
                        raise BadPasswordOrCorruptedException(
                            f"Root row (id {token_id}) is not a Dir")
                # File rows (role == "file") are raw bytes - successful decryption is the
                # only check needed.
            except BadPasswordOrCorruptedException:
                raise
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError,
                    pickle.UnpicklingError, EOFError, AttributeError) as ex:
                raise BadPasswordOrCorruptedException(
                    f"Could not parse token id {token_id} (role {role!r}) during check: "
                    f"{ex}") from ex
            checked += 1

        return {"format_version": self.params.format_version, "checked_rows": checked,
                "manifest_verified": False, "keyslot_count": None}

    def _v2_check(self) -> dict:
        """format_version 2's own check() - same promise (decrypt and validate every entry,
        without modifying anything), same return shape, completely different mechanics since
        v2 has no manifest row, no fixed secrets_id/root_folder_id, and items can be chained
        across several physical nodes.

        - `_v2_verify_index_matches_disk()` gives the same guarantee the manifest check gives
          v1: every row on disk is accounted for in the index, nothing was deleted or
          injected out of band (`manifest_verified` is always True here, mirroring that).
        - Every logical item ("secrets", "tree", every file item id) is decrypted
          fresh from disk (via `_v2_read_item`, chain-aware) and parsed - a corrupted item
          raises `BadPasswordOrCorruptedException`, matching v1's own error for a row that
          fails to decrypt or parse.
        - Every node NOT referenced by any item (a decoy, or deleted content that an earlier
          cryptoluggage left behind and nothing has removed yet) is still decrypted to confirm it is valid ciphertext
          under this master key, exactly like v1's own `check()` decrypts every row
          regardless of its role.
        - Every enrolled keyslot's label must still decrypt, same check v1's `check()` does.
        """
        self._v2_verify_index_matches_disk()
        cursor = self.db_conn.cursor()
        index = CentralIndex.read(cursor, self.master_aead, format_version=2)
        checked = 0

        try:
            secrets_payload = self._v2_read_item("secrets", BLOCK_CONTENT_TYPE_SECRETS)
            secrets_obj = json.loads(secrets_payload)
            if not isinstance(secrets_obj, dict):
                raise BadPasswordOrCorruptedException("Secrets item is not a dict")
            if not all(isinstance(value, str) for value in secrets_obj.values()):
                raise BadPasswordOrCorruptedException("A stored secret is not text")
        except BadPasswordOrCorruptedException:
            raise
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError,
                KeyError, LuggageIntegrityError) as ex:
            raise BadPasswordOrCorruptedException(
                f"Could not parse the secrets item during check: {ex}") from ex
        checked += 1

        try:
            tree_payload = self._v2_read_item("tree", BLOCK_CONTENT_TYPE_TREE)
            tree_obj = _tree_from_jsonable(json.loads(tree_payload))
            if not isinstance(tree_obj, model.Dir):
                raise BadPasswordOrCorruptedException("Tree item is not a Dir")
        except BadPasswordOrCorruptedException:
            raise
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError,
                KeyError, LuggageIntegrityError) as ex:
            raise BadPasswordOrCorruptedException(
                f"Could not parse the tree item during check: {ex}") from ex
        checked += 1

        read = self._v2_item_reader()
        for item_id in index.items:
            if item_id in ("secrets", "tree"):
                continue
            try:
                read(item_id)
            except Exception as ex:
                raise BadPasswordOrCorruptedException(
                    f"Failed to decrypt file item {item_id!r} during check: {ex}") from ex
            checked += 1

        # Every node not claimed by any item (decoys, or deleted content an earlier
        # cryptoluggage left behind) still needs to decrypt successfully under this
        # master key - same "decrypt every row regardless of its role" guarantee v1 give.
        claimed_node_ids = set()
        for item in index.items.values():
            claimed_node_ids.update(
                node_id for node_id, _spec in
                _walk_node_chain(cursor, self.master_aead, item["node_id"], format_version=2))
        for node_id in index.all_node_ids:
            if node_id in claimed_node_ids:
                continue
            try:
                _walk_node_chain(cursor, self.master_aead, node_id, format_version=2)
            except Exception as ex:
                raise BadPasswordOrCorruptedException(
                    f"Failed to decrypt node {node_id} during check: {ex}") from ex
            checked += 1

        keyslots = self._v2_read_keyslots()
        keyslot_count = len(keyslots)
        for slot in keyslots:
            try:
                self._decrypt_keyslot_label(slot)
            except (BadPasswordOrCorruptedException, KeyError, TypeError, ValueError,
                    binascii.Error, json.JSONDecodeError) as ex:
                raise LuggageIntegrityError(
                    f"Keyslot {slot.get('slot_id')!r} has an unreadable label: {ex}. The "
                    f"keyslot row may have been tampered with.") from ex

        return {"format_version": 2, "checked_rows": checked, "manifest_verified": True,
                "keyslot_count": keyslot_count}

    def _raw_master_key_bytes(self) -> bytes:
        """Return this Luggage's raw master key bytes, independent of which cipher
        (Fernet/AEAD) format_version wraps it in. Used to derive the ML-DSA-87 identity seed
        (_derive_identity_seed) that sign_identity()/the rollback detector sign with, via HKDF,
        regardless of format_version."""
        if self.master_aead is not None:
            return self.master_aead.key
        return self.master_fernet.raw_key

    def sign_identity(self, message: "Passphrase", timestamp: str = None) -> dict:
        """Asymmetrically sign using this Luggage's ML-DSA-87 identity (public key ==
        self.params.luggage_id, format_version 2 only) - cryptoluggage's only signing
        primitive (an earlier symmetric MAC, sign()/verify_signature(), was removed on
        2026-10-13: see "Two derived keys, one job each" in README.md for why signing is
        asymmetric-only now). A record from this method is independently verifiable by
        anyone holding only the public key - see the module-level
        verify_identity_signature(), which needs no passphrase, no open Luggage, and no
        .lug file at all.

        No chaining: embed any predecessor reference you need directly in `message` itself.

        :param message: the bytes (or str, encoded as UTF-8) to sign.
        :param timestamp: ISO-8601 string to embed and authenticate. Defaults to the current
          UTC time if not given.
        :return: a JSON-serializable dict: {"version", "luggage_id", "timestamp",
          "message_hash", "algorithms", "signatures"}. "signatures" is keyed by algorithm
          name (today just "mldsa87") so a second algorithm could be added later with no
          format break and no change to old verifiers (they would simply ignore a key they
          don't recognize).
        :raises InvalidLuggageParamsError: if self.params.luggage_id_is_identity_key is
          False (format_version 1, no ML-DSA-87 identity - format_version 1 has no signing
          capability at all now that the symmetric primitive is gone).
        """
        if not self.params.luggage_id_is_identity_key:
            raise InvalidLuggageParamsError(
                "sign_identity() requires a format_version 2 Luggage (luggage_id must be "
                "an ML-DSA-87 public key) - this Luggage's luggage_id is "
                f"{'absent' if self.params.luggage_id is None else 'a plain identity string'} "
                "(format_version "
                f"{self.params.format_version}). format_version 1 has no signing capability "
                "at all - upgrade_format() to format_version 2 to get one.")
        message = message.encode("utf-8") if isinstance(message, str) else bytes(message)
        if timestamp is None:
            timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

        payload = _identity_signature_payload(
            _IDENTITY_SIGNATURE_VERSION, self.params.luggage_id, timestamp, message)
        identity_key = _identity_private_key(self._raw_master_key_bytes())
        signature = identity_key.sign(payload)

        return {
            "version": _IDENTITY_SIGNATURE_VERSION,
            "luggage_id": self.params.luggage_id,
            "timestamp": timestamp,
            "message_hash": hashlib.sha256(message).hexdigest(),
            "algorithms": ["mldsa87"],
            "signatures": {"mldsa87": signature.hex()},
        }

    @property
    def secrets(self):
        try:
            return self._secrets
        except AttributeError:
            return SecretsDict.read_from_db(self)

    @property
    def encrypted_fs(self):
        """Get the encrypted file system's root node
        (reading it if not currently present)
        """
        try:
            return self._encrypted_fs
        except AttributeError:
            self._encrypted_fs = EncryptedFS(luggage=self)
            return self._encrypted_fs

    def _open(self, passphrase: "Passphrase" = None, legacy: bool = False,
             try_fido2: bool = True, fido2_interaction=None, fido2_device=None,
             fido2_device_source=None, try_tpm: bool = True, extra_factors: list = None):
        """Open the database, read the parameters and store the master fernet.
        :param passphrase: master passphrasse for the luggage (utf8 string). May be None only
          for a format_version >= 2 Luggage being opened through a non-passphrase factor.
        :param legacy: if True, the Luggage parameters are open using pickle instead of json (unsafe for tampered
          Luggages, but needed for Luggages created with cryptoluggage < 3.1.0).
        :param try_fido2: see Luggage.__init__.
        :param fido2_interaction: see Luggage.__init__. None means no Fido2Factor is even
          constructed - no `fido2` import, no device I/O.
        :param fido2_device: see Luggage.__init__.
        :param fido2_device_source: see Luggage.__init__.
        :param try_tpm: see Luggage.__init__ (Tpm2Factor, imported lazily here so nothing
          imports cryptoluggage.tpm_keyslot on a path with no TPM slot at all; also
          disabled by CRYPTOLUGGAGE_NO_TPM=1, for every caller, including tests).
        :return: (conn, master_fernet, master_aead) - conn is the database connection;
          exactly one of master_fernet (format_version 1) / master_aead (format_version >= 2)
          is not None, matching self.params.format_version.
        """
        assert not hasattr(self, "lock")
        self.lock = _luggage_lock(self.path)
        try:
            self.lock.acquire(timeout=0.1)
        except portalocker.AlreadyLocked as ex:
            raise LuggageInUseError(
                f"Luggage file {self.path} is already in use by another process.") from ex
        conn = sqlite3.connect(self.path)
        c = conn.cursor()
        c.execute("PRAGMA secure_delete = ON")

        # Load public params
        for params_dumps, in c.execute(r"SELECT token FROM token_store"
                                       f" WHERE id={self.params_id:d}"):
            self.params = LuggageParams.loads(params_dumps, legacy=legacy)
            break
        else:
            raise ValueError(f"Could not find parameter entry id {self.params_id}. "
                             f"The luggage file may be corrupted.")

        # How the master key is obtained is decided purely by format_version (see
        # LuggageParams):
        #   - format_version 1: derived straight from the passphrase, exactly as it always has
        #     been, and there is never a keyslot row.
        #   - format_version >= 2: envelope encryption - the master key is NOT derived from the
        #     passphrase at all, but is a random key unwrapped from whichever enrolled keyslot
        #     the passphrase happens to open. The params row's own KDF fields derive nothing
        #     here; each keyslot carries its own.
        self._keyslots_digest = None
        self._unlocked_slot_id = None
        self._unlocked_slot_type = None
        if self.params.format_version == 2:
            _refuse_non_identity_luggage_id(self.params)
            _note_gui_luggage(self.path, self.params.luggage_id)
            factors = [PassphraseFactor(passphrase)] if passphrase is not None else []
            # Order: passphrase first when supplied (an API caller who typed one never pays for a
            # TPM subprocess/RPC or a blocking hardware touch unless it turns out to be wrong),
            # then TPM (silent, near-instant, cannot lock anything out), then FIDO2 (blocks a
            # human for a touch and may touch a PIN retry counter) - never make a human touch a
            # key when a chip would have opened the Luggage already. Format-version-agnostic:
            # format_version 2's keyslots are tried through exactly the same factors/slot-wrap
            # machinery as format_version 2's (_master_key_from_keyslots never cared which
            # format_version it was called for) - only WHERE the slot array itself lives on
            # disk differs (see the is_v2 branch just below).
            if try_tpm and os.environ.get("CRYPTOLUGGAGE_NO_TPM") != "1":
                from cryptoluggage.tpm_keyslot import Tpm2Factor, prune_stale_session_secrets
                # Best-effort local-state hygiene, not a correctness dependency of the unlock
                # trial itself: a session-scoped TPM secret left over from an earlier boot (in
                # case $XDG_RUNTIME_DIR itself ever survives one) is dropped here, before it
                # could even be tried - see prune_stale_session_secrets's own docstring.
                prune_stale_session_secrets(self.params.luggage_id)
                factors.append(Tpm2Factor())
            # fido2_interaction is None means no Fido2Factor is even constructed - no `fido2`
            # import, no device I/O - rather than relying on a refusing default interaction:
            # even reaching that default would still enumerate hidraw devices and call
            # GET_INFO, and a key with built-in UV could still block on a biometric prompt
            # regardless of what the interaction object would have returned.
            if (try_fido2 and fido2_interaction is not None
                    and not os.environ.get("CRYPTOLUGGAGE_NO_FIDO2")):
                from .fido2_keyslot import Fido2Factor, PinAttempts, start_pin_attempts
                # A rejected PIN stops every factor of THIS open: they all hold this one record of it.
                start_pin_attempts(fido2_interaction)
                pin_attempts = PinAttempts()
                # Unlock cannot know a slot's mode (labels are encrypted): touch-only first,
                # then - only if no slot opened - the PIN mode (PIN prompt + another touch).
                # The public `uv` hints can reorder this: when every FIDO2 slot says "required", the PIN mode goes
                # first (one touch + the PIN); the other mode stays as the fallback either way.
                pin_first = Luggage.public_fido2_uv_hints(self.path) == {"required"}
                first_uv, second_uv = ("required", "discouraged") if pin_first else ("discouraged", "required")
                # A Luggage with passkey slots and no FIDO2-shaped one never needs the FIDO2 pair (and its PIN prompt).
                passkey_slots = bool(self.public_passkeys(self.path))
                first = None
                if not passkey_slots or self.fido2_keyslots_present(self.path):
                    first = Fido2Factor(
                        interaction=fido2_interaction, device=fido2_device,
                        device_source=fido2_device_source, uv=first_uv, pin_attempts=pin_attempts)
                    factors.append(first)
                    factors.append(Fido2Factor(
                        interaction=fido2_interaction, device=fido2_device,
                        device_source=fido2_device_source, uv=second_uv, after=first, pin_attempts=pin_attempts))
                # Passkey slots held on a roaming security key (the CLI path): the same key, the same touch rules.
                if passkey_slots:
                    from .passkey_keyslot import PasskeyDeviceFactor
                    factors.append(PasskeyDeviceFactor(
                        interaction=fido2_interaction, device=fido2_device,
                        device_source=fido2_device_source, uv="discouraged", after=first, pin_attempts=pin_attempts))
            if extra_factors:
                factors.extend(extra_factors)
            if not factors:
                raise ValueError(
                    "No unlock factor given: pass a passphrase, or leave try_tpm=True, or give "
                    "fido2_interaction=... , to open a format_version 2 Luggage.")
            # format_version 2's keyslot array lives at a fixed id (0, padded - see
            # _v2_unlock) and never caches a digest the way format_version 2 used to - it
            # always reads the central index fresh instead (see _v2_write_keyslots).
            slots = self._v2_read_keyslots_via_cursor(c)
            master_key, self._unlocked_slot_id, self._unlocked_slot_type = \
                self._master_key_from_keyslots(
                    slots=slots, factors=factors, luggage_id=self.params.luggage_id)
            # Before the key is used for anything: the ID that came out of the parameters row must be this key's own.
            _check_luggage_id_belongs_to_key(self.params.luggage_id, master_key)
            master_fernet = None
            master_aead = LuggageAEAD(key=master_key)
            # Mandatory post-check hook (see KeyslotFactor.verify_post_unlock's docstring -
            # FIDO2's UV-consistency check is the only factor that currently uses it): the
            # winning slot's label is decrypted here, with the master key just unwrapped
            # above, and handed to the matching factor instance from OUR OWN factors list
            # (never the string _master_key_from_keyslots returns) for one last look.
            winning_factors = [factor for factor in factors
                               if factor.slot_type == self._unlocked_slot_type]
            winning_factor = winning_factors[0] if winning_factors else None
            # Skip the extra label decrypt entirely for a factor that does not override this
            # hook (PassphraseFactor, today) - no behavior change, and no cost, on the
            # ubiquitous passphrase-only path.
            needs_post_check = (
                winning_factor is not None and self._factor_has_post_check(winning_factor))
            winning_slot = next(
                (slot for slot in slots if slot.get("slot_id") == self._unlocked_slot_id), None
            ) if needs_post_check else None
            if winning_slot is not None:
                # Several factors may share a slot_type (the two FIDO2 modes): each one only
                # knows the slots it opened itself, so the check is a no-op for the others.
                for factor in winning_factors:
                    self._run_post_unlock_check(factor, winning_slot, master_key)
        else:
            if passphrase is None:
                raise ValueError("This is a format_version 1 Luggage: it requires a passphrase.")
            # A format_version 1 params row alongside a keyslot row means the params row was
            # rewritten (or swapped, or downgraded) - format_version 1 never writes keyslots.
            # Left unchecked, this would silently re-derive the master key from the passphrase
            # and then fail to decrypt anything, with no indication of why.
            keyslots_row_present = conn.cursor().execute(
                "SELECT 1 FROM token_store WHERE id=?",
                (self.keyslots_id,)).fetchone() is not None
            if not keyslots_row_present:
                # Also check the format_version 2 location (found live, 2026-10-10: a real
                # format_version 2 Luggage keeps its keyslots at id=0, never at the old
                # v1 keyslots_id (-5) - the check above alone was blind to a downgraded-
                # from-2 params row, falling through to a confusing ValueError from deep
                # inside secrets-loading instead of this clear message). id=0 is ALSO a
                # legitimate v1 file-content id (v1's own file ids start at 0 and increment -
                # see the class docstring), so existence alone is not enough: a genuine v2
                # keyslots row is plaintext, padded-block JSON (see _pack_keyslots_row),
                # while a v1 file row at the same id is opaque Fernet ciphertext - try
                # parsing as the former and treat anything that fails as an ordinary v1 row.
                id0_row = conn.cursor().execute(
                    "SELECT token FROM token_store WHERE id=?", (self.v2_keyslots_id,)).fetchone()
                if id0_row is not None:
                    try:
                        blocks = _unpack_node_blocks(bytes(id0_row[0]))
                        keyslots_row_present = (
                            len(blocks) == 1
                            and blocks[0].content_type == BLOCK_CONTENT_TYPE_KEYSLOTS
                            and isinstance(json.loads(blocks[0].payload), list))
                    except Exception:
                        keyslots_row_present = False
            if keyslots_row_present:
                raise LuggageIntegrityError(
                    "This Luggage has a keyslot row, but its parameters declare format_version "
                    "1, which never has one. Its parameters row may have been replaced, "
                    "downgraded or tampered with - refusing to open. The contents are intact: "
                    "restore a backup of the file, or of its parameters row.")
            if passphrase is None:
                raise ValueError(
                    "This is a format_version 1 Luggage: it has no keyslots, so a passphrase "
                    "is required to open it.")
            master_fernet = LuggageFernet(key=LuggageFernet.key_from_password(
                password=passphrase, luggage_params=self.params))
            master_aead = None
        return conn, master_fernet, master_aead

    @classmethod
    def _save_params(cls,
                     luggage_params: LuggageParams,
                     db_conn: sqlite3.Connection,
                     db_cursor: sqlite3.Cursor = None):
        """Save the Luggage parameters to the database. If db_cursor is not None, data are not commited.
        Otherwise, db_conn is used to obtain a cursor and the changes are committed (or rolled back
        if anything fails); db_conn must then have no transaction open."""
        commit = db_cursor is None
        if commit:
            if db_conn.in_transaction:
                raise LuggageUnfinishedWriteError(
                    "An earlier write did not finish and its changes are still pending: nothing else can be written.")
            db_cursor = db_conn.cursor()

        try:
            db_cursor.execute(r"INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                              (cls.params_id, luggage_params.dumps()))
            if commit:
                db_conn.commit()
        except BaseException:
            if commit:
                db_conn.rollback()
            raise

    def close(self):
        # Re-sign the rollback-detector record one more time here, against whatever this
        # session leaves behind - not just once at __init__ time. Found live (2026-10-17,
        # owner): without this, a session that writes ANYTHING (a secret, a file...) leaves
        # the password-less quick signal (Luggage.inspect()'s "rollback_quick_status") stuck
        # on "blue" until the NEXT open re-signs it - correct, but surprising, since nothing
        # is actually wrong: closing right after a write is exactly the moment this machine
        # itself last legitimately touched the file, so it is also the right moment to make
        # that the new trusted baseline. Guarded by _rollback_detector_record_may_finalize
        # (see __init__) so this can NEVER run on the way out of a raised
        # PossibleRollbackDetected that the caller has not yet confirmed - see that flag's
        # own comment for exactly what it would otherwise silently undo. Must run before
        # db_conn is closed/nulled below (_finalize_rollback_detector_record needs it to read
        # the current generation) - _finalize_rollback_detector_record's own guard already
        # no-ops for everything else (format_version 1, update_rollback_detector=False, ...).
        conn = getattr(self, "db_conn", None)
        record_is_safe = True
        if conn is not None:
            # Whatever is still pending is never saved. It goes before the record below reads the file, which would
            # otherwise record a generation that never reaches it (a false rollback warning at the next open).
            try:
                if conn.in_transaction:
                    conn.rollback()
            except Exception:
                record_is_safe = False
        if (conn is not None and record_is_safe
                and getattr(self, "_rollback_detector_record_may_finalize", False)):
            # Best-effort, like every other self-heal step in this file (_maybe_auto_compact,
            # TPM hygiene) - close() must never raise, including when called late from
            # __del__ (found live via pytest's unraisable-exception reporting: a Luggage
            # left open without an explicit close()/`with`, whose underlying file was then
            # deleted by its own test's cleanup, raised FileNotFoundError here once GC
            # finally got around to closing it - nothing left to protect at that point
            # anyway, not a real bug in normal use).
            try:
                self._finalize_rollback_detector_record()
            except Exception as ex:
                warnings.warn(f"Refreshing the local rollback-detector record for {self.path} "
                              f"failed and was skipped ({type(ex).__name__}: {ex}). The "
                              f"Luggage itself is unaffected.", stacklevel=2)
        if hasattr(self, "db_conn"):
            self.db_conn and self.db_conn.close()
        self.db_conn, self.master_fernet, self.master_aead = None, None, None
        if hasattr(self, "lock"):
            self.lock.release()
            del self.lock

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def __del__(self):
        self.close()

    def __len__(self):
        """
        :return: the number of tokens stored in the store
        """
        for x, in self.db_conn.cursor().execute("SELECT COUNT(*) from token_store"):
            return x
        else:
            raise BadPasswordOrCorruptedException()


class _GuardedUnpickler(pickle._Unpickler):
    """The pure-Python unpickler (only it lets single opcodes be wrapped), refusing every opcode that would change a class.

    Limiting find_class is not enough: it has to hand out real classes so that instances can be built, and the BUILD
    opcode calls setattr on whatever is on the stack, a class fetched with GLOBAL included (the APPEND / SETITEM
    family likewise calls methods of its target). Such a pickle would change class attributes for the whole process.
    Calling a class to build an instance (REDUCE, NEWOBJ) stays allowed: ordinary pickles need it."""
    dispatch = dict(pickle._Unpickler.dispatch)


def _guard_opcode(opcode: bytes, target_of) -> None:
    original = pickle._Unpickler.dispatch[opcode[0]]

    def guarded(unpickler):
        if isinstance(target_of(unpickler), type):
            raise pickle.UnpicklingError(
                "WARNING! This pickle tries to change a class while being loaded. The file may have been tampered with.")
        original(unpickler)

    _GuardedUnpickler.dispatch[opcode[0]] = guarded


# Where each opcode that changes an object finds it, before the opcode runs.
for _opcode, _target_of in (
        (pickle.BUILD, lambda u: u.stack[-2]),
        (pickle.APPEND, lambda u: u.stack[-2]),
        (pickle.SETITEM, lambda u: u.stack[-3]),
        (pickle.APPENDS, lambda u: u.metastack[-1][-1]),
        (pickle.SETITEMS, lambda u: u.metastack[-1][-1]),
        (pickle.ADDITEMS, lambda u: u.metastack[-1][-1])):
    _guard_opcode(_opcode, _target_of)
del _opcode, _target_of


def _guarded_load(unpickler):
    """unpickler.load(), with every failure of a malformed stream reported as UnpicklingError (the pure-Python
    unpickler raises whatever it runs into: IndexError, KeyError, ...). EOFError and AttributeError stay."""
    try:
        return unpickler.load()
    except (pickle.UnpicklingError, EOFError, AttributeError):
        raise
    except Exception as ex:
        raise pickle.UnpicklingError(f"Malformed pickle ({type(ex).__name__}).") from ex


def _load_pickled_params(data) -> dict:
    """The two values a pre-3.1.0 pickled parameters blob carries. This blob is read BEFORE anything is authenticated,
    so it never sees a real class: "LuggageParams" resolves to an empty stand-in made for this one load, nothing else
    resolves at all, and only master_key_salt (bytes) and master_key_iterations (int) are taken from the result.

    :raises pickle.UnpicklingError, EOFError, AttributeError: on a malformed or hostile blob.
    :raises InvalidLuggageParamsError: if it loads but is not a parameters object with those two values.
    """
    class PickledParams:
        pass

    class ParamsUnpickler(_GuardedUnpickler):
        def find_class(self, module, name):
            if (module, name) == ("cryptoluggage.luggage", "LuggageParams"):
                return PickledParams
            raise pickle.UnpicklingError(
                f"WARNING! Found '{module}.{name}' in the pickled parameters. The file may have been tampered with.")

    loaded = _guarded_load(ParamsUnpickler(io.BytesIO(data)))
    if type(loaded) is not PickledParams:
        raise InvalidLuggageParamsError(
            f"Legacy params blob did not contain a LuggageParams object (got {type(loaded).__name__}).")
    values = {}
    for name, kinds in (("master_key_salt", (bytes, bytearray)), ("master_key_iterations", (int,))):
        value = vars(loaded).get(name)
        if type(value) not in kinds:
            raise InvalidLuggageParamsError(f"Legacy params blob has no valid {name}.")
        values[name] = value
    return values


class RestrictedUnpickler(_GuardedUnpickler):
    """Only allow loading of specific safe classes, and never let the pickle change one of them. This should prevent
    code execution even if the passphrase or key are compromised."""
    allowed_classes = {
        "SecretsDict": "cryptoluggage.luggage",
        "Dir": "cryptoluggage.model",
        "File": "cryptoluggage.model",
        "dict": "builtins",
        "list": "builtins",
        "str": "builtins",
        "int": "builtins",
        "float": "builtins",
        "set": "builtins",
        "tuple": "builtins",
        "SortedDict": "sortedcontainers.sorteddict",
    }

    def find_class(self, module, name):
        if name in self.allowed_classes and module == self.allowed_classes[name]:
            # Only allow explicitly whitelisted classes
            if module == 'cryptoluggage.luggage' and name == 'SecretsDict':
                return SecretsDict
            if module == 'cryptoluggage.model' and name == 'Dir':
                return model.Dir
            if module == 'cryptoluggage.model' and name == 'File':
                return model.File
            # Builtins
            return super().find_class(module, name)
        raise pickle.UnpicklingError(
            f"WARNING! Found '{module}.{name}' when unpickling. This could mean that "
            f"your passphrase was compromised and an attacker tampered with your Luggage.")


def restricted_loads(data):
    """Helper to load pickles with restricted classes."""
    return _guarded_load(RestrictedUnpickler(io.BytesIO(data)))
