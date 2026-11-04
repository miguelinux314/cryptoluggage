#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests for the hardening work tracked in ROADMAP.md (Hardening items 1-8, 17):

  1. Atomic re-key (Luggage.change_passphrase)
  2. Missing-path open fix + weakref-based Luggage<->SecretsDict/EncryptedFS cycle break
  3. CSV export/import + file permissions
  4. KDF params validation
  5. --legacy hardening (RestrictedUnpickler for params, DeprecationWarning)
  6. format_version field on LuggageParams
  7. v2 authenticated format (AES-256-GCM + id/role-bound AAD + authenticated manifest)
  8. Opt-in Argon2id KDF (LuggageParams.kdf), independent of format_version
  17. --legacy sandboxed in Docker, forbidden directly on the host (CLI-only change)

Also includes a "legacy fixture still opens" regression anchor (see bottom of file).
"""

import base64
import contextlib
import csv
import gc
import hashlib
import inspect
import io
import json
import math
import os
import pickle
import random
import re
import secrets
import shlex
import shutil
import socket
import sqlite3
import stat
import string
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
import urllib.error
import urllib.request
import uuid
import warnings
import weakref

import platformdirs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Item 16 (rollback detector) reads/writes real files under the OS's per-user config directory
# ($XDG_CONFIG_HOME/cryptoluggage, moved from $XDG_STATE_HOME on 2026-10-17) via platformdirs
# UNLESS CRYPTOLUGGAGE_ANCHOR_DIR is set. Every test in this module that creates/opens a
# format_version=2 Luggage would otherwise leak local-state files into the developer's actual
# local config directory. Set this once, at import time, for the whole
# suite - before any test class (including ones that predate item 16 and know nothing about
# this) gets a chance to create a v2 Luggage. Individual tests (see TestRollbackDetector) may
# still temporarily override this further for their own per-test isolation; they restore this
# module-level value afterward, so the real per-user directory is never touched by anything
# in this file, no matter how it's invoked.
import atexit
_MODULE_ANCHOR_DIR = tempfile.mkdtemp(prefix="cryptoluggage-test-anchors-")
os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = _MODULE_ANCHOR_DIR
atexit.register(shutil.rmtree, _MODULE_ANCHOR_DIR, True)

# Same reasoning, for `cl info -v`'s daily PyPI-version cache (_fetch_latest_pypi_version) -
# CRYPTOLUGGAGE_CACHE_DIR keeps every test in this module off the developer's real per-user
# cache directory, and off each other (a version cached by one test must never make a
# different test's mocked urlopen()-failure case return a cached value instead of None).
_MODULE_CACHE_DIR = tempfile.mkdtemp(prefix="cryptoluggage-test-cache-")
os.environ["CRYPTOLUGGAGE_CACHE_DIR"] = _MODULE_CACHE_DIR
# The startup banner every `cl` command prints would otherwise query PyPI from tests.
os.environ["CRYPTOLUGGAGE_NO_UPDATE_CHECK"] = "1"
atexit.register(shutil.rmtree, _MODULE_CACHE_DIR, True)

import cryptoluggage
import prompt_toolkit.shortcuts
from cryptoluggage import cli_groups
from cryptoluggage import Luggage, LuggageParams
from cryptoluggage import model
from cryptoluggage.luggage import (
    InvalidLuggageParamsError,
    OverwriteRefuseError,
    BadPasswordOrCorruptedException,
    LuggageIntegrityError,
    PossibleRollbackDetected,
    LuggageAEAD,
    LuggageFernet,
    KeyslotError,
    KeyslotFactor,
    AEADKeyslotFactor,
    PassphraseFactor,
    _keyslot_wrap_aad,
    _keyslot_label_aad,
    _local_state_dir,
    _rollback_detector_path_for,
    _file_sha256,
    BlockSpec,
    _pack_node_blocks,
    _unpack_node_blocks,
    _draw_random_node_id,
    MAX_BLOCK_SIZE,
    _CHAIN_LINK_CHUNK_SIZE,
    _MAX_CHAIN_LINKS,
    BLOCK_CONTENT_TYPE_KEYSLOTS,
    BLOCK_CONTENT_TYPE_SECRETS,
    BLOCK_CONTENT_TYPE_FILE,
    BLOCK_CONTENT_TYPE_DECOY,
    BLOCK_CONTENT_TYPE_TREE,
    BLOCK_CONTENT_TYPE_JUMBO_FILE,
    CentralIndex,
    _pack_keyslots_row,
    _unpack_keyslots_row,
    _read_keyslots_row_chain,
    _read_keyslots_row_chain_ids,
    _unpack_keyslots_row_chain,
    _walk_node_chain,
    _write_node_or_chain,
    _luggage_id_filename_token,
    _derive_identity_seed,
    _identity_private_key,
)
from cryptoluggage.tpm_keyslot import _auth_secret_path
from cryptoluggage.__main__ import (
    Main,
    _RICH_CSV_HEADER,
    parse_bool_flag,
    zero_bytearray,
    print_luggage_info,
    print_upgrade_recommendation_if_needed,
    _format_size_human,
    _format_luggage_id_display,
    _read_identity_public_key_hex,
    _print_box,
    _print_message_box,
    _box_widths,
    _system_info_rows,
    _fetch_latest_pypi_version,
    _BOX_OK_STYLE,
    _BOX_WARN_STYLE,
    _BOX_DEV_STYLE,
    _BOX_ERROR_STYLE,
    _BOX_INFO_STYLE,
    _BOX_VALUE_STYLE,
    autofire,
    cli_fire,
    _TRAILING_TOKENS_REJOIN,
    SecretNotFoundError,
    passphrase_bits,
    print_strength_bar,
    _format_crack_time,
    _ASSUMED_OFFLINE_GUESSES_PER_SECOND,
    _AGE_OF_UNIVERSE_YEARS,
    _slot_guesses_per_second,
    _format_slot_difficulty,
    _v2_wrap_flat_secret,
    _v2_unwrap_flat_secret,
)


def _random_password(length=32):
    return "".join(random.choices(string.printable, k=length))


def _random_cli_password(length=32):
    """Like _random_password, but never contains characters (newlines in particular) that
    would be misinterpreted when fed to a subprocess's stdin line-by-line - e.g. by
    getpass.getpass()'s no-tty fallback, which reads only up to the first "\\n"."""
    return "".join(random.choices(string.ascii_letters + string.digits + "!@#$%^&*()-_=+", k=length))


def _tmp_lug_path():
    """Return a path suitable for Luggage.create_new (file does not exist)."""
    fd, path = tempfile.mkstemp(suffix=".lug")
    os.close(fd)
    os.remove(path)
    return path


def _v2_secret(value: str) -> "model.Secret":
    """A minimal model.Secret wrapping a single string value under one field, for test
    brevity where the exact identity/field structure doesn't matter - format_version 2
    secrets are always model.Secret instances now (Change D), never plain strings."""
    return model.Secret(type_or_site="test", identities=[model.Identity(fields={"value": value})])


def _v2_secret_value(secret: "model.Secret") -> str:
    """Inverse of _v2_secret, for test assertions."""
    return secret.identities[0].fields["value"]


def _box_row_value(text: str, label: str) -> str:
    """The full value of one box row named `label`, with wrapping undone - a box never prints
    wider than the terminal (see _print_box/_wrap_box_row in __main__.py), so a long value may
    be spread over several physical rows (continuation rows have an empty label); this
    reassembles them into the one string the value would have been as a single line."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if " : " in line
                and line.split(" : ", 1)[0].strip("│ ") == label)
    value = lines[start].split(" : ", 1)[1].strip("│ ")
    for line in lines[start + 1:]:
        if " : " not in line:
            break
        row_label, _, rest = line.partition(" : ")
        if row_label.strip("│ ").strip():
            break
        value += " " + rest.strip("│ ")
    return value


FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def _plain(prompt_message):
    """A prompt message (str or prompt_toolkit FormattedText) as plain text."""
    if isinstance(prompt_message, str):
        return prompt_message
    return "".join(text for _style, text, *_ in prompt_message)


class TestNodeBlockWireFormat(unittest.TestCase):
    """format_version 2's node/block wire format (see ROADMAP.md's structural privacy
    redesign): _pack_node_blocks/_unpack_node_blocks and _draw_random_node_id are pure,
    additive primitives, not yet wired into any Luggage read/write path - these tests
    exercise them in isolation, independent of format_version 1 behavior."""

    def test_single_block_round_trips(self):
        block = BlockSpec(content_type=BLOCK_CONTENT_TYPE_SECRETS, payload=b"hello secrets")
        packed = _pack_node_blocks([block])
        self.assertEqual(len(packed), MAX_BLOCK_SIZE)
        unpacked = _unpack_node_blocks(packed)
        self.assertEqual(len(unpacked), 1)
        self.assertEqual(unpacked[0].content_type, BLOCK_CONTENT_TYPE_SECRETS)
        self.assertEqual(unpacked[0].payload, b"hello secrets")
        self.assertFalse(unpacked[0].chained)

    def test_several_packed_blocks_round_trip_in_order(self):
        blocks = [BlockSpec(BLOCK_CONTENT_TYPE_FILE, b"a" * 10),
                  BlockSpec(BLOCK_CONTENT_TYPE_DECOY, b"b" * 20),
                  BlockSpec(BLOCK_CONTENT_TYPE_TREE, b"c" * 5)]
        packed = _pack_node_blocks(blocks)
        self.assertEqual(len(packed), MAX_BLOCK_SIZE)
        unpacked = _unpack_node_blocks(packed)
        self.assertEqual([(b.content_type, b.payload) for b in unpacked],
                          [(BLOCK_CONTENT_TYPE_FILE, b"a" * 10),
                           (BLOCK_CONTENT_TYPE_DECOY, b"b" * 20),
                           (BLOCK_CONTENT_TYPE_TREE, b"c" * 5)])
        self.assertTrue(all(not b.chained for b in unpacked))

    def test_chained_block_round_trips_with_pointers(self):
        block = BlockSpec(BLOCK_CONTENT_TYPE_JUMBO_FILE, b"x" * 100, chained=True,
                           next_block_id=12345, prev_block_id=-6789)
        packed = _pack_node_blocks([block])
        self.assertEqual(len(packed), MAX_BLOCK_SIZE)
        unpacked = _unpack_node_blocks(packed)
        self.assertEqual(len(unpacked), 1)
        self.assertTrue(unpacked[0].chained)
        self.assertEqual(unpacked[0].next_block_id, 12345)
        self.assertEqual(unpacked[0].prev_block_id, -6789)
        self.assertEqual(unpacked[0].payload, b"x" * 100)

    def test_chained_block_cannot_share_its_node(self):
        blocks = [BlockSpec(BLOCK_CONTENT_TYPE_JUMBO_FILE, b"x", chained=True),
                  BlockSpec(BLOCK_CONTENT_TYPE_FILE, b"y")]
        with self.assertRaises(ValueError):
            _pack_node_blocks(blocks)

    def test_oversized_payload_raises(self):
        with self.assertRaises(ValueError):
            _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_FILE, secrets.token_bytes(MAX_BLOCK_SIZE))])

    def test_too_many_blocks_raises(self):
        blocks = [BlockSpec(BLOCK_CONTENT_TYPE_DECOY, b"") for _ in range(256)]
        with self.assertRaises(ValueError):
            _pack_node_blocks(blocks)

    def test_packing_pads_randomly_not_deterministically(self):
        block = BlockSpec(BLOCK_CONTENT_TYPE_SECRETS, b"same payload")
        a = _pack_node_blocks([block])
        b = _pack_node_blocks([block])
        self.assertNotEqual(a, b)
        self.assertEqual(_unpack_node_blocks(a)[0].payload, _unpack_node_blocks(b)[0].payload)

    def test_draw_random_node_id_never_returns_reserved_or_colliding_ids(self):
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
            conn.execute("INSERT INTO token_store (id, token) VALUES (2, x'00')")
            cursor = conn.cursor()
            # secrets.randbits(64) - 2**63 yields candidate: 0 (reserved, skipped), then
            # 2 (taken, skipped), then 5 (free, returned).
            with unittest.mock.patch("secrets.randbits",
                                      side_effect=[2 ** 63, 2 ** 63 + 2, 2 ** 63 + 5]):
                node_id = _draw_random_node_id(cursor)
            self.assertEqual(node_id, 5)
        finally:
            conn.close()

    def test_draw_random_node_id_stays_within_range_and_avoids_reserved_ids(self):
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
            cursor = conn.cursor()
            for _ in range(20):
                node_id = _draw_random_node_id(cursor)
                self.assertNotIn(node_id, (-1, 0, 1))
                self.assertTrue(-(2 ** 63) <= node_id <= 2 ** 63 - 1)
                cursor.execute("INSERT INTO token_store (id, token) VALUES (?, x'00')", (node_id,))
        finally:
            conn.close()


class TestCentralIndex(unittest.TestCase):
    """format_version 2's central index (node id=1) - built and tested standalone, against a
    raw sqlite3 connection and a LuggageAEAD keyed with random bytes, independent of any real
    Luggage/LuggageParams/passphrase - not yet wired into Luggage's own open/create/read/write
    paths (see ROADMAP.md)."""

    @staticmethod
    def _conn():
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
        return conn

    def test_write_then_read_round_trips(self):
        conn = self._conn()
        try:
            aead = LuggageAEAD(key=secrets.token_bytes(32))
            index = CentralIndex(generation=3, nonce_counter=7, last_compacted_generation=1,
                                  keyslots_digest="abc123", all_node_ids=[2, -5, 99],
                                  items={"secrets": {"node_id": 99, "block_index": 0}})
            cursor = conn.cursor()
            index.write(cursor, aead, format_version=2)
            conn.commit()
            reread = CentralIndex.read(cursor, aead, format_version=2)
            self.assertEqual(reread.generation, 3)
            self.assertEqual(reread.nonce_counter, 7)
            self.assertEqual(reread.last_compacted_generation, 1)
            self.assertEqual(reread.keyslots_digest, "abc123")
            self.assertEqual(reread.all_node_ids, [-5, 2, 99])
            self.assertEqual(reread.items, {"secrets": {"node_id": 99, "block_index": 0}})
        finally:
            conn.close()

    def test_write_stores_exactly_at_node_id_1(self):
        conn = self._conn()
        try:
            aead = LuggageAEAD(key=secrets.token_bytes(32))
            cursor = conn.cursor()
            CentralIndex().write(cursor, aead, format_version=2)
            conn.commit()
            cursor.execute("SELECT id FROM token_store")
            self.assertEqual([r[0] for r in cursor.fetchall()], [1])
        finally:
            conn.close()

    def test_read_fails_with_wrong_key(self):
        conn = self._conn()
        try:
            cursor = conn.cursor()
            CentralIndex().write(cursor, LuggageAEAD(key=secrets.token_bytes(32)), format_version=2)
            conn.commit()
            with self.assertRaises(BadPasswordOrCorruptedException):
                CentralIndex.read(cursor, LuggageAEAD(key=secrets.token_bytes(32)), format_version=2)
        finally:
            conn.close()

    def test_read_fails_with_wrong_format_version_aad(self):
        """The AAD binds the stored index to its format_version, same anti-swap property
        every other v2+ AEAD row already has - decrypting it as if it were a different
        format_version must fail cleanly rather than silently succeed."""
        conn = self._conn()
        try:
            aead = LuggageAEAD(key=secrets.token_bytes(32))
            cursor = conn.cursor()
            CentralIndex().write(cursor, aead, format_version=2)
            conn.commit()
            with self.assertRaises(BadPasswordOrCorruptedException):
                CentralIndex.read(cursor, aead, format_version=5)
        finally:
            conn.close()

    def test_read_missing_node_raises_integrity_error(self):
        conn = self._conn()
        try:
            cursor = conn.cursor()
            with self.assertRaises(LuggageIntegrityError):
                CentralIndex.read(cursor, LuggageAEAD(key=secrets.token_bytes(32)), format_version=2)
        finally:
            conn.close()

    def test_oversized_index_chains_across_several_nodes(self):
        """The central index itself now chains past one MAX_BLOCK_SIZE block (2026-10-10,
        found live by the owner bulk-importing real files, not by a test until this one -
        see ROADMAP.md) - a direct round trip against a raw sqlite3 connection, independent
        of any real Luggage, mirroring the keyslots-row chaining test's own style."""
        conn = self._conn()
        try:
            aead = LuggageAEAD(key=secrets.token_bytes(32))
            cursor = conn.cursor()
            huge_items = {str(i): {"node_id": i, "block_index": 0} for i in range(400)}
            index = CentralIndex(generation=5, items=huge_items)
            index.write(cursor, aead, format_version=2)
            conn.commit()
            cursor.execute("SELECT COUNT(*) FROM token_store")
            self.assertGreater(cursor.fetchone()[0], 1)  # the head plus >=1 continuation link
            reread = CentralIndex.read(cursor, aead, format_version=2)
            self.assertEqual(reread.generation, 5)
            self.assertEqual(reread.items, huge_items)
        finally:
            conn.close()

    def test_index_chain_shrinks_back_to_one_node_and_old_links_are_removed(self):
        """Writing a small index after a chained (large) one must delete every old
        continuation link - the same old-chain-cleanup CentralIndex.write() does for any
        write, verified here across an actual shrink."""
        conn = self._conn()
        try:
            aead = LuggageAEAD(key=secrets.token_bytes(32))
            cursor = conn.cursor()
            huge_items = {str(i): {"node_id": i, "block_index": 0} for i in range(400)}
            index = CentralIndex(items=huge_items)
            index.write(cursor, aead, format_version=2)
            conn.commit()
            cursor.execute("SELECT id FROM token_store")
            old_ids = {row[0] for row in cursor.fetchall()}
            self.assertGreater(len(old_ids), 1)

            index.items = {"secrets": {"node_id": 42, "block_index": 0}}
            index.write(cursor, aead, format_version=2)
            conn.commit()
            cursor.execute("SELECT id FROM token_store")
            new_ids = {row[0] for row in cursor.fetchall()}
            self.assertEqual(new_ids, {CentralIndex.index_id})
            self.assertTrue(old_ids - new_ids)  # at least one old continuation link is gone
        finally:
            conn.close()

    def test_from_jsonable_rejects_unrecognized_format(self):
        with self.assertRaises(LuggageIntegrityError):
            CentralIndex.from_jsonable({"format": "something-else"})


class TestV2KeyslotsRowPadding(unittest.TestCase):
    """format_version 2's keyslots-row padding (C.3): still plaintext JSON (the master key
    isn't known yet when an unlock attempt starts), just wrapped in the same node/block
    envelope as everything else so the row's SIZE stops revealing the slot count/shape.
    Wired into every real Luggage keyslot read/write path for format_version 2 (see
    TestV2PublicAPI's keyslot-management tests); this class exercises the pack/unpack
    primitives directly, including the chained case (too big for one MAX_BLOCK_SIZE
    block - see _pack_keyslots_row_chain/_read_keyslots_row_chain)."""

    def test_round_trips_and_hides_slot_count_in_size(self):
        one_slot = [{"slot_id": "a", "params": {}, "wrapped_key": "x", "private_info": "y"}]
        many_slots = [{"slot_id": str(i), "params": {}, "wrapped_key": "x", "private_info": "y"}
                      for i in range(5)]
        packed_one = _pack_keyslots_row(one_slot)
        packed_many = _pack_keyslots_row(many_slots)
        self.assertEqual(len(packed_one), MAX_BLOCK_SIZE)
        self.assertEqual(len(packed_one), len(packed_many))
        self.assertEqual(_unpack_keyslots_row(packed_one), one_slot)
        self.assertEqual(_unpack_keyslots_row(packed_many), many_slots)

    def test_oversized_slots_raise_without_a_cursor(self):
        """Chaining (see test_oversized_slots_chain_with_a_cursor below) needs a cursor to
        draw continuation-link node ids - omitting it keeps the original, pre-chaining
        behavior: a clean ValueError, not a half-written row."""
        huge_slots = [{"slot_id": str(i), "blob": "x" * 100} for i in range(200)]
        with self.assertRaises(ValueError):
            _pack_keyslots_row(huge_slots)

    def test_oversized_slots_chain_with_a_cursor(self):
        huge_slots = [{"slot_id": str(i), "blob": "x" * 100} for i in range(200)]
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
            cursor = conn.cursor()
            head_bytes = _pack_keyslots_row(huge_slots, cursor=cursor)
            cursor.execute("INSERT INTO token_store (id, token) VALUES (0, ?)", (head_bytes,))
            conn.commit()
            links = _read_keyslots_row_chain(cursor, head_node_id=0)
            self.assertGreater(len(links), 1)
            self.assertTrue(all(spec.chained for _node_id, spec in links))
            node_ids = _read_keyslots_row_chain_ids(cursor, head_node_id=0)
            self.assertEqual(node_ids[0], 0)
            self.assertEqual(len(set(node_ids)), len(node_ids))  # every link id is distinct
            self.assertEqual(_unpack_keyslots_row_chain(cursor, head_node_id=0), huge_slots)
        finally:
            conn.close()

    def test_unpack_rejects_wrong_content_type(self):
        wrong = _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_SECRETS, b"{}")])
        with self.assertRaises(LuggageIntegrityError):
            _unpack_keyslots_row(wrong)

    def test_chain_cycle_is_detected_instead_of_hanging(self):
        """Found by the Opus-model audit (2026-10-10, see ROADMAP.md): a cyclic
        next_block_id chain in the plaintext keyslots row - reachable by anyone with
        write access to the file but no passphrase at all, since this walk happens
        before any unlock attempt (fido2_keyslots_present/tpm_keyslots_present try it
        automatically) - would otherwise make _read_keyslots_row_chain loop forever.
        Fixed with cycle detection (see _MAX_CHAIN_LINKS/_read_keyslots_row_chain).
        Neither link here is node 0 (the real fixed anchor) or the universal
        end-of-chain sentinel, so this is a genuine cycle, not a legitimate chain that
        happens to terminate."""
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
            cursor = conn.cursor()
            link_777 = _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_KEYSLOTS, b"{}",
                                                     chained=True, next_block_id=778)])
            link_778 = _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_KEYSLOTS, b"x",
                                                     chained=True, next_block_id=777)])
            cursor.executemany("INSERT INTO token_store (id, token) VALUES (?, ?)",
                               [(777, link_777), (778, link_778)])
            conn.commit()
            with self.assertRaises(LuggageIntegrityError):
                _read_keyslots_row_chain(cursor, head_node_id=777)
        finally:
            conn.close()

    def test_injected_empty_continuation_link_is_rejected(self):
        """Found by the audit: an injected continuation link with an empty payload
        leaves the reassembled JSON/digest UNCHANGED (an empty payload contributes
        nothing to the join), so the disk-tampering check's own chain-walk-based
        exclusion logic would otherwise treat the injected row as a legitimate part of
        the chain and never flag it as an extra, out-of-band row. Fixed by rejecting
        any non-head link with an empty payload outright."""
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
            cursor = conn.cursor()
            head = _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_KEYSLOTS, b"[]",
                                                 chained=True, next_block_id=501)])
            empty_link = _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_KEYSLOTS, b"",
                                                       chained=True, next_block_id=0)])
            cursor.execute("INSERT INTO token_store (id, token) VALUES (0, ?)", (head,))
            cursor.execute("INSERT INTO token_store (id, token) VALUES (501, ?)", (empty_link,))
            conn.commit()
            with self.assertRaises(LuggageIntegrityError):
                _read_keyslots_row_chain(cursor, head_node_id=0)
        finally:
            conn.close()

    def test_truncated_keyslots_row_raises_integrity_error_not_struct_error(self):
        """A truncated/corrupted keyslots row must never leak a raw struct.error out of
        Luggage()/fido2_keyslots_present/tpm_keyslots_present/public_keyslot_counts -
        they already wrap their own read path in try/except (..., LuggageIntegrityError),
        so converting struct.error to LuggageIntegrityError here (where
        _unpack_node_blocks is actually called) transitively fixes all of them with no
        separate change needed in any of those four functions."""
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
            cursor = conn.cursor()
            cursor.execute("INSERT INTO token_store (id, token) VALUES (0, ?)", (b"\x01\x02\x03",))
            conn.commit()
            with self.assertRaises(LuggageIntegrityError):
                _read_keyslots_row_chain(cursor, head_node_id=0)
        finally:
            conn.close()


class TestV2Bootstrap(unittest.TestCase):
    """format_version 2's create/open bootstrap (_create_new_v2_bootstrap/_open_v2_bootstrap):
    end-to-end proof that the node/block wire format, keyslot wrap/unwrap, and central index
    all work together, built and tested standalone against a raw sqlite3 connection - NOT yet
    reachable from Luggage.create_new()/Luggage.__init__() (see ROADMAP.md)."""

    @staticmethod
    def _conn():
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
        return conn

    def test_create_then_open_round_trips_empty_secrets_and_tree(self):
        conn = self._conn()
        try:
            cursor = conn.cursor()
            password = _random_password()
            luggage_id = Luggage._create_new_v2_bootstrap(cursor, password)
            conn.commit()
            # format_version 2's luggage_id is the hex-encoded ML-DSA-87 public key (Change
            # A), not a plain uuid4().hex - see TestV2PQIdentitySigning for the full picture.
            self.assertRegex(luggage_id, r"^[0-9a-f]{5184}$")
            opened = Luggage._open_v2_bootstrap(cursor, password, luggage_id)
            self.assertEqual(len(opened["master_key"]), LuggageAEAD.key_length_bytes)
            self.assertEqual(opened["secrets"], {})
            self.assertIsInstance(opened["tree"], model.Dir)
            self.assertEqual(opened["tree"].name, "__root__")
            self.assertEqual(list(opened["tree"].children), [])
        finally:
            conn.close()

    def test_only_expected_node_ids_exist_on_disk(self):
        conn = self._conn()
        try:
            cursor = conn.cursor()
            Luggage._create_new_v2_bootstrap(cursor, _random_password())
            conn.commit()
            cursor.execute("SELECT id FROM token_store ORDER BY id")
            ids = [r[0] for r in cursor.fetchall()]
            # keyslots (0) + index (1) + one secrets node + one tree node + the seeded decoy
            # pool (v2_initial_decoy_count) = 4 + v2_initial_decoy_count rows; none of the
            # three reserved anchors (-1/0/1) is reused for real content.
            self.assertEqual(len(ids), 4 + Luggage.v2_initial_decoy_count)
            self.assertIn(0, ids)
            self.assertIn(1, ids)
            self.assertEqual(len(set(ids) - {0, 1}), 2 + Luggage.v2_initial_decoy_count)
            for extra_id in set(ids) - {0, 1}:
                self.assertGreaterEqual(abs(extra_id), 2)
        finally:
            conn.close()

    def test_wrong_passphrase_fails_cleanly(self):
        conn = self._conn()
        try:
            cursor = conn.cursor()
            luggage_id = Luggage._create_new_v2_bootstrap(cursor, _random_password())
            conn.commit()
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage._open_v2_bootstrap(cursor, _random_password(), luggage_id)
        finally:
            conn.close()

    def test_wrong_luggage_id_fails_cleanly(self):
        """The AAD binds every keyslot operation to luggage_id - opening with the right
        passphrase but the wrong luggage_id must fail the same way a wrong passphrase does,
        not silently succeed (same anti-swap property every other v2+ AEAD use has)."""
        conn = self._conn()
        try:
            cursor = conn.cursor()
            password = _random_password()
            Luggage._create_new_v2_bootstrap(cursor, password)
            conn.commit()
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage._open_v2_bootstrap(cursor, password, uuid.uuid4().hex)
        finally:
            conn.close()

    def test_two_luggages_get_independent_random_master_keys(self):
        conn_a, conn_b = self._conn(), self._conn()
        try:
            password = _random_password()
            id_a = Luggage._create_new_v2_bootstrap(conn_a.cursor(), password)
            id_b = Luggage._create_new_v2_bootstrap(conn_b.cursor(), password)
            conn_a.commit()
            conn_b.commit()
            self.assertNotEqual(id_a, id_b)
            opened_a = Luggage._open_v2_bootstrap(conn_a.cursor(), password, id_a)
            opened_b = Luggage._open_v2_bootstrap(conn_b.cursor(), password, id_b)
            self.assertNotEqual(opened_a["master_key"], opened_b["master_key"])
        finally:
            conn_a.close()
            conn_b.close()


class TestV2DecoyWrites(unittest.TestCase):
    """format_version 2's decoy-write-and-relocate routine
    (Luggage._v2_write_item_with_decoys): every write touches decoy_count + 1 total nodes,
    real and decoy alike relocated to fresh random ids - built on top of the create/open
    bootstrap proven in TestV2Bootstrap. Standalone, not yet wired into any real Luggage
    write path.

    Critical correctness rule covered throughout: a decoy candidate must NEVER be a node
    backing some OTHER real item (e.g. writing "secrets" must never pick "tree"'s node as a
    decoy and destroy it) - found via an end-to-end smoke test after this class's first
    version shipped, where writing a secret after create_new(format_version=2) silently
    destroyed the tree. Only genuinely-decoy nodes (referenced by no item in index.items)
    are ever eligible."""

    def _bootstrapped(self):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE token_store (id INTEGER PRIMARY KEY, token BLOB)")
        cursor = conn.cursor()
        password = _random_password()
        luggage_id = Luggage._create_new_v2_bootstrap(cursor, password)
        conn.commit()
        opened = Luggage._open_v2_bootstrap(cursor, password, luggage_id)
        master_aead = LuggageAEAD(key=opened["master_key"])
        index = CentralIndex.read(cursor, master_aead, format_version=2)
        return conn, cursor, master_aead, index

    @staticmethod
    def _seed_decoy(cursor, master_aead, index):
        """Manually add one genuine decoy node to the index's inventory - there is no real
        decoy-seeding mechanism yet (see _v2_write_item_with_decoys's own docstring), so
        tests that need an existing decoy pool build one directly."""
        decoy_id = _draw_random_node_id(cursor)
        plaintext = _pack_node_blocks([BlockSpec(BLOCK_CONTENT_TYPE_DECOY, b"filler")])
        aad = LuggageAEAD.make_aad(decoy_id, "node", 2)
        cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)",
                       (decoy_id, master_aead.encrypt_binary(plaintext, aad=aad)))
        index.all_node_ids = list(set(index.all_node_ids) | {decoy_id})
        return decoy_id

    def test_write_relocates_the_real_node_and_updates_the_index(self):
        conn, cursor, master_aead, index = self._bootstrapped()
        try:
            old_secrets_node_id = index.items["secrets"]["node_id"]
            old_tree_node_id = index.items["tree"]["node_id"]
            Luggage._v2_write_item_with_decoys(
                cursor, master_aead, index, "secrets", BLOCK_CONTENT_TYPE_SECRETS,
                json.dumps({"k": "v"}).encode("utf-8"), decoy_count=1)
            conn.commit()
            new_secrets_node_id = index.items["secrets"]["node_id"]
            self.assertNotEqual(old_secrets_node_id, new_secrets_node_id)
            # The old row is gone (converted/relocated away, never left stale).
            cursor.execute("SELECT 1 FROM token_store WHERE id = ?", (old_secrets_node_id,))
            self.assertIsNone(cursor.fetchone())
            # "tree" is a real item, not a decoy candidate - its node must be untouched.
            self.assertEqual(index.items["tree"]["node_id"], old_tree_node_id)
            reread = CentralIndex.read(cursor, master_aead, format_version=2)
            aad = LuggageAEAD.make_aad(new_secrets_node_id, "node", 2)
            cursor.execute("SELECT token FROM token_store WHERE id = ?", (new_secrets_node_id,))
            plaintext = master_aead.decrypt_binary(bytes(cursor.fetchone()[0]), aad=aad)
            payload = _unpack_node_blocks(plaintext)[0].payload
            self.assertEqual(json.loads(payload), {"k": "v"})
            self.assertEqual(reread.items["secrets"]["node_id"], new_secrets_node_id)
            self.assertEqual(reread.items["tree"]["node_id"], old_tree_node_id)
        finally:
            conn.close()

    def test_no_decoy_pool_yet_means_only_the_real_node_is_touched(self):
        """A Luggage bootstrapped with NO seeded decoys (v2_initial_decoy_count patched to 0
        - see Luggage.v2_initial_decoy_count's own docstring for the real, non-zero default)
        has zero genuinely-decoy nodes at all (only "secrets"/"tree", both real items) -
        asking for decoys must not raise and must not touch "tree", just silently write 0
        decoys since none exist to draw from."""
        with unittest.mock.patch.object(Luggage, "v2_initial_decoy_count", 0):
            conn, cursor, master_aead, index = self._bootstrapped()
        try:
            before_ids = set(index.all_node_ids)
            Luggage._v2_write_item_with_decoys(
                cursor, master_aead, index, "secrets", BLOCK_CONTENT_TYPE_SECRETS,
                b"{}", decoy_count=50)
            conn.commit()
            after_ids = set(index.all_node_ids)
            self.assertEqual(len(before_ids), 2)
            self.assertEqual(len(after_ids), 2)
            # Only the secrets node id changed; tree's is untouched.
            self.assertEqual(len(before_ids & after_ids), 1)
        finally:
            conn.close()

    def test_existing_decoys_are_relocated_and_other_items_never_touched(self):
        """v2_initial_decoy_count patched to 0 so this test's exact "exactly one other id"
        arithmetic stays meaningful - the one decoy it cares about is the one _seed_decoy
        adds deliberately, not any of the real default's seeded pool."""
        with unittest.mock.patch.object(Luggage, "v2_initial_decoy_count", 0):
            conn, cursor, master_aead, index = self._bootstrapped()
        try:
            decoy_id = self._seed_decoy(cursor, master_aead, index)
            old_tree_node_id = index.items["tree"]["node_id"]
            Luggage._v2_write_item_with_decoys(
                cursor, master_aead, index, "secrets", BLOCK_CONTENT_TYPE_SECRETS,
                b"{}", decoy_count=1)
            conn.commit()
            # The seeded decoy is gone from its old id (relocated) ...
            cursor.execute("SELECT 1 FROM token_store WHERE id = ?", (decoy_id,))
            self.assertIsNone(cursor.fetchone())
            # ... replaced by exactly one new id that is neither secrets' nor tree's.
            other_ids = set(index.all_node_ids) - {index.items["secrets"]["node_id"],
                                                    index.items["tree"]["node_id"]}
            self.assertEqual(len(other_ids), 1)
            self.assertNotIn(decoy_id, other_ids)
            # "tree" (a real item, never a decoy candidate) is untouched.
            self.assertEqual(index.items["tree"]["node_id"], old_tree_node_id)
        finally:
            conn.close()

    def test_decoy_selection_never_picks_a_non_head_chain_link(self):
        """A JumboFile chain's non-head links are only reachable by walking the chain from
        its head - they are never themselves a key in index.items. A decoy-pool computation
        that only excluded index.items' own node_id values (not every id reachable by
        walking each item's full chain) would wrongly treat a chain's tail link as fair
        game for decoy relocation, silently corrupting that file."""
        conn, cursor, master_aead, index = self._bootstrapped()
        try:
            big_payload = secrets.token_bytes(2 * MAX_BLOCK_SIZE)
            chain_ids = _write_node_or_chain(cursor, master_aead, BLOCK_CONTENT_TYPE_FILE,
                                             big_payload, format_version=2)
            self.assertGreater(len(chain_ids), 1)
            index.items["big"] = {"node_id": chain_ids[0], "block_index": 0}
            index.all_node_ids = list(set(index.all_node_ids) | set(chain_ids))
            index.write(cursor, master_aead, format_version=2)
            conn.commit()

            tail_link_id = chain_ids[1]
            for _ in range(10):
                Luggage._v2_write_item_with_decoys(
                    cursor, master_aead, index, "secrets", BLOCK_CONTENT_TYPE_SECRETS,
                    b"{}", decoy_count=5)
                conn.commit()
                cursor.execute("SELECT 1 FROM token_store WHERE id = ?", (tail_link_id,))
                self.assertIsNotNone(cursor.fetchone())
                links = _walk_node_chain(cursor, master_aead, index.items["big"]["node_id"],
                                         format_version=2)
                self.assertEqual(b"".join(spec.payload for _n, spec in links), big_payload)
        finally:
            conn.close()

    def test_overwriting_a_chained_item_relocates_every_old_link(self):
        """Unlike _v2_delete_item (index-only, deferred cleanup), overwriting an EXISTING
        item_name's content via _v2_write_item_with_decoys eagerly deletes every one of
        that item's old chain links, not just its head - exercised today only by "secrets"/
        "tree" (always written under a fixed, stable item_name), but the same chain-walk-
        based cleanup applies regardless of content_type or chain length."""
        conn, cursor, master_aead, index = self._bootstrapped()
        try:
            first_payload = secrets.token_bytes(3 * MAX_BLOCK_SIZE)
            Luggage._v2_write_item_with_decoys(
                cursor, master_aead, index, "big", BLOCK_CONTENT_TYPE_FILE, first_payload,
                decoy_count=0)
            conn.commit()
            old_links = {node_id for node_id, _spec in
                        _walk_node_chain(cursor, master_aead, index.items["big"]["node_id"],
                                         format_version=2)}
            self.assertGreater(len(old_links), 1)

            second_payload = secrets.token_bytes(2 * MAX_BLOCK_SIZE)
            Luggage._v2_write_item_with_decoys(
                cursor, master_aead, index, "big", BLOCK_CONTENT_TYPE_FILE, second_payload,
                decoy_count=0)
            conn.commit()

            for old_id in old_links:
                cursor.execute("SELECT 1 FROM token_store WHERE id = ?", (old_id,))
                self.assertIsNone(cursor.fetchone())
            links = _walk_node_chain(cursor, master_aead, index.items["big"]["node_id"],
                                     format_version=2)
            self.assertEqual(b"".join(spec.payload for _n, spec in links), second_payload)
        finally:
            conn.close()

    def test_row_count_never_grows_across_repeated_writes(self):
        conn, cursor, master_aead, index = self._bootstrapped()
        try:
            for i in range(5):
                Luggage._v2_write_item_with_decoys(
                    cursor, master_aead, index, "secrets", BLOCK_CONTENT_TYPE_SECRETS,
                    json.dumps({"i": i}).encode("utf-8"), decoy_count=1)
                conn.commit()
                cursor.execute("SELECT COUNT(*) FROM token_store")
                # keyslots(0) + index(1) + 2 real nodes + the seeded decoy pool; relocating
                # decoys on each write never changes the total count.
                self.assertEqual(cursor.fetchone()[0], 4 + Luggage.v2_initial_decoy_count)
            final_aad = LuggageAEAD.make_aad(index.items["secrets"]["node_id"], "node", 2)
            cursor.execute("SELECT token FROM token_store WHERE id = ?",
                           (index.items["secrets"]["node_id"],))
            plaintext = master_aead.decrypt_binary(bytes(cursor.fetchone()[0]), aad=final_aad)
            self.assertEqual(json.loads(_unpack_node_blocks(plaintext)[0].payload), {"i": 4})
        finally:
            conn.close()


class TestV2PublicAPI(unittest.TestCase):
    """format_version 2 wired into the real public API: Luggage.create_new(format_version=2)
    and Luggage(path, passphrase) now actually work, with secrets CRUD, file storage
    (including JumboFile chaining for oversized files), keyslot management (list/enroll/
    revoke/change_passphrase), and the rollback detector all supported. TPM/FIDO2 open
    support is explicitly NOT yet implemented for format_version 2 - it raises a clear error
    rather than silently misbehaving (see ROADMAP.md). The CLI (`cl create` etc.) has no way
    to reach format_version 2 at all yet - this is Python-API-only, opt-in via an explicit
    format_version=2 argument nothing in `cl` ever passes."""

    def test_create_open_secrets_and_tree_round_trip(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertRegex(l.params.luggage_id, r"^[0-9a-f]{5184}$")
                self.assertTrue(l.params.luggage_id_is_identity_key)
                l.secrets["k1"] = _v2_secret("v1")
                self.assertEqual(dict(l.secrets), {"k1": _v2_secret("v1")})
                self.assertEqual(list(l.encrypted_fs.root.children), [])

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(dict(l.secrets), {"k1": _v2_secret("v1")})
                l.secrets["k2"] = _v2_secret("v2")
                del l.secrets["k1"]

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(dict(l.secrets), {"k2": _v2_secret("v2")})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_wrong_passphrase_fails_cleanly(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=_random_password())
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_tpm_and_fido2_are_not_yet_supported_for_open(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            with self.assertRaises(ValueError):
                Luggage(path=path, passphrase=None, try_tpm=False)
        finally:
            if os.path.exists(path):
                os.remove(path)

    @staticmethod
    def _small_disk_file(content: bytes = b"hello format_version 2 file storage"):
        """A small file on disk, well within MAX_BLOCK_SIZE - see
        test_oversized_file_chains_across_several_nodes for a file big enough to need
        JumboFile chaining instead."""
        f = tempfile.NamedTemporaryFile(delete=False)
        f.write(content)
        f.close()
        return f.name, content

    def test_file_insert_export_and_reopen_round_trip(self):
        password = _random_password()
        path = _tmp_lug_path()
        tmp_dir = None
        disk_path, original = self._small_disk_file()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.insert_disk_file("/a.txt", disk_path)
                self.assertEqual(l.encrypted_fs["/a.txt"], original)
                # token_id is a logical item id (C.4), never a raw node id.
                self.assertIsInstance(l.encrypted_fs.root.children["a.txt"].token_id, str)
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.encrypted_fs["/a.txt"], original)
                tmp_dir = tempfile.mkdtemp()
                l.encrypted_fs.export("/a.txt", tmp_dir)
                with open(os.path.join(tmp_dir, "a.txt"), "rb") as f:
                    self.assertEqual(f.read(), original)
        finally:
            os.remove(disk_path)
            if os.path.exists(path):
                os.remove(path)
            if tmp_dir and os.path.isdir(tmp_dir):
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_file_delete_removes_item_from_index_and_row_count_stays_stable(self):
        password = _random_password()
        path = _tmp_lug_path()
        disk_path, _ = self._small_disk_file()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.insert_disk_file("/a.txt", disk_path)
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                item_id = l.encrypted_fs.root.children["a.txt"].token_id
                self.assertIn(item_id, index.items)
                cursor.execute("SELECT COUNT(*) FROM token_store")
                count_before = cursor.fetchone()[0]

                del l.encrypted_fs["/a.txt"]

                self.assertNotIn("a.txt", l.encrypted_fs.root.children)
                index_after = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertNotIn(item_id, index_after.items)
                cursor.execute("SELECT COUNT(*) FROM token_store")
                self.assertEqual(cursor.fetchone()[0], count_before)  # row count unchanged
            with Luggage(path=path, passphrase=password) as l:
                self.assertNotIn("a.txt", l.encrypted_fs.root.children)
        finally:
            os.remove(disk_path)
            if os.path.exists(path):
                os.remove(path)

    def test_file_move_preserves_content_and_item_id(self):
        password = _random_password()
        path = _tmp_lug_path()
        disk_path, original = self._small_disk_file()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.insert_disk_file("/a.txt", disk_path)
                item_id = l.encrypted_fs.root.children["a.txt"].token_id
                l.encrypted_fs.move("/a.txt", "/sub/b.txt")
                self.assertNotIn("a.txt", l.encrypted_fs.root.children)
                moved = l.encrypted_fs.root.children["sub"].children["b.txt"]
                self.assertEqual(moved.token_id, item_id)
                self.assertEqual(l.encrypted_fs["/sub/b.txt"], original)
        finally:
            os.remove(disk_path)
            if os.path.exists(path):
                os.remove(path)

    def test_oversized_file_chains_across_several_nodes(self):
        """A file too big for one MAX_BLOCK_SIZE block is transparently stored as a
        JumboFile chain (several nodes, FLAG_CHAINED) - verified both by content round-trip
        and by inspecting that the item's head node is actually chained on disk."""
        password = _random_password()
        path = _tmp_lug_path()
        big_content = secrets.token_bytes(3 * MAX_BLOCK_SIZE + 123)
        big = tempfile.NamedTemporaryFile(delete=False)
        big.write(big_content)
        big.close()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.insert_disk_file("/big.bin", big.name)
                self.assertEqual(l.encrypted_fs["/big.bin"], big_content)
                item_id = l.encrypted_fs.root.children["big.bin"].token_id
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                links = _walk_node_chain(cursor, l.master_aead, index.items[item_id]["node_id"],
                                         format_version=2)
                self.assertGreater(len(links), 1)
                self.assertTrue(all(spec.chained for _node_id, spec in links))
                self.assertTrue(
                    all(spec.content_type == BLOCK_CONTENT_TYPE_JUMBO_FILE for _n, spec in links))
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.encrypted_fs["/big.bin"], big_content)
        finally:
            os.remove(big.name)
            if os.path.exists(path):
                os.remove(path)

    def test_file_chain_longer_than_the_keyslots_chain_cap_still_works(self):
        """Found live, 2026-10-10, by the owner's own bulk import: _MAX_CHAIN_LINKS (added
        the same day for the keyslots-row chain's own cycle-detection hardening) was
        originally shared by every chain walker, including _walk_node_chain - the generic
        one JumboFile uses. A JumboFile chain link holds only ~4 KB, so even a single
        ordinary file a few MB in size needs more than 1024 links, and every such import
        failed with a spurious LuggageIntegrityError("Chain is too long..."). Fixed by
        removing the length cap from _walk_node_chain/CentralIndex._walk_chain entirely
        (keeping only cycle detection there - both are AEAD-protected, so a forged cycle
        would need the master key in the first place) - _MAX_CHAIN_LINKS now bounds only the
        plaintext, pre-passphrase keyslots-row chain, where it actually matters. This test
        writes a file just past the OLD cap (_MAX_CHAIN_LINKS + 5 links' worth of content)
        to pin the fix, without needing a multi-megabyte file to do it."""
        password = _random_password()
        path = _tmp_lug_path()
        big_content = secrets.token_bytes((_MAX_CHAIN_LINKS + 5) * _CHAIN_LINK_CHUNK_SIZE)
        big = tempfile.NamedTemporaryFile(delete=False)
        big.write(big_content)
        big.close()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.insert_disk_file("/big.bin", big.name)
                self.assertEqual(l.encrypted_fs["/big.bin"], big_content)
                item_id = l.encrypted_fs.root.children["big.bin"].token_id
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                links = _walk_node_chain(cursor, l.master_aead, index.items[item_id]["node_id"],
                                         format_version=2)
                self.assertGreater(len(links), _MAX_CHAIN_LINKS)
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.encrypted_fs["/big.bin"], big_content)
        finally:
            os.remove(big.name)
            if os.path.exists(path):
                os.remove(path)

    def test_oversized_file_delete_leaves_row_count_stable(self):
        """Deleting a chained file, like deleting a single-node file (see
        test_file_delete_removes_item_from_index_and_row_count_stays_stable), is an
        index-only operation - the chain's links are not immediately dropped, only made
        decoy-eligible on some later write (see _v2_delete_item's own docstring). So the
        row count right after delete must equal the row count right after insert (every
        link still physically present, just unreferenced), not the count from before the
        file ever existed."""
        password = _random_password()
        path = _tmp_lug_path()
        big = tempfile.NamedTemporaryFile(delete=False)
        big.write(secrets.token_bytes(3 * MAX_BLOCK_SIZE))
        big.close()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                cursor = l.db_conn.cursor()
                l.encrypted_fs.insert_disk_file("/big.bin", big.name)
                cursor.execute("SELECT COUNT(*) FROM token_store")
                count_after_insert = cursor.fetchone()[0]

                del l.encrypted_fs["/big.bin"]

                self.assertNotIn("big.bin", l.encrypted_fs.root.children)
                cursor.execute("SELECT COUNT(*) FROM token_store")
                self.assertEqual(cursor.fetchone()[0], count_after_insert)
        finally:
            os.remove(big.name)
            if os.path.exists(path):
                os.remove(path)

    def test_insert_disk_dir_round_trip(self):
        password = _random_password()
        path = _tmp_lug_path()
        src_dir = tempfile.mkdtemp()
        try:
            with open(os.path.join(src_dir, "x.txt"), "wb") as f:
                f.write(b"x-content")
            os.mkdir(os.path.join(src_dir, "sub"))
            with open(os.path.join(src_dir, "sub", "y.txt"), "wb") as f:
                f.write(b"y-content")
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.insert_disk_dir("/imported", src_dir)
            with Luggage(path=path, passphrase=password) as l:
                base = os.path.basename(src_dir)
                self.assertEqual(l.encrypted_fs[f"/imported/{base}/x.txt"], b"x-content")
                self.assertEqual(l.encrypted_fs[f"/imported/{base}/sub/y.txt"], b"y-content")
        finally:
            shutil.rmtree(src_dir, ignore_errors=True)
            if os.path.exists(path):
                os.remove(path)

    def test_keyslot_management_round_trip(self):
        password = _random_password()
        second_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                initial = l.list_keyslots()
                self.assertEqual(len(initial), 1)
                self.assertEqual(initial[0]["type"], "passphrase")
                self.assertIn("params", initial[0])
                new_slot_id = l.enroll_keyslot(PassphraseFactor(second_password))
                self.assertEqual(len(l.list_keyslots()), 2)

            # The newly-enrolled passphrase actually opens the Luggage, independently.
            with Luggage(path=path, passphrase=second_password) as l:
                self.assertEqual(len(l.list_keyslots()), 2)
                l.revoke_keyslot(new_slot_id)
                self.assertEqual(len(l.list_keyslots()), 1)

            # The revoked passphrase no longer works; the original still does.
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=second_password)
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(len(l.list_keyslots()), 1)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_keyslot_records_the_creating_hostname(self):
        import platform
        password = _random_password()
        second_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                first = l.list_keyslots()[0]
                self.assertEqual(first["hostname"], platform.node())
                self.assertNotIn("hostnames", first)
                second_id = l.enroll_keyslot(PassphraseFactor(second_password))
                by_id = {s["slot_id"]: s for s in l.list_keyslots()}
                self.assertEqual(by_id[second_id]["hostname"], platform.node())
            with Luggage(path=path, passphrase=second_password) as l:
                l.change_passphrase(_random_password())
                self.assertTrue(all(s["hostname"] == platform.node() for s in l.list_keyslots()))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_keyslot_without_hostname_field_is_listed(self):
        # A slot written by 4.0.0 has no "hostname": listing must still work.
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                slot = l._v2_read_keyslots()[0]
                fields = l._decrypt_keyslot_label(slot)
                fields.pop("hostname")
                slot["private_info"] = l._encrypt_private_info(
                    l._raw_master_key_bytes(), l.params.luggage_id, slot["slot_id"],
                    l.params.format_version, fields)
                cursor = l.db_conn.cursor()
                l._v2_write_keyslots([slot], cursor)
                l.db_conn.commit()
                self.assertNotIn("hostname", l.list_keyslots()[0])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_enroll_keyslot_refuses_an_already_enrolled_passphrase(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                with self.assertRaises(KeyslotError):
                    l.enroll_keyslot(PassphraseFactor(password))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_revoke_keyslot_refuses_the_last_remaining_one(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                only_slot_id = l.list_keyslots()[0]["slot_id"]
                with self.assertRaises(KeyslotError):
                    l.revoke_keyslot(only_slot_id)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_passphrase_round_trip(self):
        password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_secret("v")
                l.change_passphrase(new_password)

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(dict(l.secrets), {"k": _v2_secret("v")})
                self.assertEqual(len(l.list_keyslots()), 1)

            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_passphrase_only_rewraps_the_unlocked_slot(self):
        """Rewrapping one keyslot must leave every OTHER enrolled keyslot - and the master
        key itself - completely untouched, same guarantee format_version 2 already has."""
        password = _random_password()
        second_password = _random_password()
        rekeyed_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.enroll_keyslot(PassphraseFactor(second_password))
                l.change_passphrase(rekeyed_password)

            with Luggage(path=path, passphrase=rekeyed_password) as l:
                self.assertEqual(len(l.list_keyslots()), 2)
            # The second, untouched passphrase keyslot still opens the exact same Luggage.
            with Luggage(path=path, passphrase=second_password) as l:
                self.assertEqual(len(l.list_keyslots()), 2)
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_rollback_detector_reports_nothing_to_check(self):
        """The rollback detector IS active for format_version 2 (see
        _v2_current_generation/_check_and_update_rollback_detector) - create_new's own
        internal open already wrote an initial local record (generation 0), exactly like
        format_version 2's create_new does (see test_check_rollback_detector_no_record_yet's
        own comment about this), so checking right after creation reports "matches", not
        "nothing to check"."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                result = l.check_rollback_detector()
                self.assertEqual(result, {"rollback_detected": False,
                                          "current_generation": 0,
                                          "recorded_generation": 0})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_compact_force_works_and_updates_last_compacted_generation(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_secret("v")
                result = l.compact(force=True)
                self.assertTrue(result["compacted"])
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                self.assertEqual(index.last_compacted_generation, index.generation)
            # Still opens and reads correctly after compaction.
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(dict(l.secrets), {"k": _v2_secret("v")})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cl_create_defaults_to_format_version_2(self):
        """`cl create` with no --format-version flag now produces format_version 2
        (LuggageParams.current_format_version, promoted from 2 on 2026-10-10 per the owner's
        direct instruction - "make version 4 the default, now"). This test also pins the
        constant literally to 4, not just checks against itself, so a future accidental
        regression back to 2 (or anywhere else) fails loudly here rather than passing by
        definition. Exercised end to end (actually running `cl create`), not sniffing the
        dispatch source."""
        self.assertEqual(LuggageParams.current_format_version, 2)
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "create", path],
                input=f"{password}\n{password}\n", text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            info = Luggage.inspect(path)
            self.assertEqual(info["format_version"], 2)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cl_create_has_no_format_version_flag_any_more(self):
        """format_version 2 was removed entirely (2026-10-10, see ROADMAP.md) - `cl create`
        no longer has a --format-version flag at all (there is no longer any choice to
        offer: 1 is refused, 4 is always what gets built)."""
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "create", path,
                 "--format-version", "2"],
                input=f"{password}\n{password}\n", text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(os.path.exists(path))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cl_create_rejects_unsupported_format_version_before_prompting(self):
        """An out-of-range --format-version (anything other than 2 or 4) is refused up front,
        before ever asking for a passphrase, and never leaves a file behind - mirrors the
        existing "file already exists" upfront check's own reasoning (never waste a sensitive
        input round trip on a mistake this cheap to catch, and never let create_new() itself
        pre-create an empty file before its own validation gets a chance to run)."""
        path = _tmp_lug_path()
        try:
            for bad_version in ("1", "3", "99"):
                result = subprocess.run(
                    [sys.executable, "-m", "cryptoluggage", "create", path,
                     "--format-version", bad_version],
                    input="", text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0, msg=result.stdout + result.stderr)
                self.assertFalse(os.path.exists(path), msg=f"format_version {bad_version}")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_detects_a_node_deleted_out_of_band(self):
        """format_version 2's disk-tampering integrity check (ROADMAP.md's hardening pin):
        a node deleted directly via sqlite3, bypassing the Luggage API entirely, must be
        caught on the next open - not silently tolerated."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_secret("v")
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                tree_node_id = index.items["tree"]["node_id"]
            conn = sqlite3.connect(path)
            conn.execute("DELETE FROM token_store WHERE id = ?", (tree_node_id,))
            conn.commit()
            conn.close()
            with self.assertRaises(LuggageIntegrityError):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_detects_an_extra_node_injected_out_of_band(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            conn = sqlite3.connect(path)
            conn.execute("INSERT INTO token_store (id, token) VALUES (?, ?)", (12345, b"junk"))
            conn.commit()
            conn.close()
            with self.assertRaises(LuggageIntegrityError):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_detects_keyslot_row_tampered_out_of_band(self):
        """The keyslots row is still-unlockable plaintext JSON by necessity (the chicken-
        and-egg constraint - the master key is not known yet when an unlock attempt
        starts), so nothing stops someone with write access from editing it directly. A
        tampered row that still happens to unlock (here: the same real slot, duplicated)
        must still be caught by the digest check, not silently accepted just because
        unlocking succeeded."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            conn = sqlite3.connect(path)
            cursor = conn.cursor()
            row = cursor.execute(
                "SELECT token FROM token_store WHERE id = 0").fetchone()[0]
            slots = _unpack_keyslots_row(bytes(row))
            tampered = _pack_keyslots_row(slots + slots)  # duplicate the one real slot
            cursor.execute("UPDATE token_store SET token = ? WHERE id = 0", (tampered,))
            conn.commit()
            conn.close()
            with self.assertRaises(LuggageIntegrityError):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_nested_directories_round_trip(self):
        """Tree writes (create/rename/delete empty dirs) go through the same
        _v2_write_item/_replace_root_dumps path as secrets - basic coverage that directory
        structure, not just a bare empty root, survives a close/reopen cycle."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.dir_from_path("/a/b/c", create=True)
                l.encrypted_fs._replace_root_dumps(cursor=l.db_conn.cursor(), commit=True)
                self.assertIn("a", l.encrypted_fs.root.children)
            with Luggage(path=path, passphrase=password) as l:
                self.assertIn("a", l.encrypted_fs.root.children)
                self.assertIn("b", l.encrypted_fs.root.children["a"].children)
                self.assertIn("c", l.encrypted_fs.root.children["a"].children["b"].children)
                del l.encrypted_fs["/a"]
            with Luggage(path=path, passphrase=password) as l:
                self.assertNotIn("a", l.encrypted_fs.root.children)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_uncommitted_write_does_not_persist_after_a_simulated_crash(self):
        """Every write goes through one sqlite transaction (the real node's write, its
        decoys, and the index update all share one cursor, committed once) - a crash
        between the last statement and the commit must leave the PREVIOUS state intact,
        not a half-written one. Simulated by writing without committing, then closing the
        connection directly instead of calling commit()."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_secret("v")
            with Luggage(path=path, passphrase=password) as l:
                cursor = l.db_conn.cursor()
                l._v2_write_item("secrets", BLOCK_CONTENT_TYPE_SECRETS,
                                 json.dumps({"k": {"CRASHED": True}}).encode("utf-8"), cursor=cursor)
                l.db_conn.close()  # simulated crash: never committed
                l.db_conn = None
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(dict(l.secrets), {"k": _v2_secret("v")})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_secrets_must_be_model_secret_instances(self):
        """format_version 2 secrets are always model.Secret instances (Change D) - a plain
        string, which format_version 1 happily accept, must be rejected clearly rather
        than silently stored in some other shape."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                with self.assertRaises(TypeError):
                    l.secrets["k"] = "just a string"
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_structured_secret_with_identities_fields_and_attachments_round_trips(self):
        """The full structured shape (Change D): a secret with zero identities, one with
        several typed fields, and one with an attachment reference (the attachment's
        item_id is just an opaque placeholder string here, not a real stored file - see
        test_attachment_item_id_resolves_to_a_real_stored_file for the real thing)."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            secret = model.Secret(type_or_site="example.com", identities=[
                model.Identity(),
                model.Identity(fields={"username": "alice", "password": "p4ss",
                                      "otp_seed": "JBSWY3DPEHPK3PXP"}),
                model.Identity(fields={"username": "bob"},
                              attachments=[model.Attachment(
                                  name="id_rsa", type="ssh_private_key", item_id="abc123")]),
            ])
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["example"] = secret
            with Luggage(path=path, passphrase=password) as l:
                reread = l.secrets["example"]
                self.assertEqual(reread, secret)
                self.assertEqual(reread.type_or_site, "example.com")
                self.assertEqual(len(reread.identities), 3)
                self.assertEqual(reread.identities[0].fields, {})
                self.assertEqual(reread.identities[1].fields["otp_seed"], "JBSWY3DPEHPK3PXP")
                self.assertEqual(reread.identities[2].attachments[0].name, "id_rsa")
                self.assertEqual(reread.identities[2].attachments[0].item_id, "abc123")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_attachment_item_id_resolves_to_a_real_stored_file(self):
        """The two pieces built independently (the structured Secret model and file
        storage via logical item ids) compose correctly: an Attachment's item_id, stored
        via _v2_write_file_content, resolves back to the real file content via
        _v2_read_file_content after a close/reopen cycle - the key handles connecting
        Change D's model to file storage at all."""
        password = _random_password()
        path = _tmp_lug_path()
        key_bytes = b"-----BEGIN KEY-----\nabc\n-----END KEY-----"
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                item_id = l._v2_write_file_content(key_bytes)
                l.secrets["example"] = model.Secret(type_or_site="example.com", identities=[
                    model.Identity(fields={"username": "alice"},
                                  attachments=[model.Attachment(
                                      name="id_rsa", type="ssh_private_key", item_id=item_id)])])
            with Luggage(path=path, passphrase=password) as l:
                att = l.secrets["example"].identities[0].attachments[0]
                self.assertEqual(l._v2_read_file_content(att.item_id), key_bytes)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_deleting_a_secret_orphans_its_attachments_node(self):
        """Closes a real gap the plan's own verification criteria call out explicitly:
        deleting the owning secret must convert its attachment's node to a decoy
        (eventually - see _cleanup_orphaned_attachments's own docstring for the "eventual,
        not immediate" tradeoff) rather than leaving an orphaned, still-"real" node behind
        forever."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                item_id = l._v2_write_file_content(b"key bytes")
                l.secrets["example"] = model.Secret(identities=[
                    model.Identity(attachments=[
                        model.Attachment(name="id_rsa", type="ssh_private_key", item_id=item_id)])])
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                self.assertIn(item_id, index.items)
                attachment_node_id = index.items[item_id]["node_id"]

                del l.secrets["example"]

                index_after = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertNotIn(item_id, index_after.items)
                # The physical row is still there, just no longer "real" - eligible as a
                # decoy candidate on the next write, not deleted outright (row count never
                # shrinks).
                self.assertIn(attachment_node_id, index_after.all_node_ids)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_overwriting_a_secret_orphans_dropped_attachments_but_keeps_shared_ones(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                kept_id = l._v2_write_file_content(b"kept")
                dropped_id = l._v2_write_file_content(b"dropped")
                l.secrets["example"] = model.Secret(identities=[model.Identity(attachments=[
                    model.Attachment(name="a", type="x", item_id=kept_id),
                    model.Attachment(name="b", type="x", item_id=dropped_id)])])

                # Overwrite, keeping only the "kept" attachment.
                l.secrets["example"] = model.Secret(identities=[model.Identity(attachments=[
                    model.Attachment(name="a", type="x", item_id=kept_id)])])

                index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertIn(kept_id, index.items)
                self.assertNotIn(dropped_id, index.items)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- set_secret_attachment/get_secret_attachment/remove_secret_attachment (the actual
    # public API behind model.Attachment - the tests above only exercise the data model and
    # the lower-level _v2_write_file_content/_v2_read_file_content primitives directly) -----

    def test_set_get_secret_attachment_round_trips_by_index(self):
        password = _random_password()
        path = _tmp_lug_path()
        key_bytes = b"-----BEGIN KEY-----\nabc\n-----END KEY-----"
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["example"] = model.Secret(type_or_site="example.com", identities=[
                    model.Identity(fields={"username": "alice"})])
                l.set_secret_attachment("example", 0, "id_rsa", "ssh_private_key", key_bytes)
                self.assertEqual(
                    l.get_secret_attachment("example", 0, "id_rsa"), key_bytes)
            with Luggage(path=path, passphrase=password) as l:
                # Survives a close/reopen cycle too, not just the same session.
                self.assertEqual(
                    l.get_secret_attachment("example", 0, "id_rsa"), key_bytes)
                attachments = l.secrets["example"].identities[0].attachments
                self.assertEqual(len(attachments), 1)
                self.assertEqual(attachments[0].name, "id_rsa")
                self.assertEqual(attachments[0].type, "ssh_private_key")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_set_secret_attachment_resolves_identity_by_user_field(self):
        """The reserved "user" field (2026-10-13 convention) names an identity, so
        set_secret_attachment/get_secret_attachment can address it by that name instead of a
        positional index."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["example"] = model.Secret(type_or_site="example.com", identities=[
                    model.Identity(fields={"user": "alice", "pass": "p4ss"}),
                    model.Identity(fields={"user": "bob", "pass": "b0b"})])
                l.set_secret_attachment("example", "bob", "id_rsa", "ssh_private_key", b"bob-key")
                self.assertEqual(l.get_secret_attachment("example", "bob", "id_rsa"), b"bob-key")
                # Never attached to the wrong identity.
                self.assertEqual(l.secrets["example"].identities[0].attachments, [])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_identity_selector_errors_are_clear_not_silent(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["example"] = model.Secret(identities=[
                    model.Identity(fields={"user": "alice"}),
                    model.Identity(fields={"user": "alice"}),  # duplicate "user" - ambiguous
                    model.Identity(fields={}),
                ])
                with self.assertRaises(KeyError):  # ambiguous
                    l.set_secret_attachment("example", "alice", "k", "t", b"x")
                with self.assertRaises(KeyError):  # no such user
                    l.set_secret_attachment("example", "carol", "k", "t", b"x")
                with self.assertRaises(IndexError):  # out of range
                    l.set_secret_attachment("example", 99, "k", "t", b"x")
                with self.assertRaises(KeyError):  # no such attachment name
                    l.get_secret_attachment("example", 2, "does-not-exist")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_set_secret_attachment_replacing_by_name_orphans_the_old_content(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["example"] = model.Secret(identities=[model.Identity()])
                l.set_secret_attachment("example", 0, "id_rsa", "ssh_private_key", b"v1")
                old_item_id = l.secrets["example"].identities[0].attachments[0].item_id

                l.set_secret_attachment("example", 0, "id_rsa", "ssh_private_key", b"v2")
                new_item_id = l.secrets["example"].identities[0].attachments[0].item_id

                self.assertNotEqual(old_item_id, new_item_id)
                self.assertEqual(l.get_secret_attachment("example", 0, "id_rsa"), b"v2")
                index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertNotIn(old_item_id, index.items)
                self.assertIn(new_item_id, index.items)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_remove_secret_attachment_orphans_content_and_is_idempotently_absent(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["example"] = model.Secret(identities=[model.Identity()])
                l.set_secret_attachment("example", 0, "id_rsa", "ssh_private_key", b"v1")
                item_id = l.secrets["example"].identities[0].attachments[0].item_id

                l.remove_secret_attachment("example", 0, "id_rsa")

                self.assertEqual(l.secrets["example"].identities[0].attachments, [])
                index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertNotIn(item_id, index.items)
                with self.assertRaises(KeyError):
                    l.remove_secret_attachment("example", 0, "id_rsa")
                with self.assertRaises(KeyError):
                    l.get_secret_attachment("example", 0, "id_rsa")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_add_remove_secrets_with_and_without_attachments(self):
        """Owner-requested lifecycle coverage: adding/removing secrets both with and without
        attached files, interleaved, leaves the central index exactly as expected at every
        step - no attachment surviving the deletion of its owning secret, and a plain
        attachment-free secret never disturbed by a sibling's attachment lifecycle."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                # Add one secret with no attachment, one with.
                l.secrets["plain"] = model.Secret(identities=[
                    model.Identity(fields={"user": "alice", "pass": "p4ss"})])
                l.secrets["withfile"] = model.Secret(identities=[model.Identity()])
                l.set_secret_attachment("withfile", 0, "id_rsa", "ssh_private_key", b"key-1")
                attached_item_id = l.secrets["withfile"].identities[0].attachments[0].item_id

                index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertIn(attached_item_id, index.items)

                # Remove the attachment-free secret - must not affect the other at all.
                del l.secrets["plain"]
                self.assertEqual(
                    l.get_secret_attachment("withfile", 0, "id_rsa"), b"key-1")

                # Remove the secret that OWNS the attachment - the attachment must be
                # orphaned, never left dangling as still "real".
                del l.secrets["withfile"]
                index_after = CentralIndex.read(
                    l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertNotIn(attached_item_id, index_after.items)

                # Add a fresh secret with its own attachment afterward - the lifecycle
                # continues cleanly, no leftover state from the deleted ones.
                l.secrets["fresh"] = model.Secret(identities=[model.Identity()])
                l.set_secret_attachment("fresh", 0, "cert", "ssh_certificate", b"cert-bytes")
                self.assertEqual(
                    l.get_secret_attachment("fresh", 0, "cert"), b"cert-bytes")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_attachment_survives_its_own_node_being_relocated(self):
        """The whole point of addressing an attachment by a stable logical item_id (C.4)
        rather than a raw node/block coordinate: when the physical node backing that item_id
        gets relocated (as every write - real or decoy - does, see
        test_write_relocates_the_real_node_and_updates_the_index), the attachment must still
        resolve correctly through the central index, with no update needed to the Secret/
        Attachment object itself (its item_id never changes - only where that item_id
        currently lives does)."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["example"] = model.Secret(identities=[model.Identity()])
                l.set_secret_attachment("example", 0, "id_rsa", "ssh_private_key", b"stable-key")
                item_id = l.secrets["example"].identities[0].attachments[0].item_id

                index_before = CentralIndex.read(
                    l.db_conn.cursor(), l.master_aead, format_version=2)
                node_before = index_before.items[item_id]["node_id"]

                # Force this exact item_id's physical node to relocate, WITHOUT touching the
                # Secret/Attachment object at all (same item_id, same logical identity) - the
                # same low-level mechanism an unrelated decoy-shuffle would also trigger.
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                Luggage._v2_write_item_with_decoys(
                    cursor, l.master_aead, index, item_id, BLOCK_CONTENT_TYPE_FILE,
                    b"stable-key", decoy_count=l.v2_decoy_count)
                l.db_conn.commit()

                index_after = CentralIndex.read(
                    l.db_conn.cursor(), l.master_aead, format_version=2)
                node_after = index_after.items[item_id]["node_id"]
                self.assertNotEqual(node_before, node_after, "the relocation itself didn't move")

                # item_id, and therefore the Secret's own Attachment pointer, is untouched -
                # resolution through the public API must still work, transparently.
                self.assertEqual(l.secrets["example"].identities[0].attachments[0].item_id,
                                 item_id)
                self.assertEqual(
                    l.get_secret_attachment("example", 0, "id_rsa"), b"stable-key")
            with Luggage(path=path, passphrase=password) as l:
                # And again after a full close/reopen, for good measure.
                self.assertEqual(
                    l.get_secret_attachment("example", 0, "id_rsa"), b"stable-key")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_public_keyslot_counts_reports_correctly_for_format_version_2(self):
        """public_keyslot_counts/tpm_keyslots_present/fido2_keyslots_present each used to
        look only at keyslots_id (-5, format_version 1's location), silently finding
        nothing for a real format_version 2 Luggage. Fixed via _public_keyslots_raw_from,
        which reads the plaintext params row first to find the right fixed id."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            self.assertEqual(Luggage.public_keyslot_counts(path), {"passphrase": 1})
            self.assertFalse(Luggage.tpm_keyslots_present(path))
            self.assertFalse(Luggage.fido2_keyslots_present(path))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_public_keyslot_counts_tracks_enrollment_changes_for_format_version_2(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.enroll_keyslot(PassphraseFactor(_random_password()))
            self.assertEqual(Luggage.public_keyslot_counts(path), {"passphrase": 2})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_rollback_detector_detects_an_actual_rollback_for_format_version_2(self):
        """The v2 equivalent of TestRollbackDetector's test_check_rollback_detector_
        detects_an_actual_rollback: the central index's own generation counter (C.2) plays
        exactly the role the old manifest's "generation" field played for format_version 2
        - _v2_current_generation is what makes this work without a manifest row at all."""
        password = _random_password()
        path = _tmp_lug_path()
        backup_fd, backup_path = tempfile.mkstemp(suffix=".lug")
        os.close(backup_fd)
        os.remove(backup_path)
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_secret("v1")
            shutil.copyfile(path, backup_path)
            # Same one-open-behind lag format_version 2 has (see
            # _check_and_update_rollback_detector's docstring) - two more full cycles so the
            # local record ends up strictly ahead of the restored backup's generation.
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_secret("v2")
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_secret("v3")
            shutil.copyfile(backup_path, path)

            with Luggage(path=path, passphrase=password, update_rollback_detector=False) as l:
                result = l.check_rollback_detector()
                self.assertTrue(result["rollback_detected"])
                self.assertLess(result["current_generation"], result["recorded_generation"])
            with self.assertRaises(PossibleRollbackDetected):
                Luggage(path=path, passphrase=password)
            # accept_rollback=True heals it - no nonce-jump write for v2 (it has no counter-
            # based nonce scheme to protect, see _check_and_update_rollback_detector), but
            # the local record itself must still be accepted as the new baseline.
            with Luggage(path=path, passphrase=password, accept_rollback=True) as l:
                pass
            with Luggage(path=path, passphrase=password) as l:
                pass  # no longer raises - the healed baseline sticks
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(backup_path):
                os.remove(backup_path)

    # -- Rollback safety for a failed write (bug found live, 2026-10-10, by the owner's
    # own bulk import, then independently confirmed and precisely characterized by an
    # Opus-model audit - see ROADMAP.md): a failed format_version 2 write previously left
    # (a) the in-memory structure already updated even though disk never got the change,
    # and (b) the shared sqlite connection holding whatever partial statements the failed
    # write had already issued, uncommitted - the NEXT successful write's own commit()
    # would then silently persist that partial mess alongside itself, corrupting the
    # Luggage. Fixed by rolling back the connection and reverting the in-memory change on
    # any write failure (SecretsDict.__setitem__/__delitem__, EncryptedFS.insert_disk_file/
    # __delitem__/move). CentralIndex.write is the one chokepoint every format_version 2
    # write path (secrets, file insert/delete/move, keyslot management, tree edits) goes
    # through last, via _v2_write_item_with_decoys - patching it to fail once is therefore
    # enough to exercise every one of these call sites without reaching into their
    # internals.

    def test_v2_failed_secret_set_rolls_back_and_recovers(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                with unittest.mock.patch.object(CentralIndex, "write",
                                                side_effect=ValueError("boom")):
                    with self.assertRaises(ValueError):
                        l.secrets["k"] = _v2_secret("v1")
                self.assertNotIn("k", l.secrets)
                l.secrets["k"] = _v2_secret("v2")  # a real write now succeeds
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(dict(l.secrets), {"k": _v2_secret("v2")})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_v2_failed_secret_delete_rolls_back_and_recovers(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_secret("v")
                with unittest.mock.patch.object(CentralIndex, "write",
                                                side_effect=ValueError("boom")):
                    with self.assertRaises(ValueError):
                        del l.secrets["k"]
                self.assertEqual(dict(l.secrets), {"k": _v2_secret("v")})
                del l.secrets["k"]  # a real delete now succeeds
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(dict(l.secrets), {})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_v2_failed_file_insert_rolls_back_and_recovers(self):
        password = _random_password()
        path = _tmp_lug_path()
        disk_path, original = self._small_disk_file()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                with unittest.mock.patch.object(CentralIndex, "write",
                                                side_effect=ValueError("boom")):
                    with self.assertRaises(ValueError):
                        l.encrypted_fs.insert_disk_file("/a.txt", disk_path)
                self.assertNotIn("a.txt", l.encrypted_fs.root.children)
                l.encrypted_fs.insert_disk_file("/a.txt", disk_path)  # a real insert now succeeds
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.encrypted_fs["/a.txt"], original)
        finally:
            os.remove(disk_path)
            if os.path.exists(path):
                os.remove(path)

    def test_v2_failed_file_delete_rolls_back_and_recovers(self):
        password = _random_password()
        path = _tmp_lug_path()
        disk_path, original = self._small_disk_file()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.insert_disk_file("/a.txt", disk_path)
                item_id = l.encrypted_fs.root.children["a.txt"].token_id
                with unittest.mock.patch.object(CentralIndex, "write",
                                                side_effect=ValueError("boom")):
                    with self.assertRaises(ValueError):
                        del l.encrypted_fs["/a.txt"]
                self.assertIn("a.txt", l.encrypted_fs.root.children)
                self.assertEqual(l.encrypted_fs.root.children["a.txt"].token_id, item_id)
                self.assertEqual(l.encrypted_fs["/a.txt"], original)
                del l.encrypted_fs["/a.txt"]  # a real delete now succeeds
            with Luggage(path=path, passphrase=password) as l:
                self.assertNotIn("a.txt", l.encrypted_fs.root.children)
        finally:
            os.remove(disk_path)
            if os.path.exists(path):
                os.remove(path)

    def test_v2_failed_move_rolls_back_and_recovers(self):
        password = _random_password()
        path = _tmp_lug_path()
        disk_path, original = self._small_disk_file()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs.insert_disk_file("/a.txt", disk_path)
                item_id = l.encrypted_fs.root.children["a.txt"].token_id
                with unittest.mock.patch.object(CentralIndex, "write",
                                                side_effect=ValueError("boom")):
                    with self.assertRaises(ValueError):
                        l.encrypted_fs.move("/a.txt", "/b.txt")
                self.assertIn("a.txt", l.encrypted_fs.root.children)
                self.assertNotIn("b.txt", l.encrypted_fs.root.children)
                self.assertEqual(l.encrypted_fs.root.children["a.txt"].token_id, item_id)
                l.encrypted_fs.move("/a.txt", "/b.txt")  # a real move now succeeds
                self.assertEqual(l.encrypted_fs["/b.txt"], original)
            with Luggage(path=path, passphrase=password) as l:
                self.assertNotIn("a.txt", l.encrypted_fs.root.children)
                self.assertEqual(l.encrypted_fs["/b.txt"], original)
        finally:
            os.remove(disk_path)
            if os.path.exists(path):
                os.remove(path)


class TestV2PQIdentitySigning(unittest.TestCase):
    """format_version 2's PQ identity signing (Change A): luggage_id becomes an ML-DSA-87
    (FIPS 204) public key, the identity private key is HKDF-derived from the raw master key
    (never stored), and Luggage.sign_identity()/the module-level
    verify_identity_signature() let a low-trust verifier check a signature with ONLY a bare
    public-key hex string - no passphrase, no open Luggage, no .lug file at all. Coexists
    with (does not replace) the existing symmetric sign()/verify_signature() primitive.
    format_version 1 keep a plain uuid4().hex luggage_id, completely unaffected (see
    TestSigningPrimitive/TestEnvelopeKeyslots for those)."""

    # RFC 9106's stated absolute minimum - keeps every create_new(format_version=2) call in
    # this class fast; the identity keypair is HKDF-derived from the master key, not from
    # anything argon2-related, so this has no bearing on what's actually under test.
    fast_argon2_kwargs = dict(argon2_memory_cost_kib=8192, argon2_time_cost=1, argon2_parallelism=1)

    def _v2_lug(self, path=None, password=None):
        path = path or _tmp_lug_path()
        password = password if password is not None else _random_password()
        luggage = Luggage.create_new(path=path, passphrase=password, format_version=2,
                                     **self.fast_argon2_kwargs)
        return luggage, path, password

    # --- HKDF seed derivation -------------------------------------------------------------------

    def test_identity_seed_is_deterministic_and_domain_separated(self):
        raw_master_key = secrets.token_bytes(32)
        seed_a = _derive_identity_seed(raw_master_key)
        seed_b = _derive_identity_seed(raw_master_key)
        self.assertEqual(seed_a, seed_b)
        self.assertEqual(len(seed_a), 32)
        # A different master key must produce a different seed (not a constant/ignored
        # input).
        self.assertNotEqual(seed_a, _derive_identity_seed(secrets.token_bytes(32)))
        # Domain separation from the master key itself ("two derived keys, one job each" -
        # see luggage.py's module comment above _derive_identity_seed): the identity seed
        # must not equal the raw master key it was derived from.
        self.assertNotEqual(seed_a, raw_master_key)

    def test_identity_private_key_recomputation_is_deterministic(self):
        raw_master_key = secrets.token_bytes(32)
        pub_a = _identity_private_key(raw_master_key).public_key().public_bytes_raw()
        pub_b = _identity_private_key(raw_master_key).public_key().public_bytes_raw()
        self.assertEqual(pub_a, pub_b)
        self.assertEqual(len(pub_a), 2592)  # ML-DSA-87 raw public key length

    # --- create_new(format_version=2) luggage_id ------------------------------------------------

    def test_create_new_v2_luggage_id_is_identity_public_key(self):
        luggage, path, password = self._v2_lug()
        try:
            self.assertEqual(len(luggage.params.luggage_id), 5184)
            self.assertRegex(luggage.params.luggage_id, r"^[0-9a-f]{5184}$")
            self.assertTrue(luggage.params.luggage_id_is_identity_key)
            # The public key really is derivable from this Luggage's own master key - not
            # an unrelated random value.
            recomputed = _identity_private_key(
                luggage._raw_master_key_bytes()).public_key().public_bytes_raw().hex()
            self.assertEqual(recomputed, luggage.params.luggage_id)
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)

    def test_two_v2_luggages_get_independent_identities(self):
        luggage_a, path_a, _ = self._v2_lug()
        luggage_b, path_b, _ = self._v2_lug()
        try:
            self.assertNotEqual(luggage_a.params.luggage_id, luggage_b.params.luggage_id)
        finally:
            luggage_a.close()
            luggage_b.close()
            for p in (path_a, path_b):
                if os.path.exists(p):
                    os.remove(p)

    def test_v1_v2_luggage_id_is_not_an_identity_key(self):
        """A plain uuid4().hex luggage_id (32 hex chars - what format_version 1 ever
        produced) is never mistaken for an ML-DSA-87 identity key (5184 hex chars,
        format_version 2 only) - length alone tells them apart, see
        LuggageParams.luggage_id_is_identity_key."""
        params = LuggageParams(luggage_id=uuid.uuid4().hex)
        self.assertEqual(len(params.luggage_id), 32)
        self.assertFalse(params.luggage_id_is_identity_key)

    def test_luggage_id_pattern_accepts_both_lengths(self):
        uuid_id = uuid.uuid4().hex
        pubkey_id = secrets.token_bytes(2592).hex()
        self.assertTrue(LuggageParams.luggage_id_pattern.match(uuid_id))
        self.assertTrue(LuggageParams.luggage_id_pattern.match(pubkey_id))
        self.assertFalse(LuggageParams.luggage_id_pattern.match("a" * 33))
        self.assertFalse(LuggageParams.luggage_id_pattern.match("a" * 5183))
        params_uuid = LuggageParams(luggage_id=uuid_id)
        params_pubkey = LuggageParams(luggage_id=pubkey_id)
        self.assertFalse(params_uuid.luggage_id_is_identity_key)
        self.assertTrue(params_pubkey.luggage_id_is_identity_key)

    # --- sign_identity() / verify_identity_signature() round trip -------------------------------

    def test_sign_identity_raises_for_non_identity_luggage(self):
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=_random_password(),
                                               format_version=1, kdf="pbkdf2",
                                               allow_pbkdf2=True) as l:
                with self.assertRaises(InvalidLuggageParamsError):
                    l.sign_identity(b"message")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_sign_identity_round_trips_with_public_key_alone(self):
        """The core A.5 payoff: verify_identity_signature() needs ONLY the public key hex
        string - never the Luggage object, never the passphrase. Simulated here by deleting
        the Luggage reference and running gc before verifying, to approximate a genuinely
        separate, low-trust verifier process that never held either secret."""
        luggage, path, password = self._v2_lug()
        try:
            public_key_hex = luggage.params.luggage_id
            record = luggage.sign_identity(b"hello identity world")
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)
        del luggage
        gc.collect()
        self.assertTrue(
            cryptoluggage.verify_identity_signature(
                public_key_hex, b"hello identity world", record))

    def test_sign_identity_record_shape(self):
        luggage, path, password = self._v2_lug()
        try:
            record = luggage.sign_identity(b"shape check")
            self.assertEqual(set(record), {"version", "luggage_id", "timestamp",
                                           "message_hash", "algorithms", "signatures"})
            self.assertEqual(record["luggage_id"], luggage.params.luggage_id)
            self.assertEqual(record["algorithms"], ["mldsa87"])
            self.assertEqual(set(record["signatures"]), {"mldsa87"})
            self.assertEqual(record["message_hash"],
                             hashlib.sha256(b"shape check").hexdigest())
            # No chaining fields at all (Change E) - a general-purpose primitive has no
            # opinion on ordering.
            self.assertNotIn("prev_signature", record)
            self.assertNotIn("prev_record_hash", record)
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)

    def test_sign_identity_accepts_str_message(self):
        luggage, path, password = self._v2_lug()
        try:
            record = luggage.sign_identity("a str message, not bytes")
            self.assertTrue(cryptoluggage.verify_identity_signature(
                luggage.params.luggage_id, "a str message, not bytes", record))
            self.assertTrue(cryptoluggage.verify_identity_signature(
                luggage.params.luggage_id, b"a str message, not bytes", record))
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)

    # --- tamper detection ------------------------------------------------------------------------

    def test_verify_identity_signature_rejects_tampered_message(self):
        luggage, path, password = self._v2_lug()
        try:
            public_key_hex = luggage.params.luggage_id
            record = luggage.sign_identity(b"original message")
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)
        self.assertFalse(cryptoluggage.verify_identity_signature(
            public_key_hex, b"tampered message", record))

    def test_verify_identity_signature_rejects_tampered_signature(self):
        luggage, path, password = self._v2_lug()
        try:
            public_key_hex = luggage.params.luggage_id
            record = luggage.sign_identity(b"a message")
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)
        tampered = dict(record)
        tampered["signatures"] = dict(record["signatures"])
        original_sig = bytearray(bytes.fromhex(record["signatures"]["mldsa87"]))
        original_sig[0] ^= 0xFF
        tampered["signatures"]["mldsa87"] = bytes(original_sig).hex()
        self.assertFalse(cryptoluggage.verify_identity_signature(
            public_key_hex, b"a message", tampered))

    def test_verify_identity_signature_rejects_wrong_public_key(self):
        luggage_a, path_a, _ = self._v2_lug()
        luggage_b, path_b, _ = self._v2_lug()
        try:
            record = luggage_a.sign_identity(b"signed by A")
            self.assertFalse(cryptoluggage.verify_identity_signature(
                luggage_b.params.luggage_id, b"signed by A", record))
            self.assertTrue(cryptoluggage.verify_identity_signature(
                luggage_a.params.luggage_id, b"signed by A", record))
        finally:
            luggage_a.close()
            luggage_b.close()
            for p in (path_a, path_b):
                if os.path.exists(p):
                    os.remove(p)

    def test_verify_identity_signature_rejects_malformed_record(self):
        for bad_record in ({}, {"algorithms": []}, {"algorithms": ["mldsa87"], "signatures": {}},
                           {"algorithms": ["mldsa87"], "signatures": {"mldsa87": "not hex!"}},
                           None, "not a dict"):
            self.assertFalse(cryptoluggage.verify_identity_signature(
                "a" * 5184, b"message", bad_record))

    def test_sign_identity_does_not_persist_the_private_key(self):
        """The identity private key must never be written to disk - always recomputed from
        the master key on demand (A.2)."""
        luggage, path, password = self._v2_lug()
        try:
            before = open(path, "rb").read()
            luggage.sign_identity(b"a signed message")
            after = open(path, "rb").read()
            self.assertEqual(before, after, "sign_identity() must not write to the .lug file")
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)

    # --- filename-safety fix (A.7) -----------------------------------------------------------

    def test_filename_token_is_fixed_length_regardless_of_luggage_id_length(self):
        uuid_id = uuid.uuid4().hex
        pubkey_id = secrets.token_bytes(2592).hex()
        token_uuid = _luggage_id_filename_token(uuid_id)
        token_pubkey = _luggage_id_filename_token(pubkey_id)
        self.assertEqual(len(token_uuid), 64)
        self.assertEqual(len(token_pubkey), 64)
        self.assertNotEqual(token_uuid, token_pubkey)
        # Deterministic (same luggage_id -> same filename, every time).
        self.assertEqual(token_pubkey, _luggage_id_filename_token(pubkey_id))

    def test_local_state_paths_stay_short_for_a_v2_luggage_id(self):
        """A 5184-hex-char luggage_id WOULD overflow NAME_MAX (255 bytes on ext4/most Linux
        filesystems) if used raw in a filename - the whole point of A.7's fix."""
        luggage, path, password = self._v2_lug()
        try:
            luggage_id = luggage.params.luggage_id
            self.assertEqual(len(luggage_id), 5184)
            built_path = _rollback_detector_path_for(luggage_id)
            basename = os.path.basename(built_path)
            self.assertLessEqual(len(basename.encode("utf-8")), 255)
            # The raw luggage_id must never appear verbatim in the filename.
            self.assertNotIn(luggage_id, basename)
            for session in (True, False):
                auth_path = _auth_secret_path(luggage_id, session=session, create=False)
                if auth_path is not None:
                    basename = os.path.basename(auth_path)
                    self.assertLessEqual(len(basename.encode("utf-8")), 255)
                    self.assertNotIn(luggage_id, basename)
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)

    # --- `cl sign export-identity` / `cl sign verify-identity` CLI, end to end ------------------

    def test_cli_export_and_verify_identity_end_to_end(self):
        luggage, path, password = self._v2_lug()
        try:
            record = luggage.sign_identity(b"cli round trip message")
        finally:
            luggage.close()

        tmp_dir = tempfile.mkdtemp()
        try:
            message_path = os.path.join(tmp_dir, "message.bin")
            with open(message_path, "wb") as f:
                f.write(b"cli round trip message")
            record_path = os.path.join(tmp_dir, "record.json")
            with open(record_path, "w") as f:
                json.dump(record, f)
            identity_path = os.path.join(tmp_dir, "identity.pub")

            export_result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "sign", "export-identity",
                 path, identity_path],
                capture_output=True, text=True)
            self.assertEqual(export_result.returncode, 0,
                             msg=export_result.stdout + export_result.stderr)
            with open(identity_path, "r") as f:
                exported = f.read()
            self.assertEqual(len(exported), 5184)

            # --public-key-file
            verify_result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "sign", "verify",
                 message_path, record_path, "--public-key-file", identity_path],
                capture_output=True, text=True)
            self.assertEqual(verify_result.returncode, 0,
                             msg=verify_result.stdout + verify_result.stderr)
            self.assertIn("Valid signature.", verify_result.stdout)

            # --public-key
            verify_result2 = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "sign", "verify",
                 message_path, record_path, "--public-key", exported],
                capture_output=True, text=True)
            self.assertEqual(verify_result2.returncode, 0)
            self.assertIn("Valid signature.", verify_result2.stdout)

            # --luggage-path (no passphrase prompt - must not hang waiting for stdin)
            verify_result3 = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "sign", "verify",
                 message_path, record_path, "--luggage-path", path],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(verify_result3.returncode, 0,
                             msg=verify_result3.stdout + verify_result3.stderr)
            self.assertIn("Valid signature.", verify_result3.stdout)

            # Tampering the message must make verification fail (nonzero exit).
            with open(message_path, "ab") as f:
                f.write(b"TAMPERED")
            tampered_result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "sign", "verify",
                 message_path, record_path, "--public-key-file", identity_path],
                capture_output=True, text=True)
            self.assertNotEqual(tampered_result.returncode, 0)
            self.assertIn("INVALID signature.", tampered_result.stdout)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            if os.path.exists(path):
                os.remove(path)

    def test_cli_export_identity_refuses_for_non_v2_luggage(self):
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=_random_password(),
                                               format_version=1, kdf="pbkdf2",
                                               allow_pbkdf2=True):
                pass
            tmp_dir = tempfile.mkdtemp()
            try:
                out_path = os.path.join(tmp_dir, "identity.pub")
                result = subprocess.run(
                    [sys.executable, "-m", "cryptoluggage", "sign", "export-identity",
                     path, out_path],
                    capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(os.path.exists(out_path))
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_verify_identity_requires_exactly_one_key_source(self):
        tmp_dir = tempfile.mkdtemp()
        try:
            message_path = os.path.join(tmp_dir, "message.bin")
            with open(message_path, "wb") as f:
                f.write(b"irrelevant")
            record_path = os.path.join(tmp_dir, "record.json")
            with open(record_path, "w") as f:
                json.dump({"version": "x", "luggage_id": "a" * 5184, "timestamp": "t",
                          "message_hash": "h", "algorithms": ["mldsa87"],
                          "signatures": {"mldsa87": "00"}}, f)
            # Zero sources.
            result_none = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "sign", "verify",
                 message_path, record_path],
                capture_output=True, text=True)
            self.assertNotEqual(result_none.returncode, 0)
            # Two sources at once.
            result_both = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "sign", "verify",
                 message_path, record_path, "--public-key", "a" * 5184,
                 "--public-key-file", record_path],
                capture_output=True, text=True)
            self.assertNotEqual(result_both.returncode, 0)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    # --- shell-surface (Main) wrappers for the same two commands ---------------------------------

    def test_shell_export_and_verify_identity(self):
        luggage, path, password = self._v2_lug()
        try:
            main = Main(luggage=luggage)
            tmp_dir = tempfile.mkdtemp()
            try:
                out_path = os.path.join(tmp_dir, "id.pub")
                self.assertTrue(main.export_identity(out_path))
                with open(out_path, "r") as f:
                    exported = f.read()
                self.assertEqual(exported, luggage.params.luggage_id)

                message_path = os.path.join(tmp_dir, "msg.bin")
                with open(message_path, "wb") as f:
                    f.write(b"shell round trip")
                record = luggage.sign_identity(b"shell round trip")
                record_path = os.path.join(tmp_dir, "record.json")
                with open(record_path, "w") as f:
                    json.dump(record, f)

                # Always verifies against this session's own identity - no override flags
                # in the shell (owner's request: "each luggage uses its own and peace").
                self.assertTrue(main.verify_identity(message_path, record_path))
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
        finally:
            luggage.close()
            if os.path.exists(path):
                os.remove(path)

    def test_shell_export_identity_refuses_for_non_v2_luggage(self):
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=_random_password(),
                                               format_version=1, kdf="pbkdf2",
                                               allow_pbkdf2=True) as l:
                main = Main(luggage=l)
                tmp_dir = tempfile.mkdtemp()
                try:
                    out_path = os.path.join(tmp_dir, "id.pub")
                    self.assertFalse(main.export_identity(out_path))
                    self.assertFalse(os.path.exists(out_path))
                finally:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- `cl info`/`cl sign info` fingerprint display (A.8) --------------------------------------

    def test_info_box_shows_fingerprint_not_raw_identity(self):
        luggage, path, password = self._v2_lug()
        try:
            luggage_id = luggage.params.luggage_id
        finally:
            luggage.close()
        info = Luggage.inspect(path)
        self.assertEqual(info["luggage_id"], luggage_id)  # raw value preserved in the dict
        display = _format_luggage_id_display(luggage_id)
        self.assertNotEqual(display, luggage_id)
        self.assertIn("sha256:", display)
        self.assertEqual(len(display.split("sha256:")[1].split()[0]), 16)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_luggage_info(info)
        printed = buf.getvalue()
        self.assertNotIn(luggage_id, printed)
        self.assertIn("sha256:", printed)
        if os.path.exists(path):
            os.remove(path)

    def test_info_json_keeps_full_raw_identity(self):
        luggage, path, password = self._v2_lug()
        try:
            luggage_id = luggage.params.luggage_id
        finally:
            luggage.close()
        info = Luggage.inspect(path)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_luggage_info(info, as_json=True)
        printed_json = json.loads(buf.getvalue())
        self.assertEqual(printed_json["luggage_id"], luggage_id)
        if os.path.exists(path):
            os.remove(path)

    def test_format_luggage_id_display_passthrough_for_v1_v2(self):
        uuid_id = uuid.uuid4().hex
        self.assertEqual(_format_luggage_id_display(uuid_id), uuid_id)
        self.assertIsNone(_format_luggage_id_display(None))

    # --- _read_identity_public_key_hex helper (CLI's `sign verify` hand-written command only -
    # the shell's own `sign verify` always uses its own open session's identity, no flags) ------

    def test_read_identity_public_key_hex_resolution(self):
        luggage, path, password = self._v2_lug()
        try:
            luggage_id = luggage.params.luggage_id
        finally:
            luggage.close()
        try:
            self.assertEqual(
                _read_identity_public_key_hex(luggage_path=path), luggage_id)
            self.assertEqual(
                _read_identity_public_key_hex(public_key=luggage_id), luggage_id)
            with self.assertRaises(ValueError):
                _read_identity_public_key_hex()
            with self.assertRaises(ValueError):
                _read_identity_public_key_hex(luggage_path=path, public_key=luggage_id)
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestAtomicRekey(unittest.TestCase):
    """Hardening item 1: change_passphrase is atomic."""

    def test_rekey_round_trip(self):
        old_password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"
                l.encrypted_fs["/a.txt"] = __file__

            with Luggage(path=path, passphrase=old_password) as l:
                l.change_passphrase(new_password)

            # Old passphrase must no longer work
            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=old_password) as l:
                    _ = l.secrets

            # New passphrase works and data is preserved
            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.secrets["k1"], "v1")
                with open(__file__, "rb") as f:
                    self.assertEqual(l.encrypted_fs["/a.txt"], f.read())
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_rekey_atomic_on_crash(self):
        """If re-encryption fails partway through, nothing should be committed:
        reopening with the OLD passphrase must still work and data must be intact.

        format_version 1 deliberately: what is being crash-tested here is change_passphrase's
        re-encrypt-every-row loop, which ONLY format_version 1 runs (format_version 2 is an
        envelope format, and its passphrase change is a per-slot rewrap that never touches a
        content row - see test_envelope_rekey_is_atomic_on_crash for its own crash test)."""
        old_password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"
                l.secrets["k2"] = "v2"

            l = Luggage(path=path, passphrase=old_password)
            try:
                # sqlite3.Connection is a C type: its methods can't be monkeypatched on the
                # class or the instance. Instead, wrap the real connection in a plain-Python
                # proxy (assignable as a Luggage attribute) whose cursor() starts failing
                # after a few calls, simulating a crash partway through re-encryption.
                real_conn = l.db_conn
                call_count = {"n": 0}

                class FlakyConnProxy:
                    def cursor(self, *args, **kwargs):
                        call_count["n"] += 1
                        # Let the first couple of cursor() calls through (the top-level
                        # cursor used for the params save + id listing, and the first
                        # per-token cursor), then blow up mid-loop to simulate a crash.
                        if call_count["n"] > 2:
                            raise RuntimeError("simulated crash mid re-key")
                        return real_conn.cursor(*args, **kwargs)

                    def __getattr__(self, name):
                        return getattr(real_conn, name)

                l.db_conn = FlakyConnProxy()
                try:
                    with self.assertRaises(RuntimeError):
                        l.change_passphrase(new_password)
                finally:
                    l.db_conn = real_conn
                # Roll back defensively in case the simulated failure left an open
                # transaction (change_passphrase itself should already have rolled back).
                try:
                    l.db_conn.rollback()
                except Exception:
                    pass
            finally:
                l.close()

            # Reopening with the OLD passphrase must still work, with all data intact.
            with Luggage(path=path, passphrase=old_password) as l2:
                self.assertEqual(l2.secrets["k1"], "v1")
                self.assertEqual(l2.secrets["k2"], "v2")

            # The new passphrase must NOT work, since the rekey never completed.
            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=new_password) as l3:
                    _ = l3.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_upgrade_format_atomic_on_crash(self):
        """The re-encrypt-every-row loop that used to belong to change_passphrase on a
        format_version 2 Luggage now lives in upgrade_format instead (v2 is an envelope format,
        so a passphrase change there is a per-slot rewrap - see
        test_envelope_rekey_is_atomic_on_crash). upgrade_format writes strictly more than that
        loop did - a fresh params row, a keyslot row and a manifest row on top of every
        re-encrypted content row - so a crash partway through must roll ALL of it back and
        leave an untouched format_version 1 file behind."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"
                l.secrets["k2"] = "v2"

            l = Luggage(path=path, passphrase=password)
            try:
                real_conn = l.db_conn
                call_count = {"n": 0}

                # _upgrade_to_v2 does all of its work through ONE cursor object (acquired
                # once), unlike the old v1->v2 loop this replaced which re-acquired a cursor
                # per row - so interrupting "cursor acquisition" no longer lands mid-upgrade
                # at all (found live: the crash never fired, since only one .cursor() call
                # happens in the whole operation). Interrupt individual execute() calls on
                # that one cursor instead - a real ~30-statement upgrade, so 10 lands
                # comfortably mid-way, after some rows have already been written.
                class FlakyCursorProxy:
                    def __init__(self, inner):
                        self._inner = inner

                    def execute(self, *args, **kwargs):
                        call_count["n"] += 1
                        if call_count["n"] > 10:
                            raise RuntimeError("simulated crash mid upgrade")
                        return self._inner.execute(*args, **kwargs)

                    def __getattr__(self, name):
                        return getattr(self._inner, name)

                class FlakyConnProxy:
                    def cursor(self, *args, **kwargs):
                        return FlakyCursorProxy(real_conn.cursor(*args, **kwargs))

                    def __getattr__(self, name):
                        return getattr(real_conn, name)

                l.db_conn = FlakyConnProxy()
                try:
                    with self.assertRaises(RuntimeError):
                        l.upgrade_format(password, kdf="pbkdf2", allow_pbkdf2=True)
                finally:
                    l.db_conn = real_conn
                try:
                    l.db_conn.rollback()
                except Exception:
                    pass
            finally:
                l.close()

            # Still exactly the format_version 1 Luggage it was: no keyslot row, same
            # passphrase, data intact.
            info = Luggage.inspect(path)
            self.assertEqual(info["format_version"], 1)
            self.assertNotIn(Luggage.keyslots_id, info["row_ids"])
            self.assertNotIn(Luggage.v2_keyslots_id, info["row_ids"])
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(l2.params.format_version, 1)
                self.assertEqual(l2.secrets["k1"], "v1")
                self.assertEqual(l2.secrets["k2"], "v2")
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestMissingPathOpenAndWeakrefs(unittest.TestCase):
    """Hardening item 2."""

    def test_open_missing_path_raises_and_does_not_create_file(self):
        path = _tmp_lug_path()
        self.assertFalse(os.path.exists(path))
        with self.assertRaises(FileNotFoundError):
            Luggage(path=path, passphrase="whatever")
        self.assertFalse(os.path.exists(path), "open() on a missing path must not create a file")

    def test_luggage_collected_by_refcounting_alone(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            gc.disable()
            try:
                lug = Luggage(path=path, passphrase=password)
                # Touch both properties so SecretsDict and EncryptedFS are instantiated and
                # hold back-references to the Luggage.
                _ = lug.secrets
                _ = lug.encrypted_fs

                ref = weakref.ref(lug)
                del lug
                self.assertIsNone(ref(), "Luggage should be collected by refcounting alone "
                                          "(no reference cycle through SecretsDict/EncryptedFS)")
            finally:
                gc.enable()

            # The portalocker lock must have been released as part of that collection: a
            # fresh open of the same file should succeed immediately.
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(l2.secrets["k"], "v")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_secrets_dict_and_encrypted_fs_luggage_property(self):
        """.luggage on SecretsDict/EncryptedFS dereferences the weakref while the Luggage
        is alive, and raises ReferenceError once it is gone."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass

            lug = Luggage(path=path, passphrase=password)
            secrets_dict = lug.secrets
            efs = lug.encrypted_fs
            self.assertIs(secrets_dict.luggage, lug)
            self.assertIs(efs.luggage, lug)
            lug.close()
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestCsvExportImportAndPermissions(unittest.TestCase):
    """Hardening item 3."""

    def test_new_lug_file_is_0600(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True):
                pass
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_csv_export_special_characters_round_trip(self):
        password = _random_password()
        lug_path = _tmp_lug_path()
        csv_fd, csv_path = tempfile.mkstemp(suffix=".csv")
        os.close(csv_fd)
        os.remove(csv_path)
        try:
            secrets_in = {
                "simple": "plainvalue",
                "with_comma": "a,b,c",
                "with_quote": 'he said "hi"',
                "with_both": 'a,"b",c\nmultiline',
            }
            with Luggage._create_new_for_tests(path=lug_path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                for k, v in secrets_in.items():
                    l.secrets[k] = v
                main = Main(luggage=l)
                main.export_secret_csv(csv_path)

            # File must exist and be 0600
            self.assertTrue(os.path.exists(csv_path))
            mode = stat.S_IMODE(os.stat(csv_path).st_mode)
            self.assertEqual(mode, 0o600)

            # Round-trip via csv.reader must recover exact values
            with open(csv_path, "r", newline="") as f:
                rows = {name: value for name, value in csv.reader(f)}
            self.assertEqual(rows, secrets_in)

            # Round-trip through the actual import path into a fresh luggage
            lug_path2 = _tmp_lug_path()
            try:
                with Luggage._create_new_for_tests(path=lug_path2, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l2:
                    main2 = Main(luggage=l2)
                    main2.import_secret_csv(csv_path)
                    for k, v in secrets_in.items():
                        self.assertEqual(l2.secrets[k], v)
            finally:
                if os.path.exists(lug_path2):
                    os.remove(lug_path2)
        finally:
            if os.path.exists(lug_path):
                os.remove(lug_path)
            if os.path.exists(csv_path):
                os.remove(csv_path)

    def test_csv_export_refuses_overwrite_by_default(self):
        password = _random_password()
        lug_path = _tmp_lug_path()
        csv_fd, csv_path = tempfile.mkstemp(suffix=".csv")
        os.close(csv_fd)
        try:
            with open(csv_path, "w") as f:
                f.write("preexisting content\n")

            with Luggage._create_new_for_tests(path=lug_path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"
                main = Main(luggage=l)
                # export_secret_csv prints a message and returns rather than raising, but must
                # not touch the existing file.
                main.export_secret_csv(csv_path, force=False)
                with open(csv_path) as f:
                    self.assertEqual(f.read(), "preexisting content\n")

                # force=True (and various truthy spellings) must allow overwriting.
                for force_value in (True, "true", "--force"):
                    main.export_secret_csv(csv_path, force=force_value)
                    with open(csv_path) as f:
                        content = f.read()
                    self.assertIn("k", content)
                    self.assertNotIn("preexisting content", content)
                    # reset for next iteration
                    with open(csv_path, "w") as f:
                        f.write("preexisting content\n")
        finally:
            if os.path.exists(lug_path):
                os.remove(lug_path)
            if os.path.exists(csv_path):
                os.remove(csv_path)

    def test_encrypted_fs_export_refuses_overwrite_and_permissions(self):
        password = _random_password()
        lug_path = _tmp_lug_path()
        out_fd, out_path = tempfile.mkstemp()
        os.close(out_fd)
        try:
            with Luggage._create_new_for_tests(path=lug_path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.encrypted_fs["/a.txt"] = __file__

                with open(out_path, "w") as f:
                    f.write("preexisting")

                with self.assertRaises(OverwriteRefuseError):
                    l.encrypted_fs.export("/a.txt", out_path, overwrite=False)
                with open(out_path) as f:
                    self.assertEqual(f.read(), "preexisting")

                l.encrypted_fs.export("/a.txt", out_path, overwrite=True)
                mode = stat.S_IMODE(os.stat(out_path).st_mode)
                self.assertEqual(mode, 0o600)
                with open(__file__, "rb") as f:
                    expected = f.read()
                with open(out_path, "rb") as f:
                    self.assertEqual(f.read(), expected)
        finally:
            if os.path.exists(lug_path):
                os.remove(lug_path)
            if os.path.exists(out_path):
                os.remove(out_path)

    def test_parse_bool_flag(self):
        for truthy in (True, "1", "true", "True", "yes", "y", "force", "--force"):
            self.assertTrue(parse_bool_flag(truthy))
        for falsy in (False, "0", "false", "no", "", "n", "random"):
            self.assertFalse(parse_bool_flag(falsy))


class TestKdfParamsValidation(unittest.TestCase):
    """Hardening item 4."""

    def test_valid_params_construct_fine(self):
        p = LuggageParams(master_key_salt=os.urandom(24), master_key_iterations=1000)
        self.assertEqual(len(p.master_key_salt), 24)
        self.assertEqual(p.master_key_iterations, 1000)

        # Default (salt=None) also works.
        p2 = LuggageParams()
        self.assertGreaterEqual(len(p2.master_key_salt), 16)

    def test_iterations_zero_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(24), master_key_iterations=0)

    def test_iterations_above_max_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(24), master_key_iterations=10_000_001)

    def test_iterations_float_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(24), master_key_iterations=1000.0)

    def test_iterations_bool_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(24), master_key_iterations=True)

    def test_salt_too_short_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(15), master_key_iterations=1000)

    def test_salt_too_long_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(65), master_key_iterations=1000)

    def test_salt_not_bytes_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt="not-bytes", master_key_iterations=1000)

    def test_loads_malformed_json_raises_typed_error(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams.loads(b"not json at all")
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams.loads(b"{}")

    def test_tampered_params_row_raises_quickly_not_hang(self):
        """Open a .lug file whose params row was tampered to have an out-of-range value:
        must raise InvalidLuggageParamsError quickly, not hang or silently succeed."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True):
                pass

            conn = sqlite3.connect(path)
            try:
                bad_params_json = (
                    b'{"master_key_salt": "AAAAAAAAAAAAAAAAAAAAAAAA==", '
                    b'"master_key_iterations": 999999999}'
                )
                conn.execute(
                    "UPDATE token_store SET token=? WHERE id=?",
                    (bad_params_json, Luggage.params_id))
                conn.commit()
            finally:
                conn.close()

            import time
            start = time.time()
            with self.assertRaises(InvalidLuggageParamsError):
                Luggage(path=path, passphrase=password)
            elapsed = time.time() - start
            self.assertLess(elapsed, 5, "opening with tampered params should fail quickly")
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestFormatVersion(unittest.TestCase):
    """Hardening item 6: format_version field on LuggageParams."""

    def test_new_luggage_has_format_version_1_on_disk_and_in_params(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertEqual(l.params.format_version, 1)

            conn = sqlite3.connect(path)
            try:
                cur = conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,))
                (row,) = cur.fetchone()
            finally:
                conn.close()
            param_dict = json.loads(row)
            self.assertIn("format_version", param_dict)
            self.assertEqual(param_dict["format_version"], 1)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_params_blob_missing_format_version_still_opens_as_v1(self):
        """Old-style params blobs (every real-world .lug file predating this field) have no
        format_version key at all; opening must still succeed and default to 1."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True):
                pass

            conn = sqlite3.connect(path)
            try:
                cur = conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,))
                (row,) = cur.fetchone()
                param_dict = json.loads(row)
                del param_dict["format_version"]
                new_row = json.dumps(param_dict).encode("utf-8")
                conn.execute(
                    "UPDATE token_store SET token=? WHERE id=?",
                    (new_row, Luggage.params_id))
                conn.commit()
            finally:
                conn.close()

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 1)
                _ = l.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_params_blob_missing_kdf_still_opens_as_pbkdf2(self):
        """Old-style params blobs (every real-world .lug file predating the kdf field) have
        no "kdf" key at all; opening must still succeed and default to "pbkdf2"."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True):
                pass

            conn = sqlite3.connect(path)
            try:
                cur = conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,))
                (row,) = cur.fetchone()
                param_dict = json.loads(row)
                del param_dict["kdf"]
                new_row = json.dumps(param_dict).encode("utf-8")
                conn.execute(
                    "UPDATE token_store SET token=? WHERE id=?",
                    (new_row, Luggage.params_id))
                conn.commit()
            finally:
                conn.close()

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.kdf, "pbkdf2")
                _ = l.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_absent_format_version_and_kdf_ignore_current_defaults(self):
        """The whole point of format_version/kdf being explicitly absent on an old file is
        that it ALWAYS means format_version 1 / kdf "pbkdf2" - a structural fact about what
        was actually written to disk - never "whatever LuggageParams.current_format_version/
        default_kdf (the strongest new-Luggage default, a DELIBERATELY moving target across
        releases - see their own docstrings, and the CHANGELOG entry bumping them from
        1/pbkdf2 to 2/argon2id in v4.0.0) happen to resolve to today". Proves this by
        monkeypatching those two class attributes to something else entirely and confirming
        an old-style (fields absent) blob still loads as format_version 1 / kdf "pbkdf2"
        regardless - this is exactly the invariant that broke (silently reinterpreting old
        v1 files as the new default and failing to decrypt them) when
        current_format_version/default_kdf were first bumped, before LuggageParams.loads()
        and the legacy-pickle path were fixed to use explicit fallbacks instead of trusting
        LuggageParams.__init__'s None-means-"current default" resolution."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True):
                pass

            conn = sqlite3.connect(path)
            try:
                cur = conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,))
                (row,) = cur.fetchone()
                param_dict = json.loads(row)
                del param_dict["format_version"]
                del param_dict["kdf"]
                new_row = json.dumps(param_dict).encode("utf-8")
                conn.execute(
                    "UPDATE token_store SET token=? WHERE id=?",
                    (new_row, Luggage.params_id))
                conn.commit()
            finally:
                conn.close()

            with unittest.mock.patch.object(LuggageParams, "current_format_version", 99), \
                 unittest.mock.patch.object(LuggageParams, "supported_format_versions", (1, 2, 99)), \
                 unittest.mock.patch.object(LuggageParams, "default_kdf", "argon2id"):
                with Luggage(path=path, passphrase=password) as l:
                    self.assertEqual(l.params.format_version, 1)
                    self.assertEqual(l.params.kdf, "pbkdf2")
                    _ = l.secrets  # decrypts successfully under v1/pbkdf2 semantics
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_unsupported_format_version_rejected(self):
        # format_version 2 became supported in ROADMAP.md item 7 (AES-256-GCM + authenticated
        # manifest); 99 remains an unsupported placeholder for this test.
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(24), master_key_iterations=1000,
                          format_version=99)

    def test_format_version_float_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(24), master_key_iterations=1000,
                          format_version=1.0)

    def test_format_version_bool_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(master_key_salt=os.urandom(24), master_key_iterations=1000,
                          format_version=True)


class TestV2AuthenticatedFormat(unittest.TestCase):
    """format_version 2's own on-disk format (AES-256-GCM, id/role-bound AAD, authenticated
    manifest) was removed entirely on 2026-10-10, along with format_version 2 itself (see
    ROADMAP.md) - format_version 2's own tamper-detection coverage (deleted/injected/
    tampered rows) lives in TestV2PublicAPI instead. The one test kept here is the
    regression anchor for format_version 1, which is unaffected by any of this."""

    # --- v1 regression anchor: create_new()'s default behavior is untouched --------------

    def test_v1_create_reopen_rekey_unaffected_by_format_version_4_work(self):
        """format_version=1 (explicit, via the test-only bypass - a bare create_new() now
        defaults to format_version 2) must still behave exactly as before: no envelope, no
        AEAD, plain create/reopen/re-key round trip."""
        old_password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertEqual(l.params.format_version, 1)
                l.secrets["k1"] = "v1"
                l.encrypted_fs["/a.txt"] = __file__

            with Luggage(path=path, passphrase=old_password) as l:
                self.assertEqual(l.secrets["k1"], "v1")
                with open(__file__, "rb") as f:
                    self.assertEqual(l.encrypted_fs["/a.txt"], f.read())
                l.change_passphrase(new_password)
                self.assertEqual(l.params.format_version, 1)

            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=old_password) as l:
                    _ = l.secrets

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.secrets["k1"], "v1")
                self.assertEqual(l.params.format_version, 1)
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestArgon2idKdf(unittest.TestCase):
    """Hardening item 8: opt-in Argon2id KDF (LuggageParams.kdf), independent of
    format_version. Uses a small argon2_memory_cost_kib (the RFC 9106 minimum, 8192 KiB)
    everywhere except the one test that specifically checks the real default value, to keep
    the suite fast."""

    # Small enough to make Argon2id derivation near-instant in tests.
    fast_argon2_kwargs = dict(argon2_memory_cost_kib=8192, argon2_time_cost=1, argon2_parallelism=1)

    def test_v1_pbkdf2_default_unaffected(self):
        """Regression anchor: explicitly requesting kdf="pbkdf2" (via the allow_pbkdf2=True
        escape hatch - see TestCreateNewPbkdf2Guard) must still produce kdf == 'pbkdf2', with
        the argon2_* fields left None. (create_new()'s own bare default is now "argon2id" -
        see test_bare_create_new_matches_cl_create_defaults - this test is about the pbkdf2
        path specifically still working when asked for.)"""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertEqual(l.params.kdf, "pbkdf2")
                self.assertIsNone(l.params.argon2_memory_cost_kib)
                self.assertIsNone(l.params.argon2_time_cost)
                self.assertIsNone(l.params.argon2_parallelism)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_default_argon2_params_match_documented_values(self):
        """The one test allowed to use the real (slow-ish, ~1s) default: confirms the
        documented default argon2 parameters (2 GiB / t=1 / p=4)."""
        p = LuggageParams(kdf="argon2id")
        self.assertEqual(p.argon2_memory_cost_kib, 2 * 1024 * 1024)
        self.assertEqual(p.argon2_time_cost, 1)
        self.assertEqual(p.argon2_parallelism, 4)

    def test_argon2id_create_write_reopen_round_trip(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, kdf="argon2id",
                                    **self.fast_argon2_kwargs, format_version=1) as l:
                self.assertEqual(l.params.kdf, "argon2id")
                self.assertEqual(l.params.argon2_memory_cost_kib, 8192)
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.kdf, "argon2id")
                self.assertEqual(l.secrets["k"], "v")

            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=_random_password()) as l:
                    _ = l.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_passphrase_default_resets_argon2id_settings_to_library_defaults(self):
        """Owner's request: change_passphrase's default (params=None) always tries to use
        this cryptoluggage version's current strongest kdf/argon2 settings, REGARDLESS of
        what this Luggage used before - not "preserve whatever custom settings it had". A
        Luggage that started with small/fast custom argon2 settings ends up on the library's
        real defaults (2 GiB / t=1 / p=4) after a bare change_passphrase."""
        old_password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, kdf="argon2id",
                                    **self.fast_argon2_kwargs, format_version=1) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=old_password) as l:
                l.change_passphrase(new_password)
                self.assertEqual(l.params.kdf, "argon2id")
                self.assertEqual(l.params.argon2_memory_cost_kib,
                                LuggageParams.default_argon2_memory_cost_kib)
                self.assertEqual(l.params.argon2_time_cost,
                                LuggageParams.default_argon2_time_cost)
                self.assertEqual(l.params.argon2_parallelism,
                                LuggageParams.default_argon2_parallelism)

            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=old_password) as l:
                    _ = l.secrets

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.params.kdf, "argon2id")
                self.assertEqual(l.secrets["k"], "v")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_passphrase_explicit_params_still_preserves_custom_settings(self):
        """The escape hatch for whoever genuinely wants to keep custom/tuned argon2 settings
        across a re-key: pass params= explicitly (unaffected by the new "always strongest"
        default - see the test above)."""
        old_password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, kdf="argon2id",
                                    **self.fast_argon2_kwargs, format_version=1) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=old_password) as l:
                l.change_passphrase(new_password, params=LuggageParams(
                    format_version=l.params.format_version, kdf=l.params.kdf,
                    argon2_memory_cost_kib=l.params.argon2_memory_cost_kib,
                    argon2_time_cost=l.params.argon2_time_cost,
                    argon2_parallelism=l.params.argon2_parallelism))
                self.assertEqual(l.params.argon2_memory_cost_kib, 8192)
                self.assertEqual(l.params.argon2_time_cost, 1)
                self.assertEqual(l.params.argon2_parallelism, 1)

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.params.argon2_memory_cost_kib, 8192)
                self.assertEqual(l.secrets["k"], "v")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_format_version_4_and_argon2id_combo_works(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2,
                                    kdf="argon2id", **self.fast_argon2_kwargs) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.params.kdf, "argon2id")
                l.secrets["k"] = _v2_secret("v")
                l.encrypted_fs["/a.txt"] = __file__

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.params.kdf, "argon2id")
                self.assertEqual(l.secrets["k"], _v2_secret("v"))
                with open(__file__, "rb") as f:
                    self.assertEqual(l.encrypted_fs["/a.txt"], f.read())
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_unsupported_kdf_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(kdf="scrypt")

    def test_argon2_memory_cost_too_low_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(kdf="argon2id", argon2_memory_cost_kib=8 * 1024 - 1,
                          argon2_time_cost=1, argon2_parallelism=1)

    def test_argon2_memory_cost_too_high_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(kdf="argon2id", argon2_memory_cost_kib=8 * 1024 * 1024 + 1,
                          argon2_time_cost=1, argon2_parallelism=1)

    def test_argon2_time_cost_too_low_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(kdf="argon2id", argon2_memory_cost_kib=8192,
                          argon2_time_cost=0, argon2_parallelism=1)

    def test_argon2_time_cost_too_high_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(kdf="argon2id", argon2_memory_cost_kib=8192,
                          argon2_time_cost=11, argon2_parallelism=1)

    def test_argon2_parallelism_too_low_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(kdf="argon2id", argon2_memory_cost_kib=8192,
                          argon2_time_cost=1, argon2_parallelism=0)

    def test_argon2_parallelism_too_high_rejected(self):
        with self.assertRaises(InvalidLuggageParamsError):
            LuggageParams(kdf="argon2id", argon2_memory_cost_kib=8192,
                          argon2_time_cost=1, argon2_parallelism=9)

    def test_tampered_argon2_field_fails_cleanly_not_hang(self):
        """A params row claiming kdf='argon2id' but with a garbage (wrong-typed) argon2
        field must raise InvalidLuggageParamsError quickly, not hang or crash unexpectedly."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, kdf="argon2id",
                                    **self.fast_argon2_kwargs, format_version=1):
                pass

            conn = sqlite3.connect(path)
            try:
                cur = conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,))
                (row,) = cur.fetchone()
                param_dict = json.loads(row)
                # Corrupt the time cost field with a non-numeric, non-range-checkable value.
                param_dict["argon2_time_cost"] = "not-a-number"
                new_row = json.dumps(param_dict).encode("utf-8")
                conn.execute("UPDATE token_store SET token=? WHERE id=?",
                            (new_row, Luggage.params_id))
                conn.commit()
            finally:
                conn.close()

            import time
            start = time.time()
            with self.assertRaises(InvalidLuggageParamsError):
                Luggage(path=path, passphrase=password)
            elapsed = time.time() - start
            self.assertLess(elapsed, 5, "opening with a tampered argon2 field should fail quickly")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_tampered_missing_argon2_field_raises_invalid_params(self):
        """A params row claiming kdf='argon2id' with an argon2 field removed entirely is
        rejected as corrupted/tampered params, not silently defaulted: unlike
        format_version/kdf themselves (where "absent" is a legitimate state meaning "an old
        file predating this field"), dumps() always writes the argon2_* fields whenever
        kdf=="argon2id", so a missing one here can only mean corruption or tampering. loads()
        requires them (not param_dict.get(...)) specifically when kdf=="argon2id"."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, kdf="argon2id",
                                    **self.fast_argon2_kwargs, format_version=1):
                pass

            conn = sqlite3.connect(path)
            try:
                cur = conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,))
                (row,) = cur.fetchone()
                param_dict = json.loads(row)
                del param_dict["argon2_parallelism"]
                new_row = json.dumps(param_dict).encode("utf-8")
                conn.execute("UPDATE token_store SET token=? WHERE id=?",
                            (new_row, Luggage.params_id))
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(InvalidLuggageParamsError):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)


def _make_legacy_fixture(password):
    """Build a "legacy-format" fixture: a normal luggage whose params row (id=-1) has been
    replaced with a directly-pickled LuggageParams object, mimicking pre-3.1.0 files that
    stored params via pickle instead of JSON.

    format_version 1 because that is what a pre-3.1.0 file always is: the legacy (pickled)
    params path always reconstructs a plain format_version 1 / pbkdf2 LuggageParams, and
    format_version 1 never has a keyslot row - a fixture carrying one would be exactly the
    params-row/keyslot-row inconsistency _open refuses to open (and rightly so)."""
    path = _tmp_lug_path()
    with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2",
                            allow_pbkdf2=True):
        pass

    conn = sqlite3.connect(path)
    try:
        params = LuggageParams()
        # Recompute the master fernet's key material based on these (possibly different)
        # params so the file stays internally consistent: re-derive using the *same* params
        # that were used originally is simplest, so just read the existing ones out first.
        cur = conn.cursor()
        cur.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,))
        (existing_json,) = cur.fetchone()
        existing_params = LuggageParams.loads(existing_json)
        pickled = pickle.dumps(existing_params)
        conn.execute(
            "UPDATE token_store SET token=? WHERE id=?",
            (pickled, Luggage.params_id))
        conn.commit()
    finally:
        conn.close()
    return path


class TestCreateNewPbkdf2Guard(unittest.TestCase):
    """create_new(kdf="pbkdf2") is deprecated and refused by default - see ROADMAP.md's
    Interface section follow-up item. Scoped to CREATING a new Luggage only: an existing
    pbkdf2 Luggage's open/change_passphrase/upgrade_format paths are covered elsewhere
    (TestArgon2idKdf, TestFormatVersion) and are unaffected by this guard."""

    def test_pbkdf2_always_raises_no_override_possible(self):
        """Unlike the earlier allow_pbkdf2=True escape hatch (removed), there is no longer
        any way to create a new pbkdf2 Luggage through the public API at all."""
        path = _tmp_lug_path()
        with self.assertRaises(InvalidLuggageParamsError):
            Luggage.create_new(path=path, passphrase=_random_password(), kdf="pbkdf2")
        # Refused before any file is left behind.
        self.assertFalse(os.path.exists(path))

    def test_allow_pbkdf2_parameter_no_longer_exists(self):
        """create_new() must reject allow_pbkdf2 as an unexpected keyword argument - not a
        silently-ignored no-op, an outright TypeError, confirming the parameter is gone."""
        path = _tmp_lug_path()
        with self.assertRaises(TypeError):
            Luggage.create_new(path=path, passphrase=_random_password(), kdf="argon2id",
                               allow_pbkdf2=True, **TestArgon2idKdf.fast_argon2_kwargs)
        self.assertFalse(os.path.exists(path))

    def test_bare_default_still_argon2id_without_needing_allow_flag(self):
        """The common case (no kdf argument at all) must never need allow_pbkdf2 or trigger
        any warning - only an EXPLICIT kdf="pbkdf2" request is gated."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error")
                with Luggage.create_new(path=path, passphrase=password) as l:
                    self.assertEqual(l.params.kdf, "argon2id")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_existing_pbkdf2_luggage_opens_without_guard(self):
        """The guard lives only in create_new/upgrade_format's kdf kwarg - simply OPENING an
        existing pbkdf2 Luggage must always keep working without ever needing allow_pbkdf2,
        since that doesn't go through either path at all."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.kdf, "pbkdf2")
                self.assertEqual(l.secrets["k"], "v")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_passphrase_and_upgrade_format_default_off_pbkdf2(self):
        """Owner's request: change_passphrase and upgrade_format's own DEFAULTS (no kdf/params
        override) now also try to use the library's current strongest kdf, same as create_new
        - an existing pbkdf2 Luggage does NOT stay on pbkdf2 through a bare passphrase change
        or format upgrade any more, unlike before this change."""
        old_password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=old_password) as l:
                self.assertEqual(l.params.kdf, "pbkdf2")
                l.change_passphrase(new_password)
                self.assertEqual(l.params.kdf, "argon2id")
                l.upgrade_format(new_password)
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.params.kdf, "argon2id")

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_passphrase_and_upgrade_format_can_still_be_told_to_keep_pbkdf2(self):
        """Escape hatches for whoever genuinely needs to stay on pbkdf2 through a re-key or
        format upgrade: change_passphrase's explicit params= (LuggageParams itself is never
        gated - see ROADMAP.md) and upgrade_format's kdf="pbkdf2" + allow_pbkdf2=True (same
        guard as create_new)."""
        old_password = _random_password()
        mid_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=old_password) as l:
                l.change_passphrase(mid_password, params=LuggageParams(
                    format_version=l.params.format_version, kdf="pbkdf2"))
                self.assertEqual(l.params.kdf, "pbkdf2")

            # upgrade_format keeps the same (current) passphrase - it has no "new passphrase"
            # concept, unlike change_passphrase above.
            with Luggage(path=path, passphrase=mid_password) as l:
                l.upgrade_format(mid_password, kdf="pbkdf2", allow_pbkdf2=True)
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.params.kdf, "pbkdf2")

            with Luggage(path=path, passphrase=mid_password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_upgrade_format_pbkdf2_without_allow_flag_raises(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass

            with Luggage(path=path, passphrase=password) as l:
                with self.assertRaises(InvalidLuggageParamsError):
                    l.upgrade_format(password, kdf="pbkdf2")
                # Refused before anything was changed.
                self.assertEqual(l.params.format_version, 1)
                self.assertEqual(l.params.kdf, "pbkdf2")
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestCreateNewRefusesFormatVersion1(unittest.TestCase):
    """create_new(format_version=1) is refused outright - see ROADMAP.md's pbkdf2/v1
    security-posture-tightening entry. Scoped to CREATING a new Luggage only: an existing
    format_version 1 Luggage's open/change_passphrase/upgrade_format paths are unaffected
    (TestFormatVersion, TestUpgradeFormat)."""

    def test_format_version_1_always_raises(self):
        path = _tmp_lug_path()
        with self.assertRaises(InvalidLuggageParamsError):
            Luggage.create_new(path=path, passphrase=_random_password(), format_version=1)
        # Refused before any file is left behind.
        self.assertFalse(os.path.exists(path))

    def test_bare_default_still_format_version_1_unaffected(self):
        """The common case (no format_version argument at all) must never be refused - only
        an EXPLICIT format_version=1 request is."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password,
                                    **TestArgon2idKdf.fast_argon2_kwargs) as l:
                self.assertNotEqual(l.params.format_version, 1)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_existing_format_version_1_luggage_unaffected(self):
        """The guard lives only in create_new's format_version kwarg - opening/re-keying/
        upgrading an EXISTING format_version 1 Luggage must always keep working."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 1)
                self.assertEqual(l.secrets["k"], "v")
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestLegacyHardening(unittest.TestCase):
    """Hardening item 5."""

    def test_normal_open_fails_on_pickled_params(self):
        password = _random_password()
        path = _make_legacy_fixture(password)
        try:
            with self.assertRaises(InvalidLuggageParamsError):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_legacy_open_succeeds_and_migrates_to_json(self):
        password = _random_password()
        path = _make_legacy_fixture(password)
        try:
            with warnings.catch_warnings(record=True):
                warnings.simplefilter("always")
                with Luggage(path=path, passphrase=password, legacy=True) as l:
                    _ = l.secrets

            # Row should now start with b"{" (JSON), i.e. migrated.
            conn = sqlite3.connect(path)
            try:
                cur = conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,))
                (row,) = cur.fetchone()
            finally:
                conn.close()
            self.assertTrue(row.startswith(b"{"), f"expected migrated JSON row, got {row[:20]!r}")

            # A subsequent normal (non-legacy) open must now work.
            with Luggage(path=path, passphrase=password) as l2:
                _ = l2.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_legacy_open_emits_deprecation_warning(self):
        password = _random_password()
        path = _make_legacy_fixture(password)
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                with Luggage(path=path, passphrase=password, legacy=True):
                    pass
            self.assertTrue(
                any(issubclass(w.category, DeprecationWarning) for w in caught),
                "legacy=True should emit a DeprecationWarning")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_malicious_pickle_payload_rejected(self):
        """A pickle payload attempting code execution via __reduce__ must be rejected by the
        RestrictedUnpickler, not executed."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True):
                pass

            class Evil:
                def __reduce__(self):
                    return (eval, ("1+1",))

            malicious_pickle = pickle.dumps(Evil())

            conn = sqlite3.connect(path)
            try:
                conn.execute(
                    "UPDATE token_store SET token=? WHERE id=?",
                    (malicious_pickle, Luggage.params_id))
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(InvalidLuggageParamsError):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    Luggage(path=path, passphrase=password, legacy=True)
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestLegacyRegressionAnchor(unittest.TestCase):
    """Regression anchor: a "legacy-format" (pre-3.1.0-style, pickled params) fixture must
    keep opening correctly via legacy=True. This is meant to catch any future change that
    accidentally breaks backward compatibility with pre-3.1.0 files.
    """

    def test_legacy_fixture_still_opens(self):
        password = _random_password()
        path = _make_legacy_fixture(password)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                with Luggage(path=path, passphrase=password, legacy=True) as l:
                    l.secrets["k"] = "v"
                    self.assertEqual(l.secrets["k"], "v")
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestRealBinaryFixtures(unittest.TestCase):
    """Item 14: genuine backward-compatibility fixtures.

    TestLegacyRegressionAnchor above (and the params-tampering tests elsewhere in this file)
    synthesize their "legacy" fixtures at test time, using the CURRENT code to pickle a
    CURRENT LuggageParams instance and then unpickle it back. That only self-certifies "the
    current code round-trips with itself" - it does not prove an actual file produced by an
    older release still opens, which is the core promise of this whole hardening project
    ("every .lug file that opens today must keep opening, with the same secrets, forever").

    test/fixtures/legacy_v0_3.0.3.lug and test/fixtures/v1_3.1.0.lug are REAL .lug files,
    generated once (not regenerated by this test suite) by actually running cryptoluggage
    3.0.3 and 3.1.0 respectively, checked out via `git worktree` from commits e2c2e48 (3.0.3,
    the last pre-JSON-params release - pickled params, genuinely the format --legacy exists
    for) and 011c0f5 (3.1.0, the first JSON-params release - today's format_version 1, which
    has not changed shape since). Both fixtures contain the same known secrets/file content
    under a known fixed passphrase.

    IMPORTANT: fixtures are always copied to a temp path before being opened.
    Luggage(..., legacy=True) rewrites the params row to JSON in place on a successful open
    - opening the committed fixture directly would silently mutate the checked-in file on
    the very first test run.
    """

    KNOWN_SECRETS = {
        "site1": "user:me\npass:hunter2",
        "empty": "",
        "unicode": "héllo wörld 日本語",
    }

    def _copy_fixture(self, name):
        src = os.path.join(FIXTURES_DIR, name)
        fd, dst = tempfile.mkstemp(suffix=".lug")
        os.close(fd)
        os.remove(dst)
        shutil.copy2(src, dst)
        return dst

    def test_legacy_v0_3_0_3_fixture_opens_and_matches_known_contents(self):
        path = self._copy_fixture("legacy_v0_3.0.3.lug")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                with Luggage(path=path, passphrase="fixture-test-password-303",
                            legacy=True) as l:
                    self.assertEqual(dict(l.secrets), self.KNOWN_SECRETS)
                    self.assertEqual(
                        l.encrypted_fs.get_node("/a/local.txt", load_contents=True),
                        b"hello from 3.0.3 fixture")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_v1_3_1_0_fixture_opens_and_matches_known_contents(self):
        path = self._copy_fixture("v1_3.1.0.lug")
        try:
            with Luggage(path=path, passphrase="fixture-test-password-310") as l:
                self.assertEqual(l.params.format_version, 1)
                self.assertEqual(dict(l.secrets), self.KNOWN_SECRETS)
                self.assertEqual(
                    l.encrypted_fs.get_node("/a/local.txt", load_contents=True),
                    b"hello from 3.1.0 fixture")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_v1_3_1_0_fixture_upgrade_format_round_trip(self):
        """The genuine 3.1.0 fixture can also be upgraded to v2 (item 10) and still reads
        back correctly afterward."""
        path = self._copy_fixture("v1_3.1.0.lug")
        expected = {name: _v2_wrap_flat_secret(name, value)
                    for name, value in self.KNOWN_SECRETS.items()}
        try:
            with Luggage(path=path, passphrase="fixture-test-password-310") as l:
                l.upgrade_format("fixture-test-password-310")
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(dict(l.secrets), expected)
                self.assertEqual(
                    l.encrypted_fs.get_node("/a/local.txt", load_contents=True),
                    b"hello from 3.1.0 fixture")

            with Luggage(path=path, passphrase="fixture-test-password-310") as l2:
                self.assertEqual(l2.params.format_version, 2)
                self.assertEqual(dict(l2.secrets), expected)
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestLegacyCliSandboxGuard(unittest.TestCase):
    """Hardening item 17: `cl open --legacy` is refused directly on the host (CLI-only
    change, __main__.py). It's mostly not unit-testable (the real fix is running the
    migration in a network-disabled Docker container - verified manually, not here), but
    two things are worth pinning as regression tests:

      (a) the underlying Python API, Luggage(..., legacy=True), is untouched by this item
          and still works exactly as covered by TestLegacyHardening/TestLegacyRegressionAnchor
          above;
      (b) the CLI's `open` subparser still accepts a `--legacy` flag (so scripts/docs
          referencing it don't start erroring at argument-parsing time), and passing it
          makes __main__() exit immediately (sys.exit(-1)) without ever prompting for a
          passphrase or touching the filesystem.
    """

    def test_legacy_python_api_still_works_underneath_the_cli_guard(self):
        """(a) above: re-confirm the Python API path this CLI guard sits on top of is
        unaffected. (Largely redundant with TestLegacyRegressionAnchor; kept here as an
        explicit "item 17 didn't touch luggage.py" pin.)"""
        password = _random_password()
        path = _make_legacy_fixture(password)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                with Luggage(path=path, passphrase=password, legacy=True) as l:
                    _ = l.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_open_legacy_flag_still_accepted_by_argparse(self):
        """The --legacy flag must still be a valid argument to `open` (store_true) - only
        its handler changed, not the parser."""
        import cryptoluggage.__main__ as main_module

        with unittest.mock.patch.object(sys, "argv", ["cl", "open", "/nonexistent/path.lug", "--legacy"]):
            with unittest.mock.patch("getpass.getpass",
                                     side_effect=AssertionError(
                                         "getpass.getpass() must not be called when --legacy "
                                         "is passed: the CLI should refuse before prompting")):
                with self.assertRaises(SystemExit) as cm:
                    main_module.__main__()
                self.assertEqual(cm.exception.code, -1)

    def test_cli_open_legacy_exits_before_touching_filesystem(self):
        """--legacy must be refused before Luggage() is ever constructed - no file should
        be touched, existent or not."""
        import cryptoluggage.__main__ as main_module

        path = _tmp_lug_path()  # guaranteed not to exist
        self.assertFalse(os.path.exists(path))
        try:
            with unittest.mock.patch.object(sys, "argv", ["cl", "open", path, "--legacy"]):
                with unittest.mock.patch.object(
                        main_module.cryptoluggage, "Luggage",
                        side_effect=AssertionError("Luggage(...) must not be constructed "
                                                    "when --legacy is refused at the CLI")):
                    with self.assertRaises(SystemExit) as cm:
                        main_module.__main__()
                    self.assertEqual(cm.exception.code, -1)
            self.assertFalse(os.path.exists(path))
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestJsonSecretsAndTree(unittest.TestCase):
    """Hardening item 9: format_version >= 2 Luggages serialize the secrets dict and the
    encrypted filesystem tree as JSON instead of pickle. format_version 1 (or absent) keeps
    pickling forever, unconditionally - both directions are pinned here."""

    def _raw_row(self, path, token_id):
        conn = sqlite3.connect(path)
        try:
            cur = conn.cursor()
            cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
            row = cur.fetchone()
            return row[0] if row else None
        finally:
            conn.close()

    def _set_raw_row(self, path, token_id, token_bytes):
        conn = sqlite3.connect(path)
        try:
            conn.execute("UPDATE token_store SET token=? WHERE id=?", (token_bytes, token_id))
            conn.commit()
        finally:
            conn.close()

    # --- regression for the create_new() initial-write bug fixed alongside item 9 ---------

    def test_v2_fresh_empty_luggage_reopens_correctly(self):
        """A freshly created v2 Luggage, with no secrets/files ever added, must still close
        and reopen correctly. create_new()'s initial empty-root/empty-secrets write used to
        unconditionally pickle those rows regardless of format_version, which would break
        every fresh v2 (now v2) Luggage on first open."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertEqual(l.params.format_version, 2)

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(dict(l.secrets), {})
                self.assertEqual(list(l.encrypted_fs.root.children), [])
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- full v2 round trip, including unicode/multiline/empty/binary payloads ------------

    def test_v2_round_trip_secrets_and_tree(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["unicode"] = _v2_wrap_flat_secret(
                    "unicode", "héllo wörld 日本語 emoji \U0001F600")
                l.secrets["multiline"] = _v2_wrap_flat_secret(
                    "multiline", "line1\nline2\r\nline3\ttabbed")
                l.secrets["empty"] = _v2_wrap_flat_secret("empty", "")
                l.secrets["plain"] = _v2_wrap_flat_secret("plain", "s3cr3t")

                binary_dir = tempfile.mkdtemp()
                try:
                    empty_path = os.path.join(binary_dir, "empty.bin")
                    with open(empty_path, "wb") as f:
                        pass
                    binary_path = os.path.join(binary_dir, "binary.bin")
                    with open(binary_path, "wb") as f:
                        f.write(bytes(range(256)) * 4)
                    unicode_path = os.path.join(binary_dir, "unicode.txt")
                    with open(unicode_path, "wb") as f:
                        f.write("héllo 日本語\nmultiline\n".encode("utf-8"))

                    l.encrypted_fs["/top.txt"] = __file__
                    l.encrypted_fs["/a/b/c/empty.bin"] = empty_path
                    l.encrypted_fs["/a/b/binary.bin"] = binary_path
                    l.encrypted_fs["/a/unicode.txt"] = unicode_path
                finally:
                    pass

                with open(empty_path, "rb") as f:
                    expected_empty = f.read()
                with open(binary_path, "rb") as f:
                    expected_binary = f.read()
                with open(unicode_path, "rb") as f:
                    expected_unicode = f.read()
                with open(__file__, "rb") as f:
                    expected_top = f.read()

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(dict(l.secrets), {
                    "unicode": _v2_wrap_flat_secret(
                        "unicode", "héllo wörld 日本語 emoji \U0001F600"),
                    "multiline": _v2_wrap_flat_secret(
                        "multiline", "line1\nline2\r\nline3\ttabbed"),
                    "empty": _v2_wrap_flat_secret("empty", ""),
                    "plain": _v2_wrap_flat_secret("plain", "s3cr3t"),
                })
                self.assertEqual(l.encrypted_fs["/top.txt"], expected_top)
                self.assertEqual(l.encrypted_fs["/a/b/c/empty.bin"], expected_empty)
                self.assertEqual(l.encrypted_fs["/a/b/binary.bin"], expected_binary)
                self.assertEqual(l.encrypted_fs["/a/unicode.txt"], expected_unicode)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(binary_dir):
                import shutil
                shutil.rmtree(binary_dir, ignore_errors=True)

    # --- on-disk verification: v2 rows are actually JSON, not pickle ----------------------

    def test_v2_secrets_and_tree_items_are_json_on_disk(self):
        """format_version 2 has no fixed secrets_id/root_folder_id row at all (those are
        v1's scheme) - "secrets"/"tree" are logical items resolved through the central
        index (see CentralIndex), and _v2_read_item returns their raw decrypted payload."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
                l.encrypted_fs["/a.txt"] = __file__

            with Luggage(path=path, passphrase=password) as l:
                secrets_plaintext = l._v2_read_item("secrets", BLOCK_CONTENT_TYPE_SECRETS)
                root_plaintext = l._v2_read_item("tree", BLOCK_CONTENT_TYPE_TREE)

                # Must be valid JSON...
                decoded_secrets = json.loads(secrets_plaintext.decode("utf-8"))
                decoded_root = json.loads(root_plaintext.decode("utf-8"))
                self.assertEqual(decoded_secrets, {"k": _v2_wrap_flat_secret("k", "v").to_jsonable()})
                self.assertEqual(decoded_root["type"], "dir")

                # ...and specifically NOT a valid pickle stream.
                for plaintext in (secrets_plaintext, root_plaintext):
                    with self.assertRaises(Exception):
                        pickle.loads(plaintext)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_v1_secrets_and_root_rows_are_still_pickle_on_disk(self):
        """Explicit pin: v1 behavior is completely unchanged by item 9 - the id=-2/-3 rows,
        decrypted, are NOT valid JSON (still pickle)."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"
                l.encrypted_fs["/a.txt"] = __file__

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 1)
                secrets_token = self._raw_row(path, Luggage.secrets_id)
                root_token = self._raw_row(path, Luggage.root_folder_id)

                secrets_plaintext = l.decrypt_row(Luggage.secrets_id, secrets_token)
                root_plaintext = l.decrypt_row(Luggage.root_folder_id, root_token)

                for plaintext in (secrets_plaintext, root_plaintext):
                    with self.assertRaises((json.JSONDecodeError, UnicodeDecodeError)):
                        json.loads(plaintext.decode("utf-8"))

                # Still valid pickle, and pickle.loads recovers the original objects.
                decoded_secrets = pickle.loads(secrets_plaintext)
                self.assertEqual(dict(decoded_secrets), {"k": "v"})
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- tampered JSON payload raising BadPasswordOrCorruptedException, format_version 2 ----
    #
    # See TestV2PublicAPI's test_check_v2_tampered_content_row_raises_bad_password (via
    # check(), not open() - format_version 2 never eagerly decrypts secrets/tree at open
    # time the way v1 did, so the v2-era "tampering raises on open()" shape doesn't carry
    # over; check() is the equivalent entry point for v2).

    # --- change_passphrase preserves JSON-based secrets/tree -------------------------------

    def test_v2_change_passphrase_preserves_json_secrets_and_tree(self):
        password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = _v2_wrap_flat_secret("k1", "v1")
                l.secrets["unicode"] = _v2_wrap_flat_secret("unicode", "héllo 日本語")
                l.encrypted_fs["/a/b.txt"] = __file__

            with open(__file__, "rb") as f:
                expected = f.read()

            expected_secrets = {"k1": _v2_wrap_flat_secret("k1", "v1"),
                               "unicode": _v2_wrap_flat_secret("unicode", "héllo 日本語")}

            with Luggage(path=path, passphrase=password) as l:
                l.change_passphrase(new_password)
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(dict(l.secrets), expected_secrets)
                self.assertEqual(l.encrypted_fs["/a/b.txt"], expected)

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(dict(l.secrets), expected_secrets)
                self.assertEqual(l.encrypted_fs["/a/b.txt"], expected)

                # The rows are still JSON after re-key (change_passphrase only re-encrypts
                # opaque bytes; it does not touch dumps()/read_from_db).
                secrets_plaintext = l._v2_read_item("secrets", BLOCK_CONTENT_TYPE_SECRETS)
                json.loads(secrets_plaintext.decode("utf-8"))  # must not raise
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestUpgradeFormat(unittest.TestCase):
    """Luggage.upgrade_format (explicit, in-place, same-passphrase v1 -> v2 migration,
    repointed from 1 -> 4 on 2026-10-10 when the original format_version 2 was removed -
    see ROADMAP.md; that redesign was itself renumbered from 4 to 2 on 2026-10-13, for
    numbering continuity). Re-derives key material fresh from the passed-in passphrase, runs
    entirely inside one sqlite transaction with rollback on any failure, converts each
    plain-string secret losslessly to a flat model.Secret, copies file-content rows into
    format_version 2's node/block storage, and builds the central index that format_version
    1 never had."""

    def _raw_row(self, path, token_id):
        conn = sqlite3.connect(path)
        try:
            cur = conn.cursor()
            cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
            row = cur.fetchone()
            return row[0] if row else None
        finally:
            conn.close()

    def _set_raw_row(self, path, token_id, token_bytes):
        conn = sqlite3.connect(path)
        try:
            conn.execute("UPDATE token_store SET token=? WHERE id=?", (token_bytes, token_id))
            conn.commit()
        finally:
            conn.close()

    def _make_v1_with_secrets_and_tree(self, path, password):
        """Create a format_version 1 Luggage at path with a representative set of secrets
        (unicode, multiline, empty-string) and a nested directory tree (including an empty
        file and a binary file), inserted via insert_disk_file. Returns
        (secrets_dict, {virtual_path: expected_bytes}, tmp_dir_to_clean_up)."""
        secrets_in = {
            "unicode": "héllo wörld 日本語 emoji \U0001F600",
            "multiline": "line1\nline2\r\nline3\ttabbed",
            "empty": "",
            "plain": "s3cr3t",
        }
        tmp_dir = tempfile.mkdtemp()
        empty_path = os.path.join(tmp_dir, "empty.bin")
        with open(empty_path, "wb"):
            pass
        binary_path = os.path.join(tmp_dir, "binary.bin")
        with open(binary_path, "wb") as f:
            f.write(bytes(range(256)) * 4)
        text_path = os.path.join(tmp_dir, "text.txt")
        with open(text_path, "wb") as f:
            f.write("hello world\n".encode("utf-8"))

        with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
            self.assertEqual(l.params.format_version, 1)
            for k, v in secrets_in.items():
                l.secrets[k] = v
            l.encrypted_fs.insert_disk_file("/top.txt", text_path)
            l.encrypted_fs.insert_disk_file("/a/b/empty.bin", empty_path)
            l.encrypted_fs.insert_disk_file("/a/c/binary.bin", binary_path)

        expected_files = {}
        for vpath, disk_path in (("/top.txt", text_path), ("/a/b/empty.bin", empty_path),
                                 ("/a/c/binary.bin", binary_path)):
            with open(disk_path, "rb") as f:
                expected_files[vpath] = f.read()
        return secrets_in, expected_files, tmp_dir

    @staticmethod
    def _expected_v2_secrets(secrets_in: dict) -> dict:
        """upgrade_format()'s lossless string -> flat model.Secret mapping (see its own
        docstring) - one Secret per name, one Identity, one "value" field."""
        return {name: _v2_wrap_flat_secret(name, value) for name, value in secrets_in.items()}

    def test_full_upgrade_round_trip(self):
        password = _random_password()
        path = _tmp_lug_path()
        tmp_dir = None
        try:
            secrets_in, expected_files, tmp_dir = self._make_v1_with_secrets_and_tree(path, password)
            expected_secrets = self._expected_v2_secrets(secrets_in)

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 1)
                l.upgrade_format(password)
                self.assertEqual(l.params.format_version, 2)
                # Readable from the still-open object, right after the upgrade.
                self.assertEqual(dict(l.secrets), expected_secrets)
                for vpath, expected in expected_files.items():
                    self.assertEqual(l.encrypted_fs[vpath], expected)

            # Readable after closing and reopening from disk.
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(l2.params.format_version, 2)
                self.assertEqual(dict(l2.secrets), expected_secrets)
                for vpath, expected in expected_files.items():
                    self.assertEqual(l2.encrypted_fs[vpath], expected)
                self.assertEqual(l2.check()["format_version"], 2)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if tmp_dir and os.path.isdir(tmp_dir):
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_wrong_passphrase_raises_and_stays_v1(self):
        password = _random_password()
        wrong_password = _random_password()
        path = _tmp_lug_path()
        tmp_dir = None
        try:
            secrets_in, expected_files, tmp_dir = self._make_v1_with_secrets_and_tree(path, password)
            params_row_before = self._raw_row(path, Luggage.params_id)

            with Luggage(path=path, passphrase=password) as l:
                with self.assertRaises(BadPasswordOrCorruptedException):
                    l.upgrade_format(wrong_password)
                # The still-open object's in-memory state is unaffected.
                self.assertEqual(l.params.format_version, 1)
                self.assertEqual(dict(l.secrets), secrets_in)
                for vpath, expected in expected_files.items():
                    self.assertEqual(l.encrypted_fs[vpath], expected)

            # On-disk: the transaction really rolled back - params row byte-for-byte
            # unchanged.
            self.assertEqual(self._raw_row(path, Luggage.params_id), params_row_before)

            # A fresh open with the correct passphrase confirms the file is still a fully
            # intact, readable format_version 1 Luggage.
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(l2.params.format_version, 1)
                self.assertEqual(dict(l2.secrets), secrets_in)
                for vpath, expected in expected_files.items():
                    self.assertEqual(l2.encrypted_fs[vpath], expected)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if tmp_dir and os.path.isdir(tmp_dir):
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_upgrade_already_v2_raises_and_nothing_changes(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_secret("v")
                l.encrypted_fs["/a.txt"] = __file__

            with Luggage(path=path, passphrase=password) as l:
                secrets_before = dict(l.secrets)
                with self.assertRaises(InvalidLuggageParamsError):
                    l.upgrade_format(password)
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(dict(l.secrets), secrets_before)
                with open(__file__, "rb") as f:
                    self.assertEqual(l.encrypted_fs["/a.txt"], f.read())
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_upgraded_secrets_are_structured_not_pickled_or_plain_strings(self):
        password = _random_password()
        path = _tmp_lug_path()
        tmp_dir = None
        try:
            secrets_in, expected_files, tmp_dir = self._make_v1_with_secrets_and_tree(path, password)
            expected_secrets = self._expected_v2_secrets(secrets_in)

            with Luggage(path=path, passphrase=password) as l:
                l.upgrade_format(password)
                for name, secret in l.secrets.items():
                    self.assertIsInstance(secret, model.Secret)
                self.assertEqual(dict(l.secrets), expected_secrets)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if tmp_dir and os.path.isdir(tmp_dir):
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_upgraded_central_index_present_and_valid(self):
        password = _random_password()
        path = _tmp_lug_path()
        tmp_dir = None
        try:
            secrets_in, expected_files, tmp_dir = self._make_v1_with_secrets_and_tree(path, password)

            with Luggage(path=path, passphrase=password) as l:
                l.upgrade_format(password)
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                content_item_ids = {l.encrypted_fs.get_node(vpath).token_id
                                   for vpath in expected_files}
                self.assertTrue(content_item_ids.issubset(set(index.items)))
                # Must not raise.
                self.assertEqual(l.check()["format_version"], 2)

            # Reopening verifies the index against disk automatically for format_version 2;
            # it must succeed without raising.
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(l2.params.format_version, 2)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if tmp_dir and os.path.isdir(tmp_dir):
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_upgrade_with_argon2id_kdf(self):
        """Uses TestArgon2idKdf.fast_argon2_kwargs (small/fast params) to keep this test
        quick, same pattern as the rest of the suite."""
        password = _random_password()
        path = _tmp_lug_path()
        tmp_dir = None
        try:
            secrets_in, expected_files, tmp_dir = self._make_v1_with_secrets_and_tree(path, password)
            expected_secrets = self._expected_v2_secrets(secrets_in)

            with Luggage(path=path, passphrase=password) as l:
                l.upgrade_format(password, kdf="argon2id", **TestArgon2idKdf.fast_argon2_kwargs)
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.params.kdf, "argon2id")
                self.assertEqual(dict(l.secrets), expected_secrets)

            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(l2.params.format_version, 2)
                self.assertEqual(l2.params.kdf, "argon2id")
                self.assertEqual(dict(l2.secrets), expected_secrets)
                for vpath, expected in expected_files.items():
                    self.assertEqual(l2.encrypted_fs[vpath], expected)

            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=_random_password()) as l3:
                    _ = l3.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)
            if tmp_dir and os.path.isdir(tmp_dir):
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_corrupted_row_aborts_and_leaves_v1_intact(self):
        """Simulate a crash/corruption mid-upgrade by tampering with one file-content token's
        raw bytes before calling upgrade_format: decrypting it must fail, upgrade_format must
        raise, and the rollback must leave the Luggage exactly as it was (still format_version
        1, params row byte-for-byte unchanged, every OTHER row still readable). Also the
        _clone_node fix (found by an Opus-model audit, 2026-10-10): a missing/corrupted
        content row must raise, never silently synthesize an empty file - see
        TestUpgradeToV2ClonesNodeBug below for the narrower, missing-row version of this."""
        password = _random_password()
        path = _tmp_lug_path()
        tmp_dir = None
        try:
            secrets_in, expected_files, tmp_dir = self._make_v1_with_secrets_and_tree(path, password)

            with Luggage(path=path, passphrase=password) as l:
                corrupt_id = l.encrypted_fs.get_node("/a/c/binary.bin").token_id

            corrupt_token_before = self._raw_row(path, corrupt_id)
            tampered = bytearray(corrupt_token_before)
            tampered[-1] ^= 0xFF
            self._set_raw_row(path, corrupt_id, bytes(tampered))

            params_row_before = self._raw_row(path, Luggage.params_id)

            with Luggage(path=path, passphrase=password) as l:
                # Opening still succeeds: format_version 1's __init__ only verifies the
                # secrets/root rows, not individual file-content rows.
                self.assertEqual(l.params.format_version, 1)
                with self.assertRaises(BadPasswordOrCorruptedException):
                    l.upgrade_format(password)
                self.assertEqual(l.params.format_version, 1)

            # On-disk: nothing was committed - params row untouched, the corrupted row
            # untouched (not further mangled).
            self.assertEqual(self._raw_row(path, Luggage.params_id), params_row_before)
            self.assertEqual(self._raw_row(path, corrupt_id), bytes(tampered))

            # Everything else is still fully intact and readable as format_version 1.
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(l2.params.format_version, 1)
                self.assertEqual(dict(l2.secrets), secrets_in)
                for vpath, expected in expected_files.items():
                    if vpath == "/a/c/binary.bin":
                        continue
                    self.assertEqual(l2.encrypted_fs[vpath], expected)
                with self.assertRaises(BadPasswordOrCorruptedException):
                    _ = l2.encrypted_fs["/a/c/binary.bin"]
        finally:
            if os.path.exists(path):
                os.remove(path)
            if tmp_dir and os.path.isdir(tmp_dir):
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_upgrade_missing_content_row_raises_not_silently_empty(self):
        """The _clone_node bug found by an Opus-model audit (2026-10-10): a file whose
        content row is missing entirely (not just corrupted) must raise
        BadPasswordOrCorruptedException, never silently synthesize an empty file - see
        upgrade_format's/_upgrade_to_v2's own docstring."""
        password = _random_password()
        path = _tmp_lug_path()
        tmp_dir = None
        try:
            secrets_in, expected_files, tmp_dir = self._make_v1_with_secrets_and_tree(path, password)
            with Luggage(path=path, passphrase=password) as l:
                missing_id = l.encrypted_fs.get_node("/a/c/binary.bin").token_id
            conn = sqlite3.connect(path)
            conn.execute("DELETE FROM token_store WHERE id = ?", (missing_id,))
            conn.commit()
            conn.close()

            with Luggage(path=path, passphrase=password) as l:
                with self.assertRaises(BadPasswordOrCorruptedException):
                    l.upgrade_format(password)
                self.assertEqual(l.params.format_version, 1)

            # The original (still format_version 1) Luggage is untouched by the failed
            # attempt.
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(l2.params.format_version, 1)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if tmp_dir and os.path.isdir(tmp_dir):
                import shutil
                shutil.rmtree(tmp_dir, ignore_errors=True)


class TestMemoryHygiene(unittest.TestCase):
    """Hardening item 11: redacted reprs (Secret.__repr__, SecretsDict.__repr__/__str__) and
    passphrase capture as bytes/bytearray instead of str (Passphrase type alias,
    _derive_master_key_bytes, Luggage.__init__/create_new/change_passphrase/upgrade_format,
    LuggageFernet/LuggageAEAD.key_from_password, and the CLI's zero_bytearray helper)."""

    def test_secret_repr_redacts_identity_field_values_but_keeps_site_and_field_names(self):
        secret_password = "th1s-is-th3-s3cr3t-c0nt3nt5"
        secret = model.Secret(type_or_site="my secret site", identities=[
            model.Identity(fields={"username": "alice", "password": secret_password},
                           attachments=[model.Attachment(name="id_rsa", type="ssh_private_key",
                                                         item_id="abc123")])])
        r = repr(secret)
        self.assertNotIn(secret_password, r)
        self.assertNotIn("alice", r)
        self.assertIn("<values redacted>", r)
        self.assertIn("my secret site", r)
        self.assertIn("'username'", r)
        self.assertIn("'password'", r)
        self.assertIn("id_rsa", r)  # attachment names are not secret values, kept visible

    def test_secret_jsonable_round_trips(self):
        secret = model.Secret(type_or_site="example.com", identities=[
            model.Identity(fields={"username": "alice", "password": "p4ss"},
                           attachments=[model.Attachment(name="id_rsa", type="ssh_private_key",
                                                         item_id="abc123")]),
            model.Identity()])
        rebuilt = model.Secret.from_jsonable(secret.to_jsonable())
        self.assertEqual(rebuilt.type_or_site, "example.com")
        self.assertEqual(len(rebuilt.identities), 2)
        self.assertEqual(rebuilt.identities[0].fields, {"username": "alice", "password": "p4ss"})
        self.assertEqual(len(rebuilt.identities[0].attachments), 1)
        self.assertEqual(rebuilt.identities[0].attachments[0].name, "id_rsa")
        self.assertEqual(rebuilt.identities[0].attachments[0].type, "ssh_private_key")
        self.assertEqual(rebuilt.identities[0].attachments[0].item_id, "abc123")
        self.assertEqual(rebuilt.identities[1].fields, {})
        self.assertEqual(rebuilt.identities[1].attachments, [])

    def test_secrets_dict_repr_and_str_redact_names_and_values(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            secret_names_and_values = {
                "very-secret-name": "very-secret-value",
                "another-secret-name": "another-secret-value",
            }
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                for k, v in secret_names_and_values.items():
                    l.secrets[k] = v

                for rendered in (repr(l.secrets), str(l.secrets)):
                    for name, value in secret_names_and_values.items():
                        self.assertNotIn(name, rendered)
                        self.assertNotIn(value, rendered)
                    self.assertIn(f"<SecretsDict: {len(secret_names_and_values)} secrets>", rendered)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_zero_bytearray_zeroes_in_place(self):
        buf = bytearray(b"some sensitive bytes here")
        buf_id = id(buf)
        zero_bytearray(buf)
        self.assertEqual(id(buf), buf_id)
        self.assertEqual(buf, bytes(len(buf)))
        self.assertTrue(all(b == 0 for b in buf))

    def test_zero_bytearray_empty(self):
        buf = bytearray()
        buf_id = id(buf)
        zero_bytearray(buf)
        self.assertEqual(id(buf), buf_id)
        self.assertEqual(buf, bytearray())

    def test_zero_bytearray_length_one(self):
        buf = bytearray(b"x")
        buf_id = id(buf)
        zero_bytearray(buf)
        self.assertEqual(id(buf), buf_id)
        self.assertEqual(buf, bytearray(b"\x00"))

    def test_create_new_with_bytearray_passphrase_reopens_with_str_or_bytes(self):
        str_password = _random_password()
        bytearray_password = bytearray(str_password.encode("utf-8"))
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=bytearray_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=str_password) as l2:
                self.assertEqual(dict(l2.secrets), {"k": "v"})

            with Luggage(path=path, passphrase=bytes(bytearray_password)) as l3:
                self.assertEqual(dict(l3.secrets), {"k": "v"})

            with Luggage(path=path, passphrase=bytearray(bytearray_password)) as l4:
                self.assertEqual(dict(l4.secrets), {"k": "v"})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_create_new_with_str_passphrase_reopens_with_bytes_or_bytearray(self):
        str_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=str_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=str_password.encode("utf-8")) as l2:
                self.assertEqual(dict(l2.secrets), {"k": "v"})

            with Luggage(path=path, passphrase=bytearray(str_password.encode("utf-8"))) as l3:
                self.assertEqual(dict(l3.secrets), {"k": "v"})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_passphrase_accepts_bytearray(self):
        old_password = _random_password()
        new_str_password = _random_password()
        new_bytearray_password = bytearray(new_str_password.encode("utf-8"))
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=old_password) as l:
                l.change_passphrase(new_bytearray_password)

            with Luggage(path=path, passphrase=bytearray(new_bytearray_password)) as l2:
                self.assertEqual(dict(l2.secrets), {"k": "v"})

            with Luggage(path=path, passphrase=new_str_password) as l3:
                self.assertEqual(dict(l3.secrets), {"k": "v"})

            with Luggage(path=path, passphrase=new_str_password.encode("utf-8")) as l4:
                self.assertEqual(dict(l4.secrets), {"k": "v"})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_upgrade_format_accepts_bytearray_passphrase(self):
        str_password = _random_password()
        bytearray_password = bytearray(str_password.encode("utf-8"))
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=str_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertEqual(l.params.format_version, 1)
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=bytearray_password) as l:
                l.upgrade_format(bytearray_password)
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(dict(l.secrets), {"k": _v2_wrap_flat_secret("k", "v")})

            with Luggage(path=path, passphrase=str_password) as l2:
                self.assertEqual(l2.params.format_version, 2)
                self.assertEqual(dict(l2.secrets), {"k": _v2_wrap_flat_secret("k", "v")})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_wrong_bytearray_passphrase_raises(self):
        password = _random_password()
        wrong_password = bytearray(_random_password().encode("utf-8"))
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=wrong_password) as l2:
                    _ = l2.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_zeroing_passphrase_after_open_does_not_affect_open_luggage(self):
        str_password = _random_password()
        bytearray_password = bytearray(str_password.encode("utf-8"))
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=bytearray_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                zero_bytearray(bytearray_password)
                l.secrets["k"] = "v"
                self.assertEqual(dict(l.secrets), {"k": "v"})

            # The luggage is still readable from disk using the original (un-zeroed) password.
            with Luggage(path=path, passphrase=str_password) as l2:
                self.assertEqual(dict(l2.secrets), {"k": "v"})
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestCrackTimeEstimate(unittest.TestCase):
    """cl create's strength bar also shows a ballpark offline-crack-time estimate
    (_format_crack_time), bucketed into named intervals (seconds/hours/days/months/years/
    "the age of the universe") rather than a specific digit count, derived from
    passphrase_bits under a fixed, documented, attacker-favorable guess-rate assumption
    (_ASSUMED_OFFLINE_GUESSES_PER_SECOND) against this library's own Argon2id default - not a
    live benchmark. The bit count is also halved (quantum_bits = bits / 2) before converting
    to a bucket, assuming a quantum attacker's Grover-algorithm quadratic speedup - the most
    conservative choice, even though whether that speedup is practically achievable against a
    memory-hard KDF like Argon2id is itself uncertain (owner's explicit choice: assume the
    worst case regardless)."""

    def test_zero_bits_is_seconds(self):
        self.assertEqual(_format_crack_time(0), "seconds")

    def test_buckets_scale_up_sensibly(self):
        # _format_crack_time halves bits (Grover) before classifying - pick 2*log2(guesses)
        # so the EFFECTIVE (post-halving) guess count lands in each named bucket.
        seconds_per_year = 365.25 * 24 * 3600
        for guesses, expected_bucket in (
                (_ASSUMED_OFFLINE_GUESSES_PER_SECOND * 30,                "seconds"),
                (_ASSUMED_OFFLINE_GUESSES_PER_SECOND * 3600 * 5,          "hours"),
                (_ASSUMED_OFFLINE_GUESSES_PER_SECOND * 3600 * 24 * 5,     "days"),
                (_ASSUMED_OFFLINE_GUESSES_PER_SECOND * seconds_per_year / 4, "months"),
                (_ASSUMED_OFFLINE_GUESSES_PER_SECOND * seconds_per_year * 5, "years"),
                (_ASSUMED_OFFLINE_GUESSES_PER_SECOND * seconds_per_year * 10 ** 15,
                 "the age of the universe")):
            bits = 2 * math.log2(guesses)
            self.assertEqual(_format_crack_time(bits), expected_bucket, msg=guesses)

    def test_huge_bit_counts_never_raise_and_say_the_age_of_the_universe(self):
        # A long pasted passphrase (hundreds of characters) must never risk OverflowError
        # (see _format_crack_time's own docstring: it stays in log-space for exactly this).
        for bits in (500, 10_000, 1_000_000):
            self.assertEqual(_format_crack_time(bits), "the age of the universe")

    def test_grover_halving_is_actually_applied(self):
        # Feeding bits (not 2*log2(guesses)) directly, unhalved, would describe a search
        # space of 2**bits guesses - with the halving applied, _format_crack_time instead
        # treats it as sqrt(2**bits) == 2**(bits/2) guesses, landing in a SMALLER bucket
        # than a naive (no-Grover) reading of the same bits would. Picking bits so the
        # unhalved reading would land in "the age of the universe" but the halved one in
        # "years" demonstrates the halving is actually doing something, not a no-op.
        seconds_per_year = 365.25 * 24 * 3600
        bits = 2 * math.log2(_ASSUMED_OFFLINE_GUESSES_PER_SECOND * seconds_per_year * 5)
        self.assertEqual(_format_crack_time(bits), "years")
        self.assertGreater(bits, math.log2(_AGE_OF_UNIVERSE_YEARS * seconds_per_year
                                           * _ASSUMED_OFFLINE_GUESSES_PER_SECOND))

    def test_print_strength_bar_includes_both_bits_and_crack_time(self):
        with unittest.mock.patch("builtins.print"):
            printed = self._capture_formatted(lambda: print_strength_bar("short"))
        self.assertIn("bits", printed)
        self.assertIn("to crack", printed)

    def test_cl_help_create_explains_the_assumptions_without_external_docs(self):
        """The strength bar itself stays terse (not "en medio", not in the middle of the
        actual create flow) - the full explanation (Argon2id-cost assumption, the Grover/
        quantum halving, the dictionary-attack caveat) lives in cl help create / cl create
        -h instead, discoverable without needing README or any other external doc."""
        result = subprocess.run(
            [sys.executable, "-m", "cryptoluggage", "help", "create"],
            text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertIn("Grover", result.stdout)
        self.assertIn("quantum", result.stdout)
        self.assertIn("Argon2id", result.stdout)
        self.assertIn("dictionary", result.stdout)

    def test_print_strength_bar_shows_empty_for_an_empty_passphrase(self):
        for empty in ("", bytearray(), b""):
            with unittest.mock.patch("builtins.print"):
                printed = self._capture_formatted(lambda: print_strength_bar(empty))
            self.assertIn("(empty)", printed, msg=empty)
            self.assertNotIn("bits", printed, msg=empty)

    @staticmethod
    def _capture_formatted(fn):
        import prompt_toolkit
        buf = io.StringIO()
        with unittest.mock.patch("cryptoluggage.__main__.print_formatted_text",
                                 side_effect=lambda ft, file=None: buf.write(
                                     prompt_toolkit.formatted_text.fragment_list_to_text(ft))):
            fn()
        return buf.getvalue()


class TestRobustnessNits(unittest.TestCase):
    """Hardening item 12: four independent robustness fixes.

      1. insert_disk_dir guards against directory symlink cycles.
      2. import_secret_csv skips (with a warning) malformed rows instead of crashing.
      3. Luggage.create_new raises FileExistsError instead of print()+sys.exit(1).
      4. Every sqlite connection Luggage opens runs PRAGMA secure_delete = ON.
    """

    # --- 1. insert_disk_dir symlink-cycle guard --------------------------------------------

    def test_insert_disk_dir_prunes_symlink_cycle(self):
        # NOTE on safety of calling this directly (no subprocess/thread timeout wrapper):
        # the fix under test is a simple, deterministic visited-real-path set that prunes
        # os.walk's dirnames in place; there is no code path left that could loop forever
        # short of os.walk itself hanging, which is not something this fix could regress.
        # If it did regress, pytest would just hang on this one process, no different from
        # any other accidental infinite loop in this suite - not worth extra machinery for.
        tmp_dir = tempfile.mkdtemp()
        try:
            with open(os.path.join(tmp_dir, "file.txt"), "wb") as f:
                f.write(b"top level file")
            subdir = os.path.join(tmp_dir, "subdir")
            os.mkdir(subdir)
            with open(os.path.join(subdir, "nested.txt"), "wb") as f:
                f.write(b"nested file")
            # Cyclic symlink: subdir/loop -> tmp_dir (an ancestor directory)
            os.symlink(tmp_dir, os.path.join(subdir, "loop"), target_is_directory=True)

            # insert_disk_dir mirrors the inserted tree under virtual_path/<basename(dir_path)>/...
            base = os.path.basename(tmp_dir)

            password = _random_password()
            path = _tmp_lug_path()
            try:
                with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                    l.encrypted_fs.insert_disk_dir(virtual_path="/imported", dir_path=tmp_dir)

                    # Real files/dirs were inserted correctly.
                    self.assertIn(f"/imported/{base}/file.txt", l.encrypted_fs)
                    self.assertIn(f"/imported/{base}/subdir", l.encrypted_fs)
                    self.assertIn(f"/imported/{base}/subdir/nested.txt", l.encrypted_fs)
                    self.assertEqual(l.encrypted_fs[f"/imported/{base}/file.txt"], b"top level file")
                    self.assertEqual(l.encrypted_fs[f"/imported/{base}/subdir/nested.txt"], b"nested file")

                    # The cyclic symlink itself must not have been inserted as a file or dir.
                    self.assertNotIn(f"/imported/{base}/subdir/loop", l.encrypted_fs)
            finally:
                if os.path.exists(path):
                    os.remove(path)
        finally:
            import shutil
            shutil.rmtree(tmp_dir, ignore_errors=True)

    # --- 2. import_secret_csv skips malformed rows ------------------------------------------

    def test_import_secret_csv_skips_malformed_rows(self):
        password = _random_password()
        path = _tmp_lug_path()
        csv_fd, csv_path = tempfile.mkstemp(suffix=".csv")
        os.close(csv_fd)
        try:
            with open(csv_path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["k1", "v1"])
                writer.writerow([])  # empty row: malformed
                writer.writerow(["only_one_column"])  # malformed
                writer.writerow(["k2", "v2"])

            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                main = Main(luggage=l)
                # Must not raise.
                main.import_secret_csv(csv_path)

                self.assertEqual(l.secrets["k1"], "v1")
                self.assertEqual(l.secrets["k2"], "v2")
                self.assertEqual(len(dict(l.secrets)), 2)
                self.assertNotIn("only_one_column", l.secrets)
                self.assertNotIn("", l.secrets)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(csv_path):
                os.remove(csv_path)

    def _import_flat_csv_v2(self, rows):
        """Import headerless name,text rows into a fresh format_version 2 luggage; returns
        (secrets by name as model.Secret, rendered text by name)."""
        from cryptoluggage.__main__ import _render_v2_secret
        path = _tmp_lug_path()
        csv_fd, csv_path = tempfile.mkstemp(suffix=".csv")
        os.close(csv_fd)
        try:
            with open(csv_path, "w", newline="") as f:
                csv.writer(f).writerows(rows)
            with Luggage._create_new_for_tests(path=path, passphrase=_random_password(),
                                               format_version=2, kdf="pbkdf2",
                                               allow_pbkdf2=True) as l:
                Main(luggage=l).import_secret_csv(csv_path)
                got = {name: l.secrets[name] for name, _ in rows}
                return got, {name: _render_v2_secret(sec) for name, sec in got.items()}
        finally:
            for p in (path, csv_path):
                if os.path.exists(p):
                    os.remove(p)

    def test_import_flat_csv_key_value_lines_become_sibling_fields(self):
        got, rendered = self._import_flat_csv_v2(
            [["example.org", "user: me@example.org\npass: s3cret"]])
        secret = got["example.org"]
        self.assertEqual(len(secret.identities), 1)
        self.assertEqual(dict(secret.identities[0].fields),
                         {"user": "me@example.org", "pass": "s3cret"})
        lines = rendered["example.org"].splitlines()
        user_line = next(x for x in lines if "user:" in x)
        pass_line = next(x for x in lines if "pass:" in x)
        self.assertEqual(len(user_line) - len(user_line.lstrip()),
                         len(pass_line) - len(pass_line.lstrip()))
        self.assertNotIn("value:", rendered["example.org"])

    def test_import_flat_csv_without_key_value_lines_keeps_single_value(self):
        for text in ("just some notes", "user: me\nfree text line", "a: 1\na: 2"):
            got, _ = self._import_flat_csv_v2([["n", text]])
            identity = got["n"].identities[0]
            self.assertEqual(dict(identity.fields), {"value": text})

    def test_import_secret_csv_prints_warning_naming_row_number(self):
        password = _random_password()
        path = _tmp_lug_path()
        csv_fd, csv_path = tempfile.mkstemp(suffix=".csv")
        os.close(csv_fd)
        try:
            with open(csv_path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["k1", "v1"])
                writer.writerow(["only_one_column"])  # row 2: malformed

            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                main = Main(luggage=l)
                with unittest.mock.patch("builtins.print") as mock_print:
                    main.import_secret_csv(csv_path)
                printed = "\n".join(str(call.args[0]) if call.args else "" for call in mock_print.call_args_list)
                self.assertIn("2", printed)
                self.assertEqual(l.secrets["k1"], "v1")
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(csv_path):
                os.remove(csv_path)

    # --- 3. Luggage.create_new raises FileExistsError ---------------------------------------

    def test_create_new_on_existing_path_raises_file_exists_error(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with self.assertRaises(FileExistsError):
                Luggage._create_new_for_tests(path=path, passphrase=_random_password(), format_version=1, kdf="pbkdf2", allow_pbkdf2=True)

            # The original luggage and its secrets must be completely untouched.
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(dict(l2.secrets), {"k": "v"})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_create_checks_existence_before_prompting_for_a_passphrase(self):
        """cl create on an already-existing path must refuse immediately - before ever
        reading a passphrase - rather than making the user type and confirm one for
        nothing. Checked with EMPTY stdin: if the old behavior (prompt first, only then
        call create_new and catch FileExistsError) were still in effect, getpass's
        non-tty fallback would hit EOF trying to read a passphrase that was never going
        to be used, instead of this clean, immediate refusal."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            # format_version=2 explicitly: this test is about the existence-check/passphrase-
            # prompt ordering, not about which format is currently the default - any
            # comparable content in the file does, and format_version 2 requires a
            # structured model.Secret rather than a plain string.
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "create", path],
                input="", text=True, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("already exists", result.stdout + result.stderr)
            self.assertNotIn("Passphrase", result.stdout + result.stderr)
            # The original luggage and its secrets must be completely untouched.
            with Luggage(path=path, passphrase=password) as l2:
                self.assertEqual(dict(l2.secrets), {"k": _v2_wrap_flat_secret("k", "v")})
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- 4. secure_delete PRAGMA on every connection -----------------------------------------

    def test_create_new_enables_secure_delete_pragma(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                cursor = l.db_conn.cursor()
                cursor.execute("PRAGMA secure_delete")
                self.assertTrue(cursor.fetchone()[0])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_reopen_enables_secure_delete_pragma(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            with Luggage(path=path, passphrase=password) as l2:
                cursor = l2.db_conn.cursor()
                cursor.execute("PRAGMA secure_delete")
                self.assertTrue(cursor.fetchone()[0])
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestSaltUsesSecretsTokenBytes(unittest.TestCase):
    """Item 13: master_key_salt generation now uses secrets.token_bytes (like IVs/nonces
    already did) instead of os.urandom - a consistency fix, not a behavior/format change."""

    def test_default_salt_generated_via_secrets_token_bytes(self):
        import unittest.mock
        with unittest.mock.patch(
                "cryptoluggage.luggage.secrets.token_bytes",
                wraps=__import__("secrets").token_bytes) as mocked:
            params = LuggageParams()
        mocked.assert_called_once_with(LuggageParams.default_salt_legth_bytes)
        self.assertEqual(len(params.master_key_salt), LuggageParams.default_salt_legth_bytes)

    def test_os_urandom_no_longer_used_for_default_salt(self):
        import unittest.mock
        with unittest.mock.patch("cryptoluggage.luggage.os.urandom") as mocked:
            LuggageParams()
        mocked.assert_not_called()

    def test_explicit_salt_still_respected(self):
        explicit_salt = b"x" * 24
        params = LuggageParams(master_key_salt=explicit_salt)
        self.assertEqual(params.master_key_salt, explicit_salt)


class TestCheckAndBackup(unittest.TestCase):
    """Hardening item 15: Luggage.check()/Luggage.backup() plus their `check`/`backup` CLI
    commands (Main.check_luggage/Main.backup_luggage)."""

    def _raw_row(self, path, token_id):
        conn = sqlite3.connect(path)
        try:
            cur = conn.cursor()
            cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
            row = cur.fetchone()
            return row[0] if row else None
        finally:
            conn.close()

    def _set_raw_row(self, path, token_id, token_bytes):
        conn = sqlite3.connect(path)
        try:
            conn.execute("UPDATE token_store SET token=? WHERE id=?", (token_bytes, token_id))
            conn.commit()
        finally:
            conn.close()

    def _delete_raw_row(self, path, token_id):
        conn = sqlite3.connect(path)
        try:
            conn.execute("DELETE FROM token_store WHERE id=?", (token_id,))
            conn.commit()
        finally:
            conn.close()

    # --- Luggage.check() ---------------------------------------------------------------------

    def test_check_healthy_v1_luggage(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"
                l.encrypted_fs["/a.txt"] = __file__
                l.encrypted_fs["/b/c.txt"] = __file__

            with Luggage(path=path, passphrase=password) as l:
                # secrets row + root row + 2 file rows, no manifest for v1.
                result = l.check()
                self.assertEqual(result, {
                    "format_version": 1, "checked_rows": 4, "manifest_verified": False,
                    "keyslot_count": None})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_check_healthy_v2_luggage(self):
        """Regression: Luggage.check() unconditionally called the v1-only
        _verify_manifest_matches_disk() for ANY format_version >= 2, including 4 - which has
        no manifest row at all, so every v2 Luggage, however healthy, raised
        LuggageIntegrityError from check()/`cl luggage check`. Found by an audit, not by any
        existing test (every check() test here was v1 only) - fixed with a dedicated
        _v2_check() using the central index's own integrity check instead."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k1"] = _v2_secret("v1")
                l.encrypted_fs["/a.txt"] = __file__
                l.encrypted_fs["/b/c.txt"] = __file__

            with Luggage(path=path, passphrase=password) as l:
                result = l.check()
                self.assertEqual(result["format_version"], 2)
                self.assertTrue(result["manifest_verified"])
                self.assertEqual(result["keyslot_count"], 1)
                self.assertGreaterEqual(result["checked_rows"], 4)  # secrets+tree+2 files
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_check_v2_tampered_content_row_raises_bad_password(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.encrypted_fs["/a.txt"] = __file__
                index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                item_id = l.encrypted_fs.get_node("/a.txt").token_id
                node_id = index.items[item_id]["node_id"]

            token = bytearray(self._raw_row(path, node_id))
            token[-1] ^= 0xFF  # corrupt the trailing GCM tag byte
            self._set_raw_row(path, node_id, bytes(token))

            with Luggage(path=path, passphrase=password) as l:
                with self.assertRaises(BadPasswordOrCorruptedException):
                    l.check()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_check_v2_injected_extra_row_raises_integrity_error(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_secret("v")

            with Luggage(path=path, passphrase=password) as l:
                conn = sqlite3.connect(path)
                try:
                    conn.execute(
                        "INSERT INTO token_store (id, token) VALUES (?, ?)",
                        (9999, b"not-a-real-token"))
                    conn.commit()
                finally:
                    conn.close()

                with self.assertRaises(LuggageIntegrityError):
                    l.check()
        finally:
            if os.path.exists(path):
                os.remove(path)

    @staticmethod
    def _v2_node_id_for_file(luggage, virtual_path):
        """format_version 2 only: a file's model.File.token_id is a logical item id (Change
        C.4), never a physical token_store row - resolve the current physical node id
        through the central index, the same indirection every real v2 write goes through."""
        cursor = luggage.db_conn.cursor()
        index = CentralIndex.read(cursor, luggage.master_aead, format_version=2)
        return index.items[luggage.encrypted_fs.get_node(virtual_path).token_id]["node_id"]

    def test_check_v2_deleted_content_row_raises_integrity_error(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
                l.encrypted_fs["/a.txt"] = __file__
                l.encrypted_fs["/b.txt"] = __file__
                node_id_a = self._v2_node_id_for_file(l, "/a.txt")

            with Luggage(path=path, passphrase=password) as l:
                # Delete the row on disk out from under the already-open Luggage - here we
                # call check() on an instance that was opened while the row still existed
                # (test_check_v2_deleted_content_row_raises_integrity_error_reopened below
                # does the same thing but caught at open() instead).
                self._delete_raw_row(path, node_id_a)
                with self.assertRaises(LuggageIntegrityError):
                    l.check()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_check_v2_deleted_content_row_raises_integrity_error_reopened(self):
        """Same as test_check_v2_deleted_content_row_raises_integrity_error, but the row is
        deleted before a fresh open() rather than while an instance already has it open -
        format_version 2 eagerly verifies the central index against disk as part of every
        open (see Luggage.__init__/_v2_verify_index_matches_disk), so this is caught just as
        early as a v1 manifest mismatch always was."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.encrypted_fs["/a.txt"] = __file__
                node_id_a = self._v2_node_id_for_file(l, "/a.txt")

            self._delete_raw_row(path, node_id_a)

            with self.assertRaises(LuggageIntegrityError):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_check_v2_tampered_secrets_item_raises_bad_password(self):
        """Tampering the "secrets" logical item specifically (as opposed to a file's content,
        already covered by test_check_v2_tampered_content_row_raises_bad_password) - caught
        at open() itself, since format_version 2 eagerly decrypts secrets/tree as part of
        every open (see Luggage.__init__)."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
                cursor = l.db_conn.cursor()
                index = CentralIndex.read(cursor, l.master_aead, format_version=2)
                node_id = index.items["secrets"]["node_id"]

            token = bytearray(self._raw_row(path, node_id))
            token[-1] ^= 0xFF  # corrupt the trailing GCM tag byte
            self._set_raw_row(path, node_id, bytes(token))

            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- Luggage.backup() --------------------------------------------------------------------

    def test_backup_produces_identical_luggage_with_0600_perms(self):
        password = _random_password()
        path = _tmp_lug_path()
        dest_path = _tmp_lug_path()  # _tmp_lug_path() already leaves this path non-existent
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"
                l.encrypted_fs["/a.txt"] = __file__

            with Luggage(path=path, passphrase=password) as l:
                l.backup(dest_path)

            self.assertTrue(os.path.exists(dest_path))
            mode = stat.S_IMODE(os.stat(dest_path).st_mode)
            self.assertEqual(mode, 0o600)

            with Luggage(path=dest_path, passphrase=password) as l2:
                self.assertEqual(dict(l2.secrets), {"k1": "v1"})
                with open(__file__, "rb") as f:
                    self.assertEqual(l2.encrypted_fs["/a.txt"], f.read())
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(dest_path):
                os.remove(dest_path)

    def test_backup_refuses_overwrite_by_default_and_leaves_dest_untouched(self):
        password = _random_password()
        path = _tmp_lug_path()
        other_password = _random_password()
        dest_path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"

            # dest_path already holds an unrelated, valid Luggage.
            with Luggage._create_new_for_tests(path=dest_path, passphrase=other_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["existing"] = "unchanged"

            with open(dest_path, "rb") as f:
                dest_contents_before = f.read()

            with Luggage(path=path, passphrase=password) as l:
                with self.assertRaises(OverwriteRefuseError):
                    l.backup(dest_path)

            with open(dest_path, "rb") as f:
                dest_contents_after = f.read()
            self.assertEqual(dest_contents_before, dest_contents_after)

            with Luggage(path=dest_path, passphrase=other_password) as l:
                self.assertEqual(dict(l.secrets), {"existing": "unchanged"})
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(dest_path):
                os.remove(dest_path)

    def test_backup_overwrite_true_replaces_existing_dest(self):
        password = _random_password()
        path = _tmp_lug_path()
        other_password = _random_password()
        dest_path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"

            with Luggage._create_new_for_tests(path=dest_path, passphrase=other_password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["stale"] = "to_be_overwritten"

            with Luggage(path=path, passphrase=password) as l:
                l.backup(dest_path, overwrite=True)

            with Luggage(path=dest_path, passphrase=password) as l:
                self.assertEqual(dict(l.secrets), {"k1": "v1"})
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(dest_path):
                os.remove(dest_path)

    # --- CLI: Main.check_luggage / Main.backup_luggage ----------------------------------------

    def test_cli_check_luggage_healthy_prints_ok(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"
                main = Main(luggage=l)
                with unittest.mock.patch("builtins.print") as mock_print:
                    main.check_luggage()  # must not raise
                printed = "\n".join(str(call.args[0]) if call.args else "" for call in mock_print.call_args_list)
                self.assertIn("OK", printed)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_check_luggage_prints_failed_on_corruption(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.encrypted_fs["/a.txt"] = __file__
                node_id_a = self._v2_node_id_for_file(l, "/a.txt")

            token_a = bytearray(self._raw_row(path, node_id_a))
            token_a[-1] ^= 0xFF
            self._set_raw_row(path, node_id_a, bytes(token_a))

            with Luggage(path=path, passphrase=password) as l:
                main = Main(luggage=l)
                with unittest.mock.patch("builtins.print") as mock_print:
                    main.check_luggage()  # must not raise, prints failure instead
                printed = "\n".join(str(call.args[0]) if call.args else "" for call in mock_print.call_args_list)
                self.assertIn("FAILED", printed)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_backup_luggage_refuses_then_forces(self):
        password = _random_password()
        path = _tmp_lug_path()
        dest_path = _tmp_lug_path()  # _tmp_lug_path() already leaves this path non-existent
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = "v1"
                main = Main(luggage=l)

                new_password = "a-brand-new-backup-password"
                with unittest.mock.patch(
                        "cryptoluggage.__main__.getpass_bytes",
                        side_effect=lambda prompt="": bytearray(new_password.encode())):
                    self.assertTrue(main.backup_luggage(dest_path))
                    self.assertTrue(os.path.exists(dest_path))

                    with unittest.mock.patch("builtins.print") as mock_print:
                        self.assertFalse(main.backup_luggage(dest_path))  # no force: must refuse
                    printed = "\n".join(str(call.args[0]) if call.args else "" for call in mock_print.call_args_list)
                    self.assertIn("already exists", printed)

                    # force=True must succeed.
                    self.assertTrue(main.backup_luggage(dest_path, force=True))
                source_id = l.params.luggage_id

            # The backup is a NEW luggage: opened with the new password, not the old one, and
            # with a different luggage id.
            with Luggage(path=dest_path, passphrase=new_password) as l2:
                self.assertEqual(dict(l2.secrets), {"k1": _v2_wrap_flat_secret("k1", "v1")})
                self.assertNotEqual(l2.params.luggage_id, source_id)
                self.assertEqual([slot["type"] for slot in l2.list_keyslots()], ["passphrase"])
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=dest_path, passphrase=password)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(dest_path):
                os.remove(dest_path)

    # --- bonus: .bak produced by passwd/upgrade-format's internal backup() is a valid luggage -

    def test_passwd_bak_backup_is_valid_openable_luggage(self):
        # format_version=2 (already the latest supported) deliberately - a v1 Luggage would
        # also trigger passwd's new "also upgrade format" confirmation prompt (see
        # TestCliPasswdFormatUpgrade), which is not what this test is about.
        password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k1"] = _v2_wrap_flat_secret("k1", "v1")
                main = Main(luggage=l)
                with unittest.mock.patch(
                        "cryptoluggage.__main__.getpass_bytes",
                        side_effect=[bytearray(new_password.encode("utf-8")),
                                    bytearray(new_password.encode("utf-8"))]):
                    main.change_password()

            backup_path = path + ".bak"
            self.assertTrue(os.path.exists(backup_path))
            # update_rollback_detector=False: the backup's local rollback-detector state
            # (shared with the real file, same luggage_id) has since moved on -
            # change_passphrase's own self-healing rewrote it under the NEW key on the real
            # file. Opening the backup under its OLD (still-correct, for the backup) passphrase
            # wouldn't raise anything either way (a record that fails to verify under this
            # session's key is just treated as "nothing to compare", never a rollback signal
            # by itself - see TestRollbackDetector) - but a normal open would still WRITE a
            # fresh record for the backup's generation under the OLD key, silently clobbering
            # the real file's just-self-healed one. Not what this test is about.
            with Luggage(path=backup_path, passphrase=password,
                        update_rollback_detector=False) as l_bak:
                self.assertEqual(dict(l_bak.secrets), {"k1": _v2_wrap_flat_secret("k1", "v1")})

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(dict(l.secrets), {"k1": _v2_wrap_flat_secret("k1", "v1")})
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(path + ".bak"):
                os.remove(path + ".bak")


class TestCliPasswdFormatUpgrade(unittest.TestCase):
    """cl passwd, on a Luggage not yet at the latest format_version this cryptoluggage
    version supports, now also upgrades it there as part of the same action - requires a
    typed confirmation sentence first (separate from the passphrase itself), and is CLI-only:
    the Python API's change_passphrase()/upgrade_format() stay two separate calls with their
    own pre-existing constraints, unchanged - see ROADMAP.md's Interface section."""

    def _run_passwd(self, luggage, new_password, confirm_text_reply):
        main = Main(luggage=luggage)
        with unittest.mock.patch(
                "cryptoluggage.__main__.prompt_toolkit.prompt",
                return_value=confirm_text_reply), \
             unittest.mock.patch(
                "cryptoluggage.__main__.getpass_bytes",
                side_effect=[bytearray(new_password.encode("utf-8")),
                            bytearray(new_password.encode("utf-8"))]):
            main.change_password()

    def test_wrong_confirmation_text_aborts_without_any_change(self):
        password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"
                self._run_passwd(l, new_password, "not the right confirmation text")
                # Refused before even asking for the new passphrase - format_version, kdf and
                # the passphrase itself are all completely untouched.
                self.assertEqual(l.params.format_version, 1)
                self.assertEqual(l.params.kdf, "pbkdf2")

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.secrets["k"], "v")
            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=new_password) as l:
                    _ = l.secrets
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(path + ".bak"):
                os.remove(path + ".bak")

    def test_correct_confirmation_text_upgrades_format_and_changes_passphrase(self):
        password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"
                self._run_passwd(l, new_password,
                                 "UPGRADE")
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.params.kdf, "argon2id")

            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=password) as l:
                    _ = l.secrets
            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v"))
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(path + ".bak"):
                os.remove(path + ".bak")

    def test_already_latest_format_version_skips_confirmation_entirely(self):
        """No prompt_toolkit.prompt call at all when there is nothing to upgrade - regression
        anchor for the ordinary passwd path (format_version already latest) staying exactly
        as lightweight as before this feature."""
        password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
                main = Main(luggage=l)
                with unittest.mock.patch(
                        "cryptoluggage.__main__.prompt_toolkit.prompt",
                        side_effect=AssertionError(
                            "prompt_toolkit.prompt should not be called")), \
                     unittest.mock.patch(
                        "cryptoluggage.__main__.getpass_bytes",
                        side_effect=[bytearray(new_password.encode("utf-8")),
                                    bytearray(new_password.encode("utf-8"))]):
                    main.change_password()
                self.assertEqual(l.params.format_version, 2)

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v"))
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(path + ".bak"):
                os.remove(path + ".bak")

    def test_python_api_change_passphrase_still_refuses_format_version_change(self):
        """The combined behavior is CLI-only (Main.change_password) - the Python API's
        Luggage.change_passphrase() keeps its own pre-existing, unmodified constraint: a
        params= with a different format_version than the current one still raises. There is
        still no single Python API call that does both at once - a caller wanting the same
        effect programmatically calls upgrade_format() then change_passphrase(), same as the
        CLI does internally."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                with self.assertRaises(InvalidLuggageParamsError):
                    l.change_passphrase(_random_password(),
                                        params=LuggageParams(format_version=2))
                self.assertEqual(l.params.format_version, 1)
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestCliPasswdUpgradeCommands(unittest.TestCase):
    """One-shot `cl key pass`/`cl luggage upgrade` commands - equivalents of `cl open` +
    `key pass`/`luggage upgrade` + `quit`, for scripting without entering the interactive shell.
    Both are thin wrappers around the same Main.change_password()/Main.upgrade_format() the
    interactive shell uses (via the shared _open_luggage_or_exit() helper also used by `cl
    open` itself), so the confirmation-flow specifics are already covered by
    TestCliPasswdFormatUpgrade - this class is about the top-level command plumbing itself:
    argument parsing, opening, exit codes."""

    def _run(self, argv, getpass_side_effect, prompt_return_value=None):
        import cryptoluggage.__main__ as main_module
        with unittest.mock.patch.object(sys, "argv", argv):
            with unittest.mock.patch(
                    "cryptoluggage.__main__.getpass_bytes",
                    side_effect=getpass_side_effect):
                with unittest.mock.patch(
                        "cryptoluggage.__main__.prompt_toolkit.prompt",
                        return_value=prompt_return_value):
                    with self.assertRaises(SystemExit) as cm:
                        main_module.__main__()
                    return cm.exception.code

    def test_key_pass_on_latest_format_version_no_confirmation_needed(self):
        password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")

            code = self._run(
                ["cl", "key", "pass", path],
                [bytearray(password.encode("utf-8")),
                 bytearray(new_password.encode("utf-8")),
                 bytearray(new_password.encode("utf-8"))])
            self.assertEqual(code, 0)

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v"))
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(path + ".bak"):
                os.remove(path + ".bak")

    def test_key_pass_wrong_current_passphrase_exits_nonzero(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                pass

            code = self._run(["cl", "key", "pass", path],
                             [bytearray(b"definitely-wrong-passphrase")])
            self.assertNotEqual(code, 0)

            with Luggage(path=path, passphrase=password) as l:
                pass  # original passphrase still works - nothing was changed
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_key_pass_triggers_format_upgrade_with_confirmation(self):
        password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            code = self._run(
                ["cl", "key", "pass", path],
                [bytearray(password.encode("utf-8")),
                 bytearray(new_password.encode("utf-8")),
                 bytearray(new_password.encode("utf-8"))],
                prompt_return_value=(
                    "UPGRADE"))
            self.assertEqual(code, 0)

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.params.kdf, "argon2id")
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v"))
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(path + ".bak"):
                os.remove(path + ".bak")

    def test_upgrade_already_latest_format_version_is_a_no_op_success(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                pass

            code = self._run(["cl", "luggage", "upgrade", path], [bytearray(password.encode("utf-8"))])
            self.assertEqual(code, 0)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_upgrade_wrong_current_passphrase_exits_nonzero(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass

            code = self._run(["cl", "luggage", "upgrade", path],
                             [bytearray(b"definitely-wrong-passphrase")])
            self.assertNotEqual(code, 0)

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 1)  # nothing was changed
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_upgrade_from_v1_succeeds(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = "v"

            # upgrade_format's own "Current passphrase" prompt - same password, entered again
            # (see Main.upgrade_format's docstring for why it re-derives rather than trusting
            # the already-open session).
            code = self._run(["cl", "luggage", "upgrade", path],
                             [bytearray(password.encode("utf-8")),
                              bytearray(password.encode("utf-8"))])
            self.assertEqual(code, 0)

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.params.kdf, "argon2id")
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v"))
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(path + ".bak"):
                os.remove(path + ".bak")


class TestInteractiveInfoCommand(unittest.TestCase):
    """The interactive-shell `info` command (Main.print_info) and the prompt auto-displaying
    the same boxes once, right as an interactive session starts (open or create) - see
    ROADMAP.md's Interface section."""

    def _luggage_info_rows(self, main):
        """Call main.print_info(quiet=True), intercepting _print_box to return the raw
        ("Luggage info" section's) rows list - same pattern as
        TestLuggageInfoBoxesAndJson._luggage_info_rows. quiet=True: these tests are about row
        content, not the PyPI version check, which would otherwise touch the real network."""
        captured = {}

        def fake_print_box(sections, widths=None):
            captured["sections"] = sections

        with unittest.mock.patch("cryptoluggage.__main__._print_box", fake_print_box):
            main.print_info(quiet=True)
        return dict((title, rows) for title, rows in captured["sections"])["Luggage info"]

    def test_print_info_format_v1_shows_na_rollback_check_no_check_row(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                main = Main(luggage=l)
                rows_by_label = {row[0]: row for row in self._luggage_info_rows(main)}
                self.assertEqual(rows_by_label["Rollback check"],
                                ("Rollback check", "N/A (format v1) (>= v4.0.0)"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_info_format_v2_includes_check_without_extra_prompt(self):
        """Unlike `cl info` (which needs --check and its own passphrase prompt),
        the interactive `info` command already has an authenticated, open Luggage - so it
        includes the actual rollback-detector comparison for free, with no extra prompt of
        any kind. A brand-new Luggage has no history: the record written for it at creation
        is its first witness, so the check is "valid" from the start."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                main = Main(luggage=l)
                with unittest.mock.patch(
                        "cryptoluggage.__main__.getpass_bytes",
                        side_effect=AssertionError("info must not prompt for a passphrase")):
                    rows_by_label = {row[0]: row for row in self._luggage_info_rows(main)}
                self.assertEqual(rows_by_label["Rollback check"],
                                ("Rollback check", "valid", _BOX_OK_STYLE))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_info_never_mutates_rollback_detector_record(self):
        """check_rollback_detector() (unlike a normal open) never writes to the local
        record - calling info repeatedly must stay side-effect-free."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                luggage_id = l.params.luggage_id
                detector_path = _rollback_detector_path_for(luggage_id)
                before = open(detector_path, "rb").read()
                main = Main(luggage=l)
                main.print_info(quiet=True)
                main.print_info(quiet=True)
                after = open(detector_path, "rb").read()
                self.assertEqual(before, after)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_interactive_info_shows_secret_count(self):
        """Unlike bare `cl info` (never authenticated), the interactive info command always
        has an open, decrypted Luggage - so it can show (and does show) the actual secret
        count, unlike Files (which needs no passphrase, visible from row roles alone)."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k1"] = _v2_wrap_flat_secret("k1", "v1")
                main = Main(luggage=l)
                rows_by_label = {row[0]: row for row in self._luggage_info_rows(main)}
                self.assertEqual(rows_by_label["Secrets"], ("Secrets", "1"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def _run_cli_open(self, path, passphrase):
        return subprocess.run(
            [sys.executable, "-m", "cryptoluggage", "open", path],
            input=f"{passphrase}\n", text=True, capture_output=True)

    def test_cli_open_auto_displays_info_before_first_prompt(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            result = self._run_cli_open(path, password)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("System info", result.stdout)
            self.assertIn("Luggage info", result.stdout)
            self.assertIn("Rollback check", result.stdout)
            self.assertIn("valid", result.stdout)
            # The info boxes print before the first interactive prompt line ("◐ ... ◑").
            last_box_border_idx = result.stdout.rindex("╰")
            first_prompt_idx = result.stdout.index("◐")
            self.assertLess(last_box_border_idx, first_prompt_idx)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_create_also_auto_displays_info(self):
        path = _tmp_lug_path()
        try:
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "create", path],
                input=f"{_random_cli_password()}\n" * 2, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("System info", result.stdout)
            self.assertIn("Luggage info", result.stdout)
            # A brand-new Luggage has no history: the record written at creation is its first
            # witness, so the first info box already shows a green "valid".
            self.assertIn("Rollback check : valid", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestUpgradeRecommendation(unittest.TestCase):
    """cl open's "not fully upgraded" recommendation, including the on-the-spot Argon2id
    benchmark it's based on - see ROADMAP.md's Interface section."""

    def test_benchmark_argon2id_seconds_returns_a_real_positive_measurement(self):
        """The one test allowed to run the real (slow-ish, ~1-2s) default Argon2id
        derivation - same convention as TestArgon2idKdf.test_default_argon2_params_match_
        documented_values."""
        seconds = LuggageParams.benchmark_argon2id_seconds()
        self.assertIsInstance(seconds, float)
        self.assertGreater(seconds, 0)
        self.assertLess(seconds, 60)  # sanity bound, not a performance assertion

    def _capture(self, fun, *args, **kwargs):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fun(*args, **kwargs)
        return buf.getvalue()

    def test_recommends_for_v1_pbkdf2_luggage(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                with unittest.mock.patch.object(
                        LuggageParams, "benchmark_argon2id_seconds", return_value=1.23):
                    printed = self._capture(print_upgrade_recommendation_if_needed, l)
                self.assertIn("Not fully upgraded", printed)
                self.assertIn("format_version 1", printed)
                self.assertIn("'pbkdf2'", printed)
                self.assertIn("1.2s", printed)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_recommends_for_v2_pbkdf2_luggage(self):
        """kdf alone (not just format_version) is enough to trigger the recommendation."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                with unittest.mock.patch.object(
                        LuggageParams, "benchmark_argon2id_seconds", return_value=1.23):
                    printed = self._capture(print_upgrade_recommendation_if_needed, l)
                self.assertIn("Not fully upgraded", printed)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_no_recommendation_for_fully_upgraded_luggage(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            # LuggageParams.current_format_version, not a hardcoded 2: "fully upgraded" means
            # "at whatever this cryptoluggage version's own best format currently is", which
            # moved from 2 to 4 on 2026-10-10 - a stale literal here would test the WRONG
            # thing the moment the default ever changes again.
            with Luggage.create_new(path=path, passphrase=password,
                                    format_version=LuggageParams.current_format_version) as l:
                with unittest.mock.patch.object(
                        LuggageParams, "benchmark_argon2id_seconds",
                        side_effect=AssertionError(
                            "benchmark must not run when already fully upgraded")):
                    printed = self._capture(print_upgrade_recommendation_if_needed, l)
                self.assertEqual(printed, "")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_no_recommendation_for_a_luggage_already_at_the_best_format_and_kdf(self):
        """A format_version 2 Luggage with the best kdf already has nothing actionable to
        recommend - no nag, no Argon2id benchmark run."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                with unittest.mock.patch.object(
                        LuggageParams, "benchmark_argon2id_seconds",
                        side_effect=AssertionError(
                            "benchmark must not run for a Luggage with no actual reachable "
                            "upgrade target")):
                    printed = self._capture(print_upgrade_recommendation_if_needed, l)
                self.assertEqual(printed, "")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_open_shows_recommendation_for_outdated_luggage(self):
        # Genuinely runs the real benchmark inside the subprocess (mocking in this process
        # has no effect on a separate Python process) - a second, small real-Argon2id cost,
        # alongside test_benchmark_argon2id_seconds_returns_a_real_positive_measurement above.
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "open", path],
                input=f"{password}\n", text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Not fully upgraded", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_open_no_recommendation_for_fully_upgraded_luggage(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            # LuggageParams.current_format_version, not a hardcoded 2 - see
            # test_no_recommendation_for_fully_upgraded_luggage's own comment.
            with Luggage.create_new(path=path, passphrase=password,
                                    format_version=LuggageParams.current_format_version) as l:
                pass
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "open", path],
                input=f"{password}\n", text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertNotIn("Not fully upgraded", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestRollbackDetector(unittest.TestCase):
    """Hardening item 16: rollback detector (format_version >= 2 only). Closes item 7's
    honest limitation that a whole-file replacement with an older, internally consistent
    backup passes every in-file check (it genuinely was valid, just stale) - see
    test_v2_full_file_rollback_opens_without_error in TestV2AuthenticatedFormat for that
    still-current, honest limitation of item 7 alone. The rollback detector adds a local,
    best-effort warning on top (PossibleRollbackDetected) - it never silently blocks; opening
    always either succeeds or raises something the caller can act on.

    Originally two separate mechanisms (a bare HMAC-based "rollback anchor" recording just
    the highest generation seen, and a separately-chained local "signature chain" extended on
    every open) - merged into one single-record mechanism, same session that added this
    class's own docstring: the chain never verified more than its last link anyway (see
    _rollback_detector_info's module-level comment in luggage.py for the reasoning), so it
    wasn't earning its complexity, while its one genuinely distinct behavior - forcing a
    confirmation the first time an established Luggage is seen on a machine with no local
    record - was explicitly dropped per owner's request ("keep the info if it was deleted
    because that we would know - human thing"): a MISSING or unverifiable local record is now
    always silently tolerated (a fresh one is written, no confirmation prompt), and the ONLY
    thing that still raises PossibleRollbackDetected is a record that verifies AND reports a
    generation higher than what's here now.

    Every test here uses a fresh CRYPTOLUGGAGE_ANCHOR_DIR (see setUp/tearDown) so nothing
    touches the real per-user config directory (platformdirs.user_config_dir(...) -
    $XDG_CONFIG_HOME/cryptoluggage, moved from $XDG_STATE_HOME on 2026-10-17, owner's explicit
    choice) - see test_anchor_dir_env_var_actually_redirects_away_from_real_state_dir below for
    an explicit check that the override takes effect.
    """

    def setUp(self):
        self._anchor_tmp_dir = tempfile.mkdtemp()
        self._old_anchor_env = os.environ.get("CRYPTOLUGGAGE_ANCHOR_DIR")
        os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = self._anchor_tmp_dir

    def tearDown(self):
        if self._old_anchor_env is None:
            os.environ.pop("CRYPTOLUGGAGE_ANCHOR_DIR", None)
        else:
            os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = self._old_anchor_env
        shutil.rmtree(self._anchor_tmp_dir, ignore_errors=True)

    # --- test isolation sanity check ---------------------------------------------------------

    def test_anchor_dir_env_var_actually_redirects_away_from_real_state_dir(self):
        """Confirm the CRYPTOLUGGAGE_ANCHOR_DIR override genuinely takes effect: local-state
        files for a v2 Luggage created/opened during this test land under this test's temp
        dir, not under the real platformdirs.user_config_dir(...) path."""
        real_state_dir = platformdirs.user_config_dir("cryptoluggage", appauthor=False, roaming=False)
        self.assertNotEqual(os.path.realpath(real_state_dir), os.path.realpath(self._anchor_tmp_dir))

        real_state_dir_files_before = (
            set(os.listdir(real_state_dir)) if os.path.isdir(real_state_dir) else set())

        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
                self.assertIsNotNone(luggage_id)

            # _local_state_dir() (used internally by luggage.py) must resolve to this test's
            # temp dir, and the rollback-detector record for this luggage_id must actually be
            # there.
            self.assertEqual(os.path.realpath(_local_state_dir()),
                              os.path.realpath(self._anchor_tmp_dir))
            detector_path = _rollback_detector_path_for(luggage_id)
            self.assertTrue(detector_path.startswith(os.path.realpath(self._anchor_tmp_dir))
                             or detector_path.startswith(self._anchor_tmp_dir))
            self.assertTrue(os.path.exists(detector_path))

            # And the real per-user state directory must be untouched by this test.
            real_state_dir_files_after = (
                set(os.listdir(real_state_dir)) if os.path.isdir(real_state_dir) else set())
            self.assertEqual(real_state_dir_files_before, real_state_dir_files_after)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- luggage_id assignment ----------------------------------------------------------------

    def test_fresh_v2_luggage_gets_luggage_id(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertIsNotNone(l.params.luggage_id)
                self.assertRegex(l.params.luggage_id, r"^[0-9a-f]{5184}$")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_fresh_v1_luggage_has_no_luggage_id(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertEqual(l.params.format_version, 1)
                self.assertIsNone(l.params.luggage_id)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- rollback detection round trip ---------------------------------------------------------

    def test_rollback_detection_round_trip(self):
        password = _random_password()
        path = _tmp_lug_path()
        backup_fd, backup_path = tempfile.mkstemp(suffix=".lug")
        os.close(backup_fd)
        os.remove(backup_path)
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")
            # Anchor now reflects the generation as of this close.

            shutil.copyfile(path, backup_path)

            # Advance the anchor further with a couple more full open+write+close cycles
            # (each reopen's __init__ updates the anchor to the then-current generation).
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v2")
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v3")

            # Roll the whole file back to the earlier, closed-and-anchored backup.
            shutil.copyfile(backup_path, path)

            with self.assertRaises(PossibleRollbackDetected) as cm:
                Luggage(path=path, passphrase=password)
            self.assertEqual(cm.exception.path, path)
            self.assertLess(cm.exception.current_generation, cm.exception.recorded_generation)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(backup_path):
                os.remove(backup_path)

    def test_accept_rollback_becomes_new_baseline(self):
        password = _random_password()
        path = _tmp_lug_path()
        backup_fd, backup_path = tempfile.mkstemp(suffix=".lug")
        os.close(backup_fd)
        os.remove(backup_path)
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")
            shutil.copyfile(path, backup_path)

            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v2")
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v3")

            shutil.copyfile(backup_path, path)

            with self.assertRaises(PossibleRollbackDetected):
                Luggage(path=path, passphrase=password)

            # accept_rollback=True must succeed, reading back whatever was actually in the
            # older backup ("v1"), and becomes the new locally-trusted baseline.
            with Luggage(path=path, passphrase=password, accept_rollback=True) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v1"))

            # A subsequent normal reopen must no longer raise: the lower generation is now
            # the baseline.
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v1"))
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(backup_path):
                os.remove(backup_path)

    def test_no_false_positive_on_sequential_opens(self):
        """Normal sequential open/write/close cycles of a v2 Luggage must never raise
        PossibleRollbackDetected, no matter how many times it's reopened."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v0")

            for i in range(1, 6):
                with Luggage(path=path, passphrase=password) as l:
                    self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", f"v{i - 1}"))
                    l.secrets["k"] = _v2_wrap_flat_secret("k", f"v{i}")

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v5"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- change_passphrase interplay ------------------------------------------------------------

    def test_change_passphrase_rotates_anchor_eagerly_no_stale_report(self):
        """Reopening immediately after change_passphrase with the NEW passphrase must not
        raise PossibleRollbackDetected (the anchor was rewritten under the new key right
        after the rekey, not left stale). Reopening with the OLD passphrase must still fail
        with BadPasswordOrCorruptedException (unrelated to rollback), and the two failure
        modes must not interfere with each other."""
        old_password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")
                l.change_passphrase(new_password)

            with self.assertRaises(BadPasswordOrCorruptedException):
                with Luggage(path=path, passphrase=old_password) as l:
                    _ = l.secrets

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v1"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_passphrase_preserves_luggage_id(self):
        old_password = _random_password()
        new_password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=old_password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                original_luggage_id = l.params.luggage_id
                self.assertIsNotNone(original_luggage_id)
                l.change_passphrase(new_password)
                self.assertEqual(l.params.luggage_id, original_luggage_id)

            with Luggage(path=path, passphrase=new_password) as l:
                self.assertEqual(l.params.luggage_id, original_luggage_id)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- upgrade_format interplay ---------------------------------------------------------------

    def test_upgrade_format_assigns_luggage_id_and_anchor_usable_immediately(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertEqual(l.params.format_version, 1)
                self.assertIsNone(l.params.luggage_id)
                l.secrets["k"] = "v1"

            with Luggage(path=path, passphrase=password) as l:
                l.upgrade_format(passphrase=password)
                self.assertEqual(l.params.format_version, 2)
                self.assertIsNotNone(l.params.luggage_id)
                self.assertRegex(l.params.luggage_id, r"^[0-9a-f]{5184}$")

            # Reopening right after the upgrade with the same passphrase must not raise
            # PossibleRollbackDetected: the anchor was written/usable immediately, not left
            # for the next open to bootstrap.
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, 2)
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v1"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- luggage_id validation -------------------------------------------------------------------

    def test_luggage_id_validation(self):
        for bad_id in (
                "not-a-valid-id",
                "../../etc/passwd",
                "a" * 31,   # too short
                "a" * 33,   # too long
                "A" * 32,   # uppercase not accepted
                "g" * 32,   # non-hex character
                "",
        ):
            with self.assertRaises(InvalidLuggageParamsError):
                LuggageParams(luggage_id=bad_id)

        valid_id = uuid.uuid4().hex
        params = LuggageParams(luggage_id=valid_id)
        self.assertEqual(params.luggage_id, valid_id)

    # --- CLI-level rollback confirmation flow -----------------------------------------------------

    def test_cli_open_rollback_confirmation_flow(self):
        """cl open's rollback-confirmation flow (__main__.py): on PossibleRollbackDetected,
        the CLI prompts (via prompt_toolkit.prompt) for a typed confirmation sentence
        embedding the current generation, refuses to proceed if it doesn't match exactly, and
        reopens with accept_rollback=True (succeeding) if it does. Follows the same
        sys.argv/getpass.getpass mocking pattern already used for CLI-level tests in
        TestLegacyCliSandboxGuard above; the interactive post-open REPL loop is exited
        immediately by making the (separate) PromptSession.prompt raise EOFError, which
        Main.exit_luggage() turns into a clean SystemExit(0)."""
        import cryptoluggage.__main__ as main_module

        password = _random_password()
        path = _tmp_lug_path()
        backup_fd, backup_path = tempfile.mkstemp(suffix=".lug")
        os.close(backup_fd)
        os.remove(backup_path)
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")
            shutil.copyfile(path, backup_path)
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v2")
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v3")
            shutil.copyfile(backup_path, path)

            def _extract_confirm_text(prompt_text, *args, **kwargs):
                match = re.search(r"\n(ACCEPT)\n", prompt_text)
                self.assertIsNotNone(match, f"Could not find confirm sentence in: {prompt_text!r}")
                return match.group(1)

            # (a) Wrong confirmation text: must refuse (sys.exit(-1)) and never reach the
            # interactive loop / accept the rollback.
            with unittest.mock.patch.object(sys, "argv", ["cl", "open", path]):
                with unittest.mock.patch(
                        "cryptoluggage.__main__.getpass_bytes",
                        return_value=bytearray(password.encode("utf-8"))):
                    with unittest.mock.patch(
                            "cryptoluggage.__main__.prompt_toolkit.prompt",
                            return_value="definitely not the right confirmation text"):
                        with self.assertRaises(SystemExit) as cm:
                            main_module.__main__()
                        self.assertEqual(cm.exception.code, -1)

            # The rollback must still be detected on a subsequent open (nothing was accepted).
            with self.assertRaises(PossibleRollbackDetected):
                Luggage(path=path, passphrase=password)

            # (b) Correct confirmation text (echoing back the sentence embedded in the
            # prompt): must accept the rollback and successfully open.
            with unittest.mock.patch.object(sys, "argv", ["cl", "open", path]):
                with unittest.mock.patch(
                        "cryptoluggage.__main__.getpass_bytes",
                        return_value=bytearray(password.encode("utf-8"))):
                    with unittest.mock.patch(
                            "cryptoluggage.__main__.prompt_toolkit.prompt",
                            side_effect=_extract_confirm_text):
                        with unittest.mock.patch.object(
                                main_module.prompt_toolkit.PromptSession, "prompt",
                                side_effect=EOFError):
                            with self.assertRaises(SystemExit) as cm:
                                main_module.__main__()
                            self.assertEqual(cm.exception.code, 0)

            # And the rollback is now the accepted baseline: a normal reopen no longer raises.
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v1"))
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(backup_path):
                os.remove(backup_path)

    # --- missing/corrupted local record is silently tolerated, never raises --------------------
    # (supersedes the old, separate signature-chain's SignatureChainNotEstablished behavior -
    # see this class's own docstring for why that got dropped)

    def test_wiped_local_state_silently_tolerated_no_raise(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
                l.secrets["k1"] = _v2_wrap_flat_secret("k1", "v1")
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k2"] = _v2_wrap_flat_secret("k2", "v2")

            # Simulate a new machine (or locally-cleared state): wipe the whole state dir.
            shutil.rmtree(self._anchor_tmp_dir)
            os.makedirs(self._anchor_tmp_dir)
            self.assertFalse(os.path.exists(_rollback_detector_path_for(luggage_id)))

            # No exception, no confirmation needed - just opens normally and re-establishes a
            # fresh local record.
            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.secrets["k1"], _v2_wrap_flat_secret("k1", "v1"))
            self.assertTrue(os.path.exists(_rollback_detector_path_for(luggage_id)))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_corrupted_local_record_silently_tolerated_no_raise(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")

            detector_path = _rollback_detector_path_for(luggage_id)
            with open(detector_path, "r") as f:
                record = json.load(f)
            record["record"]["tag"] = "00" * 16  # garbage, but still valid hex
            with open(detector_path, "w") as f:
                json.dump(record, f)

            with Luggage(path=path, passphrase=password) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v1"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_format_v1_luggages_write_no_local_state_file(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertEqual(l.params.format_version, 1)
                self.assertIsNone(l.params.luggage_id)
                l.secrets["k"] = "v0"

            for i in range(1, 4):
                with Luggage(path=path, passphrase=password) as l:
                    self.assertEqual(l.secrets["k"], f"v{i - 1}")
                    l.secrets["k"] = f"v{i}"

            state_dir_files = (os.listdir(self._anchor_tmp_dir)
                               if os.path.isdir(self._anchor_tmp_dir) else [])
            self.assertFalse(any(name.startswith("rollback-detector-") for name in state_dir_files))
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- check_rollback_detector() - non-mutating read-only primitive --------------------------

    def test_check_rollback_detector_no_record_yet(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id

            # Wipe whatever create_new's own internal open already established.
            shutil.rmtree(self._anchor_tmp_dir)
            os.makedirs(self._anchor_tmp_dir)
            self.assertFalse(os.path.exists(_rollback_detector_path_for(luggage_id)))

            with Luggage(path=path, passphrase=password, update_rollback_detector=False) as l:
                result = l.check_rollback_detector()
                self.assertFalse(result["rollback_detected"])
                self.assertIsNone(result["recorded_generation"])
                # Read-only: still nothing written.
                self.assertFalse(os.path.exists(_rollback_detector_path_for(luggage_id)))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_check_rollback_detector_matching_never_mutates(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")
            # The local record reflects the generation seen at __init__ time, not later
            # writes made during that same still-open session (documented granularity
            # limitation - see _check_and_update_rollback_detector's docstring) - reopen once
            # more (no further mutation) so it catches up to what the k="v1" write actually
            # left the file at, before taking the "before" snapshot below.
            with Luggage(path=path, passphrase=password) as l:
                pass

            detector_path = _rollback_detector_path_for(luggage_id)
            with open(detector_path, "r") as f:
                record_before = json.load(f)
            with Luggage(path=path, passphrase=password, update_rollback_detector=False) as l:
                result = l.check_rollback_detector()
                self.assertFalse(result["rollback_detected"])
                self.assertEqual(result["recorded_generation"], result["current_generation"])
                self.assertEqual(l.check_rollback_detector(), result)  # repeatable
            with open(detector_path, "r") as f:
                record_after = json.load(f)
            self.assertEqual(record_before, record_after)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_check_rollback_detector_detects_an_actual_rollback(self):
        password = _random_password()
        path = _tmp_lug_path()
        backup_fd, backup_path = tempfile.mkstemp(suffix=".lug")
        os.close(backup_fd)
        os.remove(backup_path)
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")
            shutil.copyfile(path, backup_path)
            # Two more full open+write+close cycles (not just one) so the local record's
            # own one-open-behind lag (see the test above) still ends up recording a
            # generation strictly higher than the backup's, once restored below.
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v2")
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v3")
            shutil.copyfile(backup_path, path)

            with Luggage(path=path, passphrase=password, update_rollback_detector=False) as l:
                result = l.check_rollback_detector()
                self.assertTrue(result["rollback_detected"])
                self.assertLess(result["current_generation"], result["recorded_generation"])
            # Read-only: the rollback is still there on a normal open (never silently healed).
            with self.assertRaises(PossibleRollbackDetected):
                Luggage(path=path, passphrase=password)
            # And the failed open's own close() (called from __init__'s except handler) must
            # NOT have silently re-signed the local record against the rolled-back file -
            # see _rollback_detector_record_may_finalize's own comment in __init__/close() for
            # exactly the silent-heal-without-confirmation bug this guards against. Confirmed
            # by re-running the exact same read-only check again: identical result.
            with Luggage(path=path, passphrase=password, update_rollback_detector=False) as l:
                result_after_failed_open = l.check_rollback_detector()
            self.assertEqual(result_after_failed_open, result)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(backup_path):
                os.remove(backup_path)

    def test_check_rollback_detector_false_for_format_version_1(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                result = l.check_rollback_detector()
                self.assertFalse(result["rollback_detected"])
                self.assertIsNone(result["current_generation"])
                self.assertIsNone(result["recorded_generation"])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_update_rollback_detector_false_skips_both_check_and_write(self):
        """update_rollback_detector=False must skip the check-and-update entirely: opening
        against a rolled-back file must NOT raise PossibleRollbackDetected, and must not
        write anything - unlike the default (update_rollback_detector=True)."""
        password = _random_password()
        path = _tmp_lug_path()
        backup_fd, backup_path = tempfile.mkstemp(suffix=".lug")
        os.close(backup_fd)
        os.remove(backup_path)
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")
            shutil.copyfile(path, backup_path)
            with Luggage(path=path, passphrase=password) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v2")
            shutil.copyfile(backup_path, path)

            detector_path = _rollback_detector_path_for(Luggage.inspect(path)["luggage_id"])
            with open(detector_path, "r") as f:
                record_before = json.load(f)

            with Luggage(path=path, passphrase=password, update_rollback_detector=False) as l:
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v1"))

            with open(detector_path, "r") as f:
                record_after = json.load(f)
            self.assertEqual(record_before, record_after)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(backup_path):
                os.remove(backup_path)

    # --- no plaintext write counter in the file (2026-11-02) ------------------------------

    def test_file_never_exposes_a_plaintext_generation(self):
        """The plaintext params row used to mirror the central index's generation (how many times the
        file had been written) for anyone holding the file. It is not written any more, and
        Luggage.inspect() no longer reports it."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                self.assertNotIn("generation", Luggage.inspect(path))
                l.secrets["k1"] = _v2_secret("v1")
                l.secrets["k2"] = _v2_secret("v2")
            self.assertNotIn("generation", Luggage.inspect(path))
            conn = sqlite3.connect(path)
            try:
                row = conn.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,)).fetchone()
            finally:
                conn.close()
            self.assertNotIn(b"generation", bytes(row[0]))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_old_plaintext_generation_is_ignored_and_the_real_rollback_check_unaffected(self):
        """A file written by an earlier 4.0.1 dev build still carries the plaintext field. It is
        ignored on load (nothing trusts it), a forged value changes nothing, and it is dropped
        the next time the params row is saved."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_secret("v")
            conn = sqlite3.connect(path)
            try:
                row = conn.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,)).fetchone()
                fields = json.loads(bytes(row[0]))
                fields["generation"] = 999999            # absurdly inflated, no master key needed to do this
                conn.execute("UPDATE token_store SET token=? WHERE id=?",
                             (json.dumps(fields).encode(), Luggage.params_id))
                conn.commit()
            finally:
                conn.close()
            self.assertNotIn("generation", Luggage.inspect(path))
            with Luggage(path=path, passphrase=password) as l:
                l.check_rollback_detector()               # no PossibleRollbackDetected: nothing trusts the field
            with Luggage(path=path, passphrase=password) as l:
                l.change_passphrase(_random_password())   # saves the params row again
            conn = sqlite3.connect(path)
            try:
                row = conn.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,)).fetchone()
            finally:
                conn.close()
            self.assertNotIn(b"generation", bytes(row[0]))
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestLuggageInfo(unittest.TestCase):
    """New item: `Luggage.inspect(path)` (classmethod, no passphrase) + `cl info` CLI command.

    Everything here comes only from the plaintext parameters row and the raw token_store
    structure - see Luggage.inspect's docstring in luggage.py for exactly which keys are
    present and when."""

    fast_argon2_kwargs = TestArgon2idKdf.fast_argon2_kwargs

    def _printed_text(self, mock_print):
        return "\n".join(str(call.args[0]) if call.args else "" for call in mock_print.call_args_list)

    # --- Luggage.inspect() on healthy Luggage files -----------------------------------------

    def test_inspect_fresh_v1_luggage(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            self.assertEqual(info["name"], os.path.basename(path))
            self.assertEqual(info["file_size_bytes"], os.path.getsize(path))
            self.assertEqual(info["sha256"], hashlib.sha256(open(path, "rb").read()).hexdigest())
            self.assertNotIn("error", info)
            self.assertNotIn("params_error", info)
            self.assertEqual(info["format_version"], 1)
            self.assertEqual(info["kdf"], "pbkdf2")
            self.assertNotIn("luggage_id", info)
            # No -5 (keyslot) and no -4 (manifest) row: both belong to format_version 2, and
            # format_version 1 has neither, ever.
            self.assertEqual(sorted(info["row_ids"]), [-3, -2, -1])
            # inspect() is unauthenticated and says nothing at all about keyslots - whether
            # there are any is exactly what "format_version" already says.
            self.assertNotIn("envelope_version", info)
            self.assertNotIn("keyslot_count", info)
            self.assertEqual(info["file_row_count"], 0)

            with Luggage(path=path, passphrase=password) as l:
                l.encrypted_fs["/a.txt"] = __file__
                l.encrypted_fs["/b.txt"] = __file__

            info2 = Luggage.inspect(path)
            self.assertEqual(info2["file_row_count"], 2)
            self.assertEqual(len(info2["row_ids"]), len(info["row_ids"]) + 2)
            # The file's content changed (two rows added), so the fingerprint must differ.
            self.assertNotEqual(info2["sha256"], info["sha256"])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_fresh_v2_luggage(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            self.assertEqual(info["format_version"], 2)
            self.assertIn("luggage_id", info)
            self.assertRegex(info["luggage_id"], r"^[0-9a-f]{5184}$")
            # -1 (params), 0 (keyslots - every format_version 2 Luggage has one,
            # unconditionally) and 1 (central index) are the only fixed anchors; everything
            # else is a randomly-id'd node (secrets + tree + the seeded initial decoy pool).
            self.assertEqual({-1, 0, 1} & set(info["row_ids"]), {-1, 0, 1})
            self.assertEqual(len(info["row_ids"]),
                             3 + 2 + Luggage.v2_initial_decoy_count)
            # ...but inspect() itself never reports anything about it: "format_version": 2
            # already says the envelope is there, and how many ways in exist stays behind the
            # passphrase (`cl keys` / Luggage.check()).
            self.assertNotIn("envelope_version", info)
            self.assertNotIn("keyslot_count", info)
            # Unlike format_version 1 (sequential non-negative file ids, visible pre-
            # passphrase), format_version 2 cannot report a file count without the master
            # key at all - every id but the three fixed anchors is drawn from the full
            # signed range, so a row's sign says nothing about what it is.
            self.assertIsNone(info["file_row_count"])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_rollback_record_present_reflects_local_state(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
            # create_new's own internal open already writes a local rollback-detector record
            # - no passphrase needed to see that from inspect().
            self.assertTrue(Luggage.inspect(path)["rollback_record_present"])

            os.remove(_rollback_detector_path_for(luggage_id))
            self.assertFalse(Luggage.inspect(path)["rollback_record_present"])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_rollback_record_present_false_for_format_version_1(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass  # format_version 1 (default) - no "rollback_record_present" key at all
            self.assertNotIn("rollback_record_present", Luggage.inspect(path))
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- rollback_quick_status: the password-less green/blue/unknown signal (2026-10-17) -----

    def test_rollback_detector_record_signs_exactly_four_fields(self):
        """The local record's signed payload is simplified to exactly path/luggage_id/
        lug_hash/generation (owner's explicit request) - nothing else."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
            with open(_rollback_detector_path_for(luggage_id)) as f:
                stored_info = json.load(f)["info"]
            self.assertEqual(set(stored_info.keys()), {"path", "luggage_id", "lug_hash",
                                                        "generation"})
            self.assertEqual(stored_info["path"], path)
            self.assertEqual(stored_info["luggage_id"], luggage_id)
            self.assertEqual(stored_info["lug_hash"], _file_sha256(path))
            self.assertEqual(stored_info["generation"], 0)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_rollback_quick_status_green_when_unchanged(self):
        """Luggage.inspect()'s "rollback_quick_status" needs no passphrase at all: right
        after create+close, the file's current hash still matches what was just signed, so
        it reports "green" - a real, password-less confirmation nothing has changed, not
        just "a record happens to exist"."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            self.assertEqual(Luggage.inspect(path)["rollback_quick_status"], "green")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_rollback_quick_status_blue_after_an_external_file_change(self):
        """Follow-up fix (2026-10-17): close() now also re-signs the record against
        whatever the session itself just wrote (see
        test_inspect_rollback_quick_status_green_right_after_a_session_that_writes), so
        "blue" no longer shows up after an ORDINARY write-then-close - only when the file
        changes OUTSIDE of a clean Luggage close, which is exactly the scenario the rollback
        detector exists to flag (a different process overwriting the file - simulated here
        by restoring an older, validly-signed-at-the-time snapshot over the current one)."""
        password = _random_password()
        path = _tmp_lug_path()
        backup_fd, backup_path = tempfile.mkstemp(suffix=".lug")
        os.close(backup_fd)
        os.remove(backup_path)
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            self.assertEqual(Luggage.inspect(path)["rollback_quick_status"], "green")
            shutil.copyfile(path, backup_path)  # a valid snapshot of this CURRENT, green state

            with Luggage(path=path, passphrase=password, try_tpm=False, try_fido2=False) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            self.assertEqual(Luggage.inspect(path)["rollback_quick_status"], "green")

            # Something restores the OLDER snapshot over the current file, without going
            # through a clean Luggage open+close - stand-in for an external process/rollback.
            shutil.copyfile(backup_path, path)
            self.assertEqual(Luggage.inspect(path)["rollback_quick_status"], "blue")
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(backup_path):
                os.remove(backup_path)

    def test_inspect_rollback_quick_status_unknown_with_no_local_record(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
            os.remove(_rollback_detector_path_for(luggage_id))
            self.assertEqual(Luggage.inspect(path)["rollback_quick_status"], "unknown")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_rollback_quick_status_unknown_when_record_is_corrupted(self):
        """A record file that exists but no longer verifies (tampered, or signed under a
        different key) must report "unknown" - exactly like a missing one - never "green"
        or "blue" from unverified data."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
            detector_path = _rollback_detector_path_for(luggage_id)
            with open(detector_path) as f:
                loaded = json.load(f)
            loaded["info"]["lug_hash"] = "0" * 64  # tamper - signature no longer verifies
            with open(detector_path, "w") as f:
                json.dump(loaded, f)
            info = Luggage.inspect(path)
            self.assertEqual(info["rollback_quick_status"], "unknown")
            self.assertTrue(info["rollback_record_present"])  # the file itself still exists
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_rollback_quick_status_green_right_after_a_session_that_writes(self):
        """Follow-up fix (2026-10-17, found live by the owner): a session that WRITES
        something (unlike the earlier green/blue tests above, which write nothing) must not
        be stuck showing "blue" until the NEXT open re-signs the record - close() itself now
        also finalizes the record, against whatever this session just wrote, so closing
        right after a write is immediately "green" again, with no extra reopen needed."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            with Luggage(path=path, passphrase=password, try_tpm=False, try_fido2=False) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            self.assertEqual(Luggage.inspect(path)["rollback_quick_status"], "green")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_rollback_record_reflects_writes_made_by_tpm_hygiene_during_the_same_open(self):
        """Regression (2026-10-17, found live by the owner): a best-effort self-heal write
        that happens AFTER the rollback check but still during the SAME open (TPM session-
        keyslot cleanup, in particular - see Luggage.__init__) must not make the freshly
        signed record stale the instant that open finishes. Simulated here by monkeypatching
        the TPM-cleanup hook to also write a secret, standing in for any such write. Before
        the fix (finalizing the record right after the check, instead of at the very end of
        __init__), this ordinary, rollback-free open would leave rollback_quick_status
        showing "blue" immediately afterward."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass

            def fake_cleanup(self):
                self.secrets["mutated-by-hygiene"] = _v2_wrap_flat_secret("mutated-by-hygiene", "x")
                return []

            with unittest.mock.patch.object(
                    Luggage, "_cleanup_expired_session_tpm_keyslots", fake_cleanup):
                with Luggage(path=path, passphrase=password, try_tpm=True, try_fido2=False) as l:
                    pass
            self.assertEqual(Luggage.inspect(path)["rollback_quick_status"], "green")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_rollback_quick_status_none_for_format_version_1(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            self.assertNotIn("rollback_quick_status", Luggage.inspect(path))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_argon2id_kdf_fields(self):
        password = _random_password()
        path = _tmp_lug_path()
        pbkdf2_path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2,
                                    kdf="argon2id", **self.fast_argon2_kwargs) as l:
                pass
            info = Luggage.inspect(path)
            self.assertEqual(info["kdf"], "argon2id")
            self.assertEqual(info["argon2_memory_cost_kib"], self.fast_argon2_kwargs["argon2_memory_cost_kib"])
            self.assertEqual(info["argon2_time_cost"], self.fast_argon2_kwargs["argon2_time_cost"])
            self.assertEqual(info["argon2_parallelism"], self.fast_argon2_kwargs["argon2_parallelism"])

            with Luggage._create_new_for_tests(path=pbkdf2_path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            pbkdf2_info = Luggage.inspect(pbkdf2_path)
            self.assertEqual(pbkdf2_info["kdf"], "pbkdf2")
            self.assertNotIn("argon2_memory_cost_kib", pbkdf2_info)
            self.assertNotIn("argon2_time_cost", pbkdf2_info)
            self.assertNotIn("argon2_parallelism", pbkdf2_info)
        finally:
            if os.path.exists(path):
                os.remove(path)
            if os.path.exists(pbkdf2_path):
                os.remove(pbkdf2_path)

    def test_inspect_never_touches_secrets(self):
        """Luggage.inspect never needs (or accepts) a passphrase - confirm the returned dict
        leaks nothing derived from the encrypted secrets, on a Luggage that has real ones."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["super_secret_name"] = "super_secret_value_xyz"

            with unittest.mock.patch.object(
                    Luggage, "secrets",
                    new_callable=unittest.mock.PropertyMock,
                    side_effect=AssertionError("Luggage.inspect must never touch .secrets")):
                info = Luggage.inspect(path)

            dumped = json.dumps(info, default=str)
            self.assertNotIn("super_secret_name", dumped)
            self.assertNotIn("super_secret_value_xyz", dumped)
            # inspect() is a classmethod - confirm it works with no passphrase in scope at all.
            self.assertNotIn("passphrase", info)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- Luggage.inspect() on the real legacy pickle fixture --------------------------------

    def test_inspect_legacy_pickle_fixture(self):
        src = os.path.join(FIXTURES_DIR, "legacy_v0_3.0.3.lug")
        fd, path = tempfile.mkstemp(suffix=".lug")
        os.close(fd)
        os.remove(path)
        shutil.copy2(src, path)
        try:
            info = Luggage.inspect(path)
            self.assertIn("params_error", info)
            self.assertIn("--legacy", info["params_error"])
            self.assertNotIn("format_version", info)
            self.assertNotIn("kdf", info)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- Luggage.inspect() error paths -------------------------------------------------------

    def test_inspect_non_sqlite_file(self):
        fd, path = tempfile.mkstemp(suffix=".lug")
        with os.fdopen(fd, "wb") as f:
            f.write(b"this is definitely not a sqlite database, just random bytes \x00\x01\x02")
        try:
            info = Luggage.inspect(path)
            self.assertIn("error", info)
            self.assertEqual(info["name"], os.path.basename(path))
            self.assertIn("file_size_bytes", info)
            self.assertIn("sha256", info)  # computable even for a non-cryptoluggage file
            self.assertNotIn("row_ids", info)
            self.assertNotIn("params_error", info)
            self.assertNotIn("format_version", info)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_nonexistent_path_raises(self):
        path = _tmp_lug_path()  # guaranteed not to exist
        with self.assertRaises(FileNotFoundError):
            Luggage.inspect(path)

    def test_inspect_missing_params_row(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass

            conn = sqlite3.connect(path)
            try:
                conn.execute("DELETE FROM token_store WHERE id=-1")
                conn.commit()
            finally:
                conn.close()

            info = Luggage.inspect(path)
            self.assertIn("params_error", info)
            self.assertIn("no parameters entry", info["params_error"].lower())
            self.assertNotIn("format_version", info)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- print_luggage_info() ----------------------------------------------------------------

    def test_print_luggage_info_healthy_v1(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                print_luggage_info(info)
            printed = buf.getvalue()
            self.assertIn(os.path.basename(path), printed)
            self.assertIn("1", printed)
            self.assertIn("pbkdf2", printed)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_healthy_v2_argon2id(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2,
                                    kdf="argon2id", **self.fast_argon2_kwargs) as l:
                pass
            info = Luggage.inspect(path)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                print_luggage_info(info)
            printed = buf.getvalue()
            self.assertIn("argon2id", printed)
            # Long format_version 2 id: shown as a short fingerprint, not the raw value (see
            # _format_luggage_id_display) - check the fingerprint prefix only, since the
            # trailing "(ML-DSA-87 identity, fingerprint)" annotation may itself be wrapped
            # onto a continuation line by the box.
            self.assertIn(_format_luggage_id_display(info["luggage_id"]).split(" ")[0], printed)
            self.assertIn(str(self.fast_argon2_kwargs["argon2_memory_cost_kib"]), printed)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_format_version_shows_release_range(self):
        password = _random_password()
        path_v1 = _tmp_lug_path()
        path_v2 = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path_v1, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            with Luggage._create_new_for_tests(path=path_v2, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                print_luggage_info(Luggage.inspect(path_v1))
            self.assertIn("1 (cryptoluggage >= v0.0.1)", buf.getvalue())

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                print_luggage_info(Luggage.inspect(path_v2))
            self.assertIn("2 (cryptoluggage >= v4.0.0)", buf.getvalue())
        finally:
            for path in (path_v1, path_v2):
                if os.path.exists(path):
                    os.remove(path)

    def test_print_luggage_info_error_only(self):
        info = {"name": "fake_path.lug", "file_size_bytes": 5, "sha256": "ab" * 32,
               "error": "boom"}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_luggage_info(info)  # must not raise/KeyError
        printed = buf.getvalue()
        self.assertIn("boom", printed)

    def test_print_luggage_info_params_error_only(self):
        info = {
            "name": "fake_path.lug",
            "file_size_bytes": 5,
            "sha256": "ab" * 32,
            "row_ids": [-1],
            "file_row_count": 0,
            "params_error": "could not parse params",
        }
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_luggage_info(info)  # must not raise/KeyError
        printed = buf.getvalue()
        self.assertIn("could not parse params", printed)

    # --- End-to-end CLI wiring ("cl info <path>") --------------------------------------------

    def test_cli_info_end_to_end_success(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "info", path],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("4", result.stdout)
            self.assertIn(_format_luggage_id_display(luggage_id).split(" ")[0], result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_end_to_end_nonexistent_path(self):
        path = _tmp_lug_path()  # guaranteed not to exist
        result = subprocess.run(
            [sys.executable, "-m", "cryptoluggage", "info", path],
            capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)


class TestLuggageInfoBoxesAndJson(unittest.TestCase):
    """Coverage for the `cl info` refinement in commit 41d8faf on top of the earlier,
    flatter TestLuggageInfo coverage: the optional `info` param on print_luggage_info,
    the "System info" / "Luggage info" box split, the human-readable Size field, and the
    no-path CLI invocation.
    """

    fast_argon2_kwargs = TestArgon2idKdf.fast_argon2_kwargs

    def _capture(self, fun, *args, **kwargs):
        """Call fun(*args, **kwargs) capturing everything written to stdout - including via
        prompt_toolkit's print_formatted_text (used by _print_box for styling), which does
        NOT go through the builtins.print used elsewhere in this file, so mocking print alone
        would miss it. Verified (manually, outside this suite) that print_formatted_text
        renders as plain, unstyled text with no ANSI escape codes when stdout isn't a real
        terminal - exactly the case here - so plain substring/line assertions on the
        captured text remain valid."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fun(*args, **kwargs)
        return buf.getvalue()

    def _printed_lines(self, text):
        # print_formatted_text emits "\r\n" line endings even when redirected to a
        # non-terminal stream (confirmed manually) - strip the trailing \r so line content
        # comparisons (e.g. exact startswith/endswith on box-drawing characters) aren't
        # thrown off by it.
        return [line.rstrip("\r") for line in text.split("\n") if line.strip("\r") != ""]

    # --- _format_size_human() ----------------------------------------------------------------

    def test_format_size_human_boundaries(self):
        self.assertEqual(_format_size_human(0), "0 B")
        self.assertEqual(_format_size_human(1), "1 B")
        self.assertEqual(_format_size_human(1023), "1023 B")
        self.assertEqual(_format_size_human(1024), "1.0 KiB")
        self.assertEqual(_format_size_human(1536), "1.5 KiB")
        self.assertEqual(_format_size_human(1024 * 1024), "1.0 MiB")
        self.assertEqual(_format_size_human(1024 * 1024 - 1), "1024.0 KiB")
        self.assertEqual(_format_size_human(3 * 1024 * 1024 * 1024), "3.0 GiB")
        self.assertEqual(_format_size_human(1024 ** 4), "1.0 TiB")
        self.assertEqual(_format_size_human(5 * 1024 ** 5), "5.0 PiB")
        # Absurdly large values stay in PiB (last unit) rather than raising/overflowing.
        self.assertTrue(_format_size_human(1024 ** 6).endswith("PiB"))

    # --- _print_box() --------------------------------------------------------------------------

    def test_print_box_lines_all_same_length(self):
        text = self._capture(
            _print_box,
            [("System info",
              [("cryptoluggage version", "1.2.3"),
               ("Hostname", "some-very-long-hostname.example.com")])])
        lines = self._printed_lines(text)
        self.assertGreaterEqual(len(lines), 4)  # border, title, >=1 rows, border
        lengths = {len(line) for line in lines}
        self.assertEqual(len(lengths), 1, msg=f"Inconsistent line lengths: {lines!r}")
        # First/last lines are rounded-corner borders made of Unicode box-drawing
        # characters, not plain ASCII - this is a real, styled box (see _print_box).
        self.assertTrue(lines[0].startswith("╭") and lines[0].endswith("╮"))
        self.assertTrue(lines[-1].startswith("╰") and lines[-1].endswith("╯"))
        self.assertTrue(set(lines[0]) <= {"╭", "╮", "─"})
        self.assertTrue(set(lines[-1]) <= {"╰", "╯", "─"})
        # Title and content lines are wrapped in "│ ... │"; no separator line between
        # the (centered) title and the rows.
        self.assertTrue(lines[1].startswith("│ ") and lines[1].endswith(" │"))
        self.assertIn("System info", lines[1])
        self.assertEqual(len(lines), 5)  # border, title, 2 rows, border - no divider

    def test_print_box_explicit_widths_matches_two_separate_calls(self):
        # A wide section and a narrow one: printing them as two SEPARATE _print_box calls,
        # sharing widths from _box_widths() over both, must line up exactly like one combined
        # box would - same content width on every line of both boxes.
        wide_section = ("Wide", [("A very long label indeed", "1")])
        narrow_section = ("N", [("x", "y")])
        widths = _box_widths([wide_section, narrow_section])

        combined_text = self._capture(_print_box, [wide_section, narrow_section])
        combined_lines = self._printed_lines(combined_text)

        text_a = self._capture(_print_box, [wide_section], widths)
        text_b = self._capture(_print_box, [narrow_section], widths)
        separate_lines = self._printed_lines(text_a) + self._printed_lines(text_b)

        self.assertEqual({len(line) for line in combined_lines},
                        {len(line) for line in separate_lines})
        self.assertEqual(len({len(line) for line in separate_lines}), 1)

    def test_print_box_row_content(self):
        text = self._capture(_print_box, [("Title", [("A", "1"), ("Longer label", "2")])])
        lines = self._printed_lines(text)
        content_lines = lines[2:-1]
        self.assertEqual(len(content_lines), 2)
        self.assertIn("A", content_lines[0])
        self.assertIn(": 1", content_lines[0])
        self.assertIn("Longer label", content_lines[1])
        self.assertIn(": 2", content_lines[1])
        # Labels are right-aligned (padded on the left), so the shorter label "A" ends up
        # flush against " : " just like the longer one - both rows' label fields are the
        # same width and end right before the separator.
        label_field_a = content_lines[0].split(" : ")[0][len("│ "):]
        label_field_longer = content_lines[1].split(" : ")[0][len("│ "):]
        self.assertEqual(len(label_field_a), len(label_field_longer))
        self.assertTrue(label_field_a.endswith("A"))
        self.assertTrue(label_field_a.startswith(" "))

    def test_print_box_title_centered_on_colon_column_not_whole_line(self):
        # Longer label than title, so a title centered on the whole line would land at a
        # different column than one centered on the ":" - this distinguishes the two.
        text = self._capture(
            _print_box,
            [("Title", [("A very long label indeed", "1")])])
        lines = self._printed_lines(text)
        title_line, content_line = lines[1], lines[2]

        colon_col = content_line.index(" : ") + 1  # index of ":" itself
        title_start = title_line.index("Title")
        title_center_col = title_start + len("Title") / 2
        self.assertAlmostEqual(title_center_col, colon_col, delta=1)

        # And NOT centered on the whole line (which would put its center at line-width / 2).
        line_center_col = len(title_line) / 2
        self.assertNotAlmostEqual(title_center_col, line_center_col, delta=1)

    def test_print_box_title_centering_clamped_when_title_longer_than_colon_allows(self):
        """A title long enough that centering it on the ":" column would overflow the box
        (or push it negative) must clamp instead of raising or corrupting alignment."""
        text = self._capture(
            _print_box,
            [("A Very Long Section Title That Dominates The Box", [("A", "1")])])
        lines = self._printed_lines(text)
        lengths = {len(line) for line in lines}
        self.assertEqual(len(lengths), 1, msg=f"Inconsistent line lengths: {lines!r}")
        self.assertIn("A Very Long Section Title That Dominates The Box", lines[1])

    def test_print_box_multiple_sections_separated_by_blank_line(self):
        text = self._capture(
            _print_box,
            [("Section one", [("A", "1")]), ("Section two", [("B", "2")])])
        lines = self._printed_lines(text)
        lengths = {len(line) for line in lines}
        self.assertEqual(len(lengths), 1, msg=f"Inconsistent line lengths: {lines!r}")
        # Single box: only one top and one bottom border, no matter how many sections.
        self.assertEqual(sum(1 for line in lines if line.startswith("╭")), 1)
        self.assertEqual(sum(1 for line in lines if line.startswith("╰")), 1)
        title_one_idx = next(i for i, l in enumerate(lines) if "Section one" in l)
        title_two_idx = next(i for i, l in enumerate(lines) if "Section two" in l)
        # Exactly one blank ("│ ... │" with nothing but spaces inside) content line
        # separates the two sections - not a divider border, and not just Python's
        # ordinary text blank line, since this all lives inside one box.
        blank_line = lines[title_two_idx - 1]
        self.assertTrue(blank_line.startswith("│") and blank_line.endswith("│"))
        self.assertEqual(blank_line.strip("│"), " " * (len(blank_line) - 2))
        self.assertNotEqual(title_one_idx, title_two_idx)

    def test_print_box_row_value_style_override(self):
        """A 3-tuple row (label, value, value_style) overrides _BOX_VALUE_STYLE for just
        that row's value fragment - used for OK/WARN coloring."""
        captured = {}

        def fake_print_formatted_text(formatted_text, file=None):
            captured["fragments"] = list(formatted_text)

        with unittest.mock.patch(
                "cryptoluggage.__main__.print_formatted_text", fake_print_formatted_text):
            _print_box([("Title", [("A", "1", _BOX_WARN_STYLE), ("B", "2")])])

        value_fragments = {value.strip(): style for style, value in captured["fragments"]
                           if value.strip() in ("1", "2")}
        self.assertEqual(value_fragments["1"], _BOX_WARN_STYLE)
        self.assertNotEqual(value_fragments["2"], _BOX_WARN_STYLE)

    def test_print_box_row_value_as_mixed_style_fragment_list(self):
        """A row's value may be a list of (style, text) fragments instead of a plain string,
        for mixed styling within one row's value (e.g. Rollback check's "valid (run
        --check)", with only "valid" colored) - row[2] is ignored in this case."""
        captured = {}

        def fake_print_formatted_text(formatted_text, file=None):
            captured["fragments"] = list(formatted_text)

        value = [(_BOX_WARN_STYLE, "AB"), (_BOX_VALUE_STYLE, "cd")]
        with unittest.mock.patch(
                "cryptoluggage.__main__.print_formatted_text", fake_print_formatted_text):
            _print_box([("Title", [("Row", value)])])

        # The border still lines up - no exception, and the row's rendered fragments
        # reconstruct to exactly "ABcd" (plus right-padding) with per-fragment styling intact.
        row_text = "".join(text for style, text in captured["fragments"]
                           if style in (_BOX_WARN_STYLE, _BOX_VALUE_STYLE))
        self.assertTrue(row_text.startswith("ABcd"))
        styled = next(text for style, text in captured["fragments"] if style == _BOX_WARN_STYLE)
        self.assertEqual(styled, "AB")

    # --- _system_info_rows() -------------------------------------------------------------------

    def test_system_info_rows_order_and_no_network_by_default(self):
        with unittest.mock.patch(
                "cryptoluggage.__main__._fetch_latest_pypi_version") as mock_fetch, \
                unittest.mock.patch(
                    "cryptoluggage.tpm_keyslot.select_backend", return_value=None):
            rows = _system_info_rows()
            mock_fetch.assert_not_called()
        labels = [row[0] for row in rows]
        self.assertEqual(labels, ["Hostname", "Python version",
                                  "cryptoluggage version", "cryptography version",
                                  "Hardware key support", "TPM support"])
        # Default (check_updates=False): plain 2-tuples for every row that depends on the
        # (skipped) network check - "Hardware key support" is a local, no-network check, so
        # it is always styled, check_updates or not. TPM support is forced unavailable above
        # so this assertion is deterministic across machines (ROADMAP.md Workstream E:
        # _system_info_rows never touches the TPM itself, only reports whether an access
        # route exists).
        self.assertTrue(all(len(row) == 2 for row in rows if row[0] != "Hardware key support"))
        self.assertEqual(len(next(row for row in rows if row[0] == "Hardware key support")), 3)

    def test_system_info_rows_check_updates_ok_when_up_to_date(self):
        with unittest.mock.patch(
                "cryptoluggage.__main__._fetch_latest_pypi_version",
                return_value=cryptoluggage.__version__):
            rows = _system_info_rows(check_updates=True)
        cl_row = next(row for row in rows if row[0] == "cryptoluggage version")
        self.assertEqual(len(cl_row), 3)
        self.assertEqual(cl_row[2], _BOX_OK_STYLE)
        self.assertIn("(latest)", cl_row[1])

    def test_system_info_rows_check_updates_warn_when_outdated(self):
        with unittest.mock.patch(
                "cryptoluggage.__main__._fetch_latest_pypi_version",
                return_value="9999.0.0"):
            rows = _system_info_rows(check_updates=True)
        cl_row = next(row for row in rows if row[0] == "cryptoluggage version")
        self.assertEqual(cl_row[2], _BOX_WARN_STYLE)
        self.assertIn("9999.0.0", cl_row[1])

    def test_system_info_rows_check_updates_dev_style_when_ahead_of_latest_release(self):
        """A dev/pre-release version numerically ahead of the latest PyPI release (e.g.
        "4.0.0.dev0" vs. a published "3.1.4") gets its own distinct "dev" (magenta) style -
        neither WARN (it's not outdated) nor OK (it's not exactly latest either) - PEP
        440-aware comparison, not a plain string inequality check."""
        with unittest.mock.patch(
                "cryptoluggage.__main__.cryptoluggage.__version__", "4.0.0.dev0"), \
             unittest.mock.patch(
                "cryptoluggage.__main__._fetch_latest_pypi_version",
                return_value="3.1.4"):
            rows = _system_info_rows(check_updates=True)
        cl_row = next(row for row in rows if row[0] == "cryptoluggage version")
        self.assertEqual(cl_row[2], _BOX_DEV_STYLE)
        self.assertNotEqual(cl_row[2], _BOX_OK_STYLE)
        self.assertNotEqual(cl_row[2], _BOX_WARN_STYLE)

    def test_system_info_rows_check_updates_unstyled_when_lookup_fails(self):
        with unittest.mock.patch(
                "cryptoluggage.__main__._fetch_latest_pypi_version", return_value=None):
            rows = _system_info_rows(check_updates=True)
        cl_row = next(row for row in rows if row[0] == "cryptoluggage version")
        self.assertEqual(len(cl_row), 2)  # no style override - unknown, not OK or WARN
        self.assertIn("unknown", cl_row[1])

    def test_startup_banner_colors_versions_like_cl_info_unless_opted_out(self):
        """The banner every cl command prints did lose the OK/WARN/dev version coloring when
        it stopped doing the PyPI check; it does the same daily-cached check again, and
        CRYPTOLUGGAGE_NO_UPDATE_CHECK=1 turns it off (plain rows, no lookup at all)."""
        from cryptoluggage.__main__ import _print_system_banner
        with unittest.mock.patch("cryptoluggage.__main__._system_info_rows",
                                 return_value=[("Hostname", "h")]) as rows:
            with unittest.mock.patch.dict(os.environ):
                os.environ.pop("CRYPTOLUGGAGE_NO_UPDATE_CHECK", None)
                _print_system_banner()
                rows.assert_called_with(check_updates=True)
            with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_UPDATE_CHECK": "1"}):
                _print_system_banner()
                rows.assert_called_with(check_updates=False)

    def test_offline_costs_one_lookup_not_one_per_package(self):
        from cryptoluggage.__main__ import _system_info_rows
        with tempfile.TemporaryDirectory() as cache_dir, \
                unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_CACHE_DIR": cache_dir}), \
                unittest.mock.patch("urllib.request.urlopen",
                                    side_effect=urllib.error.URLError("offline")) as urlopen:
            rows = _system_info_rows(check_updates=True)
        self.assertEqual(urlopen.call_count, 1)
        version_rows = [row for row in rows if row[0].endswith(" version") and "latest" in row[1]]
        self.assertEqual(len(version_rows), 2)
        self.assertTrue(all("unknown" in row[1] for row in version_rows))

    def test_fetch_latest_pypi_version_returns_none_on_network_error(self):
        # Own, empty cache dir: some other test in this module may have already cached a real
        # "cryptoluggage" lookup today (e.g. via an actual, unmocked network call), which
        # would otherwise short-circuit this test's mocked urlopen() before it's ever called.
        with tempfile.TemporaryDirectory() as cache_dir:
            with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_CACHE_DIR": cache_dir}):
                with unittest.mock.patch(
                        "cryptoluggage.__main__.urllib.request.urlopen",
                        side_effect=OSError("network unreachable")):
                    self.assertIsNone(_fetch_latest_pypi_version("cryptoluggage"))

    def test_fetch_latest_pypi_version_returns_none_on_malformed_response(self):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b"not json"

        with tempfile.TemporaryDirectory() as cache_dir:
            with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_CACHE_DIR": cache_dir}):
                with unittest.mock.patch(
                        "cryptoluggage.__main__.urllib.request.urlopen",
                        return_value=FakeResponse()):
                    self.assertIsNone(_fetch_latest_pypi_version("cryptoluggage"))

    def test_fetch_latest_pypi_version_caches_for_the_day(self):
        """A second lookup of the same package on the same day must not hit the network
        again - see _pypi_cache_dir/_fetch_latest_pypi_version."""
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b'{"info": {"version": "9.9.9"}}'

        with tempfile.TemporaryDirectory() as cache_dir:
            with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_CACHE_DIR": cache_dir}):
                with unittest.mock.patch(
                        "cryptoluggage.__main__.urllib.request.urlopen",
                        return_value=FakeResponse()) as mock_urlopen:
                    first = _fetch_latest_pypi_version("cryptography")
                    second = _fetch_latest_pypi_version("cryptography")
                self.assertEqual(first, "9.9.9")
                self.assertEqual(second, "9.9.9")
                self.assertEqual(mock_urlopen.call_count, 1)

    def test_fetch_latest_pypi_version_does_not_cache_a_failed_lookup(self):
        """A failed lookup must not be cached - the next call (even the same day) should
        retry the network rather than staying "unknown" until tomorrow."""
        with tempfile.TemporaryDirectory() as cache_dir:
            with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_CACHE_DIR": cache_dir}):
                with unittest.mock.patch(
                        "cryptoluggage.__main__.urllib.request.urlopen",
                        side_effect=OSError("network unreachable")) as mock_urlopen:
                    self.assertIsNone(_fetch_latest_pypi_version("cryptography"))
                    self.assertIsNone(_fetch_latest_pypi_version("cryptography"))
                self.assertEqual(mock_urlopen.call_count, 2)

    # --- print_luggage_info(None) --------------------------------------------------------------

    def test_print_luggage_info_none_shows_only_system_box_and_usage(self):
        printed = self._capture(print_luggage_info, None)
        self.assertIn("System info", printed)
        self.assertIn(cryptoluggage.__version__, printed)
        self.assertIn(socket.gethostname(), printed)
        self.assertIn("Usage: cl info <luggage_path> to inspect a specific Luggage file.", printed)
        self.assertNotIn("Luggage info", printed)
        self.assertNotIn("Name :", printed)

    def test_print_luggage_info_none_as_json_true_has_no_effect(self):
        printed_a = self._capture(print_luggage_info, None, as_json=False)
        printed_b = self._capture(print_luggage_info, None, as_json=True)
        self.assertEqual(printed_a, printed_b)
        self.assertIn("System info", printed_b)
        self.assertNotIn("Luggage info", printed_b)
        self.assertNotIn("{", printed_b)  # not JSON at all

    # --- print_luggage_info(info, as_json=True) --------------------------------------------------

    def test_print_luggage_info_json_is_pure_info_dict(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            with unittest.mock.patch("builtins.print") as mock_print:
                print_luggage_info(info, as_json=True)
            # Exactly one print() call, of the JSON text - the JSON path never touches
            # _print_box/print_formatted_text at all.
            self.assertEqual(mock_print.call_count, 1)
            printed = str(mock_print.call_args_list[0].args[0])
            round_tripped = json.loads(printed)
            # row_ids is deliberately excluded from --json (internal implementation detail;
            # row_count already gives the same total) - everything else matches info as-is.
            self.assertEqual(round_tripped,
                            {k: v for k, v in info.items() if k != "row_ids"})
            self.assertNotIn("row_ids", printed)
            self.assertNotIn("cryptoluggage version", printed)
            self.assertNotIn("System info", printed)
            self.assertNotIn(socket.gethostname(), printed)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- print_luggage_info(info) (default, not JSON) ---------------------------------------

    def test_print_luggage_info_default_shows_both_boxes_in_order(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2,
                                    kdf="argon2id", **self.fast_argon2_kwargs) as l:
                pass
            info = Luggage.inspect(path)
            printed = self._capture(print_luggage_info, info)

            system_idx = printed.index("System info")
            luggage_idx = printed.index("Luggage info")
            self.assertLess(system_idx, luggage_idx)

            size_bytes = info["file_size_bytes"]
            self.assertIn(f"{size_bytes} bytes", printed)
            human = _format_size_human(size_bytes)
            self.assertIn(human, printed)
            self.assertRegex(printed, r"\d+ bytes \([^)]*(B|KiB|MiB|GiB|TiB|PiB)\)")

            self.assertIn("cryptoluggage version", printed)
            # "cryptoluggage version" must appear only in the System info box, not duplicated
            # inside the Luggage info box's content.
            self.assertEqual(printed.count("cryptoluggage version"), 1)
            luggage_box_text = printed[luggage_idx:]
            self.assertNotIn("cryptoluggage version", luggage_box_text)
            self.assertIn(cryptoluggage.__version__, printed[:luggage_idx])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_default_prints_two_separate_boxes_same_width(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2,
                                    kdf="argon2id", **self.fast_argon2_kwargs) as l:
                pass
            info = Luggage.inspect(path)
            printed = self._capture(print_luggage_info, info)
            lines = self._printed_lines(printed)
            # Two separate boxes now (one "System info", one "Luggage info"), not two
            # sections sharing one box - so two top/bottom border pairs, not one.
            self.assertEqual(sum(1 for line in lines if line.startswith("╭")), 2)
            self.assertEqual(sum(1 for line in lines if line.startswith("╰")), 2)
            # Both boxes still share the same column width (see _box_widths) - every line
            # (across both boxes) has the same length, exactly as when they were one box.
            lengths = {len(line) for line in lines}
            self.assertEqual(len(lengths), 1, msg=f"Inconsistent line lengths: {lines!r}")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def _luggage_info_rows(self, info):
        """Call print_luggage_info(info), intercepting _print_box to return the raw
        ("Luggage info" section's) rows list, including any (label, value, value_style)
        3-tuples - needed to check OK/WARN coloring, which plain captured text can't show."""
        captured = {}

        def fake_print_box(sections, widths=None):
            captured["sections"] = sections

        with unittest.mock.patch("cryptoluggage.__main__._print_box", fake_print_box):
            print_luggage_info(info)
        return dict((title, rows) for title, rows in captured["sections"])["Luggage info"]

    def test_print_luggage_info_format_version_and_kdf_ok_when_best(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            # LuggageParams.current_format_version, not a hardcoded 2 - see
            # test_no_recommendation_for_fully_upgraded_luggage's own comment: "best" moved
            # from 2 to 4 on 2026-10-10.
            with Luggage.create_new(path=path, passphrase=password,
                                    format_version=LuggageParams.current_format_version,
                                    kdf="argon2id", **self.fast_argon2_kwargs) as l:
                pass
            info = Luggage.inspect(path)
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            self.assertEqual(rows_by_label["Format version"][2], _BOX_OK_STYLE)
            # KDF is colorless - format_version already carries the OK/WARN nudge (owner's
            # request: "format forces our selection anyway").
            self.assertEqual(rows_by_label["KDF"], ("KDF", "argon2id"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_format_version_4_argon2id_is_ok_not_warn(self):
        """A format_version 2 Luggage with argon2id (the best achievable) must show OK
        (green), not WARN (amber)."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2,
                                    kdf="argon2id", **self.fast_argon2_kwargs) as l:
                pass
            info = Luggage.inspect(path)
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            self.assertEqual(rows_by_label["Format version"][2], _BOX_OK_STYLE)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_leads_with_name_luggage_id_format_version_rollback_check(self):
        """Owner's request: Files shown right below Name, Luggage ID/SHA-256 after that."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2,
                                    kdf="argon2id", **self.fast_argon2_kwargs) as l:
                pass
            info = Luggage.inspect(path)
            rows = self._luggage_info_rows(info)
            leading_labels = [row[0] for row in rows[:6]]
            self.assertEqual(leading_labels,
                            ["Name", "Files", "Luggage ID", "SHA-256", "Format version",
                             "Rollback check"])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_rollback_check_row_green_when_hash_unchanged(self):
        """Without --check (so no passphrase, no "rollback_check" key at all), a freshly
        created-and-closed Luggage's internal "green" quick status is shown as a bare
        "valid" (2026-10-17, owner's request - same word the authenticated case below uses;
        no "(run --check)" suffix, since there is nothing to double-check when it's already
        valid - that nudge only makes sense for the "unverified" states below)."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)  # no --check: no "rollback_check" key
            self.assertEqual(info["rollback_quick_status"], "green")
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            self.assertEqual(rows_by_label["Rollback check"],
                            ("Rollback check", "valid", _BOX_OK_STYLE))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_rollback_check_row_blue_when_hash_changed(self):
        """The internal "blue" quick status (the file's current bytes no longer match the
        locally-signed record - the ordinary, expected result of the file changing outside
        of a clean Luggage open+close; close() itself re-signs the record against whatever
        that session wrote, see TestLuggageInfo's own green/blue tests) is shown as
        "unverified" (2026-10-17, owner's request), not a color name. This test is only
        about the DISPLAY of that state, not about reproducing it from scratch - see
        test_inspect_rollback_quick_status_blue_after_an_external_file_change for the real
        end-to-end scenario. Not by itself a rollback signal - that is exactly why it is
        informational (blue-colored), not alarming (red/amber), and nudges toward --check
        rather than claiming anything is wrong."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            info["rollback_quick_status"] = "blue"  # simulate the file having since changed
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            label, value = rows_by_label["Rollback check"]
            self.assertIsInstance(value, list)
            plain_text = "".join(text for _, text in value)
            self.assertEqual(plain_text, "unverified (run --check)")
            styled_words = {text for style, text in value if style == _BOX_INFO_STYLE}
            self.assertEqual(styled_words, {"unverified"})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_rollback_check_row_not_present_is_warn(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            # simulate a wiped/new-machine state: no record at all, so no quick status either
            info["rollback_record_present"] = False
            info["rollback_quick_status"] = None
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            self.assertEqual(rows_by_label["Rollback check"],
                            ("Rollback check", "not present", _BOX_WARN_STYLE))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_rollback_check_row_present_but_unverifiable(self):
        """A record FILE exists but its signature does not verify (corrupted, or signed
        under a stale/different key) - distinct from "not present" (no file at all): still
        shown as "unverified" (amber here, not a judgment on the Luggage itself - just a
        different color than the blue "unverified" an ordinary file change gets)."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            info["rollback_record_present"] = True
            info["rollback_quick_status"] = None  # verification failed
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            label, value = rows_by_label["Rollback check"]
            self.assertIsInstance(value, list)
            plain_text = "".join(text for _, text in value)
            self.assertEqual(plain_text, "unverified (run --check)")
            styled_words = {text for style, text in value if style == _BOX_WARN_STYLE}
            self.assertEqual(styled_words, {"unverified"})
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_rollback_check_row_na_for_format_v1(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            self.assertNotIn("rollback_record_present", info)  # v1 has no local state
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            # Colorless (a 2-tuple, no style override) - N/A is neither OK nor WARN.
            self.assertEqual(rows_by_label["Rollback check"],
                            ("Rollback check", "N/A (format v1) (>= v4.0.0)"))
            # Shown (not omitted) for v1 too, indicating format v1 simply doesn't record one.
            self.assertEqual(rows_by_label["Luggage ID"],
                            ("Luggage ID", "N/A (format v1)"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_shows_rollback_check_na_for_format_v1(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            result = self._run_cli_info([path, "-q"])
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Rollback check", result.stdout)
            self.assertIn("N/A (format v1)", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_rollback_check_no_rollback_is_ok(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            # what --check/rollback_check_at_open puts in the dict when no rollback is detected
            info["rollback_check"] = {"rollback_detected": False, "current_generation": 0,
                                      "recorded_generation": 0}
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            self.assertEqual(rows_by_label["Rollback check"],
                            ("Rollback check", "valid", _BOX_OK_STYLE))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_rollback_check_no_local_record_is_warn(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            info["rollback_check"] = {"rollback_detected": False, "current_generation": 0,
                                      "recorded_generation": None}
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            self.assertEqual(rows_by_label["Rollback check"],
                            ("Rollback check", "not present", _BOX_WARN_STYLE))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_rollback_check_detected_is_error(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            info = Luggage.inspect(path)
            info["rollback_check"] = {"rollback_detected": True, "current_generation": 1,
                                      "recorded_generation": 3}
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            self.assertEqual(rows_by_label["Rollback check"],
                            ("Rollback check", "invalid", _BOX_ERROR_STYLE))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_print_luggage_info_format_version_and_kdf_warn_when_not_best(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass  # format_version 1 (default), kdf pbkdf2 (default) - neither is "best"
            info = Luggage.inspect(path)
            rows = self._luggage_info_rows(info)
            rows_by_label = {row[0]: row for row in rows}
            self.assertEqual(rows_by_label["Format version"][2], _BOX_WARN_STYLE)
            # KDF is colorless regardless - only Format version carries the OK/WARN nudge.
            self.assertEqual(rows_by_label["KDF"], ("KDF", "pbkdf2"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- CLI end-to-end -----------------------------------------------------------------------

    def _run_cli_info(self, args, cwd=None, input=None):
        return subprocess.run(
            [sys.executable, "-m", "cryptoluggage", "info"] + args,
            capture_output=True, text=True, cwd=cwd, input=input)

    def test_cli_info_check_no_rollback_after_normal_open(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")
            result = self._run_cli_info([path, "--check", "-q"], input=f"{password}\n")
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Rollback check", result.stdout)
            self.assertIn("valid", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_check_no_local_record_on_wiped_local_state(self):
        """A wiped local record is silently tolerated (owner's request: missing local state
        is an ordinary, human-explainable situation, never a rollback signal by itself) -
        "not present" (amber warning, no confirmation needed), not an error."""
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v1")

            detector_path = _rollback_detector_path_for(luggage_id)
            self.assertTrue(os.path.exists(detector_path))
            os.remove(detector_path)

            result = self._run_cli_info([path, "--check", "-q"], input=f"{password}\n")
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Rollback check", result.stdout)
            self.assertIn("not present", result.stdout)
            # --check must never write to the local record, even after reporting it missing.
            self.assertFalse(os.path.exists(detector_path))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_without_check_shows_presence_not_a_verdict(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            # create_new's own internal open already writes a local record, and nothing has
            # touched the file since - the password-less quick signal (2026-10-17) genuinely
            # confirms this: "valid", not just "present".
            result = self._run_cli_info([path, "-q"])
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Rollback check", result.stdout)
            self.assertIn("valid", result.stdout)
            self.assertNotIn("no rollback detected", result.stdout)
            self.assertNotIn("POSSIBLE ROLLBACK", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_without_check_shows_not_present_on_wiped_local_state(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                luggage_id = l.params.luggage_id
            os.remove(_rollback_detector_path_for(luggage_id))
            result = self._run_cli_info([path, "-q"])
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Rollback check", result.stdout)
            self.assertIn("not present", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_check_wrong_password_fails_cleanly(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            result = self._run_cli_info([path, "--check", "-q"], input="definitely-wrong-password\n")
            self.assertNotEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_check_json_includes_rollback_check(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            result = self._run_cli_info([path, "--check", "--json", "-q"], input=f"{password}\n")
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            parsed = json.loads(result.stdout)
            self.assertIn("rollback_check", parsed)
            self.assertFalse(parsed["rollback_check"]["rollback_detected"])
            self.assertIsNotNone(parsed["rollback_check"]["recorded_generation"])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_without_check_never_shows_secret_count(self):
        """The secret count needs an authenticated session (unlike Files, visible from row
        roles alone) - bare `cl info <path>` never asks for a passphrase, so it must never
        show a "Secrets" row at all."""
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            result = self._run_cli_info([path, "-q"])
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertNotIn("Secrets", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_check_shows_secret_count(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = _v2_wrap_flat_secret("k1", "v1")
                l.secrets["k2"] = _v2_wrap_flat_secret("k2", "v2")
            result = self._run_cli_info([path, "--check", "-q"], input=f"{password}\n")
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Secrets", result.stdout)
            self.assertIn("2", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_check_json_includes_secret_count(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k1"] = _v2_wrap_flat_secret("k1", "v1")
                l.secrets["k2"] = _v2_wrap_flat_secret("k2", "v2")
                l.secrets["k3"] = _v2_wrap_flat_secret("k3", "v3")
            result = self._run_cli_info([path, "--check", "--json", "-q"], input=f"{password}\n")
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            parsed = json.loads(result.stdout)
            self.assertEqual(parsed["secret_count"], 3)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_checks_for_updates_by_default_without_crashing(self):
        # Deliberately does not assert OK/WARN/"unknown" - this environment's actual network
        # reachability is not something this test should depend on. Only exercises the
        # argparse wiring (no flag needed anymore -> print_luggage_info(check_updates=True) by
        # default) and that _fetch_latest_pypi_version's failure handling degrades cleanly
        # rather than crashing cl info when offline.
        result = self._run_cli_info([])
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertIn("cryptoluggage version", result.stdout)
        self.assertTrue("(latest" in result.stdout)

    def test_cli_info_quiet_flag_never_shows_latest(self):
        result = self._run_cli_info(["-q"])
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertNotIn("(latest", result.stdout)

    def test_cli_info_no_path_shows_system_box_and_usage_only(self):
        empty_dir = tempfile.mkdtemp(prefix="cryptoluggage-test-empty-")
        try:
            self.assertEqual(
                [f for f in os.listdir(empty_dir) if f.endswith(".lug")], [])
            result = self._run_cli_info(["-q"], cwd=empty_dir)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("System info", result.stdout)
            self.assertIn("Usage: cl info <luggage_path> to inspect a specific Luggage file.",
                          result.stdout)
            self.assertNotIn("Luggage info", result.stdout)
            self.assertNotIn("FileNotFoundError", result.stdout + result.stderr)
            self.assertNotIn("No such file or directory", result.stdout + result.stderr)
        finally:
            shutil.rmtree(empty_dir, ignore_errors=True)

    def test_cli_info_path_and_json_is_pure_json(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            result = self._run_cli_info([path, "--json", "-q"])
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            parsed = json.loads(result.stdout)
            self.assertEqual(parsed["name"], os.path.basename(path))
            self.assertNotIn("row_ids", parsed)
            self.assertIn("file_row_count", parsed)
            self.assertIn("sha256", parsed)
            self.assertNotIn("cryptoluggage version", result.stdout)
            self.assertNotIn("System info", result.stdout)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_two_boxes_in_order_when_piped(self):
        # System info and Luggage info are rendered as two SEPARATE boxes now (one
        # print_formatted_text call each, with a plain print() blank line between them) -
        # still worth locking in via a real subprocess (piped, not a TTY), the case the
        # print_luggage_info flush=True comment specifically worries about: a piped stream is
        # block-buffered, so a plain, unflushed print() between the two _print_box calls
        # could otherwise land in the wrong place relative to either box's own output.
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as l:
                pass
            result = self._run_cli_info([path, "-q"])
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            lines = result.stdout.splitlines()
            box_starts = [i for i, line in enumerate(lines) if line.startswith("╭")]
            box_ends = [i for i, line in enumerate(lines) if line.startswith("╰")]
            self.assertEqual(len(box_starts), 2, msg=f"Expected two boxes, got: {lines!r}")
            self.assertEqual(len(box_ends), 2, msg=f"Expected two boxes, got: {lines!r}")
            title_one_idx = next(i for i, l in enumerate(lines) if "System info" in l)
            title_two_idx = next(i for i, l in enumerate(lines) if "Luggage info" in l)
            self.assertLess(box_starts[0], title_one_idx)
            self.assertLess(title_one_idx, box_ends[0])
            self.assertLess(box_ends[0], box_starts[1])
            self.assertLess(box_starts[1], title_two_idx)
            self.assertLess(title_two_idx, box_ends[1])
            # Exactly one plain blank line (not a box content line) separates the two boxes.
            self.assertEqual(lines[box_ends[0] + 1].strip(), "")
            self.assertEqual(box_starts[1], box_ends[0] + 2)
            self.assertNotEqual(lines[-1].strip(), "",
                               msg="Output must not end with a stray trailing blank line")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_no_path_with_json_flag_behaves_like_without(self):
        empty_dir = tempfile.mkdtemp(prefix="cryptoluggage-test-empty-")
        try:
            result = self._run_cli_info(["--json", "-q"], cwd=empty_dir)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("System info", result.stdout)
            self.assertIn("Usage: cl info <luggage_path> to inspect a specific Luggage file.",
                          result.stdout)
            self.assertNotIn("Luggage info", result.stdout)
            # Not parseable as a bare JSON document (it's the box + usage text, not JSON).
            with self.assertRaises(json.JSONDecodeError):
                json.loads(result.stdout)
        finally:
            shutil.rmtree(empty_dir, ignore_errors=True)


class TestCliCreateDefaults(unittest.TestCase):
    """cl create must always use the latest format_version and strongest kdf this
    cryptoluggage version supports - same as Luggage.create_new()'s own bare default (both
    ultimately read LuggageParams.current_format_version/default_kdf - see ROADMAP.md). A
    brand-new file has nothing yet to stay compatible with, so it may as well start at the
    best this version can do."""

    def test_cli_create_defaults_to_latest_format_and_argon2id(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "create", path],
                input=f"{password}\n{password}\n", text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            info = Luggage.inspect(path)
            self.assertEqual(info["format_version"], LuggageParams.current_format_version)
            self.assertEqual(info["kdf"], "argon2id")
            self.assertIn("luggage_id", info)
            self.assertIsNotNone(info["luggage_id"])
            # A brand-new v2 Luggage's own internal open (create_new's) already writes a
            # local rollback-detector record.
            self.assertTrue(info["rollback_record_present"])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_create_never_enters_the_interactive_prompt(self):
        """`cl create` (the old --exit-after-create behaviour, now the only one, 2026-11-03) must exit cleanly
        with code 0 right after creation/validation - WITHOUT ever reaching the interactive
        prompt loop. Proven directly, not just inferred from a clean exit code (which an
        ordinary EOF on stdin would also eventually produce): the two passphrase lines are
        written WITHOUT ever closing stdin - if this process were waiting on the
        interactive prompt for more input, it would just sit there (no EOF) and the wait()
        below would time out; exiting on its own proves the exit path
        ran, not an EOF fallback."""
        password = _random_cli_password()
        path = _tmp_lug_path()
        proc = subprocess.Popen(
            [sys.executable, "-m", "cryptoluggage", "create", path],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True)
        try:
            proc.stdin.write(f"{password}\n{password}\n")
            proc.stdin.flush()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                self.fail("cl create did not exit on its own within "
                         "30s - it must have entered the interactive prompt instead")
            out = proc.stdout.read()
            self.assertEqual(proc.returncode, 0, msg=out)
            self.assertIn("Bye", out)
            info = Luggage.inspect(path)
            self.assertEqual(info["format_version"], LuggageParams.current_format_version)
            self.assertTrue(info["rollback_record_present"])
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stdin.close()
            proc.stdout.close()
            if os.path.exists(path):
                os.remove(path)

    def test_cli_create_has_no_exit_after_create_flag_any_more(self):
        """The flag is gone: exiting after creation is the only behaviour."""
        result = subprocess.run(
            [sys.executable, "-m", "cryptoluggage", "create", "-h"],
            text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertNotIn("--exit-after-create", result.stdout)

    def test_cli_open_has_no_exit_after_create_flag(self):
        """--exit-after-create is create-only (the owner's request was specifically about
        creating a new Luggage) - `cl open` must not accept it."""
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "open", path, "--exit-after-create"],
                input=f"{password}\n", text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cl open: unknown option", result.stdout)
            self.assertIn("--exit-after-create", result.stdout)
            self.assertNotIn("usage:", result.stdout + result.stderr)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_bare_create_new_matches_cl_create_defaults(self):
        """Luggage.create_new() with no format_version/kdf must resolve to the exact same
        defaults as cl create - both are meant to be "the strongest this version supports",
        not two independently-maintained notions of "default"."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password) as l:
                self.assertEqual(l.params.format_version, LuggageParams.current_format_version)
                self.assertEqual(l.params.kdf, "argon2id")
        finally:
            if os.path.exists(path):
                os.remove(path)


class TestAutoFireIntegration(unittest.TestCase):
    """Both command surfaces (the interactive shell's commands, the one-shot CLI's) are now registered through the vendored cryptoluggage/autofire.py rather
    than the old hand-rolled AutoFire/name_to_fun dispatcher - see ROADMAP.md's "Unified
    command-definition system" follow-up. self_check() automatically covers every current and
    future @autofire.method(...)/@cli_fire.command(...) registration's plumbing (names/aliases
    resolve, categories exist, the CLI argparser builds) with no bespoke test needed per
    command - only the two tests below are needed for that half of the ask; actual command
    *behavior* is still covered by each command's own existing tests elsewhere in this file."""

    def test_autofire_cli_registry_self_check(self):
        cli_fire.self_check()

    def test_autofire_shell_registry_self_check(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                Main(luggage=l).fire.self_check()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_shell_registry_has_exactly_the_expected_commands(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                names = {cmd.name for cmd in Main(luggage=l).fire.commands(surface="shell")}
                self.assertEqual(names, {
                    # kept top-level names
                    "scat", "qr", "sset", "sls", "isecrets", "esecrets", "srm", "smv", "sattach", "sextract", "sdetach", "tree", "ls",
                    "ecp", "icp", "cat", "icat", "mv", "frm", "upgrade-format", "info", "check", "backup",
                    "compact", "sign", "passgen", "quit", "help",
                    # reachable only through their group
                    "secret-info", "file-info", "key-list", "key-pass", "key-add", "key-remove",
                    "tpm-install", "tpm-uninstall", "tpm-info",
                    "sign-verify", "util-info",
                    "sign-export-identity",
                })
        finally:
            if os.path.exists(path):
                os.remove(path)

    # "key-add" and "tpm-install"/"tpm-uninstall" are deliberately NOT here any more: both are
    # legitimately reused as canonical names by the later key-add/tpm-group consolidation
    # (confirmed elsewhere to still be unreachable as a BARE top-level word, same as before -
    # see test_removed_and_hidden_names_are_unknown_commands_at_the_prompt and
    # test_cli_removed_old_names_are_unknown_commands).
    OLD_NAMES = ("key-revoke", "trust-hw-key", "trust-machine", "trust",
                 "repass", "upgrade", "tpm-status",
                 "verify-signature", "passwd")

    def test_private_info_is_padded_to_the_same_ciphertext_length_for_every_slot_type(self):
        """A slot's encrypted private_info (formerly "label") is padded so its length does not
        hint at the factor type: a bare passphrase slot and a slot whose factor adds a long
        label_extra() encrypt to the same number of bytes, and the pad never shows up in
        list_keyslots()."""
        from cryptoluggage.luggage import _PRIVATE_INFO_MIN_SIZE
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                class ChattyFactor(PassphraseFactor):
                    slot_type = "chatty"
                    def label_extra(self):
                        return {"product": "A" * 120, "aaguid": "b" * 36, "note": "c" * 90}
                l.enroll_keyslot(PassphraseFactor(bytearray(b"a second passphrase 1")))
                l.enroll_keyslot(ChattyFactor(bytearray(b"a third passphrase 123")))
                connection = sqlite3.connect(path)
                try:
                    raw_row = connection.execute(
                        "SELECT token FROM token_store WHERE id=?",
                        (Luggage.v2_keyslots_id,)).fetchone()[0]
                finally:
                    connection.close()
                raw = json.loads(_unpack_node_blocks(bytes(raw_row))[0].payload)
                lengths = {len(base64.b64decode(slot["private_info"])) for slot in raw}
                self.assertEqual(len(lengths), 1)
                self.assertGreaterEqual(lengths.pop(),
                                        _PRIVATE_INFO_MIN_SIZE + LuggageAEAD.nonce_length_bytes)
                listed = l.list_keyslots()
                self.assertTrue(all("pad" not in entry for entry in listed))
                self.assertIn("chatty", [entry["type"] for entry in listed])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def _every_master_key_nonce(self, path: str) -> list:
        """The 12-byte nonce of EVERY ciphertext this Luggage has under its master key: each
        content/manifest row and each keyslot's private_info (the params row and the plaintext
        keyslot array are not encrypted under it)."""
        connection = sqlite3.connect(path)
        try:
            rows = connection.execute("SELECT id, token FROM token_store").fetchall()
        finally:
            connection.close()
        nonces = []
        for row_id, token in rows:
            if row_id == Luggage.params_id:
                continue
            if row_id == Luggage.keyslots_id:
                for slot in json.loads(token):
                    nonces.append(base64.b64decode(slot["private_info"])[:LuggageAEAD.nonce_length_bytes])
                continue
            if row_id == Luggage.v2_keyslots_id:
                # format_version 2's keyslots row is plaintext, padded-block JSON (see
                # _pack_keyslots_row) - not an AEAD row at all, unlike everything else here
                # (including the central index at id=1, which IS AEAD-protected like any
                # other node). Unwrap the block first, same as the real private_info nonces
                # hiding there (the thing this helper actually exists to check for v2).
                for slot in json.loads(_unpack_node_blocks(bytes(token))[0].payload):
                    nonces.append(base64.b64decode(slot["private_info"])[:LuggageAEAD.nonce_length_bytes])
                continue
            nonces.append(bytes(token)[:LuggageAEAD.nonce_length_bytes])
        return nonces

    def test_no_nonce_is_ever_reused_under_the_master_key_across_keyslot_operations(self):
        """AES-GCM breaks if a (key, nonce) pair repeats. The private_info of every keyslot is
        encrypted under the same master key as every content row, with nonces drawn from the
        one shared counter: after a mix of secrets, files, enrollments, a passphrase change
        (which rebuilds a slot) and a revocation, no two ciphertexts under a master key share
        a nonce."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                for i in range(5):
                    l.secrets[f"s{i}"] = _v2_secret("v" * (i + 1))
                l.encrypted_fs["/a/b.bin"] = io.BytesIO(b"x" * 100)
                second = l.enroll_keyslot(PassphraseFactor(bytearray(b"second-pass-987654")))
                l.enroll_keyslot(PassphraseFactor(bytearray(b"third-pass-1234567")))
                l.secrets["after"] = _v2_secret("enroll")
                l.change_passphrase(bytearray(b"rotated-pass-11223344"))
                l.revoke_keyslot(second)
                l.enroll_keyslot(PassphraseFactor(bytearray(b"fourth-pass-7654321")))
                l.secrets["last"] = _v2_secret("one")
            nonces = self._every_master_key_nonce(path)
            self.assertGreater(len(nonces), 5)
            self.assertEqual(len(nonces), len(set(nonces)), "a nonce repeats under the master key")
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_no_nonce_is_reused_after_upgrading_a_v1_luggage_either(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["a"] = "1"
                l.encrypted_fs["/f.bin"] = io.BytesIO(b"data")
                l.upgrade_format(password)
                l.enroll_keyslot(PassphraseFactor(bytearray(b"another-pass-99887766")))
            nonces = self._every_master_key_nonce(path)
            self.assertEqual(len(nonces), len(set(nonces)))
            with Luggage(path=path, passphrase=password, try_tpm=False, try_fido2=False) as l:
                self.assertEqual(len(l.list_keyslots()), 2)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_private_info_field_helpers_read_the_old_label_name_and_unpadded_json(self):
        from cryptoluggage.luggage import (_decode_private_info, _encode_private_info,
                                           _slot_private_info_token)
        token = base64.b64encode(b"ciphertext").decode("utf-8")
        self.assertEqual(_slot_private_info_token({"private_info": token}), b"ciphertext")
        self.assertEqual(_slot_private_info_token({"label": token}), b"ciphertext")   # old files
        with self.assertRaises(KeyError):
            _slot_private_info_token({"params": {}})
        self.assertEqual(_decode_private_info(b'{"type": "passphrase"}'), {"type": "passphrase"})
        padded = _encode_private_info({"type": "passphrase", "created": "x"})
        self.assertEqual(len(padded), 512)
        self.assertEqual(_decode_private_info(padded), {"type": "passphrase", "created": "x"})
        # Fields bigger than the minimum round up to the next 256-byte bucket.
        big = _encode_private_info({"blob": "z" * 600})
        self.assertEqual(len(big) % 256, 0)
        self.assertGreater(len(big), 600)
        self.assertEqual(_decode_private_info(big), {"blob": "z" * 600})

    def test_keys_is_a_silent_alias_of_the_key_group(self):
        from cryptoluggage import cli_groups
        self.assertIs(cli_groups.GROUP_BY_NAME["keys"], cli_groups.GROUP_BY_NAME["key"])
        first = cli_groups.resolve(["keys", "list"], "shell")
        second = cli_groups.resolve(["key", "list"], "shell")
        self.assertEqual((first.kind, first.command), (second.kind, second.command))
        self.assertEqual(cli_groups.resolve(["keys"], "cli").kind, "section")
        # Never shown: not a group, not in any listing, not a registered command name.
        self.assertNotIn("keys", [g.name for g in cli_groups.GROUPS])
        self.assertNotIn("keys", {n for cmd in cli_fire.commands(surface="cli")
                                  for n in cmd.names})

    def test_no_old_or_underscore_names_in_either_registry(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                registries = [
                    {n for cmd in Main(luggage=l).fire.commands(surface="shell") for n in cmd.names},
                    {n for cmd in cli_fire.commands(surface="cli") for n in cmd.names},
                ]
        finally:
            if os.path.exists(path):
                os.remove(path)
        for names in registries:
            for old in self.OLD_NAMES:
                self.assertNotIn(old, names)
            self.assertEqual([n for n in names if "_" in n], [])

    def test_cli_flags_are_kebab_case(self):
        parser = cli_fire.build_argparser(prog="cl", color=False)
        sub = next(a for a in parser._actions if hasattr(a, "choices") and a.choices)
        flags = {f for sp in sub.choices.values() for a in sp._actions for f in a.option_strings}
        self.assertIn("--slot-id", flags)
        self.assertEqual([f for f in flags if "_" in f], [])

    def test_cli_registry_has_exactly_the_one_shot_commands(self):
        """open/create/info/tpm ... are deliberately NOT registered into cli_fire (they
        don't fit its resource=-driven open/call/exit-code/close shape) - they are
        hand-written argparse subparsers."""
        self.assertEqual({cmd.name for cmd in cli_fire.commands(surface="cli")}, {
            "scat", "qr", "sset", "sls", "isecrets", "esecrets", "srm", "smv", "sattach", "sextract", "sdetach", "secret-info",
            "tree", "ls", "ecp", "icp", "cat", "icat", "mv", "frm", "file-info",
            "upgrade-format", "check", "backup", "compact",
            "key-list", "key-pass", "key-add", "key-remove",
            "sign", "passgen",
        })

    def test_every_group_entry_resolves_to_a_registered_command(self):
        from cryptoluggage import cli_groups
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                shell_names = {n for cmd in Main(luggage=l).fire.commands(surface="shell")
                               for n in cmd.names}
        finally:
            if os.path.exists(path):
                os.remove(path)
        cli_names = {n for cmd in cli_fire.commands(surface="cli") for n in cmd.names}
        handwritten = {"open", "create", "info", "tpm-install", "tpm-uninstall",
                       "tpm-info", "help", "sign-export-identity", "sign-verify"}
        for group in cli_groups.GROUPS:
            for sub in group.subs:
                if sub.shell:
                    self.assertIn(sub.command, shell_names, msg=f"{group.name} {sub.path}")
                if sub.cli:
                    self.assertIn(sub.cli_command or sub.command, cli_names | handwritten,
                                  msg=f"{group.name} {sub.path}")

    def test_multi_word_secret_name_via_shell_dispatch(self):
        """scat/sset/srm used to take *args to let an unquoted secret name contain spaces;
        autofire itself doesn't support variadic params, so the interactive prompt loop
        rejoins trailing shlex tokens into one string before dispatch (_TRAILING_TOKENS_REJOIN)
        - this reproduces that loop's own rejoin logic to confirm the end-to-end behavior is
        unchanged. Uses scat/srm (no interactive prompt involved) rather than sset, which
        needs a real terminal for its multiline edit prompt."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["my secret"] = _v2_wrap_flat_secret("my secret", "hello world")
                main = Main(luggage=l)

                def dispatch_line(line):
                    name, *rest = line.split()
                    if name in _TRAILING_TOKENS_REJOIN and len(rest) > 1:
                        rest = [" ".join(rest)]
                    return main.fire.dispatch(name, *rest)

                printed = self._capture(dispatch_line, "scat my secret")
                self.assertIn("hello world", printed)
                with self.assertRaises(SecretNotFoundError):
                    dispatch_line("scat does not exist as one word")
                dispatch_line("srm my secret")
                self.assertNotIn("my secret", l.secrets)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_sls_aligns_indices_and_slash_delimiters(self):
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=_random_password(),
                                    format_version=2) as l:
                for n in ["a/b", "id/seguridad", "luggage/tentador", "plain",
                          "no-delimiter-within-ten/x"] + [f"z{i}" for i in range(7)]:
                    l.secrets[n] = _v2_wrap_flat_secret(n, "v")
                lines = self._capture(Main(luggage=l).list_secrets).splitlines()
            self.assertEqual(lines[0], "[ 0]       a/b")
            self.assertEqual(lines[2], "[ 2] luggage/tentador")
            self.assertTrue(any(x == "[ 4] plain" for x in lines))
            self.assertTrue(any(x.endswith("] no-delimiter-within-ten/x") and "  no-" not in x
                                for x in lines))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_secret_mv_renames_and_never_overwrites(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["old"] = _v2_wrap_flat_secret("old", "one")
                l.secrets["taken"] = _v2_wrap_flat_secret("taken", "two")
                main = Main(luggage=l)
                self.assertFalse(main.fire.dispatch("smv", "old", "taken"))
                self.assertIn("old", l.secrets)
                self.assertIn("taken", l.secrets)
                self.assertFalse(main.fire.dispatch("smv", "nope", "x"))
                self.assertFalse(main.fire.dispatch("smv", "old", "old"))
                self.assertTrue(main.fire.dispatch("smv", "old", "new name"))
                self.assertNotIn("old", l.secrets)
                self.assertIn("new name", l.secrets)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_shell_dispatch_unrecognized_vs_invalid_params(self):
        """autofire raises distinct CommandError subclasses for these two cases (see its
        UnknownCommandError/SurfaceError/ArgumentError hierarchy) - the interactive prompt
        loop's except clauses rely on this to show the right message, without re-deriving
        "is this name known" itself."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                main = Main(luggage=l)
                with self.assertRaises(autofire.UnknownCommandError):
                    main.fire.dispatch("not-a-real-command")
                known_names = {n for cmd in main.fire.commands(surface="shell") for n in cmd.names}
                self.assertNotIn("not-a-real-command", known_names)
                with self.assertRaises(autofire.ArgumentError):
                    main.fire.dispatch("mv", "onlyonearg")
                self.assertIn("mv", known_names)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def _with_main(self, fn, format_version=2):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password,
                                    format_version=format_version, allow_pbkdf2=True) as l:
                return fn(Main(luggage=l), l)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def _cl(self, *args):
        return subprocess.run([sys.executable, "-m", "cryptoluggage", *args],
                              capture_output=True, text=True)

    @staticmethod
    def _flattened_box_labels(text: str) -> str:
        """Every box row's label, across the whole captured output, with wrapping undone and
        re-joined with single spaces - a box never prints wider than the terminal (see
        _print_box/_wrap_box_row in __main__.py), so a long label/usage line may be spread over
        several physical rows (continuation rows have an empty label); this reassembles it so a
        test can still assertIn() a multi-word phrase without hard-coding exactly where a given
        terminal width happens to wrap it."""
        labels = []
        for line in text.splitlines():
            if " : " in line:
                labels.append(line.split(" : ", 1)[0].strip("│ "))
        return " ".join(labels)

    GROUP_NAMES = ("secret", "file", "luggage", "key", "tpm", "sign", "util")

    def test_prompt_help_shows_groups_first_with_a_purpose_each(self):
        printed = self._with_main(
            lambda main, l: self._capture(main.dispatch_tokens, ["help"]))
        for name, purpose in (("secret", "secret management"), ("file", "encrypted file management"),
                              ("luggage", "vault file management"),
                              ("key", "keyslot management"),
                              ("tpm", "TPM broker service management"),
                              ("sign", "data signing and verification"),
                              ("util", "system utilities")):
            self.assertIn(name, printed)
            self.assertIn(purpose, printed)
        # Not expanded: group subcommands are not listed, and the secret/file top-level
        # shortcuts (sls, scat, ls, ...) are not shown here any more either - just the groups.
        self.assertNotIn("add-passphrase", printed)
        for name in ("Secret commands", "File commands", "sls", "scat", "sset", "srm", "qr",
                     "esecrets", "isecrets", "ls", "tree", "icp", "ecp", "mv", "rm"):
            self.assertNotIn(name, printed)
        self.assertNotIn("top-level shortcuts", printed)
        self.assertNotIn("help -v", printed)

    def test_prompt_help_verbose_lists_every_subcommand_and_top_level_name(self):
        from cryptoluggage import cli_groups
        def check(main, l):
            printed = self._capture(main.dispatch_tokens, ["help", "-v"])
            for group in cli_groups.GROUPS:
                self.assertIn(f"Syntax: help {group.name} <subcommand>", printed)
                for sub in group.subs:
                    if sub.shell and sub.path:
                        self.assertIn(" ".join(sub.path), printed)
            for top in ("scat", "sls", "esecrets", "upgrade-format", "passgen", "quit"):
                self.assertIn(top, printed)
            shortcuts = printed.split("Top-level shortcuts")[1]
            labels = [line.split(" : ")[0] for line in shortcuts.splitlines() if " : " in line]
            for old in self.OLD_NAMES:
                for label in labels:
                    self.assertNotRegex(label, rf"(?<![\w-]){re.escape(old)}(?![\w-])")
            # same via --verbose spelled out, and via the bound flag form
            self.assertEqual(printed, self._capture(main.dispatch_tokens, ["help", "--verbose"]))
        self._with_main(check)

    def test_prompt_help_for_a_group_shows_just_that_section(self):
        def check(main, l):
            for words in (["help", "key"], ["key"], ["key", "-h"], ["key", "--help"]):
                printed = self._capture(main.dispatch_tokens, words)
                # A reference card: the words to type, no options (those are one `-h` away).
                for word in ("list", "add", "remove", "pass"):
                    self.assertIn(word, printed, msg=words)
                self.assertNotIn("[force]", printed, msg=words)       # no per-command option lists
                self.assertNotIn("tpm install", printed, msg=words)  # moved to its own group
                self.assertNotIn("secret:", printed, msg=words)
                self.assertNotIn("secret management", printed, msg=words)
            for words in (["help", "tpm"], ["tpm"]):
                printed = self._capture(main.dispatch_tokens, words)
                self.assertIn("install", printed, msg=words)
                self.assertNotIn("--print-only", printed, msg=words)
            printed = self._capture(main.dispatch_tokens, ["help", "sign"])
            self.assertIn("verify <file> <signature>", printed)
            self.assertIn("Syntax: help sign <subcommand>", printed)
            # Reached via a bare group name or -h (not the `help` command itself): the title
            # must not claim "help", which the user never typed (see the CLI-side regression,
            # test_cli_group_section_title_names_how_it_was_reached).
            for words in (["key"], ["key", "-h"]):
                printed = self._capture(main.dispatch_tokens, words)
                self.assertIn("Syntax: key <subcommand>", printed, msg=words)
                self.assertNotIn("Syntax: help key <subcommand>", printed, msg=words)
        self._with_main(check)

    def test_prompt_help_for_grouped_and_top_level_commands(self):
        def check(main, l):
            printed = self._capture(main.dispatch_tokens, ["help", "key", "add"])
            self.assertIn("Usage", printed)
            self.assertIn("key add", printed)
            self.assertIn("password", printed)
            self.assertNotIn("cl ", printed)
            printed = self._capture(main.dispatch_tokens, ["help", "tpm", "install"])
            self.assertIn("tpm install", printed)
            self.assertIn("print-only", printed)
            printed = self._capture(main.dispatch_tokens, ["help", "key", "pass"])
            self.assertIn("Also resets the kdf/argon2 settings", printed)
            printed = self._capture(main.dispatch_tokens, ["key", "remove", "-h"])
            self.assertIn("key remove", printed)
            self.assertIn("slot_id", printed)
            printed = self._capture(main.dispatch_tokens, ["help", "scat"])
            self.assertIn("scat/sprint", printed)
            self.assertIn("Summary", printed)
            self.assertNotIn("cl scat", printed)
            with self.assertRaises(autofire.UnknownCommandError):
                main.dispatch_tokens(["help", "definitely-not-a-command"])
            with self.assertRaises(cli_groups.GroupError):
                main.dispatch_tokens(["help", "key", "nonsense"])
        from cryptoluggage import cli_groups
        self._with_main(check)

    def test_help_hidden_canonical_names_are_not_help_topics(self):
        def check(main, l):
            for hidden in ("key-add", "key-list", "sign-verify", "secret-info"):
                with self.assertRaises(autofire.UnknownCommandError):
                    main.dispatch_tokens(["help", hidden])
        self._with_main(check)

    def test_sectioned_help_for_one_command_is_boxed_card_with_no_cl_prefix(self):
        """The interactive `help <command>` uses the same card style as a CLI subcommand's
        -h/--help (Summary/Usage rows in a box - see _print_autofire_command_help), but
        without a "cl " prefix in the title/Usage line, since you type the bare command name
        inside an already-open session, never `cl <name>`."""
        def check(main, l):
            printed = self._capture(main.fire.dispatch, "help", "scat")
            self.assertIn("╭", printed)
            self.assertIn("Summary", printed)
            self.assertIn("Usage", printed)
            self.assertIn("scat/sprint", printed)
            self.assertNotIn("cl scat", printed)
            self.assertNotIn("cl ", printed)
        self._with_main(check)

    def test_cli_bare_shows_the_welcome_screen_not_the_full_group_overview(self):
        """A bare `cl` no longer shows the group listing (that's what `cl help` is for) - just
        the logo and one small box: the four commands needed to get going plus the two everyday
        groups (secret, file); `cl help` lists the rest."""
        result = self._cl()
        self.assertNotEqual(result.returncode, 0, msg=result.stdout)
        # The syntax is the box's own title now, not a separate line above it.
        self.assertIn("Syntax: cl <command>", result.stdout)
        self.assertNotIn("Main commands", result.stdout)
        for name in ("create", "open", "info", "help"):
            self.assertIn(name, result.stdout)
        for name in ("secret", "file", "sign"):
            self.assertIn(name, result.stdout)
        for name in self.GROUP_NAMES:
            if name not in ("secret", "file", "sign"):
                self.assertNotIn(name, result.stdout)
        self.assertNotIn("System info", result.stdout)
        self.assertNotIn("Insufficient commands", result.stdout)

    def test_logo_has_exactly_one_blank_row_between_its_own_sections_and_before_the_box(self):
        """print_formatted_text always appends its own trailing newline, so the logo's lines
        must not carry one on the last line too, or the gaps double up (regression: a bare
        `cl` briefly showed two blank rows before the box instead of one)."""
        result = self._cl()
        lines = result.stdout.splitlines()
        box_idx = next(i for i, l in enumerate(lines) if l.startswith("╭"))
        # Exactly one blank row right before the box (not two - the old bug), and the
        # wordmark line right above that single blank row is real content, not another blank.
        self.assertEqual(lines[box_idx - 1], "")
        self.assertNotEqual(lines[box_idx - 2], "")

    def test_cli_info_shows_the_logo_but_not_with_json(self):
        result = self._cl("info")
        self.assertIn(";", result.stdout)          # the padlock art's top row
        self.assertIn("System info", result.stdout)
        result = self._cl("info", "--json")
        self.assertNotIn(";", result.stdout)

    def test_cli_dash_h_and_help_show_groups_without_the_banner(self):
        """The default (non-verbose) `cl help` shows the same everyday set as the bare `cl` screen
        (create, open, info, help, secret, file, sign); the other groups are one `-v` away."""
        for args in (("-h",), ("--help",), ("help",)):
            result = self._cl(*args)
            self.assertEqual(result.returncode, 0, msg=str(args) + result.stdout)
            self.assertIn("Syntax: cl help <command>", result.stdout)
            for name in ("create", "open", "info", "secret", "file", "sign"):
                self.assertIn(name, result.stdout)
            for name in ("luggage", "key", "tpm", "util"):
                self.assertNotIn(name, result.stdout.replace("Luggage", ""))
            self.assertIn("Secret management", result.stdout)
            self.assertNotIn("System info", result.stdout)
            self.assertNotIn("add-passphrase", result.stdout)
            self.assertNotIn("scat", result.stdout)
            self.assertNotIn("Secret commands", result.stdout)
            self.assertNotIn("File commands", result.stdout)

    def test_cli_verbose_help_expands_every_group(self):
        for args in (("-h", "-v"), ("--help", "--verbose"), ("help", "-v"), ("help", "--verbose")):
            result = self._cl(*args)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            # Every group's combined box is wide enough that several rows no longer fit the
            # terminal as one physical line and wrap (see _print_box's width cap) - the
            # flattened labels undo that wrapping so these multi-word phrases can still be
            # found regardless of exactly where a given terminal width happens to wrap them.
            labels = self._flattened_box_labels(result.stdout)
            for sub in ("ls <luggage_path> [--filter]",
                        "add <luggage_path> [--password | --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os | "
                        "--tpm-session] [--no-auth]",
                        "remove <luggage_path> [--slot-id] [--force]",
                        "install [--print-only]",
                        "verify <luggage_path> <file> <signature_record_file> "
                        "(--luggage-path PATH | --public-key HEX | --public-key-file FILE)",
                        "passgen",
                        "open <luggage_path>", "create <luggage_path>"):
                self.assertIn(sub, labels, msg=args)
            self.assertIn("Top-level shortcuts", result.stdout)
            self.assertNotRegex(result.stdout, r"│\s+System info\s+│")   # no banner box

    def test_cli_group_section_help_forms(self):
        for args in (("help", "key"), ("key",), ("key", "-h"), ("key", "--help")):
            result = self._cl(*args)
            self.assertEqual(result.returncode, 0, msg=str(args) + result.stdout + result.stderr)
            self.assertIn("add", result.stdout)
            self.assertIn("remove", result.stdout)
            self.assertIn("pass", result.stdout)
            self.assertNotIn("secret management", result.stdout)
            self.assertNotIn("System info", result.stdout)  # no banner for group help
        result = self._cl("help", "sign")
        self.assertIn("Syntax: cl help sign <subcommand>", result.stdout)

    def test_cli_group_section_title_names_how_it_was_reached(self):
        """Found live, 2026-10-10: a bare group name or a trailing -h shares the exact same
        group-section screen as `cl help <group>` (see _group_section), but the box used to
        always say "Syntax: cl help <group> <subcommand>" even when the user never typed
        `help` at all - confusing on a command reached via `-h`/the bare name. Fixed: that
        wording is now reached-path-aware (via_help)."""
        for args in (("key", "-h"), ("key", "--help"), ("key",)):
            result = self._cl(*args)
            self.assertIn("Syntax: cl key <subcommand>", result.stdout, msg=args)
            self.assertNotIn("Syntax: cl help key <subcommand>", result.stdout, msg=args)
        result = self._cl("help", "key")
        self.assertIn("Syntax: cl help key <subcommand>", result.stdout)
        self.assertNotIn("Syntax: cl key <subcommand> -h", result.stdout)

    def test_cli_command_help_boxes(self):
        result = self._cl("help", "key", "add")
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertIn("cl key add", result.stdout)
        self.assertIn("<luggage_path> [--password | --fido2-nopin |", result.stdout)
        self.assertNotIn("System info", result.stdout)
        result = self._cl("key", "remove", "-h")
        self.assertIn("cl key remove <luggage_path> [--slot-id] [--force]", result.stdout)
        result = self._cl("scat", "-h")
        self.assertIn("╭", result.stdout)
        self.assertIn("scat/sprint", result.stdout)  # title: "Syntax: cl help scat/sprint"
        self.assertIn("cl scat <luggage_path> <secret_key>", result.stdout)
        result = self._cl("help", "scat")
        self.assertIn("scat/sprint", result.stdout)
        result = self._cl("key", "pass", "--help")
        self.assertIn("╭", result.stdout)
        self.assertIn("cl key pass", result.stdout)
        self.assertIn("<luggage_path>", result.stdout)
        result = self._cl("help", "tpm", "install")
        self.assertIn("cl tpm install", result.stdout)
        self.assertIn("--print-only", result.stdout)

    def test_cli_removed_old_names_are_unknown_commands(self):
        for old in self.OLD_NAMES:
            result = self._cl(old, "some.lug")
            self.assertEqual(result.returncode, 2, msg=old + result.stdout + result.stderr)
            self.assertIn("Unrecognized command", result.stdout, msg=old)
            self.assertNotIn("System info", result.stdout, msg=old)
            # ... also with -h, and as `help <old>`
            result = self._cl(old, "-h")
            self.assertNotEqual(result.returncode, 0, msg=old)
            result = self._cl("help", old)
            self.assertNotEqual(result.returncode, 0, msg=old)
        # the hidden canonical names cannot be typed as top-level words either
        for hidden in ("key-list", "key-add", "tpm-info", "sign-verify", "secret-info"):
            result = self._cl(hidden)
            self.assertEqual(result.returncode, 2, msg=hidden)
            self.assertIn("Unrecognized command", result.stdout)

    def test_cli_unknown_group_subcommand_is_an_error(self):
        result = self._cl("key", "frobnicate", "x.lug")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Unknown subcommand 'frobnicate' for 'key'", result.stdout)
        result = self._cl("key", "tpm", "frobnicate")
        self.assertEqual(result.returncode, 2)
        result = self._cl("util", "quit")
        self.assertEqual(result.returncode, 2)
        self.assertIn("only available at the interactive prompt", result.stdout)

    def test_cli_open_help_is_boxed_not_plain_argparse(self):
        """cl open -h (and every other subcommand's -h) is boxed like cl info, sourced from
        the same argparse parser/help= text rather than argparse's own plain output - see
        _print_argparse_command_help."""
        for args in (("open", "-h"), ("luggage", "open", "-h"), ("help", "open")):
            result = self._cl(*args)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("╭", result.stdout)
            self.assertIn("╰", result.stdout)
            self.assertIn("--legacy", result.stdout)
            self.assertIn("One-time migration", result.stdout)
            self.assertNotIn("usage:", result.stdout)  # argparse's own plain-text marker

    def test_cli_info_help_lists_all_three_flags(self):
        for args in (("info", "--help"), ("luggage", "info", "--help")):
            result = self._cl(*args)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            for flag, snippet in (("--json", "machine-readable"), ("--check", "rollback-detector"),
                                  ("--quiet", "Skip querying PyPI")):
                self.assertIn(flag, result.stdout)
                self.assertIn(snippet, result.stdout)

    def test_cli_create_help_is_boxed(self):
        result = self._cl("create", "-h")
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertIn("╭", result.stdout)
        self.assertIn("luggage_path", result.stdout)

    def test_cli_help_flag_on_every_group_subcommand_prints_a_box(self):
        from cryptoluggage import cli_groups
        for group in cli_groups.GROUPS:
            for sub in group.subs:
                if not sub.cli or (not sub.path):
                    continue
                result = self._cl(group.name, *sub.path, "-h")
                self.assertEqual(result.returncode, 0,
                                 msg=f"{group.name} {sub.path}: {result.stdout}{result.stderr}")
                self.assertIn("╭", result.stdout, msg=f"{group.name} {sub.path}")
                self.assertNotIn("System info", result.stdout)
        result = self._cl("sign", "-h")   # the group itself
        self.assertIn("verify", result.stdout)

    def test_print_message_box_wraps_text_in_a_rounded_box(self):
        """The interactive shell's dispatch-layer feedback (unrecognized command/invalid
        parameters/secret not found) is boxed like cl info/help, not a bare print() - see
        the prompt loop in __main__()."""
        printed = self._capture(_print_message_box, "Unrecognized command 'xyz'.")
        self.assertIn("╭", printed)
        self.assertIn("╰", printed)
        self.assertIn("Unrecognized command 'xyz'.", printed)

    def test_print_message_box_wraps_long_lines(self):
        long_text = "word " * 40
        printed = self._capture(_print_message_box, long_text)
        content_lines = [line for line in printed.splitlines() if line.startswith("│")]
        self.assertGreater(len(content_lines), 1)
        for line in printed.splitlines():
            self.assertLessEqual(len(line), 104)  # max_width (100) + box decoration

    @staticmethod
    def _capture(fn, *args, **kwargs):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fn(*args, **kwargs)
        return buf.getvalue()


class TestCompaction(unittest.TestCase):
    """Database compaction (ROADMAP.md's "Database compaction" item): VACUUM INTO + integrity
    check + os.replace() + reconnect, gated behind a generation cooldown AND a
    reclaimable-space threshold."""

    @staticmethod
    def _make_churned_luggage(path, password, format_version, n_files=20, n_deleted=18,
                              file_size=20000):
        """Create a Luggage and churn it (write n_files files, delete n_deleted of them) so it
        ends up with a large sqlite freelist - i.e. real reclaimable space. Returns the open
        Luggage. Automatic compaction may well have fired along the way; tests that care
        about that control it explicitly instead of relying on this.

        format_version 2: deleting a file is deliberately lazy (the row isn't touched at
        all), and even the later decoy-cycling that eventually reclaims an orphaned chain
        (see _v2_write_item_with_decoys) nets little real sqlite freelist growth on its own -
        found live, 2026-10-10: every churn write replaces one node's worth of content with
        another node's worth, so sqlite tends to reuse the page it just freed for the row
        it's about to insert, in the same transaction, rather than leaving it on the
        freelist. What DOES reliably free pages is a single logical item (secrets, here)
        shrinking a lot in one write: _v2_write_item_with_decoys unconditionally deletes
        an item's entire OLD chain the moment that same item_name is rewritten (not
        probabilistically, unlike decoy-cycling), so growing the secrets dict large (forcing
        it into a multi-node JumboFile-style chain) and then deleting almost all of those
        keys in one go frees that whole old chain's pages for real - this is what actually
        produces the large, reliable reclaimable_bytes() this helper promises, on top of the
        ordinary file churn (kept so /f18 and /f19 still exist afterward, as several tests
        here check).
        """
        luggage = Luggage._create_new_for_tests(path=path, passphrase=password,
                                     format_version=format_version, kdf="pbkdf2",
                                     allow_pbkdf2=True)
        for i in range(n_files):
            luggage.encrypted_fs[f"/f{i}"] = io.BytesIO(os.urandom(file_size))
        for i in range(n_deleted):
            del luggage.encrypted_fs[f"/f{i}"]
        if format_version == 2:
            n_churn_secrets = 150
            for i in range(n_churn_secrets):
                luggage.secrets[f"_churn{i}"] = _v2_secret("x" * 200)
            for i in range(n_churn_secrets - 2):
                del luggage.secrets[f"_churn{i}"]
        return luggage

    @contextlib.contextmanager
    def _no_auto_compaction(self):
        """Raise the cooldown out of reach so churn in a test never trips the automatic
        trigger - for the tests that want to observe an un-compacted, freelist-heavy file."""
        original = Luggage.compaction_cooldown_generations
        Luggage.compaction_cooldown_generations = 10 ** 9
        try:
            yield
        finally:
            Luggage.compaction_cooldown_generations = original

    # --- reclaimable-space measurement --------------------------------------------------

    def test_reclaimable_bytes_matches_actual_savings(self):
        """PRAGMA freelist_count * PRAGMA page_size is the whole point of not having to run a
        VACUUM just to find out what one would save - so it had better be close to the truth."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
                try:
                    reclaimable = l.reclaimable_bytes()
                    size_before = os.path.getsize(path)
                    self.assertGreater(reclaimable, 0)
                    result = l.compact(force=True)
                finally:
                    l.close()
            actual_saved = size_before - os.path.getsize(path)
            # Within one page_size * a small slack: VACUUM also repacks partially-filled
            # pages, so the estimate is a lower bound, never wildly above the real saving.
            self.assertLessEqual(reclaimable, actual_saved + 4096)
            self.assertEqual(result["size_before"], size_before)
            self.assertEqual(result["size_after"], os.path.getsize(path))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_inspect_reports_reclaimable_bytes_without_passphrase(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
                l.close()
            info = Luggage.inspect(path)  # no passphrase anywhere in here
            self.assertIn("reclaimable_bytes", info)
            self.assertGreater(info["reclaimable_bytes"], 0)
            self.assertLess(info["reclaimable_bytes"], info["file_size_bytes"])
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- trigger logic ------------------------------------------------------------------

    def test_no_auto_compaction_before_cooldown_elapses(self):
        """Under the cooldown, nothing compacts no matter how much is reclaimable."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
                try:
                    self.assertGreater(l.reclaimable_bytes(), 0)
                    self.assertFalse(l._compaction_is_due())
                    size_before = os.path.getsize(path)
                    l.secrets["one more write"] = _v2_secret("x")
                    self.assertEqual(os.path.getsize(path), size_before)
                    index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                    self.assertEqual(index.last_compacted_generation, 0)
                finally:
                    l.close()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_no_auto_compaction_when_little_to_reclaim_even_past_cooldown(self):
        """Cooldown elapsed but under the 10% threshold: nothing happens, and
        last_compacted_generation deliberately does NOT move forward, so the (free) check runs
        again on the very next operation rather than waiting another full cooldown."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            l = Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2,
                                   kdf="pbkdf2", allow_pbkdf2=True)
            try:
                # Pad the base file size with permanent (never touched again) files, so the
                # file is comfortably bigger than whatever the churn below reclaims - without
                # this, a Luggage this small has its 10% threshold land so close to a single
                # sqlite page that the two can coincide exactly by chance (found live,
                # 2026-10-10: reclaimable_bytes() landed on exactly the threshold on an
                # unlucky run), making this assertion flaky through no fault of the
                # production logic it's checking.
                for i in range(20):
                    l.encrypted_fs[f"/pad{i}"] = io.BytesIO(os.urandom(5000))
                # Plenty of mutating operations, but tiny ones (always the same key, so the
                # item being replaced never grows): nothing meaningful is ever freed, so the
                # freelist stays near-empty relative to the padded file size above.
                for i in range(Luggage.compaction_cooldown_generations + 5):
                    l.secrets["k"] = _v2_secret("v")
                index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertGreaterEqual(
                    index.generation - index.last_compacted_generation,
                    Luggage.compaction_cooldown_generations)
                self.assertLess(l.reclaimable_bytes(),
                                Luggage.compaction_min_reclaimable_fraction
                                * os.path.getsize(path))
                self.assertFalse(l._compaction_is_due())
                self.assertEqual(index.last_compacted_generation, 0)
                # compact() with force=False honors the same decision.
                self.assertFalse(l.compact()["compacted"])
            finally:
                l.close()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_auto_compaction_fires_once_both_conditions_hold(self):
        """Both conditions met -> the file actually shrinks on its own, with no explicit
        compact() call, and last_compacted_generation restarts the cooldown."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
            try:
                size_before = os.path.getsize(path)
                self.assertGreaterEqual(
                    l.reclaimable_bytes(),
                    Luggage.compaction_min_reclaimable_fraction * size_before)
                # Cooldown restored: the very next mutating operation triggers the check,
                # finds both conditions true, and compacts.
                l.secrets["trigger"] = _v2_secret("x")
                self.assertLess(os.path.getsize(path), size_before)
                index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
                self.assertGreater(index.last_compacted_generation, 0)
                self.assertLess(
                    index.generation - index.last_compacted_generation,
                    Luggage.compaction_cooldown_generations)
                # The data written by the triggering operation itself survived the swap.
                self.assertEqual(l.secrets["trigger"], _v2_secret("x"))
                self.assertEqual(l.encrypted_fs["/f19"].__class__.__name__, "bytes")
            finally:
                l.close()
            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.secrets["trigger"], _v2_secret("x"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_luggage_stays_writable_after_a_compaction(self):
        """The connection held across os.replace() is silently write-broken unless it is
        closed and reopened - so exercise a write, not just a read, afterwards."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
            try:
                old_conn = l.db_conn
                self.assertTrue(l.compact(force=True)["compacted"])
                self.assertIsNot(l.db_conn, old_conn)
                l.secrets["after"] = _v2_secret("still works")
                l.encrypted_fs["/after"] = io.BytesIO(b"payload")
                self.assertEqual(l.encrypted_fs["/after"], b"payload")
            finally:
                l.close()
            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.secrets["after"], _v2_secret("still works"))
                self.assertEqual(reopened.encrypted_fs["/after"], b"payload")
                reopened.check()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_compaction_keeps_the_lock_held_against_other_processes(self):
        """os.replace() unlinks the inode the advisory lock was taken on; compact() must
        re-take it on the new file, or a second opener would sail straight in."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
            try:
                l.compact(force=True)
                with self.assertRaises(cryptoluggage.LuggageInUseError):
                    Luggage(path=path, passphrase=password)
            finally:
                l.close()
            # ...and released normally afterwards.
            with Luggage(path=path, passphrase=password):
                pass
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- crash safety -------------------------------------------------------------------

    def test_compaction_atomic_on_crash_mid_vacuum(self):
        """Same simulated-crash style as test_rekey_atomic_on_crash_v2: blow up in the middle
        of compact(), and confirm the original file is bit-for-bit untouched - VACUUM INTO
        writes only to the sibling temp path, so everything up to os.replace() is a pure
        no-op for the real file."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
                try:
                    with open(path, "rb") as f:
                        bytes_before = f.read()

                    real_conn = l.db_conn

                    class FlakyConnProxy:
                        def execute(self, sql, *args, **kwargs):
                            if "VACUUM" in sql.upper():
                                # Let the VACUUM INTO actually run (so the temp copy really
                                # gets written), then crash before anything is swapped in.
                                real_conn.execute(sql, *args, **kwargs)
                                raise RuntimeError("simulated crash mid-compaction")
                            return real_conn.execute(sql, *args, **kwargs)

                        def __getattr__(self, name):
                            return getattr(real_conn, name)

                    l.db_conn = FlakyConnProxy()
                    try:
                        with self.assertRaises(RuntimeError):
                            l.compact(force=True)
                    finally:
                        l.db_conn = real_conn

                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), bytes_before)
                    # No temp directory was left behind next to the Luggage.
                    parent = os.path.dirname(os.path.abspath(path))
                    self.assertEqual(
                        [n for n in os.listdir(parent)
                         if n.startswith(".cryptoluggage-compact-")], [])
                finally:
                    l.close()

            # The Luggage still opens, still decrypts, and its manifest still matches disk.
            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.encrypted_fs["/f19"].__class__.__name__, "bytes")
                reopened.check()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_compaction_refuses_to_swap_in_a_corrupted_copy(self):
        """Step 2 of the mechanism: the copy is integrity-checked before it is trusted enough
        to replace the original. If that check fails, nothing is swapped."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
                try:
                    with open(path, "rb") as f:
                        bytes_before = f.read()
                    real_connect = sqlite3.connect

                    class _FakeCursor:
                        @staticmethod
                        def fetchone():
                            return ("some page is malformed",)

                    class FailingCheckConn:
                        def __init__(self, inner):
                            self._inner = inner

                        def execute(self, sql, *args, **kwargs):
                            if "integrity_check" in sql.lower():
                                return _FakeCursor()
                            return self._inner.execute(sql, *args, **kwargs)

                        def __getattr__(self, name):
                            return getattr(self._inner, name)

                    def fake_connect(target, *args, **kwargs):
                        conn = real_connect(target, *args, **kwargs)
                        return FailingCheckConn(conn) if target != path else conn

                    with unittest.mock.patch("cryptoluggage.luggage.sqlite3.connect",
                                             side_effect=fake_connect):
                        with self.assertRaises(LuggageIntegrityError):
                            l.compact(force=True)

                    with open(path, "rb") as f:
                        self.assertEqual(f.read(), bytes_before)
                    l.secrets["still writable"] = _v2_secret("yes")
                finally:
                    l.close()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_failed_auto_compaction_never_breaks_the_write_that_triggered_it(self):
        """The triggering write has already committed by the time compaction is attempted;
        a compaction failure must stay a warning, never an exception the caller sees."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
            try:
                with unittest.mock.patch.object(
                        Luggage, "compact", side_effect=RuntimeError("boom")):
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter("always")
                        l.secrets["trigger"] = _v2_secret("x")
                self.assertEqual(l.secrets["trigger"], _v2_secret("x"))
                self.assertTrue(any("compaction" in str(w.message).lower() for w in caught),
                                msg=[str(w.message) for w in caught])
            finally:
                l.close()
            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.secrets["trigger"], _v2_secret("x"))
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- format_version 1: manual only --------------------------------------------------

    def test_format_version_1_never_auto_compacts_but_can_be_compacted_manually(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            l = self._make_churned_luggage(path, password, 1)
            try:
                size_before = os.path.getsize(path)
                self.assertGreater(l.reclaimable_bytes(), 0)
                # No manifest, hence no generation counter to measure a cooldown against.
                self.assertFalse(l._compaction_is_due())
                for i in range(Luggage.compaction_cooldown_generations + 5):
                    l.secrets[f"k{i}"] = "v"
                self.assertGreaterEqual(os.path.getsize(path), size_before)
                self.assertFalse(l.compact()["compacted"])
                # ...but the manual route works for it just like for format_version 2.
                result = l.compact(force=True)
                self.assertTrue(result["compacted"])
                self.assertLess(os.path.getsize(path), size_before)
                l.secrets["after"] = "still works"
            finally:
                l.close()
            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.params.format_version, 1)
                self.assertEqual(reopened.secrets["after"], "still works")
                reopened.check()
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- CLI ----------------------------------------------------------------------------

    def test_cli_compact_command_shrinks_the_file(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
                l.close()
            size_before = os.path.getsize(path)
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "compact", path],
                input=f"{password}\n", text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Compacted", result.stdout)
            self.assertLess(os.path.getsize(path), size_before)
            with Luggage(path=path, passphrase=password) as reopened:
                reopened.check()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_shows_reclaimable_space_row(self):
        password = _random_cli_password()
        path = _tmp_lug_path()
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
                l.close()
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "info", path, "-q"],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            # Folded into the Size row itself (e.g. "... bytes (... KiB), N reclaimable (X%)"),
            # not a separate row. The value may wrap onto continuation lines (a box never
            # prints wider than the terminal) - _box_row_value() reassembles it.
            self.assertIn("reclaimable", result.stdout)
            row = _box_row_value(result.stdout, "Size")
            self.assertIn("bytes", row)
            self.assertIn("reclaimable", row)
            self.assertRegex(row, r"\d+\.\d%")
            # The same figure, machine-readable, in --json.
            result_json = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "info", path, "--json", "-q"],
                capture_output=True, text=True)
            self.assertGreater(json.loads(result_json.stdout)["reclaimable_bytes"], 0)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_shell_compact_command_reports_nothing_to_do_when_not_forced(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password, format_version=2,
                                    kdf="pbkdf2", allow_pbkdf2=True) as l:
                l.secrets["k"] = _v2_secret("v")
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    Main(luggage=l).fire.dispatch("compact", "false")
                self.assertIn("Nothing to compact", buf.getvalue())
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_key_pass_also_compacts(self):
        """passwd/upgrade-format already rewrite every row and take a backup, so they compact
        unconditionally on top of that."""
        password = _random_cli_password()
        new_password = _random_cli_password()
        path = _tmp_lug_path()
        backup_path = path + ".bak"
        try:
            with self._no_auto_compaction():
                l = self._make_churned_luggage(path, password, 2)
                l.close()
            size_before = os.path.getsize(path)
            result = subprocess.run(
                [sys.executable, "-m", "cryptoluggage", "key", "pass", path],
                input=f"{password}\n{new_password}\n{new_password}\n",
                text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertLess(os.path.getsize(path), size_before)
            with Luggage(path=path, passphrase=new_password) as reopened:
                reopened.check()
        finally:
            for p in (path, backup_path):
                if os.path.exists(p):
                    os.remove(p)


class TestEnvelopeKeyslots(unittest.TestCase):
    """Envelope encryption / keyslots (ROADMAP.md's "Hardware-key-backed master secret" item,
    core plumbing): a random master key wrapped once per keyslot - which is simply part of what
    format_version 2 IS, never a separate opt-in - plus the specific failure modes the design
    review called out: a params row downgraded out from under a keyslot row, a leaked file lock
    on a failed unlock, lost KDF parameters, and a wrap AAD coupled to format_version."""

    # Argon2id's real defaults (2 GiB) would dominate a test that derives several KEKs; every
    # keyslot here uses pbkdf2 with a small iteration count instead. The KDF in use is
    # orthogonal to everything being tested (see TestArgon2idKdf for the KDF itself).
    @staticmethod
    def _fast_params(**kwargs):
        # format_version=2 explicit default: this whole class's fixtures are format_version
        # 4 (see _create below) - must stay in sync with _create's own default explicitly,
        # since change_passphrase() refuses a params object whose format_version doesn't
        # match the Luggage being re-keyed.
        kwargs.setdefault("format_version", 2)
        return LuggageParams(kdf="pbkdf2", master_key_iterations=1000, **kwargs)

    def _fast_factor(self, passphrase):
        return PassphraseFactor(passphrase, params=self._fast_params())

    def _create(self, path, password, format_version=2, **kwargs):
        return Luggage._create_new_for_tests(path=path, passphrase=password,
                                  format_version=format_version, kdf="pbkdf2",
                                  allow_pbkdf2=True, **kwargs)

    def _raw_row(self, path, token_id):
        conn = sqlite3.connect(path)
        try:
            cur = conn.cursor()
            cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
            row = cur.fetchone()
            return row[0] if row else None
        finally:
            conn.close()

    def _set_raw_row(self, path, token_id, token_bytes):
        conn = sqlite3.connect(path)
        try:
            conn.execute("INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                         (token_id, token_bytes))
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _v2_secrets_node_and_raw(luggage):
        """format_version 2 only: "secrets" has no fixed row id (unlike v1's secrets_id) -
        resolve its current physical node id through the central index, and return that
        node id alongside its raw (still-encrypted) bytes, so a test can confirm a content
        row was (or was not) relocated/rewritten by some other operation."""
        cursor = luggage.db_conn.cursor()
        index = CentralIndex.read(cursor, luggage.master_aead, format_version=2)
        node_id = index.items["secrets"]["node_id"]
        row = cursor.execute(
            "SELECT token FROM token_store WHERE id = ?", (node_id,)).fetchone()
        return node_id, bytes(row[0]) if row is not None else None

    @contextlib.contextmanager
    def _lug(self, format_version=2, **kwargs):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            yield password, path, self._create(path, password, format_version, **kwargs)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- What format_version 2 means, and what it actually stores -----------------------------

    def test_every_format_version_4_luggage_has_an_envelope(self):
        """Not a default that can be turned off - it is what format_version 2 is."""
        with self._lug() as (password, path, luggage):
            with luggage:
                luggage.secrets["k"] = _v2_secret("v")
                self.assertTrue(luggage.envelope_active)
                self.assertEqual(len(luggage.list_keyslots()), 1)
            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.secrets["k"], _v2_secret("v"))
                self.assertTrue(reopened.envelope_active)

    def test_envelope_master_key_is_random_not_derived_from_the_passphrase(self):
        """The whole point: the key the contents are encrypted under is NOT what the passphrase
        derives to, so the passphrase can be changed (or a device enrolled) without touching a
        single content row."""
        with self._lug() as (password, path, luggage):
            with luggage:
                derived = LuggageAEAD.key_from_password(
                    password=password, luggage_params=luggage.params)
                self.assertNotEqual(luggage.master_aead.key, derived)

    def test_format_version_1_never_has_an_envelope(self):
        """The other half of the same rule: format_version 1 has no keyslots, forever, and its
        master key is the passphrase-derived one exactly as it always was."""
        with self._lug(1) as (password, path, luggage):
            with luggage:
                luggage.secrets["k"] = "v"
                self.assertFalse(luggage.envelope_active)
                self.assertEqual(
                    luggage.master_fernet.raw_key,
                    base64.urlsafe_b64decode(LuggageFernet.key_from_password(
                        password=password, luggage_params=luggage.params)))
            self.assertIsNone(self._raw_row(path, Luggage.keyslots_id))

    def test_keyslot_row_stores_no_plaintext_identification(self):
        """Only the slot's opaque id, its KDF parameters and two ciphertexts are in the clear -
        never anything identifying a device or a human, and not even which KIND of factor the
        slot is (that lives inside the encrypted label)."""
        with self._lug() as (password, path, luggage):
            with luggage:
                pass
            slots = json.loads(
                _unpack_node_blocks(self._raw_row(path, Luggage.v2_keyslots_id))[0].payload)
            self.assertEqual(len(slots), 1)
            self.assertEqual(set(slots[0]), {"slot_id", "params", "wrapped_key", "private_info"})
            self.assertNotIn("device_id", json.dumps(slots[0]))
            # No plaintext factor-type tag anywhere in the row.
            self.assertNotIn("passphrase", json.dumps(slots[0]))

    # --- Enrollment / revocation -------------------------------------------------------------

    def test_enroll_and_revoke_round_trip(self):
        with self._lug() as (password, path, luggage):
            second = _random_password()
            with luggage:
                luggage.secrets["k"] = _v2_secret("v")
                slot_id = luggage.enroll_keyslot(self._fast_factor(second))
                self.assertEqual(len(luggage.list_keyslots()), 2)

            # Both passphrases open the same Luggage, independently.
            for passphrase in (password, second):
                with Luggage(path=path, passphrase=passphrase) as opened:
                    self.assertEqual(opened.secrets["k"], _v2_secret("v"))

            with Luggage(path=path, passphrase=password) as opened:
                opened.revoke_keyslot(slot_id)
                self.assertEqual(len(opened.list_keyslots()), 1)
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=second)
            with Luggage(path=path, passphrase=password) as opened:
                self.assertEqual(opened.secrets["k"], _v2_secret("v"))

    def test_enrolling_does_not_rewrite_any_content_row(self):
        """Enrolling wraps the same master key once more - it must never re-encrypt content."""
        with self._lug() as (password, path, luggage):
            with luggage:
                luggage.secrets["k"] = _v2_secret("v")
                before = self._v2_secrets_node_and_raw(luggage)
                luggage.enroll_keyslot(self._fast_factor(_random_password()))
                self.assertEqual(self._v2_secrets_node_and_raw(luggage), before)

    def test_enrolling_the_same_passphrase_twice_is_refused(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                with self.assertRaises(KeyslotError):
                    luggage.enroll_keyslot(self._fast_factor(password))

    def test_revoking_the_last_keyslot_is_refused(self):
        """It would leave the file with no way in at all - there is no passphrase fallback to
        drop back to, since the master key is random."""
        with self._lug() as (password, path, luggage):
            with luggage:
                only_slot = luggage.list_keyslots()[0]["slot_id"]
                with self.assertRaises(KeyslotError):
                    luggage.revoke_keyslot(only_slot)
                self.assertEqual(len(luggage.list_keyslots()), 1)
            with Luggage(path=path, passphrase=password) as reopened:
                reopened.check()

    def test_revoking_an_unknown_slot_id_raises(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                with self.assertRaises(KeyslotError):
                    luggage.revoke_keyslot("0" * 32)

    def test_keyslot_operations_refused_on_a_format_version_1_luggage(self):
        with self._lug(1) as (password, path, luggage):
            with luggage:
                for call in (lambda: luggage.list_keyslots(),
                             lambda: luggage.enroll_keyslot(self._fast_factor("x")),
                             lambda: luggage.revoke_keyslot("0" * 32)):
                    with self.assertRaises(KeyslotError):
                        call()

    def test_labels_are_readable_only_with_the_master_key(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                listed = luggage.list_keyslots()[0]
                self.assertEqual(listed["type"], "passphrase")
                self.assertEqual(listed["device_id"], "we:tb:ra:in")
                self.assertIsNotNone(listed["creation_date"])
                # The private_info's plaintext never appears on disk. format_version 2's
                # keyslots row (id=0) is a padded block, not bare JSON (see
                # _v2_write_keyslots) - strip the block envelope before parsing.
                raw_payload = _unpack_node_blocks(
                    self._raw_row(path, Luggage.v2_keyslots_id))[0].payload
                self.assertNotIn(
                    b"passphrase", base64.b64decode(json.loads(raw_payload)[0]["private_info"]))

    def test_find_keyslot_for_factor_identifies_only_the_right_one(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                slot_id = luggage.list_keyslots()[0]["slot_id"]
                self.assertEqual(
                    luggage.find_keyslot_for_factor(PassphraseFactor(password)), slot_id)
                self.assertIsNone(
                    luggage.find_keyslot_for_factor(PassphraseFactor(_random_password())))

    # --- change_passphrase on an envelope Luggage --------------------------------------------

    def test_rekey_rewraps_one_slot_and_leaves_the_master_key_alone(self):
        with self._lug() as (password, path, luggage):
            new_password = _random_password()
            with luggage:
                luggage.secrets["k"] = _v2_secret("v")
                master_key_before = bytes(luggage.master_aead.key)
                secrets_row_before = self._v2_secrets_node_and_raw(luggage)
                luggage.change_passphrase(new_password, params=self._fast_params())
                self.assertEqual(bytes(luggage.master_aead.key), master_key_before)
                # No content row was rewritten: the key they are encrypted under never changed.
                self.assertEqual(self._v2_secrets_node_and_raw(luggage), secrets_row_before)
            with Luggage(path=path, passphrase=new_password) as reopened:
                self.assertEqual(reopened.secrets["k"], _v2_secret("v"))
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=password)

    def test_rekey_leaves_other_keyslots_working(self):
        """The cancelled "deep rotation" would have silently dropped these; a per-slot rewrap
        cannot."""
        with self._lug() as (password, path, luggage):
            second, new_password = _random_password(), _random_password()
            with luggage:
                luggage.enroll_keyslot(self._fast_factor(second))
                luggage.change_passphrase(new_password, params=self._fast_params())
            for passphrase in (second, new_password):
                with Luggage(path=path, passphrase=passphrase) as opened:
                    opened.check()

    def test_rekey_with_explicit_params_cannot_lose_the_envelope(self):
        """What used to be the "bricking bug" (an explicit params= that silently dropped the
        envelope marker, leaving a params row with no envelope while the keyslot row stayed)
        is now structurally impossible: there is no separate marker to drop. format_version is
        the only thing that says "this Luggage has keyslots", and change_passphrase already
        refuses to change it."""
        with self._lug() as (password, path, luggage):
            new_password = _random_password()
            with luggage:
                luggage.change_passphrase(new_password, params=self._fast_params())
                self.assertEqual(luggage.params.format_version, 2)
                self.assertTrue(luggage.envelope_active)
            self.assertIsNotNone(self._raw_row(path, Luggage.v2_keyslots_id))
            with Luggage(path=path, passphrase=new_password) as reopened:
                self.assertTrue(reopened.envelope_active)
                reopened.check()

    def test_rekey_refuses_a_params_argument_that_changes_format_version(self):
        """The only way an explicit params= could now separate a Luggage from its keyslots."""
        with self._lug() as (password, path, luggage):
            with luggage:
                with self.assertRaises(InvalidLuggageParamsError):
                    luggage.change_passphrase(
                        _random_password(), params=self._fast_params(format_version=1))
                self.assertEqual(luggage.params.format_version, 2)

    def test_envelope_rekey_is_atomic_on_crash(self):
        """Same crash-simulation technique as TestAtomicRekey, for the rewrap path: a failure
        partway through must leave the old passphrase working and the new one not."""
        with self._lug() as (password, path, luggage):
            new_password = _random_password()
            with luggage:
                luggage.secrets["k"] = _v2_secret("v")
            luggage = Luggage(path=path, passphrase=password)
            try:
                real_conn = luggage.db_conn
                call_count = {"n": 0}

                # _rewrap_keyslot_for_new_passphrase does all of its work through ONE
                # cursor object (acquired once) - interrupting "cursor acquisition" never
                # lands mid-rewrap at all (found live, same issue as
                # test_upgrade_format_atomic_on_crash's own fix). Interrupt individual
                # execute() calls on that one cursor instead - a real rewrap issues ~9
                # statements, so 3 lands comfortably mid-way.
                class FlakyCursorProxy:
                    def __init__(self, inner):
                        self._inner = inner

                    def execute(self, *args, **kwargs):
                        call_count["n"] += 1
                        if call_count["n"] > 3:
                            raise RuntimeError("simulated crash mid rewrap")
                        return self._inner.execute(*args, **kwargs)

                    def __getattr__(self, name):
                        return getattr(self._inner, name)

                class FlakyConnProxy:
                    def cursor(self, *args, **kwargs):
                        return FlakyCursorProxy(real_conn.cursor(*args, **kwargs))

                    def __getattr__(self, name):
                        return getattr(real_conn, name)

                luggage.db_conn = FlakyConnProxy()
                try:
                    with self.assertRaises(RuntimeError):
                        luggage.change_passphrase(new_password, params=self._fast_params())
                finally:
                    luggage.db_conn = real_conn
                    try:
                        luggage.db_conn.rollback()
                    except Exception:
                        pass
            finally:
                luggage.close()

            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.secrets["k"], _v2_secret("v"))
                reopened.check()
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=new_password)

    # --- Upgrading a format_version 1 Luggage -------------------------------------------------
    #
    # Moving to format_version 2 IS activating the envelope - one operation, not two. There is
    # no separate enable_envelope()/`enable-envelope` step any more (nor anything for it to do:
    # every v2 Luggage already has keyslots, and a v1 one never can).

    def test_upgrade_format_builds_the_envelope_and_re_encrypts(self):
        with self._lug(1) as (password, path, luggage):
            with luggage:
                luggage.secrets["k"] = "v"
                before = self._raw_row(path, Luggage.secrets_id)
                self.assertIsNone(self._raw_row(path, Luggage.keyslots_id))

                luggage.upgrade_format(password, kdf="pbkdf2", allow_pbkdf2=True)
                self.assertEqual(luggage.params.format_version, 2)
                self.assertTrue(luggage.envelope_active)
                self.assertEqual(len(luggage.list_keyslots()), 1)
                self.assertEqual(luggage.secrets["k"], _v2_wrap_flat_secret("k", "v"))
            # The secrets row no longer lives at the fixed v1 secrets_id at all once
            # upgraded (format_version 2 resolves it through the central index instead).
            self.assertIsNone(self._raw_row(path, Luggage.secrets_id))
            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.secrets["k"], _v2_wrap_flat_secret("k", "v"))
                self.assertEqual(len(reopened.list_keyslots()), 1)
                reopened.check()

    def test_upgrade_format_master_key_is_random_not_derived(self):
        """The upgrade does not merely re-encrypt under a passphrase-derived AEAD key: the whole
        point of format_version 2 is that the key the contents live under is independent of the
        passphrase."""
        with self._lug(1) as (password, path, luggage):
            with luggage:
                luggage.secrets["k"] = "v"
                luggage.upgrade_format(password, kdf="pbkdf2", allow_pbkdf2=True)
                derived = LuggageAEAD.key_from_password(
                    password=password, luggage_params=luggage.params)
                self.assertNotEqual(luggage.master_aead.key, derived)

    def test_upgrade_format_label_does_not_reuse_a_content_row_nonce(self):
        """The activation nonce hazard, now living in upgrade_format: the new slot's label must
        draw from the same fresh local counter as the rows being re-encrypted under the
        brand-new master key, not from any pre-existing counter value (which would belong to the
        old key's nonce space, and on a file that never had one would hand the label nonce 1 -
        the first content row's nonce, under the same new key)."""
        with self._lug(1) as (password, path, luggage):
            with luggage:
                luggage.secrets["k"] = "v"
                luggage.encrypted_fs["/a.txt"] = __file__
                luggage.upgrade_format(password, kdf="pbkdf2", allow_pbkdf2=True)

            nonces = []
            row_ids = Luggage.inspect(path)["row_ids"]
            for token_id in row_ids:
                # Skip params (plaintext) and the keyslots row at its format_version 2
                # location (plaintext, padded-block JSON - see _pack_keyslots_row, unwrapped
                # separately below) - everything else, including the central index, is a
                # genuine AEAD-protected node whose first bytes are a real nonce.
                if token_id in (Luggage.params_id, Luggage.v2_keyslots_id):
                    continue
                nonces.append(self._raw_row(path, token_id)[:LuggageAEAD.nonce_length_bytes])
            for slot in json.loads(
                    _unpack_node_blocks(self._raw_row(path, Luggage.v2_keyslots_id))[0].payload):
                nonces.append(
                    base64.b64decode(slot["private_info"])[:LuggageAEAD.nonce_length_bytes])
            self.assertEqual(len(nonces), len(set(nonces)), "a (key, nonce) pair was reused")

    def test_upgrade_format_refused_when_already_at_v2(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                with self.assertRaises(InvalidLuggageParamsError):
                    luggage.upgrade_format(password)

    def test_upgrade_format_honours_the_requested_kdf_for_the_new_slot(self):
        """create_new/upgrade_format's kdf arguments exist for exactly one thing on a
        format_version 2 Luggage - the keyslot - since its params row derives nothing itself.
        They used to be silently ignored there, leaving every slot on PassphraseFactor's own
        defaults no matter what was asked for."""
        with self._lug(1) as (password, path, luggage):
            with luggage:
                luggage.upgrade_format(password, kdf="pbkdf2", allow_pbkdf2=True)
            slot = json.loads(
                _unpack_node_blocks(self._raw_row(path, Luggage.v2_keyslots_id))[0].payload)[0]
            self.assertEqual(slot["params"]["kdf"], "pbkdf2")
            # ...and its salt is its own, never a copy of the (now purely decorative) params
            # row's.
            params_row = json.loads(self._raw_row(path, Luggage.params_id))
            self.assertNotEqual(slot["params"]["master_key_salt"],
                                params_row["master_key_salt"])

    def test_wrap_aad_ignores_format_version_but_label_aad_does_not(self):
        self.assertNotEqual(_keyslot_label_aad("id", "slot", 1),
                            _keyslot_label_aad("id", "slot", 2))
        self.assertNotEqual(_keyslot_wrap_aad("id", "slot"),
                            _keyslot_wrap_aad("id", "other"))
        self.assertNotEqual(_keyslot_wrap_aad("id", "slot"),
                            _keyslot_wrap_aad("other", "slot"))
        # Neither a format_version nor a slot type to bind to - by construction, not by
        # coincidence. format_version stays out so a format upgrade never invalidates an
        # existing wrap; the slot type stays out because a slot no longer has one in plaintext
        # for the unwrap to know about.
        self.assertNotIn("format_version",
                         inspect.signature(_keyslot_wrap_aad).parameters)
        self.assertNotIn("slot_type",
                         inspect.signature(_keyslot_wrap_aad).parameters)

    # --- Unlocking without any plaintext type tag ---------------------------------------------

    def test_unlock_tries_every_slot_regardless_of_shape(self):
        """Every factor is tried against every slot: a slot whose params this factor cannot even
        derive a KEK from is skipped like any other non-matching slot, never raised on. Stands in
        for the FIDO2/TPM slots a later version will add, whose params have a different shape
        entirely."""
        with self._lug() as (password, path, luggage):
            second = _random_password()
            with luggage:
                luggage.enroll_keyslot(self._fast_factor(second))
                slots = luggage._v2_read_keyslots()
                # A slot no passphrase factor can make sense of, inserted FIRST so the trial
                # loop has to step over it before reaching the real ones.
                slots.insert(0, {"slot_id": "a" * 32,
                                 "params": {"challenge": "not-a-kdf-parameter-set"},
                                 "wrapped_key": base64.b64encode(b"junk").decode("utf-8"),
                                 "private_info": base64.b64encode(b"junk").decode("utf-8")})
                cursor = luggage.db_conn.cursor()
                luggage._v2_write_keyslots(slots, cursor)
                luggage.db_conn.commit()
                luggage.secrets["k"] = _v2_secret("v")

            for passphrase in (password, second):
                with Luggage(path=path, passphrase=passphrase) as opened:
                    self.assertEqual(opened.secrets["k"], _v2_secret("v"))
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=_random_password())

    def test_slot_type_lives_only_in_the_encrypted_label(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                self.assertEqual(luggage.list_keyslots()[0]["type"], "passphrase")
                # Corrupt the label only: the type becomes genuinely unknown, because there is
                # no plaintext copy of it to fall back on.
                slots = luggage._v2_read_keyslots()
                self.assertNotIn("type", slots[0])
                slots[0]["private_info"] = base64.b64encode(b"not a valid token").decode("utf-8")
                cursor = luggage.db_conn.cursor()
                luggage._v2_write_keyslots(slots, cursor)
                luggage.db_conn.commit()
                listed = luggage.list_keyslots()[0]
                self.assertIn("private_info_error", listed)
                self.assertIsNone(listed["type"])

    # --- _master_key_from_keyslots: the ordered-list-of-factors trial loop --------------------
    #
    # PassphraseFactor is the only factor type this cryptoluggage version actually ships, so the
    # public API (Luggage(path=..., passphrase=...)) only ever exercises _master_key_from_keyslots
    # with a single-element factors list. These call the classmethod directly with more than one,
    # standing in for what a future CLI open (passphrase + TPM + FIDO2) will do, and for the
    # trial loop's per-exception-type handling (KeyslotFactor.unwrap/wrap()'s docstring).

    class _NeverMatchesFactor(KeyslotFactor):
        """A minimal non-AEAD factor whose unwrap() always raises KeyslotError - stands in for
        a device that simply isn't the right one for this slot."""
        slot_type = "never-matches"

        def wrap(self, master_key, luggage_id, slot_id, slot_params):
            raise NotImplementedError

        def unwrap(self, wrapped, luggage_id, slot_id, slot_params):
            raise KeyslotError("this factor never matches anything")

        def new_slot_params(self):
            return {}

    class _BuggyFactor(KeyslotFactor):
        """A minimal non-AEAD factor whose unwrap() raises something other than KeyslotError/
        BadPasswordOrCorruptedException - stands in for a hardware factor hitting an unexpected
        error (device I/O failure, say) rather than a plain non-match."""
        slot_type = "buggy"

        def wrap(self, master_key, luggage_id, slot_id, slot_params):
            raise NotImplementedError

        def unwrap(self, wrapped, luggage_id, slot_id, slot_params):
            raise RuntimeError("simulated device failure")

        def new_slot_params(self):
            return {}

    def test_master_key_from_keyslots_tries_factors_in_order_until_one_matches(self):
        """The outer loop is over FACTORS, not just slots: a factor that matches nothing (here,
        one that always raises KeyslotError) must not stop a later factor in the list from
        being tried."""
        with self._lug() as (password, path, luggage):
            with luggage:
                slots = luggage._v2_read_keyslots()
                luggage_id = luggage.params.luggage_id
                expected_master_key = bytes(luggage.master_aead.key)
                expected_slot_id = luggage._unlocked_slot_id

            master_key, slot_id, slot_type = Luggage._master_key_from_keyslots(
                slots=slots,
                factors=[self._NeverMatchesFactor(), PassphraseFactor(password)],
                luggage_id=luggage_id)
            self.assertEqual(master_key, expected_master_key)
            self.assertEqual(slot_id, expected_slot_id)
            # The winning factor's slot_type comes back as a plain string - never the factor
            # object itself.
            self.assertEqual(slot_type, "passphrase")
            self.assertIsInstance(slot_type, str)

    def test_master_key_from_keyslots_records_last_error_for_a_non_passphrase_factor_bug(self):
        """A non-passphrase factor's unexpected exception must not abort the whole unlock trial
        - it is recorded on last_error and treated as a miss, so a later factor still gets its
        chance (see KeyslotFactor.unwrap's docstring)."""
        with self._lug() as (password, path, luggage):
            with luggage:
                slots = luggage._v2_read_keyslots()
                luggage_id = luggage.params.luggage_id

            buggy = self._BuggyFactor()
            master_key, slot_id, slot_type = Luggage._master_key_from_keyslots(
                slots=slots, factors=[buggy, PassphraseFactor(password)],
                luggage_id=luggage_id)
            self.assertEqual(slot_type, "passphrase")
            self.assertIsNotNone(buggy.last_error)
            self.assertIn("RuntimeError", buggy.last_error)

    def test_master_key_from_keyslots_reraises_a_passphrase_factor_bug_loudly(self):
        """The one carve-out: PassphraseFactor's own exceptions must stay loud rather than being
        swallowed like a hardware factor's would be - a passphrase-path bug must not silently
        look like a wrong password."""
        with self._lug() as (password, path, luggage):
            with luggage:
                slots = luggage._v2_read_keyslots()
                luggage_id = luggage.params.luggage_id

            with unittest.mock.patch.object(
                    PassphraseFactor, "kek", side_effect=RuntimeError("simulated bug")):
                with self.assertRaises(RuntimeError):
                    Luggage._master_key_from_keyslots(
                        slots=slots, factors=[PassphraseFactor(password)],
                        luggage_id=luggage_id)

    def test_master_key_from_keyslots_raises_when_no_factor_matches_any_slot(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                slots = luggage._v2_read_keyslots()
                luggage_id = luggage.params.luggage_id

            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage._master_key_from_keyslots(
                    slots=slots,
                    factors=[self._NeverMatchesFactor(), PassphraseFactor(_random_password())],
                    luggage_id=luggage_id)

    def test_aead_factor_unwrap_returns_none_for_a_wrong_kek_and_tolerates_a_skipped_init(self):
        """Two contracts every AEADKeyslotFactor subclass (FIDO2 next) is built on: a KEK that
        is simply not the slot's returns None from unwrap() (the documented "ordinary failure"
        outcome, never an exception the subclass has to know to catch); and a subclass whose
        __init__ forgot super().__init__() still works rather than raising an AttributeError
        that the unlock trial loop would swallow into last_error as a mere non-match."""
        with self._lug() as (password, path, luggage):
            with luggage:
                slot = luggage._v2_read_keyslots()[0]
                luggage_id = luggage.params.luggage_id
                expected_master_key = bytes(luggage.master_aead.key)
            wrapped = base64.b64decode(slot["wrapped_key"])

            self.assertIsNone(PassphraseFactor(_random_password()).unwrap(
                wrapped, luggage_id, slot["slot_id"], slot["params"]))
            self.assertIsNone(PassphraseFactor(password).unwrap(
                wrapped, luggage_id, "not-this-slot-id", slot["params"]))

            right_kek = PassphraseFactor(password).kek(luggage_id, slot["params"])

            class _NoSuperInitFactor(AEADKeyslotFactor):
                slot_type = "no-super-init"

                def __init__(self):
                    pass  # deliberately no super().__init__()

                def kek(self, luggage_id, slot_params):
                    return right_kek

            self.assertEqual(_NoSuperInitFactor().unwrap(
                wrapped, luggage_id, slot["slot_id"], slot["params"]), expected_master_key)

    # --- Integrity ---------------------------------------------------------------------------

    def test_tampered_keyslot_row_is_detected_at_open(self):
        """An attacker with write access cannot forge a working slot (that needs the master
        key), but could delete or corrupt one - the central index's keyslots_digest catches
        it (the format_version 2 equivalent of the old v2 manifest digest)."""
        with self._lug() as (password, path, luggage):
            with luggage:
                pass
            slots = json.loads(
                _unpack_node_blocks(self._raw_row(path, Luggage.v2_keyslots_id))[0].payload)
            slots.append(dict(slots[0], slot_id="f" * 32))
            self._set_raw_row(path, Luggage.v2_keyslots_id, _pack_keyslots_row(slots))
            with self.assertRaises(LuggageIntegrityError):
                Luggage(path=path, passphrase=password)

    def test_deleted_keyslot_row_is_refused(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                pass
            conn = sqlite3.connect(path)
            try:
                conn.execute("DELETE FROM token_store WHERE id=?", (Luggage.v2_keyslots_id,))
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(LuggageIntegrityError):
                Luggage(path=path, passphrase=password)

    def test_downgrading_format_version_in_the_params_row_is_refused(self):
        """The other half of the bricking scenario, in its remaining form: a params row
        downgraded to format_version 1 while the keyslot row stayed must fail loudly, not
        silently re-derive a master key from the passphrase that decrypts nothing."""
        with self._lug() as (password, path, luggage):
            with luggage:
                pass
            params = json.loads(self._raw_row(path, Luggage.params_id))
            params["format_version"] = 1
            self._set_raw_row(path, Luggage.params_id, json.dumps(params).encode("utf-8"))
            with self.assertRaises(LuggageIntegrityError):
                Luggage(path=path, passphrase=password)

    def test_oversized_keyslot_row_is_rejected_before_being_parsed(self):
        """_v2_write_keyslots refuses to WRITE a row this big - so to exercise the matching
        READ-side check (_unpack_keyslots_row_chain), the oversized chain has to be built
        directly with the lower-level primitive that has no such guard, bypassing the normal
        write path entirely, the same way a tampered file would appear from the outside."""
        with self._lug() as (password, path, luggage):
            with luggage:
                pass
            conn = sqlite3.connect(path)
            try:
                cursor = conn.cursor()
                oversized_slots = [{"pad": "x" * 1000}] * (
                    (Luggage.max_keyslots_row_bytes // 1000) + 10)
                head_bytes = _pack_keyslots_row(oversized_slots, cursor=cursor)
                cursor.execute("UPDATE token_store SET token=? WHERE id=?",
                              (head_bytes, Luggage.v2_keyslots_id))
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(LuggageIntegrityError) as caught:
                Luggage(path=path, passphrase=password)
            self.assertIn("limit", str(caught.exception))

    def test_corrupted_label_is_reported_not_crashed_on(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                slots = luggage._v2_read_keyslots()
                slots[0]["private_info"] = base64.b64encode(b"not a valid token").decode("utf-8")
                cursor = luggage.db_conn.cursor()
                luggage._v2_write_keyslots(slots, cursor)
                luggage.db_conn.commit()
                listed = luggage.list_keyslots()
                self.assertIn("private_info_error", listed[0])
                with self.assertRaises(LuggageIntegrityError):
                    luggage.check()

    def test_check_reports_the_keyslot_count_and_inspect_does_not(self):
        """check() already holds the passphrase, so how many ways in exist is fair game there.
        inspect() deliberately asks for none, so it says nothing about keyslots at all - and no
        longer needs a separate "envelope" field either, since "format_version": 2 is exactly
        that statement."""
        with self._lug() as (password, path, luggage):
            with luggage:
                self.assertEqual(luggage.check()["keyslot_count"], 1)
            info = Luggage.inspect(path)
            self.assertEqual(info["format_version"], 2)
            self.assertNotIn("envelope_version", info)
            self.assertNotIn("keyslot_count", info)
            self.assertNotIn("slot_id", json.dumps(info))

    def test_check_reports_no_keyslot_count_for_format_version_1(self):
        with self._lug(1) as (password, path, luggage):
            with luggage:
                self.assertIsNone(luggage.check()["keyslot_count"])

    # --- The failed-unlock lock leak ---------------------------------------------------------

    def test_failed_unlock_releases_the_file_lock(self):
        """A wrong passphrase used to leave the advisory lock held, so the very next (correct)
        attempt failed with LuggageInUseError instead."""
        with self._lug() as (password, path, luggage):
            with luggage:
                luggage.secrets["k"] = _v2_secret("v")
            for _ in range(3):
                with self.assertRaises(BadPasswordOrCorruptedException):
                    Luggage(path=path, passphrase=_random_password())
            with Luggage(path=path, passphrase=password) as reopened:
                self.assertEqual(reopened.secrets["k"], _v2_secret("v"))

    # --- Per-slot KDF parameters -------------------------------------------------------------

    def test_slot_kdf_params_are_a_verbatim_subset_of_luggage_params(self):
        """A hand-picked subset is how a pbkdf2 slot's iteration count silently goes missing
        and derives the wrong KEK."""
        with self._lug() as (password, path, luggage):
            second = _random_password()
            with luggage:
                luggage.enroll_keyslot(PassphraseFactor(
                    second, params=LuggageParams(kdf="pbkdf2", master_key_iterations=4321)))
                slot = [s for s in luggage._v2_read_keyslots()
                        if s["slot_id"] != luggage._unlocked_slot_id][0]
                self.assertEqual(slot["params"]["master_key_iterations"], 4321)
                self.assertEqual(slot["params"]["kdf"], "pbkdf2")
                # Straight out of LuggageParams.dumps(), minus the two fields that say nothing
                # about key derivation.
                self.assertNotIn("format_version", slot["params"])
                self.assertNotIn("luggage_id", slot["params"])
            with Luggage(path=path, passphrase=second) as reopened:
                reopened.check()

    def test_slots_may_use_different_kdfs_from_each_other(self):
        with self._lug() as (password, path, luggage):
            second = _random_password()
            with luggage:
                luggage.enroll_keyslot(PassphraseFactor(second, params=LuggageParams(
                    kdf="argon2id", argon2_memory_cost_kib=8192, argon2_time_cost=1,
                    argon2_parallelism=1)))
            for passphrase in (password, second):
                with Luggage(path=path, passphrase=passphrase) as opened:
                    opened.check()

    # --- CLI wiring --------------------------------------------------------------------------

    def test_keyslot_commands_are_registered_on_both_surfaces(self):
        cli_names = {n for cmd in cli_fire.commands(surface="cli") for n in cmd.names}
        shell_names = set()
        with self._lug() as (password, path, luggage):
            with luggage:
                shell_names = {n for cmd in Main(luggage=luggage).fire.commands(surface="shell")
                               for n in cmd.names}
        for names in (cli_names, shell_names):
            for name in ("key-list", "key-add", "key-remove", "key-pass"):
                self.assertIn(name, names)
            for name in ("keys", "key-revoke", "key-add-guided", "key-add-passphrase",
                        "key-remove-passphrase", "key-remove-hw-key", "key-remove-tpm"):
                self.assertNotIn(name, names)
            # Gone from both surfaces: upgrade-format now does everything it did, and there is
            # no longer any Luggage it could apply to (a v2 one always has an envelope, a v1 one
            # can never have one without becoming v2).
            self.assertNotIn("enable-envelope", names)

    def test_shell_keyslot_commands_round_trip(self):
        with self._lug() as (password, path, luggage):
            second = _random_password()
            with luggage:
                main = Main(luggage=luggage)
                listing = self._capture(main.list_keyslots)
                self.assertIn("Summary: 1 (1 passphrase).", listing)
                self.assertNotIn("this session", listing)

                with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                         side_effect=[bytearray(second.encode("utf-8")),
                                                      bytearray(second.encode("utf-8"))]):
                    self.assertTrue(main.add_keyslot())
                self.assertIn("Summary: 2 (2 passphrase).", self._capture(main.list_keyslots))

                new_slot = [s["slot_id"] for s in luggage.list_keyslots()
                            if s["slot_id"] != luggage._unlocked_slot_id][0]
                self.assertTrue(main.revoke_keyslot(new_slot))
                self.assertFalse(main.revoke_keyslot(new_slot))  # already gone
            with Luggage(path=path, passphrase=password) as reopened:
                reopened.check()

    def test_shell_key_add_aborts_on_mismatched_passphrases(self):
        with self._lug() as (password, path, luggage):
            with luggage:
                main = Main(luggage=luggage)
                with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                         side_effect=[bytearray(b"one"), bytearray(b"two")]):
                    self.assertFalse(main.add_keyslot())
                self.assertEqual(len(luggage.list_keyslots()), 1)

    def test_shell_upgrade_format_gives_an_older_luggage_its_keyslots(self):
        """The `enable-envelope` command's old job, now done by `upgrade-format` alone."""
        with self._lug(1) as (password, path, luggage):
            backup_path = path + ".bak"
            try:
                with luggage:
                    luggage.secrets["k"] = "v"
                    main = Main(luggage=luggage)
                    self.assertIn("no keyslots", self._capture(main.list_keyslots))
                    with unittest.mock.patch(
                            "cryptoluggage.__main__.getpass_bytes",
                            return_value=bytearray(password.encode("utf-8"))):
                        # No kdf= here: the shell command refuses pbkdf2 by design (that escape
                        # hatch is Python-API-only), so this takes the real Argon2id default.
                        self.assertTrue(main.upgrade_format())
                    self.assertTrue(luggage.envelope_active)
                    self.assertIn("Summary: 1 (1 passphrase).", self._capture(main.list_keyslots))
                with Luggage(path=path, passphrase=password) as reopened:
                    self.assertEqual(reopened.secrets["k"], _v2_wrap_flat_secret("k", "v"))
                    reopened.check()
            finally:
                if os.path.exists(backup_path):
                    os.remove(backup_path)

    def test_info_box_has_no_separate_envelope_row(self):
        """"Format version: 2" alone now says what "Format version: 2" + "Envelope: v1" used to
        say between them."""
        with self._lug() as (password, path, luggage):
            with luggage:
                pass
            printed = self._capture(print_luggage_info, Luggage.inspect(path),
                                    check_updates=False)
            self.assertIn("Format version", printed)
            self.assertNotIn("Envelope", printed)
            self.assertNotIn("keyslot", printed.lower())

    @staticmethod
    def _capture(fn, *args, **kwargs):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fn(*args, **kwargs)
        return buf.getvalue()


class TestCommandGroups(unittest.TestCase):
    """The group layer (cryptoluggage/cli_groups.py): `secret`, `file`, `luggage`, `key`,
    `sign` and `util` on the prompt (Main.dispatch_tokens) and on the one-shot CLI."""

    OLD_NAMES = TestAutoFireIntegration.OLD_NAMES

    @contextlib.contextmanager
    def _lug(self, format_version=2):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password,
                                    format_version=format_version, allow_pbkdf2=True) as l:
                yield Main(luggage=l), l, password, path
        finally:
            for p in (path, path + ".bak"):
                if os.path.exists(p):
                    os.remove(p)

    @staticmethod
    def _capture(fn, *args, **kwargs):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fn(*args, **kwargs)
        return buf.getvalue()

    def _run(self, main, line):
        return self._capture(main.dispatch_tokens, shlex.split(line))

    @staticmethod
    @contextlib.contextmanager
    def _recording(method_name, return_value=True, params=("bind", "session")):
        """Replace Main.<method_name> with a plain recording function (a MagicMock class
        attribute would confuse autofire's expose(), which scans the class), yielding the
        list of recorded calls as dicts."""
        calls = []
        original = getattr(Main, method_name)

        def fake(self, *args, **kwargs):
            call = dict(zip(params, args))
            call.update(kwargs)
            calls.append(call)
            return return_value

        setattr(Main, method_name, fake)
        try:
            yield calls
        finally:
            setattr(Main, method_name, original)

    # --- resolution ----------------------------------------------------------------------------

    def test_resolve_maps_every_group_entry_to_its_canonical_command(self):
        expected = {
            "secret ls": "sls", "secret cat": "scat", "secret set": "sset", "secret rm": "srm", "secret mv": "smv",
            "secret qr": "qr", "secret export": "esecrets", "secret import": "isecrets",
            "secret info": "secret-info", "secret attach": "sattach", "secret extract": "sextract",
            "secret detach": "sdetach", "file ls": "ls", "file tree": "tree",
            "file import": "icp", "file extract": "ecp", "file mv": "mv", "file rm": "frm",
            "file info": "file-info", "luggage info": "info", "luggage upgrade": "upgrade-format",
            "luggage compact": "compact", "luggage check": "check", "luggage backup": "backup",
            "key list": "key-list", "key pass": "key-pass", "key add": "key-add",
            "key remove": "key-remove",
            "tpm install": "tpm-install", "tpm uninstall": "tpm-uninstall",
            "tpm info": "tpm-info", "sign verify": "sign-verify",
            "sign somefile": "sign", "util passgen": "passgen", "util help": "help",
            "util quit": "quit", "util info": "util-info",
        }
        for words, command in expected.items():
            res = cli_groups.resolve(words.split(), "shell")
            self.assertEqual((res.kind, res.command), ("command", command), msg=words)
        # CLI: luggage create/open exist only there, `util info` is the System info box.
        self.assertEqual(cli_groups.resolve(["luggage", "open", "x.lug"], "cli").command, "open")
        self.assertEqual(cli_groups.resolve(["luggage", "create", "x.lug"], "cli").command, "create")
        self.assertEqual(cli_groups.resolve(["util", "info"], "cli").command, "info")
        self.assertEqual(cli_groups.resolve(["luggage", "info", "x.lug"], "cli").command, "info")
        self.assertEqual(cli_groups.resolve(["luggage", "open", "x.lug"], "shell").kind, "error")
        self.assertEqual(cli_groups.resolve(["util", "quit"], "cli").kind, "error")

    def test_resolve_leaves_top_level_names_alone_and_sections_and_errors(self):
        res = cli_groups.resolve(["scat", "my", "secret"], "shell")
        self.assertEqual((res.kind, res.command, res.args), ("toplevel", "scat", ["my", "secret"]))
        self.assertEqual(cli_groups.resolve(["key"], "shell").kind, "section")
        self.assertEqual(cli_groups.resolve(["key", "-h"], "cli").kind, "section")
        self.assertEqual(cli_groups.resolve(["tpm"], "shell").kind, "section")
        for words in (["key", "nope"], ["secret", "nope"], ["key", "tpm", "nope"]):
            self.assertEqual(cli_groups.resolve(words, "shell").kind, "error", msg=words)

    def test_sign_subcommand_name_wins_over_a_file_of_that_name(self):
        for word in ("verify",):
            res = cli_groups.resolve(["sign", word], "shell")
            self.assertEqual(res.command, f"sign-{word}")
            res = cli_groups.resolve(["sign", f"./{word}"], "shell")
            self.assertEqual((res.command, res.args), ("sign", [f"./{word}"]))
            res = cli_groups.resolve(["sign", "lug.lug", f"./{word}"], "cli")
            self.assertEqual((res.command, res.args), ("sign", ["lug.lug", f"./{word}"]))
        res = cli_groups.resolve(["sign", "verify", "lug.lug", "f", "r"], "cli")
        self.assertEqual((res.command, res.args), ("sign-verify", ["lug.lug", "f", "r"]))

    def test_bare_level_words_become_flags_on_both_surfaces(self):
        # `key add tpm-machine` / `pass`: each kind is a bare word that becomes its flag; the
        # CLI's first argument (the path) is never rewritten.
        res = cli_groups.resolve(["key", "add", "tpm-machine"], "shell")
        self.assertEqual(res.args, ["--tpm-machine"])
        res = cli_groups.resolve(["key", "add", "x.lug", "fido2-nopin", "--pass", "no-auth"], "cli")
        self.assertEqual(res.args, ["x.lug", "--fido2-nopin", "--password", "--no-auth"])
        res = cli_groups.resolve(["key", "add", "pass"], "shell")
        self.assertEqual(res.args, ["--password"])
        res = cli_groups.resolve(["key", "add", "tpm-os.lug", "--tpm-os"], "cli")
        self.assertEqual(res.args, ["tpm-os.lug", "--tpm-os"])
        for old in (["tpm", "machine"], ["fido"], ["--type", "tpm"], ["--mode=os"]):
            res = cli_groups.resolve(["key", "add", "x.lug"] + old, "cli")
            self.assertEqual(res.kind, "error", msg=old)
            self.assertIn("no longer takes a type or a mode", res.message)
        # `key remove`'s `force` bare word still converts, same mechanism as before.
        res = cli_groups.resolve(["key", "remove", "abc", "force"], "shell")
        self.assertEqual(res.args, ["abc", "--force"])
        res = cli_groups.resolve(["key", "list", "identify"], "shell")
        self.assertEqual(res.args, ["--identify"])

    def test_bind_arguments_positional_flags_and_errors(self):
        with self._lug() as (main, l, password, path):
            cmd = next(c for c in main.fire.commands(surface="shell") if c.name == "key-remove")
            self.assertEqual(cli_groups.bind_arguments(cmd, []), {})
            self.assertEqual(cli_groups.bind_arguments(cmd, ["abc"]), {"slot_id": "abc"})
            self.assertEqual(cli_groups.bind_arguments(cmd, ["--force"]), {"force": True})
            self.assertEqual(cli_groups.bind_arguments(cmd, ["--force=false", "--slot-id", "x"]),
                             {"force": False, "slot_id": "x"})
            self.assertEqual(cli_groups.bind_arguments(cmd, ["abc", "true"]),
                             {"slot_id": "abc", "force": True})
            with self.assertRaises(autofire.ArgumentError):
                cli_groups.bind_arguments(cmd, ["a", "true", "extra"])
            cmd = next(c for c in main.fire.commands(surface="shell") if c.name == "scat")
            with self.assertRaises(autofire.ArgumentError):
                cli_groups.bind_arguments(cmd, [])
            # an argument that merely looks like an option is a positional value
            self.assertEqual(cli_groups.bind_arguments(cmd, ["--weird"]), {"secret_key": "--weird"})

    def test_removed_and_hidden_names_are_unknown_commands_at_the_prompt(self):
        with self._lug() as (main, l, password, path):
            for name in self.OLD_NAMES + (
                    "key-list", "key-add", "tpm-info", "sign-verify",
                    "sign-info", "secret-info", "file-info", "util-info",
                    "key-passwd", "key-remove-tpm", "key-add-tpm", "key-add-passphrase",
                    "key-add-hw-key", "key-remove-passphrase",
                    "key-remove-hw-key", "key-add-guided", "key-tpm-install",
                    "key-tpm-uninstall", "key-tpm-info", "key-rename"):
                with self.assertRaises(autofire.UnknownCommandError, msg=name):
                    main.dispatch_tokens([name])
            # the old shape of "revoke" does not survive
            with self.assertRaises(cli_groups.GroupError):
                main.dispatch_tokens(["key", "revoke", "abc"])
            # "key remove abc" is now the real command, not an old shape - not asserted here

    def test_bad_group_subcommand_and_shell_only_messages(self):
        with self._lug() as (main, l, password, path):
            with self.assertRaises(cli_groups.GroupError) as cm:
                main.dispatch_tokens(["file", "nope"])
            self.assertIn("Available:", str(cm.exception))
            with self.assertRaises(cli_groups.GroupError) as cm:
                main.dispatch_tokens(["luggage", "open", "x"])
            self.assertIn("only available on the command line", str(cm.exception))

    # --- secret / file groups mirror the top-level commands ------------------------------------

    def test_secret_group_matches_top_level_commands(self):
        with self._lug() as (main, l, password, path):
            l.secrets["alpha"] = _v2_wrap_flat_secret("alpha", "one")
            l.secrets["beta gamma"] = _v2_wrap_flat_secret("beta gamma", "two")
            for grouped, plain in (("secret ls", "sls"), ("secret ls alp", "sls alp"),
                                   ("secret cat alpha", "scat alpha"),
                                   ("secret cat 1", "scat 1"), ("file ls", "ls"),
                                   ("file tree", "tree")):
                self.assertEqual(self._run(main, grouped), self._run(main, plain), msg=grouped)
            self.assertIn("[0] alpha", self._run(main, "secret ls"))
            self.assertIn("two", self._run(main, "secret cat beta gamma"))  # unquoted spaces
            self._run(main, "secret rm alpha")
            self.assertNotIn("alpha", l.secrets)

    def test_secret_export_import_and_file_commands_round_trip(self):
        with self._lug() as (main, l, password, path):
            l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            csv_path = path + ".csv"
            src = path + ".src"
            out = path + ".out"
            with open(src, "w") as f:
                f.write("file body")
            try:
                self._run(main, f"secret export {csv_path}")
                self.assertTrue(os.path.exists(csv_path))
                self.assertFalse(main.export_secret_csv(csv_path))         # refuses to overwrite
                self._run(main, f"secret export {csv_path} --force")
                del l.secrets["k"]
                self._run(main, f"secret import {csv_path}")
                self.assertEqual(l.secrets["k"], _v2_wrap_flat_secret("k", "v"))
                self._run(main, f"file import {src} /docs/a.txt")
                self.assertIn("a.txt", self._run(main, "file ls"))
                self._run(main, "file mv /docs/a.txt /docs/b.txt")
                self._run(main, f"file extract /docs/b.txt {out}")
                with open(out) as f:
                    self.assertEqual(f.read(), "file body")
                with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                         return_value="2"):
                    self._run(main, "file rm /docs")
                self.assertNotIn("b.txt", self._run(main, "file ls"))
            finally:
                for p in (csv_path, src, out):
                    if os.path.exists(p):
                        os.remove(p)

    # --- format_version 2 CLI surface -----------------------------------------------------------
    # The structured Secret/Identity/field model (Change D) and file storage's logical-item-id
    # indirection (Change C.4), exercised through the actual `secret`/`file` group commands -
    # not just the Python API, which TestV2PublicAPI etc. already cover thoroughly.

    def test_file_commands_round_trip_for_format_version_2(self):
        """`file ls`/`tree`/`import`/`extract`/`mv`/`rm`/`info` need no CLI-layer change for
        format_version 2 (EncryptedFS already resolves the logical-item-id indirection
        internally) - verified end to end through the actual CLI commands, not just the
        Python API."""
        with self._lug(format_version=2) as (main, l, password, path):
            src = path + ".src"
            out = path + ".out"
            with open(src, "w") as f:
                f.write("v2 file body")
            try:
                self._run(main, f"file import {src} /docs/a.txt")
                listing = self._run(main, "file ls")
                self.assertIn("a.txt", listing)
                tree = self._run(main, "file tree")
                self.assertIn("a.txt", tree)
                self._run(main, "file mv /docs/a.txt /docs/b.txt")
                self.assertNotIn("a.txt", self._run(main, "file ls"))
                self._run(main, f"file extract /docs/b.txt {out}")
                with open(out) as f:
                    self.assertEqual(f.read(), "v2 file body")
                info_text = self._run(main, "file info")
                self.assertIn("Files info", info_text)
                self.assertRegex(info_text, r"Files\s*:\s*1")
                # format_version 2's own node ids are never used directly as token_store
                # rows (see model.File's token_id docstring) - this is the regression guard
                # for that: the stored size must reflect the real content, not silently
                # read back as 0 bytes for a query against the wrong id space.
                self.assertNotRegex(info_text, r"Stored size \(encrypted\)\s*:\s*0 B")
                with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                         return_value="2"):
                    self._run(main, "file rm /docs")
                self.assertNotIn("b.txt", self._run(main, "file ls"))
            finally:
                for p in (src, out):
                    if os.path.exists(p):
                        os.remove(p)

    @contextlib.contextmanager
    def _set_answers(self, answers, calls=None):
        """Script the prompt answers of one `secret set`; every answer must be consumed (a
        leftover one means the flow stopped earlier than the script expects, e.g. a blank
        answer wrongly taken as done). calls, if given, collects each prompt's (args, kwargs)."""
        remaining = iter(answers)

        def fake_prompt(*args, **kwargs):
            if calls is not None:
                calls.append((args, kwargs))
            return next(remaining)
        with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                 side_effect=fake_prompt):
            yield
        self.assertEqual(list(remaining), [], "unconsumed scripted answers")

    def test_structured_secret_set_cat_ls_round_trip_for_format_version_2(self):
        """`secret set`, creating a brand-new secret, builds one structured model.Secret
        (type_or_site + one named Identity with "user"/"pass" fields); `secret cat`/`secret ls`
        render it readably, with nothing redacted (the user explicitly asked to see this one
        secret); the result survives a reopen, identity name included."""
        with self._lug(format_version=2) as (main, l, password, path):
            # name, use it as username? no, username, generate? no, password, anything else? no
            with self._set_answers(["main", "n", "alice", "n", "s3cr3t", "n"]):
                self._run(main, "secret set mysecret")
            saved = l.secrets["mysecret"]
            self.assertIsInstance(saved, model.Secret)
            self.assertEqual(saved.type_or_site, "mysecret")     # no title prompt: the name is the title
            self.assertEqual(saved.identities[0].name, "main")
            self.assertEqual(saved.identities[0].fields, {"user": "alice", "pass": "s3cr3t"})
            cat_text = self._run(main, "secret cat mysecret")
            self.assertIn("mysecret", cat_text)
            self.assertIn("user: alice", cat_text)
            self.assertIn("pass: s3cr3t", cat_text)
            self.assertIn("mysecret", self._run(main, "secret ls"))
            self._run(main, "secret rm mysecret")
            self.assertNotIn("mysecret", l.secrets)
        with self._lug(format_version=2) as (main, l, password, path):
            with self._set_answers(["bob", "", "n", "abc123", ""]):
                self._run(main, "secret set other")
            l.close()
            with Luggage(path=path, passphrase=password) as reopened:
                reread = reopened.secrets["other"]
                self.assertEqual(reread.type_or_site, "other")
                self.assertEqual(reread.identities[0].name, "bob")
                self.assertEqual(reread.identities[0].fields, {"user": "bob", "pass": "abc123"})

    def test_secret_set_new_secret_name_defaults_to_username_and_generates_password(self):
        """Creating a secret: identity name, "use it as the username?" (default yes), "generate a
        random password?" (default yes), then "add anything else?" (default no). The secret's
        title is the command's argument."""
        with self._lug(format_version=2) as (main, l, password, path):
            with self._set_answers(["alice", "", "", ""]):
                printed = self._run(main, "secret set mysecret")
            self.assertIn("Generated password:", printed)
            saved = l.secrets["mysecret"]
            self.assertEqual(saved.type_or_site, "mysecret")
            identity = saved.identities[0]
            self.assertEqual(identity.name, "alice")
            self.assertEqual(set(identity.fields), {"user", "pass"})
            self.assertEqual(identity.fields["user"], "alice")
            self.assertEqual(len(identity.fields["pass"]), 64)
            safe_alphabet = string.ascii_letters + string.digits + "-_.~"
            self.assertTrue(all(c in safe_alphabet for c in identity.fields["pass"]))
            cat_text = self._run(main, "secret cat mysecret")
            self.assertIn("Identity 1: alice", cat_text)
            self.assertIn("user: alice", cat_text)

    def test_secret_set_new_secret_separate_username_and_typed_password(self):
        with self._lug(format_version=2) as (main, l, password, path):
            with self._set_answers(["work", "n", "carol", "n", "my-own-password", ""]):
                printed = self._run(main, "secret set x")
            self.assertNotIn("Generated password:", printed)
            identity = l.secrets["x"].identities[0]
            self.assertEqual(identity.name, "work")
            self.assertEqual(identity.fields, {"user": "carol", "pass": "my-own-password"})

    def test_secret_set_new_secret_typed_password_used_verbatim(self):
        """A typed password is used exactly as typed - never regenerated."""
        with self._lug(format_version=2) as (main, l, password, path):
            with self._set_answers(["carol", "", "n", "my-own-password", "n"]):
                printed = self._run(main, "secret set x")
            self.assertNotIn("Generated password:", printed)
            self.assertEqual(l.secrets["x"].identities[0].fields,
                             {"user": "carol", "pass": "my-own-password"})

    def test_secret_set_identity_name_suggests_names_already_used(self):
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["seed1"] = model.Secret(type_or_site="a.com", identities=[
                model.Identity(name="alice", fields={"user": "alice", "pass": "x"}),
                model.Identity(fields={"user": "alice", "pass": "y"}),
                model.Identity(fields={"user": "bob", "pass": "z"})])
            self.assertEqual(main._suggest_usernames(), ["alice", "bob"])
            calls = []
            with self._set_answers(["", "", "", ""], calls=calls):
                self._run(main, "secret set newsite")
            self.assertEqual(l.secrets["newsite"].identities[0].name, "alice")
            name_calls = [c for c in calls if c[0] and _plain(c[0][0]) ==
                          "Identity name (Enter: alice; Tab: history) > "]
            self.assertEqual(len(name_calls), 1)
            self.assertIsNotNone(name_calls[0][1].get("completer"))
            # Readline-like Tab: one match completes, several are listed.
            self.assertEqual(name_calls[0][1].get("complete_style"),
                             prompt_toolkit.shortcuts.CompleteStyle.READLINE_LIKE)

    def test_secret_set_new_secret_username_defaults_and_tab_suggestions(self):
        """Not reusing the identity name: the "user" field still exists and a blank username
        answer defaults to the identity name; the usernames already seen in this Luggage (data
        already open in memory, no persisted state) are offered through Tab and the prompt
        says so; a blank password answer generates a random 64-char "safe"-alphabet password,
        printed back (the only way to see it)."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["seed1"] = model.Secret(type_or_site="a.com", identities=[
                model.Identity(name="personal", fields={"user": "alice", "pass": "x"}),
                model.Identity(fields={"user": "alice", "pass": "y"}),
                model.Identity(fields={"user": "bob", "pass": "z"})])
            self.assertEqual(main._suggest_usernames(user_field_only=True), ["alice", "bob"])
            calls = []
            with self._set_answers(["work", "n", "", "", "n"], calls=calls):
                printed = self._run(main, "secret set newsite")
            self.assertIn("Generated password:", printed)
            identity = l.secrets["newsite"].identities[0]
            self.assertEqual(identity.name, "work")
            self.assertEqual(set(identity.fields), {"user", "pass"})
            self.assertEqual(identity.fields["user"], "work")
            self.assertEqual(len(identity.fields["pass"]), 64)
            safe_alphabet = string.ascii_letters + string.digits + "-_.~"
            self.assertTrue(all(c in safe_alphabet for c in identity.fields["pass"]))
            username_calls = [c for c in calls if c[0] and _plain(c[0][0]) ==
                              "Username (Enter: work; Tab: history) > "]
            self.assertEqual(len(username_calls), 1)
            self.assertIsNotNone(username_calls[0][1].get("completer"))

    def test_secret_set_prompts_show_the_tab_hint_whenever_there_is_history(self):
        """With any history the identity-name and username prompts say [Tab] gives it; on a
        fresh Luggage (nothing to complete) there is no hint."""
        with self._lug(format_version=2) as (main, l, password, path):
            calls = []
            with self._set_answers(["first", "n", "", "", ""], calls=calls):
                self._run(main, "secret set fresh")
            self.assertFalse(any("Tab" in _plain(c[0][0]) for c in calls if c[0]))
            calls = []
            with self._set_answers(["work", "n", "", "", ""], calls=calls):
                self._run(main, "secret set newsite")
            prompts = [_plain(c[0][0]) for c in calls if c[0]]
            self.assertIn("Identity name (Enter: first; Tab: history) > ", prompts)
            self.assertIn("Username (Enter: work; Tab: history) > ", prompts)

    def test_secret_set_identity_names_must_be_unique_within_a_secret(self):
        """A new identity, or a rename, whose name is already used by another identity of the
        same secret (any case) is refused and nothing changes; the same name in a different
        secret is fine. Names already used in the secret are not offered as the default."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["s"] = model.Secret(type_or_site="s", identities=[
                model.Identity(name="alice", fields={"user": "alice", "pass": "x"}),
                model.Identity(name="bob", fields={"user": "bob", "pass": "y"})])
            before = l.secrets["s"].to_jsonable()
            # n -> duplicate (different case) refused, d.
            with self._set_answers(["n", "ALICE", "d"]):
                printed = self._run(main, "secret set s")
            self.assertIn("names must be unique", printed)
            self.assertEqual(l.secrets["s"].to_jsonable(), before)
            # rename identity 2 to "alice": refused; then a free name works.
            with self._set_answers(["2", "m", "Alice", "m", "carol", "d", "d"]):
                printed = self._run(main, "secret set s")
            self.assertIn("names must be unique", printed)
            self.assertEqual([i.name for i in l.secrets["s"].identities], ["alice", "carol"])
            # Same name in another secret is fine (blank default is alice, already taken in
            # "s" but free in "t").
            with self._set_answers(["alice", "", "", "n"]):
                self._run(main, "secret set t")
            self.assertEqual(l.secrets["t"].identities[0].name, "alice")

    # --- cancelling an import (Ctrl+C) and the notice printed before it starts ------------------

    @staticmethod
    def _interrupt_nth_content_write(luggage, n):
        """Patch luggage._v2_write_file_content so its n-th call (1-based) raises
        KeyboardInterrupt AFTER writing the content nodes (uncommitted), like a Ctrl+C in the
        middle of a big write; the other calls behave normally."""
        original = luggage._v2_write_file_content
        calls = {"n": 0}

        def wrapper(payload, cursor=None):
            calls["n"] += 1
            item_id = original(payload, cursor=cursor)
            if calls["n"] == n:
                raise KeyboardInterrupt
            return item_id
        return unittest.mock.patch.object(luggage, "_v2_write_file_content", side_effect=wrapper)

    @staticmethod
    def _row_count(luggage):
        return luggage.db_conn.execute("SELECT COUNT(*) FROM token_store").fetchone()[0]

    @unittest.mock.patch("cryptoluggage.__main__._IMPORT_ANNOUNCE_MIN_LARGEST_FILE", 0)   # small test files: always announce
    def test_file_import_announces_the_work_and_how_to_cancel(self):
        with self._lug(format_version=2) as (main, l, password, path):
            tmp_dir = tempfile.mkdtemp()
            try:
                for name in ("a.bin", "b.bin"):
                    with open(os.path.join(tmp_dir, name), "wb") as f:
                        f.write(os.urandom(2048))
                printed = self._run(main, f"file import {tmp_dir} /d")
                self.assertIn("2 file(s)", printed)
                self.assertIn("Ctrl+C cancels this import only", printed)
                single = self._run(main, f"file import {os.path.join(tmp_dir, 'a.bin')} /one.bin")
                self.assertIn("Ctrl+C cancels this import only", single)
            finally:
                shutil.rmtree(tmp_dir)

    def test_ctrl_c_during_single_file_import_leaves_the_luggage_unchanged(self):
        with self._lug(format_version=2) as (main, l, password, path):
            tmp_dir = tempfile.mkdtemp()
            try:
                src = os.path.join(tmp_dir, "big.bin")
                with open(src, "wb") as f:
                    f.write(os.urandom(50_000))
                rows_before = self._row_count(l)
                with self._interrupt_nth_content_write(l, 1):
                    printed = self._run(main, f"file import {src} /big.bin")
                self.assertIn("Import cancelled", printed)
                self.assertNotIn("/big.bin", l.encrypted_fs)
                self.assertEqual(self._row_count(l), rows_before)   # no half-written chain
                # The session is still usable, and a normal import afterwards works and commits.
                self._run(main, f"file import {src} /big.bin")
                self.assertIn("/big.bin", l.encrypted_fs)
                l.check()
                l.close()
                with Luggage(path=path, passphrase=password) as reopened:   # committed, intact
                    self.assertEqual(len(reopened.encrypted_fs["/big.bin"]), 50_000)
            finally:
                shutil.rmtree(tmp_dir)

    def test_ctrl_c_during_directory_import_undoes_the_files_already_imported(self):
        with self._lug(format_version=2) as (main, l, password, path):
            tmp_dir = tempfile.mkdtemp()
            try:
                src = os.path.join(tmp_dir, "tree")
                os.makedirs(os.path.join(src, "sub"))
                for rel in ("one.bin", "two.bin", os.path.join("sub", "three.bin")):
                    with open(os.path.join(src, rel), "wb") as f:
                        f.write(os.urandom(10_000))
                l.encrypted_fs["/keep.txt"] = os.path.join(src, "one.bin")   # pre-existing content
                names_before = sorted(n.path for n in l.encrypted_fs.root.get_descendents(
                    get_files=True, get_dirs=True))
                with self._interrupt_nth_content_write(l, 3):
                    printed = self._run(main, f"file import {src} /dest")
                self.assertIn("Import cancelled", printed)
                names_after = sorted(n.path for n in l.encrypted_fs.root.get_descendents(
                    get_files=True, get_dirs=True))
                self.assertEqual(names_after, names_before)       # files AND created dirs gone
                # (Deleted files' nodes stay as decoy candidates, exactly as after `rm`, so the
                # raw row count is not compared here - the tree and the check are.)
                l.check()
                # A normal import afterwards imports all three.
                self._run(main, f"file import {src} /dest")
                self.assertIn("/dest/tree/sub/three.bin", l.encrypted_fs)
            finally:
                shutil.rmtree(tmp_dir)

    @unittest.mock.patch("cryptoluggage.__main__._IMPORT_ANNOUNCE_MIN_LARGEST_FILE", 0)   # small test file: still announced
    def test_ctrl_c_while_attaching_leaves_the_identity_unchanged_and_the_menu_open(self):
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["att"] = model.Secret(type_or_site="att", identities=[
                model.Identity(name="alice", fields={"user": "alice", "pass": "a"})])
            tmp_dir = tempfile.mkdtemp()
            try:
                src = os.path.join(tmp_dir, "doc.bin")
                with open(src, "wb") as f:
                    f.write(os.urandom(30_000))
                before = l.secrets["att"].to_jsonable()
                rows_before = self._row_count(l)
                with self._interrupt_nth_content_write(l, 1):
                    with self._set_answers(["1", "a", src, "", "", "d", "d"]):
                        printed = self._run(main, "secret set att")
                self.assertIn("Attaching cancelled", printed)
                self.assertIn("Ctrl+C cancels this import only", printed)
                self.assertEqual(l.secrets["att"].to_jsonable(), before)
                self.assertEqual(self._row_count(l), rows_before)
                # Still works afterwards.
                with self._set_answers(["1", "a", src, "", "", "d", "d"]):
                    self._run(main, "secret set att")
                self.assertEqual([a.name for a in l.secrets["att"].identities[0].attachments],
                                 ["doc.bin"])
                l.check()
            finally:
                shutil.rmtree(tmp_dir)

    def test_suggest_usernames_empty_on_fresh_luggage(self):
        with self._lug(format_version=2) as (main, l, password, path):
            self.assertEqual(main._suggest_usernames(), [])
            self.assertEqual(main._suggest_usernames(user_field_only=True), [])

    def test_secret_set_without_an_identity_name_saves_nothing(self):
        with self._lug(format_version=2) as (main, l, password, path):
            with self._set_answers([""]):
                printed = self._run(main, "secret set nothing")
            self.assertIn("needs a name", printed)
            self.assertNotIn("nothing", l.secrets)

    def test_secret_set_escape_hatch_reaches_the_menus(self):
        """Answering "y" to "Add anything else?" after the new identity opens the secret menu
        (explicit options): edit identity 1 to add an OTP field, then add a second identity."""
        with self._lug(format_version=2) as (main, l, password, path):
            with self._set_answers(["carol", "", "n", "manualpass", "y",
                                    "1", "n", "otp", "SEEDVALUE", "d",
                                    "n", "erin", "", "n", "erinpw", "d",
                                    "d"]):
                self._run(main, "secret set y")
            identities = l.secrets["y"].identities
            self.assertEqual([i.name for i in identities], ["carol", "erin"])
            self.assertEqual(identities[0].fields,
                             {"user": "carol", "pass": "manualpass", "otp": "SEEDVALUE"})
            self.assertEqual(identities[1].fields, {"user": "erin", "pass": "erinpw"})

    def test_secret_set_editing_existing_secret_uses_pickers(self):
        """Editing an existing secret: pick an identity by number, then fields by number or
        name (no retyping names, blank keeps a value), add/remove fields, g generates a pass,
        remove another identity (confirmed). Saved as it goes."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["existing"] = model.Secret(type_or_site="e.com", identities=[
                model.Identity(fields={"user": "dave", "pass": "old", "extra": "e"}),
                model.Identity(fields={"user": "zed", "pass": "zz"})])
            with self._set_answers(["1",
                                    "2", "g",           # field 2 (pass): generate
                                    "extra", "",        # by name, blank keeps current
                                    "user", "",         # blank keeps user too
                                    "n", "custom", "value",
                                    "r", "3",           # remove field 3 (extra)
                                    "d",
                                    "r", "2", "y",      # remove identity 2, confirmed
                                    "d"]):
                printed = self._run(main, "secret set existing")
            self.assertIn("Generated password:", printed)
            identities = l.secrets["existing"].identities
            self.assertEqual(len(identities), 1)
            fields = identities[0].fields
            self.assertEqual(set(fields), {"user", "pass", "custom"})
            self.assertEqual(fields["user"], "dave")
            self.assertEqual(fields["custom"], "value")
            self.assertEqual(len(fields["pass"]), 64)
            self.assertNotEqual(fields["pass"], "old")
            self.assertNotIn(fields["pass"], printed.replace(fields["pass"], "", 1))  # printed once

    def test_secret_set_blank_answers_re_ask_and_never_stop(self):
        """A blank answer at the secret menu and at the identity menu just asks again (Enter is
        never done/back); every scripted answer must be consumed for this to pass."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["existing"] = model.Secret(type_or_site="e.com", identities=[
                model.Identity(fields={"user": "dave", "pass": "old"})])
            with self._set_answers(["", "", "1", "", "", "pass", "changed", "", "d", "", "d"]):
                self._run(main, "secret set existing")
            self.assertEqual(l.secrets["existing"].identities[0].fields,
                             {"user": "dave", "pass": "changed"})

    def test_secret_set_menus_end_on_end_of_input(self):
        """End of input (piped stdin) at a menu means done - no endless re-asking."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["existing"] = model.Secret(type_or_site="e.com", identities=[
                model.Identity(fields={"user": "dave", "pass": "old"})])
            with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                     side_effect=EOFError):
                self._run(main, "secret set existing")
            self.assertEqual(l.secrets["existing"].identities[0].fields,
                             {"user": "dave", "pass": "old"})

    def test_secret_set_menu_adds_and_removes_extra_fields_but_never_user_or_pass(self):
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["e"] = model.Secret(type_or_site="e", identities=[
                model.Identity(name="dave", fields={"user": "dave", "pass": "old"})])
            # edit identity 1, add field otp, try to remove "pass" and "user" (refused),
            # remove field otp by name, done, done
            with self._set_answers(["1", "n", "otp", "SEED", "r", "pass", "r", "1",
                                    "r", "otp", "d", "d"]):
                printed = self._run(main, "secret set e")
            self.assertIn("cannot be removed", printed)
            self.assertEqual(l.secrets["e"].identities[0].fields,
                             {"user": "dave", "pass": "old"})
            # identity picked by name this time; a blank value for a new field adds nothing
            with self._set_answers(["dave", "n", "otp", "SEED", "n", "empty", "", "d", "d"]):
                self._run(main, "secret set e")
            self.assertEqual(l.secrets["e"].identities[0].fields,
                             {"user": "dave", "pass": "old", "otp": "SEED"})
            self.assertEqual(l.secrets["e"].identities[0].name, "dave")

    def test_secret_set_menu_adds_edits_renames_and_removes_identities(self):
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["m"] = model.Secret(type_or_site="m", identities=[
                model.Identity(name="alice", fields={"user": "alice", "pass": "a"})])
            # add identity "bob" (separate username), leave its identity menu, done
            with self._set_answers(["n", "bob", "n", "bobuser", "n", "bobpass", "d", "d"]):
                self._run(main, "secret set m")
            identities = l.secrets["m"].identities
            self.assertEqual([i.name for i in identities], ["alice", "bob"])
            self.assertEqual(identities[1].fields, {"user": "bobuser", "pass": "bobpass"})
            # change bob's (picked by name) username, keep the password
            with self._set_answers(["bob", "user", "bob2", "d", "d"]):
                self._run(main, "secret set m")
            self.assertEqual(l.secrets["m"].identities[1].fields,
                             {"user": "bob2", "pass": "bobpass"})
            # rename identity 2; blank at the rename prompt keeps the name
            with self._set_answers(["2", "m", "robert", "m", "", "d", "d"]):
                printed = self._run(main, "secret set m")
            self.assertIn("Renamed to 'robert'", printed)
            self.assertEqual([i.name for i in l.secrets["m"].identities], ["alice", "robert"])
            self.assertEqual(l.secrets["m"].identities[1].fields["user"], "bob2")
            # removal declined keeps it; an unknown identity is refused
            with self._set_answers(["r", "robert", "n", "r", "nobody", "zzz", "d"]):
                printed = self._run(main, "secret set m")
            self.assertEqual(len(l.secrets["m"].identities), 2)
            self.assertIn("No such identity: 'nobody'", printed)
            self.assertIn("No such identity: 'zzz'", printed)
            # removal confirmed (by number); the last identity cannot be removed
            with self._set_answers(["r", "2", "y", "r", "d"]):
                printed = self._run(main, "secret set m")
            self.assertEqual([i.name for i in l.secrets["m"].identities], ["alice"])
            self.assertIn("needs at least one identity", printed)

    def test_secret_set_menu_attachments_and_secret_cat_shows_them(self):
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["att"] = model.Secret(type_or_site="att", identities=[
                model.Identity(name="alice", fields={"user": "alice", "pass": "a"})])
            tmp_dir = tempfile.mkdtemp()
            try:
                note = os.path.join(tmp_dir, "note.txt")
                with open(note, "w") as f:
                    f.write("hello attachment\n")
                blob = os.path.join(tmp_dir, "blob.bin")
                with open(blob, "wb") as f:
                    f.write(b"\x00\x01\x02binary")
                # a=add: path, name (blank = basename), type (blank = file); the second one
                # gets an explicit name and type; a missing path attaches nothing
                with self._set_answers(["1", "a", note, "", "",
                                        "a", blob, "key.bin", "binary",
                                        "a", os.path.join(tmp_dir, "missing"),
                                        "d", "d"]):
                    printed = self._run(main, "secret set att")
                self.assertIn("is not a file", printed)
                attachments = l.secrets["att"].identities[0].attachments
                self.assertEqual([(a.name, a.type) for a in attachments],
                                 [("note.txt", "file"), ("key.bin", "binary")])
                cat_text = self._run(main, "secret cat att")
                self.assertIn("hello attachment", cat_text)
                self.assertIn("binary content not shown", cat_text)
                # x=remove, picked by number; the name and fields survive attachment writes
                with self._set_answers(["1", "x", "2", "d", "d"]):
                    self._run(main, "secret set att")
                identity = l.secrets["att"].identities[0]
                self.assertEqual(identity.name, "alice")
                self.assertEqual(identity.fields, {"user": "alice", "pass": "a"})
                self.assertEqual([a.name for a in identity.attachments], ["note.txt"])
                # editing a field keeps the attachment; x by name removes it; x with none left
                with self._set_answers(["1", "pass", "newpass", "x", "nope", "x", "note.txt",
                                        "x", "d", "d"]):
                    printed = self._run(main, "secret set att")
                self.assertIn("No such attachment", printed)
                self.assertIn("No attachments to remove", printed)
                identity = l.secrets["att"].identities[0]
                self.assertEqual(identity.fields["pass"], "newpass")
                self.assertEqual(identity.attachments, [])
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_secret_set_editing_keeps_existing_attachments(self):
        """Editing a secret that already has attachments (formerly refused, since that flow
        replaced the whole secret and would have dropped them) keeps them intact; removing
        the identity that holds one says so in the confirmation."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["has-attachment"] = model.Secret(type_or_site="example.com", identities=[
                model.Identity(name="a", fields={"user": "a", "pass": "p"}),
                model.Identity(name="b", fields={"user": "b", "pass": "q"})])
            l.set_secret_attachment("has-attachment", 0, "key.pem", "ssh", b"PEM DATA\n")
            calls = []
            with self._set_answers(["a", "n", "note", "hi", "d", "r", "a", "n", "d"],
                                   calls=calls):
                self._run(main, "secret set has-attachment")
            identity = l.secrets["has-attachment"].identities[0]
            self.assertEqual(identity.fields["note"], "hi")
            self.assertEqual([a.name for a in identity.attachments], ["key.pem"])
            self.assertEqual(l.get_secret_attachment("has-attachment", 0, "key.pem"),
                             b"PEM DATA\n")
            self.assertTrue(any("and its 1 attachment(s)" in _plain(c[0][0]) for c in calls if c[0]))

    def test_secret_cat_shows_an_image_attachment_through_icat(self):
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["img"] = model.Secret(type_or_site="img", identities=[
                model.Identity(name="alice", fields={"user": "alice"})])
            l.set_secret_attachment("img", 0, "pic.png", "image/png", b"\x89PNG\r\n\x1a\nxxxx")
            with unittest.mock.patch("cryptoluggage.__main__._icat_bytes",
                                     return_value=True) as icat:
                self._run(main, "secret cat img")
            icat.assert_called_once_with(b"\x89PNG\r\n\x1a\nxxxx")

    def test_identity_name_is_optional_in_the_stored_form(self):
        plain = model.Identity(fields={"user": "u"})
        self.assertNotIn("name", plain.to_jsonable())
        self.assertEqual(plain.label, "u")
        named = model.Identity(name="n", fields={"user": "u"})
        self.assertEqual(model.Identity.from_jsonable(named.to_jsonable()), named)
        self.assertEqual(named.label, "n")

    def test_secret_export_one_secret_and_selected_identities(self):
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["a"] = model.Secret(type_or_site="a", identities=[
                model.Identity(name="one", fields={"user": "u1", "pass": "p1"}),
                model.Identity(name="two", fields={"user": "u2", "pass": "p2"}),
                model.Identity(fields={"user": "u3", "pass": "p3"})])
            l.secrets["b"] = _v2_secret("other")
            csv_path = path + ".csv"
            try:
                self._run(main, f"secret export {csv_path} --secret a --identities two,u3")
                with open(csv_path) as f:
                    rows = list(csv.reader(f))[1:]
                self.assertEqual([(r[0], r[2], r[5]) for r in rows],
                                 [("a", "0", "two"), ("a", "1", "")])
                os.remove(csv_path)
                self._run(main, f"secret export {csv_path} --secret b")
                with open(csv_path) as f:
                    self.assertEqual({r[0] for r in list(csv.reader(f))[1:]}, {"b"})
                os.remove(csv_path)
                printed = self._run(main, f"secret export {csv_path} --secret a --identities nope")
                self.assertIn("Nothing was exported", printed)
                self.assertFalse(os.path.exists(csv_path))
                # the names survive an export/import round trip
                self._run(main, f"secret export {csv_path} --secret a")
                del l.secrets["a"]
                self._run(main, f"secret import {csv_path}")
                self.assertEqual([i.name for i in l.secrets["a"].identities],
                                 ["one", "two", None])
            finally:
                if os.path.exists(csv_path):
                    os.remove(csv_path)

    def test_secret_cat_indents_continuation_lines_of_a_multiline_field_value(self):
        """A field value containing embedded newlines (e.g. a legacy free-text block kept
        verbatim in a "notes" field) must render with its continuation lines indented deeper
        than the field itself, so they read as part of that field's value - not as an
        unindented sibling line that looks like a second field or identity started."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["k"] = model.Secret(type_or_site="k", identities=[
                model.Identity(fields={"pass": "secretvalue",
                                        "notes": "NIU: 1259088\nold-pass: abc123"})])
            cat_text = self._run(main, "secret cat k")
            lines = cat_text.splitlines()
            notes_index = next(
                i for i, line in enumerate(lines) if line.strip().startswith("notes:"))
            self.assertEqual(lines[notes_index], "  notes: NIU: 1259088")
            self.assertEqual(lines[notes_index + 1], "    old-pass: abc123")

    def test_secret_qr_refuses_clearly_for_format_version_2(self):
        """QR generation is still deliberately scoped out for format_version 2 secrets
        (structured Identity/field objects, not a single `prefix: value` string to scan lines
        out of) - must say so clearly and do nothing, never crash or silently misbehave. CSV
        export/import, previously refused the same way, now work for the common flat-secret
        case - see the tests below."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["k"] = _v2_secret("v")
            qr_text = self._run(main, "secret qr k")
            self.assertIn("not yet supported", qr_text)

    def test_secret_import_csv_for_format_version_4_wraps_each_row_flat(self):
        """`secret import`'s format_version 2 branch wraps each CSV row as a flat secret
        (one Identity, one field named "value") via _v2_wrap_flat_secret - the same shape
        `secret set`'s simplest case and the format_version 1 -> 2 upgrade path use."""
        with self._lug(format_version=2) as (main, l, password, path):
            csv_path = path + ".csv"
            try:
                with open(csv_path, "w") as f:
                    f.write("x,y\nname with spaces,a value\n")
                self._run(main, f"secret import {csv_path}")
                self.assertEqual(set(l.secrets.keys()), {"x", "name with spaces"})
                self.assertEqual(l.secrets["x"].type_or_site, "x")
                self.assertEqual(l.secrets["x"].identities[0].fields, {"value": "y"})
                self.assertEqual(
                    l.secrets["name with spaces"].identities[0].fields, {"value": "a value"})
            finally:
                if os.path.exists(csv_path):
                    os.remove(csv_path)

    def test_secret_import_csv_rich_shape_still_asks_to_confirm_overwrites_by_default(self):
        """Importing the richer per-identity-row CSV shape over existing secret names still
        asks for a typed confirmation of the count by default (unchanged behavior) - only
        `--replace` skips it (see the test below)."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["existing"] = _v2_wrap_flat_secret("existing", "old value")
            csv_path = path + ".csv"
            try:
                with open(csv_path, "w", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow(_RICH_CSV_HEADER)
                    writer.writerow(["existing", "existing", "0",
                                     '{"value": "new value"}', "[]"])
                with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                         side_effect=lambda *a, **kw: "nope"):
                    self._run(main, f"secret import {csv_path}")
                # Wrong confirmation typed -> nothing overwritten.
                self.assertEqual(l.secrets["existing"].identities[0].fields,
                                 {"value": "old value"})
            finally:
                if os.path.exists(csv_path):
                    os.remove(csv_path)

    def test_secret_import_csv_replace_skips_the_typed_confirmation(self):
        """`--replace` overwrites existing secrets outright, without the "type N to confirm"
        prompt - meant for re-importing a CSV that has already been reviewed (e.g. after
        reshaping it) without retyping the count every time."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["existing"] = _v2_wrap_flat_secret("existing", "old value")
            csv_path = path + ".csv"
            try:
                with open(csv_path, "w", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow(_RICH_CSV_HEADER)
                    writer.writerow(["existing", "existing", "0",
                                     '{"value": "new value"}', "[]"])
                with unittest.mock.patch(
                        "cryptoluggage.__main__.prompt_toolkit.prompt",
                        side_effect=AssertionError("--replace must not prompt")):
                    self._run(main, f"secret import {csv_path} --replace")
                self.assertEqual(l.secrets["existing"].identities[0].fields,
                                 {"value": "new value"})
            finally:
                if os.path.exists(csv_path):
                    os.remove(csv_path)

    def test_secret_export_csv_for_format_version_4_round_trips_flat_secrets(self):
        """format_version 2 export now always uses the richer per-identity-row shape
        (2026-10-13) - a flat secret just happens to produce one row with a single "value"
        field, not the old bare two-column row."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["flat"] = _v2_wrap_flat_secret("flat", "a value")
            csv_path = path + ".csv"
            try:
                self._run(main, f"secret export {csv_path}")
                with open(csv_path, "r") as f:
                    rows = list(csv.reader(f))
                self.assertEqual(rows[0], _RICH_CSV_HEADER)
                self.assertEqual(rows[1], ["flat", "flat", "0", '{"value": "a value"}', "[]", ""])
            finally:
                if os.path.exists(csv_path):
                    os.remove(csv_path)

    def test_secret_export_csv_for_format_version_4_no_longer_skips_non_flat_secrets(self):
        """A secret that doesn't match the flat shape (here: _v2_secret()'s test helper,
        which hardcodes type_or_site="test", never the secret's own name) used to be skipped
        with a warning, since it couldn't be represented as a two-column CSV row without
        silently dropping data. The richer per-identity-row shape (2026-10-13) has no such
        limitation - it exports correctly now, no warning, nothing skipped."""
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["k"] = _v2_secret("v")
            csv_path = path + ".csv"
            try:
                export_text = self._run(main, f"secret export {csv_path}")
                self.assertNotIn("skipped", export_text)
                with open(csv_path, "r") as f:
                    rows = list(csv.reader(f))
                self.assertEqual(rows[0], _RICH_CSV_HEADER)
                self.assertEqual(rows[1][0], "k")
            finally:
                if os.path.exists(csv_path):
                    os.remove(csv_path)

    def test_secret_info_for_format_version_4_counts_but_never_shows_names_or_values(self):
        with self._lug(format_version=2) as (main, l, password, path):
            l.secrets["visible-name"] = _v2_secret("abcde")
            l.secrets["other-name"] = _v2_secret("héé")
            printed = self._run(main, "secret info")
            self.assertIn("Secrets info", printed)
            self.assertRegex(printed, r"Secrets\s*:\s*2")
            self.assertNotIn("visible-name", printed)
            self.assertNotIn("abcde", printed)

    # --- info in every section -----------------------------------------------------------------

    def test_secret_info_counts_and_sizes_but_never_shows_names_or_values(self):
        with self._lug() as (main, l, password, path):
            secret_a = _v2_wrap_flat_secret("visible-name", "abcde")
            secret_b = _v2_wrap_flat_secret("other-name", "héé")     # 5 bytes in UTF-8
            l.secrets["visible-name"] = secret_a
            l.secrets["other-name"] = secret_b
            # format_version 2 sizes by the full JSON-serialized Secret, not the raw flat
            # value length (see Main.secret_info) - compute the real expected total rather
            # than hardcoding a byte count that only ever applied to format_version 1.
            expected_bytes = sum(len(json.dumps(s.to_jsonable()).encode("utf-8"))
                                 for s in (secret_a, secret_b))
            printed = self._run(main, "secret info")
            self.assertIn("Secrets info", printed)
            self.assertRegex(printed, r"Secrets\s*:\s*2")
            self.assertIn(f"{expected_bytes} bytes", printed)
            for leaked in ("visible-name", "other-name", "abcde", "héé"):
                self.assertNotIn(leaked, printed)

    def test_file_info_counts_files_folders_and_stored_size(self):
        with self._lug() as (main, l, password, path):
            self.assertRegex(self._run(main, "file info"), r"Files\s*:\s*0")
            src = path + ".src"
            with open(src, "wb") as f:
                f.write(b"x" * 1000)
            try:
                l.encrypted_fs["/a/b/one.bin"] = src
                l.encrypted_fs["/a/two.bin"] = src
                printed = self._run(main, "file info")
            finally:
                os.remove(src)
            self.assertIn("Files info", printed)
            self.assertRegex(printed, r"Files\s*:\s*2")
            self.assertRegex(printed, r"Folders\s*:\s*2")
            size = int(re.search(r"\((\d+) bytes\)", printed).group(1))
            self.assertGreaterEqual(size, 2000)     # encrypted: at least the plaintext
            self.assertNotIn("one.bin", printed)

    def test_key_info_lists_slots_and_summarises_by_type(self):
        with self._lug() as (main, l, password, path):
            printed = self._run(main, "key list")
            for header in ("ID", "TYPE", "HOST", "DETAILS", "CREATED (UTC)"):
                self.assertIn(header, printed)
            self.assertNotIn("STATUS", printed)
            self.assertNotIn("keyslot(s)", printed)
            self.assertLess(printed.index("CREATED (UTC)"), printed.index("Summary:"))
            self.assertTrue(printed.rstrip().splitlines()[-1].startswith("Summary:"))  # below the table
            self.assertIn("Summary: 1 (1 passphrase).", printed)
            l.enroll_keyslot(PassphraseFactor(bytearray(b"a second passphrase 1")))
            printed = self._run(main, "key list")
            self.assertIn("Summary: 2 (2 passphrase).", printed)

    def test_key_info_identify_option_reaches_the_fido2_probe(self):
        with self._lug() as (main, l, password, path):
            with unittest.mock.patch.object(l, "find_keyslot_for_factor",
                                            return_value=None) as probe:
                for line in ("key list identify", "key list --identify", "key list true"):
                    probe.reset_mock()
                    self._run(main, line)
                    self.assertEqual(probe.call_count, 2, msg=line)
                probe.reset_mock()
                self._run(main, "key list")
                probe.assert_not_called()

    def test_key_list_identify_reports_which_slot_the_connected_key_opens(self):
        with self._lug() as (main, l, password, path):
            slot_id = l.list_keyslots()[0]["slot_id"]
            with unittest.mock.patch.object(l, "find_keyslot_for_factor", return_value=slot_id):
                printed = self._run(main, "key list --identify")
            self.assertIn(f"The connected FIDO2 key opens keyslot {slot_id[:6]}.", printed)
            with unittest.mock.patch.object(l, "find_keyslot_for_factor", return_value=None):
                printed = self._run(main, "key list --identify")
            self.assertIn("No enrolled keyslot is opened by the connected FIDO2 key.", printed)
            self.assertNotIn("connected FIDO2 key opens", self._run(main, "key list"))

    def test_luggage_info_is_the_existing_luggage_info_box(self):
        with self._lug() as (main, l, password, path):
            l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            grouped = self._run(main, "luggage info --quiet")
            plain = self._run(main, "info --quiet")
            self.assertEqual(grouped, plain)
            self.assertIn("Luggage info", grouped)
            self.assertIn("System info", grouped)
            self.assertRegex(grouped, r"Secrets\s*:\s*1")

    def test_util_info_is_only_the_system_info_box(self):
        with self._lug() as (main, l, password, path):
            printed = self._run(main, "util info -q")
            self.assertIn("System info", printed)
            self.assertNotIn("Luggage info", printed)
            self.assertNotIn(os.path.basename(path), printed)

    # --- sign group ------------------------------------------------------------------------------
    # "sign info" is gone (2026-10-10 "clean setup" - see ROADMAP.md): just sign/verify/
    # export-identity, all backed by the ML-DSA-87 identity, format_version 2 only.

    def test_sign_group_round_trip_via_the_prompt(self):
        with self._lug(2) as (main, l, password, path):
            files = {}
            for name, body in (("a", b"first"), ("b", b"second"), ("c", b"third")):
                files[name] = path + "." + name
                with open(files[name], "wb") as f:
                    f.write(body)
            try:
                rec_a = json.loads(self._run(main, f"sign {files['a']}"))
                with open(files["a"] + ".sig", "w") as f:
                    json.dump(rec_a, f)
                rec_b = json.loads(self._run(main, f"sign {files['b']}"))
                with open(files["b"] + ".sig", "w") as f:
                    json.dump(rec_b, f)
                self.assertEqual(set(rec_a), {"version", "luggage_id", "timestamp",
                                              "message_hash", "algorithms", "signatures"})
                self.assertEqual(rec_a["message_hash"], hashlib.sha256(b"first").hexdigest())
                ok = self._run(main, f"sign verify {files['a']} {files['a']}.sig")
                self.assertIn("Valid signature.", ok)
                ok = self._run(main, f"sign verify {files['b']} {files['b']}.sig")
                self.assertIn("Valid signature.", ok)
                bad = self._run(main, f"sign verify {files['c']} {files['a']}.sig")
                self.assertIn("INVALID signature.", bad)
                bad = self._run(main, f"sign verify {files['a']} {files['b']}.sig")   # wrong record for this file
                self.assertIn("INVALID signature.", bad)
                # file sized by bytes, and the legacy message-as-string form is gone: a
                # non-file argument is an error, not a message.
                self.assertIn("Cannot read", self._run(main, "sign hello"))
                # ./verify reaches a file called verify
                verify_file = os.path.join(os.path.dirname(path), "verify")
                with open(verify_file, "wb") as f:
                    f.write(b"v")
                try:
                    cwd = os.getcwd()
                    os.chdir(os.path.dirname(path))
                    try:
                        rec = json.loads(self._run(main, "sign ./verify"))
                    finally:
                        os.chdir(cwd)
                    self.assertTrue(cryptoluggage.verify_identity_signature(
                        l.params.luggage_id, b"v", rec))
                finally:
                    os.remove(verify_file)
            finally:
                for p in list(files.values()) + [f + ".sig" for f in files.values()]:
                    if os.path.exists(p):
                        os.remove(p)

    def test_sign_data_refuses_cleanly_via_the_prompt_for_non_v2(self):
        with self._lug(1) as (main, l, password, path):
            file_path = path + ".data"
            with open(file_path, "wb") as f:
                f.write(b"data")
            try:
                printed = self._run(main, f"sign {file_path}")
                self.assertIn("requires a format_version 2 Luggage", printed)
            finally:
                os.remove(file_path)

    # --- key add-tpm: exactly one level ---------------------------------------------------------

    def test_add_tpm_bad_or_missing_mode_enrolls_nothing(self):
        with self._lug() as (main, l, password, path):
            with self._recording("trust_machine") as calls:
                with self.assertRaisesRegex(cli_groups.GroupError,
                                            "no longer takes a type or a mode"):
                    self._run(main, "key add tpm bogus")
                with self._answers("tpm", "x", "y", "z"):
                    printed = self._run(main, "key add")
                self.assertIn("No valid choice was made", printed)
                self.assertEqual(calls, [])
            self.assertEqual(len(l.list_keyslots()), 1)

    def test_add_tpm_maps_levels_to_bind_and_session(self):
        with self._lug() as (main, l, password, path):
            with self._recording("trust_machine") as calls:
                for line, expected in (
                        ("key add tpm-machine",
                         dict(bind="machine", session=False, require_auth=True, confirm=True)),
                        ("key add --tpm-os", dict(bind="os", session=False, require_auth=True,
                                                  confirm=True)),
                        ("key add tpm-session",
                         dict(bind="none", session=True, require_auth=True,
                              confirm=True))):
                    del calls[:]
                    self._run(main, line)
                    self.assertEqual(calls, [expected], msg=line)

    # --- the guided `key add` ---------------------------------------------------

    @contextlib.contextmanager
    def _answers(self, *answers, passphrases=()):
        """Patch the prompt (menu choices) and the hidden passphrase prompt."""
        with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                 side_effect=list(answers)) as prompt, \
                unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                    side_effect=[bytearray(p.encode()) for p in passphrases]):
            yield prompt

    def test_guided_add_asks_the_type(self):
        with self._lug() as (main, l, password, path):
            with self._answers("9", "nope", "1",
                               passphrases=("second-pass-987654", "second-pass-987654")) as prompt:
                printed = self._run(main, "key add")
            self.assertEqual(prompt.call_count, 3)
            self.assertIn("What kind of key?", printed)
            for kind in ("password", "tpm", "fido2-nopin", "fido2-pin"):
                self.assertIn(kind, printed)
            self.assertEqual(len(l.list_keyslots()), 2)

    def test_guided_add_accepts_type_names_and_routes_each_type(self):
        for answer, method, params, expected in (
                ("password", "add_keyslot", (), {}),
                ("fido2-nopin", "trust_hw_key", (), {"pin": False}),
                ("fido2-pin", "trust_hw_key", (), {"pin": True}),
                ("2", "add_tpm", ("machine", "os", "session"), None)):
            with self._lug() as (main, l, password, path):
                with self._recording(method, params=params) as calls:
                    with self._answers(answer, *(("1",) if answer == "2" else ())):
                        self._run(main, "key add")
                self.assertEqual(len(calls), 1, msg=answer)
                if expected is not None:
                    self.assertEqual(calls[0], expected)

    def test_guided_add_tpm_asks_for_the_scope(self):
        for scope_answer, expected in (
                ("1", dict(machine=True, os=False, session=False, no_auth=False)),
                ("os", dict(machine=False, os=True, session=False, no_auth=False)),
                ("3", dict(machine=False, os=False, session=True, no_auth=False))):
            with self._lug() as (main, l, password, path):
                with self._recording("add_tpm", params=("machine", "os", "session")) as calls:
                    with self._answers("tpm", scope_answer) as prompt:
                        printed = self._run(main, "key add")
                self.assertEqual(calls, [expected], msg=scope_answer)
                self.assertIn("Scope of the TPM key?", printed)
                for scope in ("machine", "os", "session"):
                    self.assertIn(scope, printed)

    def test_guided_add_needs_a_valid_choice(self):
        with self._lug() as (main, l, password, path):
            with self._recording("add_keyslot", params=()) as calls:
                with self._answers("x", "y", "z"):
                    printed = self._run(main, "key add")
                self.assertIn("No valid choice was made", printed)
            self.assertEqual(calls, [])
            self.assertEqual(len(l.list_keyslots()), 1)

    def test_key_list_shows_the_device_column(self):
        with self._lug() as (main, l, password, path):
            l.enroll_keyslot(PassphraseFactor(bytearray(b"second-pass-987654")))
            printed = self._run(main, "key list")
            header = next(line for line in printed.splitlines() if "DEVICE" in line)
            self.assertLess(header.index("ID"), header.index("TYPE"))
            self.assertLess(header.index("TYPE"), header.index("DEVICE"))
            self.assertIn("we:tb:ra:in", printed)

    def test_key_add_pass_is_a_short_form_of_password(self):
        with self._lug() as (main, l, password, path):
            with self._recording("add_keyslot", params=()) as calls:
                self._run(main, "key add pass")
            self.assertEqual(len(calls), 1)

    def test_key_list_shows_a_3_byte_id_and_key_remove_accepts_prefixes(self):
        with self._lug() as (main, l, password, path):
            second = l.enroll_keyslot(PassphraseFactor(bytearray(b"second-pass-987654")))
            first = next(s["slot_id"] for s in l.list_keyslots() if s["slot_id"] != second)
            printed = self._run(main, "key list")
            row = next(line for line in printed.splitlines() if second[:6] in line)
            self.assertNotIn(second[:7], row)          # exactly 6 hex chars, one line per key
            # ambiguous / unknown / too-short prefixes remove nothing
            out = self._run(main, "key remove zz")
            self.assertIn("There is no keyslot", out)
            out = self._run(main, f"key remove {second[:3]}")
            self.assertIn("There is no keyslot", out)
            self.assertEqual(len(l.list_keyslots()), 2)
            # the 6-char id as shown removes it (still two passphrase slots, so no confirmation)
            out = self._run(main, f"key remove {second[:6]}")
            self.assertIn(f"Revoked keyslot {second}.", out)
            self.assertEqual([s["slot_id"] for s in l.list_keyslots()], [first])

    def test_key_list_title_makes_clear_these_slots_protect_the_luggage(self):
        with self._lug() as (main, l, password, path):
            printed = self._run(main, "key list")
            self.assertIn("unlock this Luggage's secrets and files", printed)

    def test_key_list_shows_a_difficulty_column_for_a_passphrase_slot(self):
        with self._lug() as (main, l, password, path):
            printed = self._run(main, "key list")
            header = next(line for line in printed.splitlines() if "DIFFICULTY" in line)
            self.assertLess(header.index("DEVICE"), header.index("DIFFICULTY"))
            self.assertLess(header.index("DIFFICULTY"), header.index("DETAILS"))
            # The default Argon2id-protected passphrase slot, against the reference
            # passphrase strength: a crack-time bucket, not a raw rate.
            self.assertTrue(any(bucket in printed for bucket in
                                ("seconds", "hours", "days", "months", "years",
                                 "the age of the universe")))

    def test_key_list_pbkdf2_slot_shows_a_weaker_difficulty_than_argon2id_default(self):
        """A real modeling bug was caught this session by comparing the two side by side,
        not by testing each KDF in isolation: PBKDF2 (no memory-hardness at all) must show
        as EASIER to attack than this library's own Argon2id default, matching the whole
        reason Argon2id was chosen as the default to begin with."""
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=password,
                                               format_version=2, kdf="pbkdf2",
                                               allow_pbkdf2=True) as l:
                main = Main(luggage=l)
                printed = self._run(main, "key list")
            argon2_rate = _slot_guesses_per_second(
                {"kdf": "argon2id",
                 "argon2_memory_cost_kib": LuggageParams.default_argon2_memory_cost_kib,
                 "argon2_time_cost": LuggageParams.default_argon2_time_cost})
            pbkdf2_rate = _slot_guesses_per_second({"kdf": "pbkdf2", "master_key_iterations": 1000000})
            self.assertGreater(pbkdf2_rate, argon2_rate)
            self.assertIn("DIFFICULTY", printed)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_format_slot_difficulty_handles_no_kdf(self):
        self.assertEqual(_format_slot_difficulty({}), "-")  # FIDO2/TPM: no KDF concept
        self.assertEqual(_format_slot_difficulty({"kdf": "unknown"}), "-")

    def test_format_slot_difficulty_is_a_crack_time_bucket_not_a_raw_rate(self):
        default = _format_slot_difficulty(
            {"kdf": "argon2id",
             "argon2_memory_cost_kib": LuggageParams.default_argon2_memory_cost_kib,
             "argon2_time_cost": LuggageParams.default_argon2_time_cost})
        self.assertIn(default, ("seconds", "hours", "days", "months", "years",
                                "the age of the universe"))
        self.assertNotIn("/s", default)

    def test_format_slot_difficulty_differentiates_a_much_weaker_argon2id_cost(self):
        default_rate = _slot_guesses_per_second(
            {"kdf": "argon2id",
             "argon2_memory_cost_kib": LuggageParams.default_argon2_memory_cost_kib,
             "argon2_time_cost": LuggageParams.default_argon2_time_cost})
        weak_params = {"kdf": "argon2id", "argon2_memory_cost_kib": 16 * 1024,
                      "argon2_time_cost": 1}
        weak_rate = _slot_guesses_per_second(weak_params)
        self.assertGreater(weak_rate, default_rate)  # much less memory -> faster per guess
        # The bucket itself must reflect that: a much weaker cost crack-times FASTER
        # (a smaller/earlier bucket) than this library's own Argon2id default.
        buckets = ["seconds", "hours", "days", "months", "years", "the age of the universe"]
        default_bucket = _format_slot_difficulty(
            {"kdf": "argon2id",
             "argon2_memory_cost_kib": LuggageParams.default_argon2_memory_cost_kib,
             "argon2_time_cost": LuggageParams.default_argon2_time_cost})
        weak_bucket = _format_slot_difficulty(weak_params)
        self.assertLess(buckets.index(weak_bucket), buckets.index(default_bucket))

    def test_old_persistent_unbound_tpm_level_is_not_reachable_from_add_tpm(self):
        with self._lug() as (main, l, password, path):
            with self._recording("trust_machine") as calls:
                with self.assertRaisesRegex(cli_groups.GroupError,
                                            "no longer takes a type or a mode"):
                    self._run(main, "key add tpm none")
                self.assertEqual(calls, [])

    # --- key remove: a thin front-end over revoke_keyslot, no type filtering any more ------------

    def _two_passphrases(self, main, l, password):
        second = bytearray(b"a second passphrase 1")
        slot = l.enroll_keyslot(PassphraseFactor(second))
        return slot

    def test_remove_addressing(self):
        with self._lug() as (main, l, password, path):
            # the last remaining keyslot is never removable, by any spelling
            printed = self._run(main, "key remove")
            self.assertIn("last remaining keyslot", printed)
            self.assertEqual(len(l.list_keyslots()), 1)
            slot = self._two_passphrases(main, l, password)
            # more than one keyslot and no id: list them, ask for the id, remove nothing
            printed = self._run(main, "key remove")
            self.assertIn("There are 2 keyslots", printed)
            self.assertIn(slot[:6], printed)
            self.assertEqual(len(l.list_keyslots()), 2)
            # unknown id
            printed = self._run(main, "key remove deadbeef")
            self.assertIn("There is no keyslot 'deadbeef'", printed)
            # by id, regardless of type
            printed = self._run(main, f"key remove {slot}")
            self.assertIn(f"Revoked keyslot {slot}.", printed)
            self.assertEqual(len(l.list_keyslots()), 1)

    def test_remove_without_id_removes_the_only_remaining_keyslot(self):
        with self._lug() as (main, l, password, path):
            slot = self._two_passphrases(main, l, password)
            self._run(main, f"key remove {slot}")
            # exactly one keyslot left: no id given removes it directly, subject to the
            # never-leave-zero-keyslots guard, which fires here.
            self.assertIn("last remaining keyslot", self._run(main, "key remove"))

    def test_remove_works_on_a_slot_with_unreadable_private_info(self):
        """No type check any more, so a slot whose private_info cannot be decrypted (its type
        unreadable) can still be removed by id - only the REMAINING slots' types matter, for
        the tier-3/tier-4 guards."""
        with self._lug() as (main, l, password, path):
            self._two_passphrases(main, l, password)
            slots = l._v2_read_keyslots()
            slots[1]["private_info"] = base64.b64encode(b"garbage").decode("utf-8")
            cursor = l.db_conn.cursor()
            l._v2_write_keyslots(slots, cursor)
            l.db_conn.commit()
            printed = self._run(main, f"key remove {slots[1]['slot_id']}")
            self.assertIn(f"Revoked keyslot {slots[1]['slot_id']}.", printed)
            self.assertEqual(len(l.list_keyslots()), 1)

    def test_remove_delegates_to_revoke_keyslot_with_the_force_flag(self):
        with self._lug() as (main, l, password, path):
            slot = self._two_passphrases(main, l, password)
            with self._recording("revoke_keyslot", params=("slot_id",)) as calls:
                for suffix, force in (("", False), (" --force", True), (" force", True),
                                      (" true", True)):
                    del calls[:]
                    self._run(main, f"key remove {slot}{suffix}")
                    self.assertEqual(calls, [{"slot_id": slot, "force": force}], msg=suffix)

    # --- key pass ------------------------------------------------------------------------------

    def test_key_pass_is_the_old_passwd_behaviour(self):
        with self._lug() as (main, l, password, path):
            l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            new = "a brand new passphrase 42"
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                     side_effect=[bytearray(new.encode()), bytearray(new.encode())]):
                printed = self._run(main, "key pass")
            self.assertIn("Passphrase changed successfully.", printed)
            self.assertIn("Backed up the current luggage", printed)
            self.assertTrue(os.path.exists(path + ".bak"))
            l.close()
            with Luggage(path=path, passphrase=new) as reopened:
                self.assertEqual(reopened.secrets["k"], _v2_wrap_flat_secret("k", "v"))

    def test_key_passwd_mismatch_changes_nothing(self):
        with self._lug() as (main, l, password, path):
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                     side_effect=[bytearray(b"one one one one"),
                                                  bytearray(b"two two two two")]):
                printed = self._run(main, "key pass")
            self.assertIn("Passwords do not match", printed)
            l.close()
            with Luggage(path=path, passphrase=password):
                pass

    # --- key tpm ... (machine-level) --------------------------------------------------------------

    def test_tpm_install_uninstall_info_at_the_prompt(self):
        with self._lug() as (main, l, password, path):
            with unittest.mock.patch("cryptoluggage.__main__._cli_tpm_install") as install, \
                    unittest.mock.patch("cryptoluggage.__main__._cli_tpm_uninstall") as uninstall:
                self._run(main, "tpm install")
                install.assert_called_once_with(print_only=False)
                install.reset_mock()
                self._run(main, "tpm install --print-only")
                install.assert_called_once_with(print_only=True)
                self._run(main, "tpm uninstall --print-only")
                uninstall.assert_called_once_with(print_only=True)
                self._run(main, "tpm uninstall")
                uninstall.assert_called_with(print_only=False)
            with unittest.mock.patch("cryptoluggage.__main__._tpm_status_report",
                                     return_value="TPM support: fake report"):
                self.assertIn("TPM support: fake report", self._run(main, "tpm info"))

    # --- util group ---------------------------------------------------------------------------

    def test_util_passgen_and_flag_binding(self):
        with self._lug() as (main, l, password, path):
            printed = self._run(main, "util passgen 12 alpha")
            self.assertRegex(printed, r"^pass: [A-Za-z0-9]{12}\n$")
            printed = self._run(main, "passgen --alphabet-type alpha --length 7")
            self.assertRegex(printed, r"^pass: [A-Za-z0-9]{7}\n$")
            self.assertRegex(self._run(main, "passgen"), r"^pass: .{32}\n$")
            printed = self._run(main, "passgen --alphabet-type safe --length 10")
            self.assertRegex(printed, r"^pass: [A-Za-z0-9\-_.~]{10}\n$")
            printed = self._run(main, "passgen --alphabet-type bogus")
            self.assertIn("Unrecognized password type", printed)

    def test_generate_password_helper_safe_alphabet_and_bad_type(self):
        import cryptoluggage.__main__ as main_module
        password = main_module._generate_password(length=200, alphabet_type="safe")
        self.assertEqual(len(password), 200)
        safe_alphabet = set(string.ascii_letters + string.digits + "-_.~")
        self.assertTrue(set(password) <= safe_alphabet)
        with self.assertRaises(ValueError):
            main_module._generate_password(alphabet_type="not-a-real-type")

    def test_compact_group_matches_top_level(self):
        with self._lug() as (main, l, password, path):
            self.assertIn("Nothing to compact", self._run(main, "luggage compact false"))
            self.assertIn("Nothing to compact", self._run(main, "compact false"))
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                     side_effect=lambda prompt="": bytearray(b"backup-password-1234")):
                self.assertIn("Backed up to", self._run(main, f"luggage backup {path}.copy"))
                try:
                    self.assertIn("already exists", self._run(main, f"luggage backup {path}.copy"))
                    self.assertIn("Backed up to",
                                  self._run(main, f"luggage backup {path}.copy --force"))
                finally:
                    if os.path.exists(path + ".copy"):
                        os.remove(path + ".copy")
            self.assertIn("Check OK", self._run(main, "luggage check"))

    def test_luggage_upgrade_reaches_upgrade_format(self):
        with self._lug() as (main, l, password, path):
            self.assertIn("nothing to upgrade", self._run(main, "luggage upgrade"))

    def test_invalid_parameters_and_unknown_command_messages_come_from_dispatch(self):
        with self._lug() as (main, l, password, path):
            with self.assertRaises(autofire.ArgumentError):
                main.dispatch_tokens(["secret", "cat"])
            with self.assertRaises(autofire.ArgumentError):
                main.dispatch_tokens(["file", "mv", "only-one"])
            with self.assertRaises(autofire.UnknownCommandError):
                main.dispatch_tokens(["nope"])
            with self.assertRaises(SecretNotFoundError):
                main.dispatch_tokens(["secret", "cat", "does-not-exist"])

    # --- one-shot CLI ------------------------------------------------------------------------------

    def _cl_run(self, argv, passphrases=(), prompt_return_value=None):
        import cryptoluggage.__main__ as main_module
        buf = io.StringIO()
        with unittest.mock.patch.object(sys, "argv", ["cl", *argv]), \
                unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                    side_effect=[bytearray(p.encode()) for p in passphrases]), \
                unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                    return_value=prompt_return_value), \
                contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as cm:
                main_module.__main__()
        return cm.exception.code, buf.getvalue()

    def test_cli_grouped_and_top_level_secret_commands_are_equivalent(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["alpha"] = _v2_wrap_flat_secret("alpha", "one")
                l.secrets["beta"] = _v2_wrap_flat_secret("beta", "two")
            for grouped, plain in ((["secret", "ls", path], ["sls", path]),
                                   (["secret", "cat", path, "alpha"], ["scat", path, "alpha"]),
                                   (["secret", "ls", path, "--filter", "bet"],
                                    ["sls", path, "--filter", "bet"]),
                                   (["file", "ls", path], ["ls", path]),
                                   (["file", "tree", path], ["tree", path])):
                code_a, out_a = self._cl_run(grouped, [password])
                code_b, out_b = self._cl_run(plain, [password])
                self.assertEqual((code_a, code_b), (0, 0), msg=grouped)
                # same output, modulo the (identical) banner/luggage boxes' own line count
                self.assertEqual(out_a.splitlines()[-3:], out_b.splitlines()[-3:], msg=grouped)
            code, out = self._cl_run(["secret", "cat", path, "alpha"], [password])
            self.assertEqual(code, 0)
            self.assertIn("one", out)
            self.assertIn("System info", out)        # banner first...
            self.assertIn("Luggage info", out)       # ...then the luggage box
            self.assertLess(out.index("System info"), out.index("Luggage info"))
            code, out = self._cl_run(["secret", "cat", path, "missing"], [password])
            self.assertEqual(code, 1)
            self.assertIn("not found", out)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_info_subcommands_and_banner_not_doubled(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["alpha"] = _v2_wrap_flat_secret("alpha", "one")
            code, out = self._cl_run(["secret", "info", path], [password])
            self.assertEqual(code, 0)
            self.assertIn("Secrets info", out)
            self.assertNotIn("alpha", out.split("Secrets info")[1])
            code, out = self._cl_run(["file", "info", path], [password])
            self.assertEqual(code, 0)
            self.assertIn("Files info", out)
            code, out = self._cl_run(["key", "list", path], [password])
            self.assertEqual((code, "Summary: 1 (1 passphrase)." in out), (0, True))
            # the info family prints its own System info box - once, and asks for no passphrase
            for argv in (["info", "-q"], ["luggage", "info", "-q"], ["util", "info", "-q"],
                         ["info", "-q", path], ["luggage", "info", path, "-q"]):
                code, out = self._cl_run(argv, [])
                self.assertEqual(code, 0, msg=argv)
                self.assertEqual(out.count("System info"), 1, msg=argv)
            code, out = self._cl_run(["luggage", "info", path, "-q"], [])
            self.assertIn("Luggage info", out)
            code, out = self._cl_run(["util", "info", path], [])
            self.assertEqual(code, 2)
            code, out = self._cl_run(["luggage", "info", "--json", path], [])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["format_version"], 2)   # pure JSON, no banner
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_tpm_info_keeps_the_banner_like_the_old_tpm_status(self):
        with unittest.mock.patch("cryptoluggage.__main__._tpm_status_report",
                                 return_value="TPM support: fake"):
            code, out = self._cl_run(["tpm", "info"])
        self.assertEqual(code, 0)
        self.assertEqual(out.count("System info"), 1)
        self.assertIn("TPM support: fake", out)

    def test_cli_tpm_install_print_only_and_uninstall(self):
        with unittest.mock.patch("cryptoluggage.__main__._cli_tpm_install") as install, \
                unittest.mock.patch("cryptoluggage.__main__._cli_tpm_uninstall") as uninstall:
            self.assertEqual(self._cl_run(["tpm", "install", "--print-only"])[0], 0)
            install.assert_called_once_with(print_only=True)
            self.assertEqual(self._cl_run(["tpm", "uninstall"])[0], 0)
            uninstall.assert_called_once_with(print_only=False)
            # the bare (unhyphenated-group-path) spellings are not commands on their own -
            # only reachable as `tpm install`/`tpm uninstall`/`tpm info` (two words)
            for old in ("tpm-install", "tpm-status", "tpm-uninstall", "tpm-info"):
                self.assertEqual(self._cl_run([old])[0], 2)

    def test_cli_key_add_tpm_kind_flags_and_old_spellings_refused(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            with self._recording("trust_machine") as calls:
                code, out = self._cl_run(
                    ["key", "add", path, "--type", "tpm", "--mode", "machine"], [password])
                self.assertEqual(code, 2)
                self.assertIn("no longer takes a type or a mode", out)
                self.assertEqual(calls, [])
            with self._recording("trust_machine") as calls:
                for mode, expected in (("machine", ("machine", False)), ("os", ("os", False)),
                                       ("session", ("none", True))):
                    del calls[:]
                    code, out = self._cl_run(
                        ["key", "add", path, f"--tpm-{mode}" if mode != "session"
                         else "--tpm-session"], [password])
                    self.assertEqual(code, 0, msg=mode)
                    self.assertEqual(calls, [{"bind": expected[0], "session": expected[1],
                                              "require_auth": True, "confirm": True}])
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_key_add_each_kind_flag_calls_its_enrolment(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            for flag, method, expected in (
                    ("--password", "add_keyslot", {}),
                    ("--pass", "add_keyslot", {}),
                    ("--fido2-nopin", "trust_hw_key", {"pin": False}),
                    ("--fido2-pin", "trust_hw_key", {"pin": True}),
                    ("--tpm-machine", "add_tpm", dict(machine=True, os=False, session=False,
                                                       no_auth=False)),
                    ("--tpm-os", "add_tpm", dict(machine=False, os=True, session=False,
                                                  no_auth=False)),
                    ("--tpm-session", "add_tpm", dict(machine=False, os=False, session=True,
                                                       no_auth=False))):
                with self._recording(method, params=()) as calls:
                    code, out = self._cl_run(["key", "add", path, flag], [password])
                self.assertEqual((code, calls), (0, [expected]), msg=flag + out)
            with self._recording("add_tpm", params=()) as calls:
                code, out = self._cl_run(["key", "add", path, "--tpm-os", "--no-auth"],
                                         [password])
            self.assertEqual((code, calls), (0, [dict(machine=False, os=True, session=False,
                                                       no_auth=True)]))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_key_add_refuses_two_kinds_and_misplaced_no_auth(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            for method in ("add_keyslot", "trust_hw_key", "add_tpm"):
                for args, fragment in (
                        (["--fido2-nopin", "--tpm-os"], "at most one kind"),
                        (["--password", "--fido2-pin"], "at most one kind"),
                        (["--fido2-nopin", "--fido2-pin"], "at most one kind"),
                        (["--fido2-pin", "--no-auth"], "--no-auth only applies"),
                        (["--password", "--no-auth"], "--no-auth only applies"),
                        (["--tpm-session", "--no-auth"], "cannot be combined")):
                    with self._recording(method, params=()) as calls:
                        code, out = self._cl_run(["key", "add", path] + args, [password])
                    self.assertEqual((code, calls), (1, []), msg=f"{args} {out}")
                    self.assertIn(fragment, out.replace("Give at most one", "at most one"))
            # the removed --type / --mode spellings: one clear line, no traceback
            code, out = self._cl_run(["key", "add", path, "--type", "tpm", "--mode", "os"],
                                     [password])
            self.assertNotEqual(code, 0)
            self.assertIn("no longer takes a type or a mode", out)
            self.assertNotIn("Traceback", out)
            # the removed --fido2 spelling: one line naming the two new options
            with self._recording("trust_hw_key", params=()) as calls:
                code, out = self._cl_run(["key", "add", path, "--fido2"], [password])
            self.assertNotEqual(code, 0)
            self.assertEqual(calls, [])
            self.assertIn("--fido2-nopin", out)
            self.assertIn("--fido2-pin", out)
            self.assertNotIn("Traceback", out)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_prompt_key_add_kinds_and_refusals(self):
        with self._lug() as (main, l, password, path):
            with self._recording("trust_hw_key", params=()) as calls:
                self._run(main, "key add fido2-nopin")
                self._run(main, "key add fido2-pin")
                self.assertEqual(calls, [{"pin": False}, {"pin": True}])
                with self.assertRaisesRegex(cli_groups.GroupError, "--fido2-nopin"):
                    self._run(main, "key add fido2")
                with self.assertRaisesRegex(cli_groups.GroupError, "--fido2-nopin"):
                    self._run(main, "key add --fido2")
                self.assertEqual(len(calls), 2)
            with self._recording("add_tpm", params=()) as calls:
                self._run(main, "key add --tpm-os --no-auth")
                self.assertEqual(calls, [dict(machine=False, os=True, session=False,
                                              no_auth=True)])
                del calls[:]
                printed = self._run(main, "key add tpm-machine fido2-pin")
                self.assertIn("at most one kind", printed)
                with self.assertRaisesRegex(cli_groups.GroupError, "no longer takes"):
                    self._run(main, "key add fido --tpm-os")
                self.assertEqual(calls, [])

    def test_cli_key_remove_and_force_flag(self):
        password = _random_password()
        second = "the second passphrase 1"
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                slot = l.enroll_keyslot(PassphraseFactor(bytearray(second.encode())))
            code, out = self._cl_run(["key", "remove", path], [password])
            self.assertEqual(code, 1)
            self.assertIn("There are 2 keyslots", out)
            code, out = self._cl_run(["key", "remove", path, "--slot-id", slot,
                                      "--force"], [password])
            self.assertEqual(code, 0)
            self.assertIn(f"Revoked keyslot {slot}.", out)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_cli_sign_and_verify_round_trip_with_exit_codes(self):
        """`cl sign`/`cl sign verify` (format_version 2, ML-DSA-87 identity - 2026-10-10
        "clean setup", see ROADMAP.md): signing still needs the passphrase (an open
        session), verifying never does - --luggage-path reads only the plaintext public
        key, no prompt."""
        password = _random_password()
        path = _tmp_lug_path()
        data = path + ".data"
        record = path + ".sig"
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            with open(data, "wb") as f:
                f.write(b"payload")
            code, out = self._cl_run(["sign", path, data], [password])
            self.assertEqual(code, 0)
            with open(record, "w") as f:
                f.write(out[out.index("{"):])
            code, out = self._cl_run(["sign", "verify", data, record, "--luggage-path", path])
            self.assertEqual(code, 0)
            self.assertIn("Valid signature.", out)
            with open(data, "wb") as f:
                f.write(b"tampered")
            code, out = self._cl_run(["sign", "verify", data, record, "--luggage-path", path])
            self.assertEqual(code, 1)
            self.assertIn("INVALID signature.", out)
            code, out = self._cl_run(["sign", path, data + ".missing"], [password])
            self.assertEqual(code, 1)
        finally:
            for p in (path, data, record):
                if os.path.exists(p):
                    os.remove(p)

    def test_cli_compact_lazy_and_passgen_top_level(self):
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            code, out = self._cl_run(["luggage", "compact", path, "--lazy"], [password])
            self.assertEqual(code, 0)
            self.assertIn("Nothing to compact", out)
            code, out = self._cl_run(["compact", path], [password])
            self.assertEqual(code, 0)
            self.assertIn("Compacted", out)
            code, out = self._cl_run(["util", "passgen", "--length", "9", "--alphabet-type", "alpha"])
            self.assertEqual(code, 0)
            self.assertRegex(out, r"pass: [A-Za-z0-9]{9}\n")
            code, out = self._cl_run(["passgen", "--alphabet-type", "bogus"])
            self.assertEqual(code, 1)
        finally:
            if os.path.exists(path):
                os.remove(path)

    # --- review additions ------------------------------------------------------------------------

    def test_cli_sign_stdout_is_exactly_the_record(self):
        """`cl sign <path> <file> > record.json` must save a loadable record: the banner, the
        Luggage info box and everything else the open path prints go to stderr."""
        password = _random_password()
        path = _tmp_lug_path()
        data = path + ".data"
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2):
                pass
            with open(data, "wb") as f:
                f.write(b"payload")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code, out = self._cl_run(["sign", path, data], [password])
            self.assertEqual(code, 0)
            record = json.loads(out)     # nothing but the record on stdout
            self.assertEqual(record["version"], "cryptoluggage-identity-signature-v1")
            self.assertIn("System info", err.getvalue())
            self.assertIn("Luggage info", err.getvalue())
            # other luggage commands keep the boxes on stdout, as documented - sign is the
            # exception, not the rule.
            with contextlib.redirect_stderr(io.StringIO()):
                code, out = self._cl_run(["key", "list", path], [password])
            self.assertIn("System info", out)
        finally:
            for p in (path, data):
                if os.path.exists(p):
                    os.remove(p)

    def test_cli_usage_errors_are_styled_boxes_with_the_command_card(self):
        """Missing, extra or unknown arguments end in an error box naming the command as the
        user types it, then that command's help card - never argparse's raw usage/error text,
        never an internal registry name - and exit status 2."""
        import cryptoluggage.__main__ as main_module
        internal = [c.name for c in main_module.cli_fire.commands(surface="cli")
                    if cli_groups.is_hidden(c)]
        self.assertTrue(internal)
        for argv, title, body, card_usage in (
                (["icat"], "cl icat: missing arguments", "Missing: luggage_path, virtual_path.",
                 "cl icat <luggage_path> <virtual_path> [--width]"),
                (["secret", "cat"], "cl secret cat: missing arguments",
                 "Missing: luggage_path, secret_key.", "cl secret cat <luggage_path> <secret_key>"),
                (["secret", "cat", "x.lug"], "cl secret cat: missing arguments",
                 "Missing: secret_key.", "cl secret cat <luggage_path> <secret_key>"),
                (["sign", "verify", "x.lug"], "cl sign verify: missing arguments",
                 "Missing:", "cl sign verify"),
                (["key", "remove", "x.lug", "a", "b", "c"], "cl key remove: too many arguments",
                 "Unexpected:", "cl key remove"),
                (["key", "add", "x.lug", "--nope"], "cl key add: unknown option",
                 "Unknown option: --nope.", "cl key add <luggage_path>"),
                (["open"], "cl open: missing arguments", "Missing: luggage_path.",
                 "cl open <luggage_path>"),
                (["open", "x.lug", "--zz"], "cl open: unknown option", "Unknown option: --zz.",
                 "cl open <luggage_path>")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code, out = self._cl_run(argv, [])
            text = out + err.getvalue()
            self.assertEqual(code, 2, msg=argv)
            self.assertIn(title, text, msg=argv)
            self.assertIn(body, text, msg=argv)
            self.assertIn(card_usage, text, msg=argv)
            self.assertIn("Usage", text, msg=argv)
            self.assertNotIn("usage:", text, msg=argv)
            self.assertNotIn("error:", text, msg=argv)
            for name in internal:
                self.assertNotIn(name, text, msg=(argv, name))

    def test_leaf_card_has_description_arguments_and_example_rows(self):
        def run(*args):
            return subprocess.run([sys.executable, "-m", "cryptoluggage", *args],
                                  capture_output=True, text=True)
        result = run("file", "icat", "-h")
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        out = result.stdout
        # Summary, Description (inside the box now), Usage, one row per argument AND option,
        # Example - in that order.
        order = [out.index(word) for word in
                 ("Summary", "Description", "Usage", "luggage_path :", "virtual_path :",
                  "--width :", "Example")]
        self.assertEqual(order, sorted(order))
        self.assertIn("kitty terminal's `kitten`", out.split("Usage")[0])
        self.assertIn("cl file icat vault.lug /img/logo.png --width 40", out)
        self.assertEqual(out.rstrip().splitlines()[-1][0], "╰")      # nothing below the box
        # A command with nothing to describe has no Description row, and no repeated rows.
        out = run("secret", "cat", "-h").stdout
        self.assertNotIn("Description", out)
        self.assertIn("secret_key : name or index of the secret.", out)
        self.assertIn("Example : cl secret cat vault.lug github", out)
        # The options of a flag-style command are rows too (and `key add`'s example).
        out = run("key", "add", "-h").stdout
        self.assertIn("--tpm-machine :", out)
        self.assertIn("Example : cl key add vault.lug --password", out)

    def test_prompt_leaf_card_has_no_cl_prefix_and_no_luggage_path(self):
        main = Main(luggage=None)

        def capture(tokens):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                main.dispatch_tokens(tokens)
            return buf.getvalue()
        if True:
            printed = capture(["help", "icat"])
            self.assertIn("Description", printed)
            self.assertIn("Usage : icat <virtual_path> [width]", printed)
            self.assertIn("Example : icat /img/logo.png 40", printed)
            self.assertNotIn("cl ", printed)
            self.assertNotIn("luggage_path", printed)
            printed = capture(["help", "ecp"])
            self.assertIn("Example : ecp /img/logo.png ./logo.png --force", printed)

    def test_every_parameter_of_every_command_has_a_description(self):
        """The card shows one row per argument and option; none may be blank."""
        import cryptoluggage.__main__ as main_module
        commands = [(c, "cli") for c in main_module.cli_fire.commands(surface="cli")]
        commands += [(c, "shell") for c in main_module.cli_fire.commands(surface="shell")]
        commands += [(c, "shell") for c in Main(luggage=None).fire.commands(surface="shell")]
        checked = 0
        for cmd, surface in commands:
            _, doc_rows = main_module._split_docstring_params(
                main_module._summary_and_detail(cmd)[1])
            rows = main_module._command_arg_rows(cmd, surface, doc_rows, with_resource=True)
            for label, text in rows:
                self.assertTrue(text and text.strip(), msg=(cmd.name, label))
                checked += 1
        self.assertGreater(checked, 50)

    def test_force_word_and_backup_refusal_exit_code(self):
        """README: `secret export out.csv force` at the prompt; `file extract`/`luggage backup`
        too, and `true` still works. A refused overwrite is a failing exit code on the CLI."""
        password = _random_password()
        path = _tmp_lug_path()
        out_csv = path + ".csv"
        backup = path + ".copy"
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:
                l.secrets["k"] = _v2_wrap_flat_secret("k", "v")
                main = Main(luggage=l)
                self._capture(main.dispatch_tokens, ["secret", "export", out_csv])
                text = self._capture(main.dispatch_tokens, ["secret", "export", out_csv])
                self.assertIn("already exists", text)
                self.assertEqual(self._capture(main.dispatch_tokens, ["secret", "export", out_csv, "force"]), "")
                self.assertEqual(self._capture(main.dispatch_tokens, ["secret", "export", out_csv, "true"]), "")
                self.assertEqual(self._capture(main.dispatch_tokens, ["esecrets", out_csv, "true"]), "")
                with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                         side_effect=lambda prompt="": bytearray(b"backup-password-1234")):
                    self.assertIn("Backed up", self._capture(main.dispatch_tokens, ["luggage", "backup", backup]))
                    self.assertIn("already exists", self._capture(main.dispatch_tokens, ["luggage", "backup", backup]))
                    self.assertIn("Backed up", self._capture(main.dispatch_tokens, ["luggage", "backup", backup, "force"]))
            # The refusal comes before any password is asked (only the source's is consumed);
            # a forced backup then asks for the new password twice.
            code, out = self._cl_run(["luggage", "backup", path, backup], [password])
            self.assertEqual(code, 1)
            self.assertIn("--force", out)
            code, out = self._cl_run(["luggage", "backup", path, backup, "--force"],
                                     [password, "backup-password-1234", "backup-password-1234"])
            self.assertEqual(code, 0)
        finally:
            for p in (path, out_csv, backup):
                if os.path.exists(p):
                    os.remove(p)

    def test_cli_group_section_omits_the_luggage_path_for_machine_level_commands(self):
        """Every group section's own title states the help-drill-down syntax
        (`Syntax: cl help <group> <subcommand>`), never the luggage path - that lives per row
        instead (see _group_section), present only for a group whose subs actually need one."""
        code, out = self._cl_run(["help", "util"])
        self.assertEqual(code, 0)
        self.assertIn("Syntax: cl help util <subcommand>", out)
        self.assertNotIn("<luggage_path>", out)
        # the tpm group is entirely machine-level now (install/uninstall/info) - same shape
        # as util, no luggage path at all.
        code, out = self._cl_run(["help", "tpm"])
        self.assertEqual(code, 0)
        self.assertIn("Syntax: cl help tpm <subcommand>", out)
        self.assertNotIn("<luggage_path>", out)
        # key has no machine-level subs left (install/uninstall/info moved to tpm) - every row
        # carries <luggage_path>.
        code, out = self._cl_run(["help", "key"])
        self.assertIn("Syntax: cl help key <subcommand>", out)
        self.assertNotIn("<luggage_path>", out)          # the card leaves it out; `help -v` shows full lines
        code, out = self._cl_run(["help", "secret"])
        self.assertIn("Syntax: cl help secret <subcommand>", out)
        self.assertNotIn("<luggage_path>", out)
        code, out = self._cl_run(["help", "-v"])
        self.assertIn("<luggage_path>", out)

    def test_prompt_loop_messages_name_the_words_the_user_typed(self):
        """The prompt loop's own error boxes (through _dispatch_prompt_line, the loop body):
        a bad `help` topic is reported as that topic, a bad group subcommand points at that
        group's help, and argument errors name the grouped command."""
        import cryptoluggage.__main__ as main_module
        with self._lug() as (main, l, password, path):
            def run(line):
                return " ".join(self._capture(main_module._dispatch_prompt_line, main,
                                              shlex.split(line)).split())
            self.assertIn("Unrecognized command 'nope'", run("help nope"))
            self.assertIn("Unrecognized command 'key-list'", run("help key-list"))
            text = run("help key nope")
            self.assertIn("Unknown subcommand 'nope' for 'key'", text)
            self.assertIn("Type 'help key'", text)
            self.assertIn("Type 'help luggage'", run("help luggage open"))
            text = run("key add fido2-pin extra1")
            self.assertIn("Invalid parameters for command 'key add'", text)
            self.assertIn("Type 'help key add'", text)
            self.assertIn("Type 'help tpm install'", run("tpm install a b"))
            # `keys` is a silent alias of the `key` group, never an unknown command.
            self.assertEqual(run("keys"), run("key"))
            self.assertEqual(run("help keys"), run("help key"))
            self.assertIn("Secret 'zzz' not found", run("secret cat zzz"))
            self.assertIn("Type 'help sls'", run("sls --filter"))


class TestFileCatIcat(unittest.TestCase):
    """`file cat` / `file icat`: show a stored file without writing it to disk."""

    def _luggage_with_files(self):
        path = _tmp_lug_path()
        tmp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_dir, ignore_errors=True)
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        disk_file = os.path.join(tmp_dir, "blob.bin")
        with open(disk_file, "wb") as f:
            f.write(b"\x00raw\xffbytes\n")
        luggage = Luggage.create_new(path=path, passphrase=_random_password())
        self.addCleanup(luggage.close)
        luggage.encrypted_fs["/d/blob.bin"] = disk_file
        return Main(luggage=luggage)

    def test_cat_writes_raw_bytes_to_stdout(self):
        main = self._luggage_with_files()
        out = io.BytesIO()
        fake_stdout = unittest.mock.Mock(buffer=out)
        with unittest.mock.patch.object(sys, "stdout", fake_stdout):
            main.cat_file("/d/blob.bin")
        self.assertEqual(b"\x00raw\xffbytes\n", out.getvalue())

    def test_cat_refuses_folders_and_missing_paths(self):
        main = self._luggage_with_files()
        self.assertFalse(main.cat_file("/d"))
        self.assertFalse(main.cat_file("/nope"))

    def test_icat_without_kitten_fails_cleanly(self):
        main = self._luggage_with_files()
        with unittest.mock.patch("shutil.which", return_value=None), \
                unittest.mock.patch("subprocess.run") as run:
            self.assertFalse(main.icat_file("/d/blob.bin"))
        run.assert_not_called()

    def test_icat_pipes_contents_and_width_fakes_a_narrower_window(self):
        main = self._luggage_with_files()
        with unittest.mock.patch("shutil.which", return_value="/usr/bin/kitten"), \
                unittest.mock.patch("cryptoluggage.__main__._terminal_window_size",
                                    return_value=(50, 200, 2000, 1000)), \
                unittest.mock.patch("subprocess.run") as run:
            run.return_value.returncode = 0
            main.icat_file("/d/blob.bin")
            main.icat_file("/d/blob.bin", width="100")
            self.assertFalse(main.icat_file("/d/blob.bin", width="0"))
        plain, narrow = run.call_args_list
        self.assertEqual(["/usr/bin/kitten", "icat", "--stdin=yes"], plain.args[0])
        self.assertEqual(b"\x00raw\xffbytes\n", plain.kwargs["input"])
        self.assertEqual(["--use-window-size", "100,50,1000,1000"], narrow.args[0][3:])

    def test_registered_in_both_surfaces(self):
        names = {sub.path[0] for g in cli_groups.GROUPS if g.name == "file" for sub in g.subs}
        self.assertTrue({"cat", "icat"} <= names)


class TestImportAnnouncement(unittest.TestCase):
    """The "Importing ...: peak RAM about ..." notice is only worth printing when the memory use is significant."""

    def _announced(self, size):
        import cryptoluggage.__main__ as cli
        directory = tempfile.mkdtemp(prefix="cryptoluggage-test-announce-")
        try:
            path = os.path.join(directory, "f.bin")
            with open(path, "wb") as f:
                f.truncate(size)           # sparse: no real disk or RAM needed
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                cli._announce_import(path)
            return buffer.getvalue()
        finally:
            shutil.rmtree(directory, ignore_errors=True)

    def test_small_import_prints_nothing(self):
        self.assertEqual(self._announced(14), "")
        self.assertEqual(self._announced(8 * 1024 * 1024), "")

    def test_large_import_is_announced(self):
        out = self._announced(32 * 1024 * 1024)
        self.assertIn("Importing", out)
        self.assertIn("peak RAM", out)


class TestSecretGlobFilterAndFreshRollbackCheck(unittest.TestCase):
    """`secret ls` accepts * globs; a freshly created Luggage reports its rollback check as valid."""

    def test_secret_ls_filter_substring_and_glob(self):
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=_random_password(), format_version=2,
                                               allow_pbkdf2=True) as l:
                main = Main(luggage=l)
                for name in ("example.org", "github", "Gitlab.com", "bank"):
                    l.secrets[name] = _v2_wrap_flat_secret(name, "x")

                def ls(flt):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        main.list_secrets(flt)
                    return buf.getvalue()

                def names(flt):
                    return re.findall(r"^\[\d+\] (.*)$", ls(flt), flags=re.MULTILINE)
                self.assertEqual(names("*.org"), ["example.org"])
                self.assertEqual(sorted(names("git*")), ["Gitlab.com", "github"])      # case-insensitive
                self.assertEqual(names("b?nk"), ["bank"])
                self.assertIn("No secrets found", ls("*.net"))
                self.assertEqual(names("hub"), ["github"])                              # plain filters stay substrings
        finally:
            for p in (path, path + ".bak"):
                if os.path.exists(p):
                    os.remove(p)

    def test_fresh_luggage_reports_a_valid_rollback_check(self):
        path = _tmp_lug_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=_random_password(), format_version=2,
                                               allow_pbkdf2=True) as l:
                check = l.rollback_check_at_open
                self.assertFalse(check["rollback_detected"])
                self.assertEqual(check["recorded_generation"], check["current_generation"])
                self.assertTrue(l.check_rollback_detector()["recorded_generation"] is not None)
        finally:
            for p in (path, path + ".bak"):
                if os.path.exists(p):
                    os.remove(p)


class TestCompactDeviceId(unittest.TestCase):
    def test_fido_device_id_is_cut_to_its_unique_part(self):
        from cryptoluggage.__main__ import _compact_device_id
        self.assertEqual(_compact_device_id("fido:YubiKey 5 NFC:0123456789abcdef"), "fido:01234567")
        self.assertEqual(_compact_device_id("fido:Key: with colon:0123456789abcdef"), "fido:01234567")
        self.assertEqual(_compact_device_id("tpm:laptop"), "tpm:laptop")
        self.assertEqual(_compact_device_id("we:tb:ra:in"), "we:tb:ra:in")
        self.assertIsNone(_compact_device_id(None))


class TestFido2TouchAnnouncements(unittest.TestCase):
    def _capture(self, fn):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fn()
        return buf.getvalue()

    def test_plain_prompt_is_unchanged(self):
        from cryptoluggage.__main__ import CliFido2Interaction
        interaction = CliFido2Interaction()
        self.assertEqual(self._capture(interaction.prompt_up), "Touch your security key now...\n")
        self.assertEqual(self._capture(interaction.acknowledge_touch), "")

    def test_announced_touches_say_what_they_are_for_and_are_acknowledged(self):
        from cryptoluggage.__main__ import CliFido2Interaction
        interaction = CliFido2Interaction()
        interaction.announce = True
        interaction.phase = "create"
        out = self._capture(interaction.prompt_up)
        self.assertEqual(out, "Touch your security key now to create this key's cryptoluggage credential...\n")
        interaction.phase = "check"
        out = self._capture(interaction.prompt_up)         # the next ask first acknowledges the previous one
        self.assertEqual(out, "  Touch received.\nTouch your security key now again, to check the new credential...\n")
        self.assertEqual(self._capture(interaction.acknowledge_touch), "  Touch received.\n")
        self.assertEqual(self._capture(interaction.acknowledge_touch), "")


class TestInfoBoxHidesDefaults(unittest.TestCase):
    def test_default_kdf_and_master_key_rows_are_not_shown(self):
        from cryptoluggage.__main__ import print_luggage_info
        password = _random_password()
        path = _tmp_lug_path()
        try:
            with Luggage.create_new(path=path, passphrase=password, format_version=2) as l:   # default KDF settings
                info = Luggage.inspect(path)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                print_luggage_info(info, check_updates=False)
            text = buf.getvalue()
            for label in ("KDF", "Argon2id memory cost", "Argon2id time cost", "Argon2id parallelism", "Master key"):
                self.assertNotIn(label, text)
            self.assertIn("Format version", text)
        finally:
            if os.path.exists(path):
                os.remove(path)


if __name__ == "__main__":
    unittest.main()
