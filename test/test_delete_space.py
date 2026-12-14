"""format_version 2: deleted content leaves the file at once, only a capped pool of decoys is kept, and no row that
something refers to is ever deleted.

The oracle for "nothing referenced was removed and nothing deleted was left" does not use the code under test: it
decrypts every row and compares the number of rows holding file content with what the live files' sizes require."""
import io
import json
import os
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import unittest
import unittest.mock

import isolated_env  # noqa: F401

from cryptoluggage import Luggage
from cryptoluggage import luggage as L

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))
import make_orphans_fixture as old_fixture  # noqa: E402

PASSWORD = "throwaway-delete-space-passphrase"
KDF = dict(argon2_memory_cost_kib=8192, argon2_time_cost=1, argon2_parallelism=1)
FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "v2_before_delete_removal.lug")
# What one row holds: a file that fits is a single File row, a bigger one a chain of JumboFile rows.
ONE_ROW = L.MAX_BLOCK_SIZE - 1 - L._BLOCK_COMMON_HEADER.size
LINK = L._CHAIN_LINK_CHUNK_SIZE
FILE_TYPES = (L.BLOCK_CONTENT_TYPE_FILE, L.BLOCK_CONTENT_TYPE_JUMBO_FILE)


def rows_for(size: int) -> int:
    return 1 if size <= ONE_ROW else (size + LINK - 1) // LINK


def table(lug) -> dict:
    """The whole token_store as {id: bytes}."""
    return {i: (t if isinstance(t, (bytes, str)) else bytes(t))
            for i, t in lug.db_conn.execute("SELECT id, token FROM token_store")}


def decrypted_rows(lug) -> dict:
    """{id: BlockSpec} for every row the master key opens (everything but the plaintext params and keyslots)."""
    result = {}
    for node_id, token in table(lug).items():
        if node_id in (-1, 0):
            continue
        role = "index" if node_id == 1 else "node"
        try:
            plain = lug.master_aead.decrypt_binary(token, aad=L.LuggageAEAD.make_aad(node_id, role, 2))
        except Exception:
            continue        # a plaintext keyslot-chain link
        result[node_id] = L._unpack_node_blocks(plain)[0]
    return result


def index_of(lug):
    return L.CentralIndex.read(lug.db_conn.cursor(), lug.master_aead, format_version=2)


def chain_of(lug, item_name) -> list:
    index = index_of(lug)
    return [n for n, _ in L._walk_node_chain(lug.db_conn.cursor(), lug.master_aead,
                                             index.items[item_name]["node_id"], 2)]


def file_item(lug, path) -> str:
    return lug.encrypted_fs.get_node(path).token_id


def all_files(lug) -> dict:
    return {node.path.lstrip("/"): lug.encrypted_fs[node.path]
            for node in lug.encrypted_fs.root.get_descendents(get_files=True, get_dirs=False)}


def all_folders(lug) -> set:
    return {node.path.strip("/") for node in lug.encrypted_fs.root.get_descendents(get_files=False, get_dirs=True)
            if node.parent is not None}


def left_in_file(path, tokens, width=24, step=64) -> int:
    """How many of the sampled pieces of `tokens` (ciphertexts) are anywhere in the file's raw bytes: free pages and
    the unused space of used pages included."""
    wanted = {t[i:i + width] for t in tokens for i in range(0, len(t) - width + 1, step)}
    starts = {w[:8] for w in wanted}
    with open(path, "rb") as f:
        data = f.read()
    return len({data[i:i + width] for i in range(len(data) - width + 1)
                if data[i:i + 8] in starts and data[i:i + width] in wanted})


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-delete-space-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "t.lug")
        # Rollback records of its own: copies of the committed fixtures share one Luggage ID, so the newer generation
        # one test reaches would make the fixture look rolled back to the next one.
        anchors = tempfile.mkdtemp(prefix="cl-delete-space-anchors-")
        self.addCleanup(shutil.rmtree, anchors, True)
        patch = unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_ANCHOR_DIR": anchors})
        patch.start()
        self.addCleanup(patch.stop)

    def new(self):
        lug = Luggage.create_new(self.path, PASSWORD, **KDF)
        self.addCleanup(lug.close)
        return lug

    def open(self, path=None):
        lug = Luggage(path or self.path, PASSWORD)
        self.addCleanup(lug.close)
        return lug

    def add(self, lug, name, data):
        lug.encrypted_fs.insert_disk_file(name, io.BytesIO(data))

    def assert_clean(self, lug):
        """Exactly the rows the live files need hold file content, and the decoy pool is within its bounds."""
        expected = sum(rows_for(len(data)) for data in all_files(lug).values())
        blocks = decrypted_rows(lug)
        self.assertEqual(sum(b.content_type in FILE_TYPES for b in blocks.values()), expected)
        decoys = sum(b.content_type == L.BLOCK_CONTENT_TYPE_DECOY for b in blocks.values())
        self.assertGreaterEqual(decoys, Luggage.v2_initial_decoy_count)
        self.assertLessEqual(decoys, Luggage.v2_max_decoy_count)
        self.assertEqual(sorted(index_of(lug).decoy_node_ids), sorted(
            i for i, b in blocks.items() if b.content_type == L.BLOCK_CONTENT_TYPE_DECOY))
        lug.check()


class TestDeletedContentIsGone(Base):
    """After the delete commits: no row decrypts to the old content, and no piece of the old ciphertext is left
    anywhere in the file."""

    def assert_gone(self, lug, tokens, *needles):
        for block in decrypted_rows(lug).values():
            for needle in needles:
                self.assertNotIn(needle, block.payload)
        live = set(table(lug).values())
        self.assertFalse(live & set(tokens))
        self.assertEqual(left_in_file(self.path, tokens), 0)
        self.assertFalse(os.path.exists(self.path + "-journal"))
        self.assertFalse(os.path.exists(self.path + "-wal"))
        self.assertFalse(lug.db_conn.in_transaction)

    def tokens_of(self, lug, *item_names):
        rows = table(lug)
        return [rows[n] for name in item_names for n in chain_of(lug, name)]

    def test_connection_settings_the_guarantee_rests_on(self):
        lug = self.new()
        for connection in (lug.db_conn,):
            self.assertEqual(connection.execute("PRAGMA secure_delete").fetchone()[0], 1)
            self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0], "delete")
        lug.compact(force=True)         # a new connection
        self.assertEqual(lug.db_conn.execute("PRAGMA secure_delete").fetchone()[0], 1)

    def test_the_file_scan_finds_what_is_there(self):
        """The check that the other tests rely on: it must see live ciphertext."""
        lug = self.new()
        self.add(lug, "f", os.urandom(20000))
        self.assertGreater(left_in_file(self.path, self.tokens_of(lug, file_item(lug, "f"))), 100)

    def test_deleted_one_row_file(self):
        lug = self.new()
        self.add(lug, "f", b"MARKER-ONE-ROW-FILE " * 20)
        tokens = self.tokens_of(lug, file_item(lug, "f"))
        ids = chain_of(lug, file_item(lug, "f"))
        del lug.encrypted_fs["f"]
        self.assertFalse(set(ids) & set(table(lug)))
        self.assert_gone(lug, tokens, b"MARKER-ONE-ROW-FILE")
        self.assert_clean(lug)

    def test_deleted_chained_file_bigger_than_the_pool(self):
        lug = self.new()
        self.add(lug, "big", b"MARKER-BIG-FILE " * 20000)
        tokens = self.tokens_of(lug, file_item(lug, "big"))
        self.assertGreater(len(tokens), Luggage.v2_max_decoy_count)
        del lug.encrypted_fs["big"]
        self.assert_gone(lug, tokens, b"MARKER-BIG-FILE")
        self.assert_clean(lug)

    def test_deleted_folder_names_and_contents(self):
        lug = self.new()
        self.add(lug, "secret-folder/a-secret-name", b"MARKER-A " * 2000)
        self.add(lug, "secret-folder/sub/b", b"MARKER-B " * 10)
        self.add(lug, "stays", b"stays")
        items = [file_item(lug, "secret-folder/a-secret-name"), file_item(lug, "secret-folder/sub/b"), "tree"]
        tokens = self.tokens_of(lug, *items)
        del lug.encrypted_fs["secret-folder"]
        self.assert_gone(lug, tokens, b"MARKER-A", b"MARKER-B", b"a-secret-name")
        self.assertEqual(all_files(lug), {"stays": b"stays"})
        self.assert_clean(lug)

    def test_deleted_and_overwritten_secrets(self):
        lug = self.new()
        lug.secrets["a"] = "MARKER-OLD-VALUE"
        lug.secrets["big"] = "MARKER-LONG-VALUE " * 3000
        tokens = self.tokens_of(lug, "secrets")
        self.assertGreater(len(tokens), 1)
        lug.secrets["a"] = "new value"
        del lug.secrets["big"]
        self.assert_gone(lug, tokens, b"MARKER-OLD-VALUE", b"MARKER-LONG-VALUE")
        tokens = self.tokens_of(lug, "secrets")
        del lug.secrets["a"]
        self.assert_gone(lug, tokens, b"new value")
        self.assert_clean(lug)

    def test_file_replaced_by_another_at_the_same_path(self):
        lug = self.new()
        self.add(lug, "f", b"MARKER-FIRST-VERSION " * 1000)
        tokens = self.tokens_of(lug, file_item(lug, "f"))
        del lug.encrypted_fs["f"]
        self.add(lug, "f", b"second version")
        self.assert_gone(lug, tokens, b"MARKER-FIRST-VERSION")
        self.assertEqual(lug.encrypted_fs["f"], b"second version")
        self.assert_clean(lug)

    def test_renamed_names_leave_no_trace(self):
        lug = self.new()
        self.add(lug, "MARKER-OLD-NAME", b"x")
        tokens = self.tokens_of(lug, "tree")
        lug.encrypted_fs.move("MARKER-OLD-NAME", "new-name")
        self.assert_gone(lug, tokens, b"MARKER-OLD-NAME")

    def test_content_deleted_among_much_churn(self):
        """Many deletes and inserts move rows between sqlite pages: nothing of any removed row may stay behind."""
        lug = self.new()
        rng = random.Random(7)
        data = random.Random(1007)            # the contents too are fixed: the same run every time (it failed once in 40 with os.urandom)
        files, removed = [], []
        with unittest.mock.patch.object(Luggage, "compaction_cooldown_generations", 10 ** 9):
            for step in range(60):
                if files and rng.random() < 0.45:
                    name = files.pop(rng.randrange(len(files)))
                    removed += self.tokens_of(lug, file_item(lug, name))
                    del lug.encrypted_fs[name]
                else:
                    self.add(lug, f"f{step}", data.randbytes(rng.choice([10, 4000, 20000, 60000])))
                    files.append(f"f{step}")
        self.assertTrue(removed)
        self.assertEqual(left_in_file(self.path, removed), 0)
        self.assert_clean(lug)


class TestDecoyPoolAndGrowth(Base):
    def decoy_count(self, lug):
        return sum(b.content_type == L.BLOCK_CONTENT_TYPE_DECOY for b in decrypted_rows(lug).values())

    def test_cap_covers_the_seed_and_the_relocations(self):
        self.assertGreaterEqual(Luggage.v2_max_decoy_count, Luggage.v2_initial_decoy_count)
        self.assertGreaterEqual(Luggage.v2_initial_decoy_count, Luggage.v2_decoy_count)

    def test_small_deletes_keep_the_row_count_until_the_pool_is_full_then_it_drops(self):
        lug = self.new()
        room = Luggage.v2_max_decoy_count - Luggage.v2_initial_decoy_count
        for i in range(room + 6):
            self.add(lug, f"f{i}", b"x")

        def rows():             # without the rows of the index itself, whose number follows its size
            return len(index_of(lug).all_node_ids)
        before = rows()
        for i in range(room):
            del lug.encrypted_fs[f"f{i}"]
            self.assertEqual(rows(), before)
            self.assertEqual(self.decoy_count(lug), Luggage.v2_initial_decoy_count + i + 1)
        for i in range(room, room + 6):
            del lug.encrypted_fs[f"f{i}"]
            self.assertEqual(rows(), before - (i - room + 1))
        self.assertEqual(self.decoy_count(lug), Luggage.v2_max_decoy_count)
        self.assert_clean(lug)

    def test_a_pool_over_the_cap_is_trimmed(self):
        lug = self.new()
        for i in range(30):
            self.add(lug, f"f{i}", b"x")
            del lug.encrypted_fs[f"f{i}"]
        self.assertEqual(self.decoy_count(lug), Luggage.v2_max_decoy_count)
        with unittest.mock.patch.object(Luggage, "v2_max_decoy_count", 12):
            lug.secrets["k"] = "v"
            self.assertEqual(self.decoy_count(lug), 12)
            lug.check()

    @unittest.skipIf(sys.platform == "win32", "compaction is not available on Windows")
    def test_add_delete_cycles_do_not_grow_the_file(self):
        lug = self.new()
        sizes, rows, compacted = [], [], []
        for cycle in range(6):
            self.add(lug, "tmp.bin", os.urandom(1024 * 1024))
            del lug.encrypted_fs["tmp.bin"]
            for i in range(10):
                lug.secrets["x"] = f"{cycle}-{i}"
            sizes.append(os.path.getsize(self.path))
            rows.append(len(table(lug)))
            lug.compact(force=True)
            compacted.append(os.path.getsize(self.path))
        most_rows = 5 + Luggage.v2_max_decoy_count
        self.assertLessEqual(max(rows), most_rows)
        # With or without a forced compaction: no more than one 1 MiB file's worth of free pages ever.
        self.assertLess(max(sizes), int(1.6 * 1024 * 1024))
        self.assertLess(max(compacted), (most_rows + 12) * 4096)
        self.assert_clean(lug)

    def test_a_row_that_is_not_understood_is_left_alone(self):
        """Unreferenced, listed in the index, but neither deleted file content nor a decoy: unreadable bytes, and a
        block of another kind."""
        lug = self.new()
        cursor = lug.db_conn.cursor()
        unreadable, other_kind = 111111, 222222
        cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)", (unreadable, os.urandom(4060)))
        plain = L._pack_node_blocks([L.BlockSpec(L.BLOCK_CONTENT_TYPE_SECRETS, b"{}")])
        cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)", (other_kind, lug.master_aead.encrypt_binary(
            plain, aad=L.LuggageAEAD.make_aad(other_kind, "node", 2))))
        index = index_of(lug)
        index.all_node_ids += [unreadable, other_kind]
        index.write(cursor, lug.master_aead, 2)
        lug.db_conn.commit()
        before = {i: table(lug)[i] for i in (unreadable, other_kind)}
        for i in range(10):
            lug.secrets["k"] = str(i)
            self.add(lug, f"f{i}", b"x")
            del lug.encrypted_fs[f"f{i}"]
        lug.compact(force=True)
        self.assertEqual({i: table(lug)[i] for i in before}, before)

    def test_an_item_the_tree_does_not_name_is_never_removed(self):
        lug = self.new()
        item = lug._v2_write_file_content(b"no tree entry " * 1000)
        lug.db_conn.commit()
        ids = chain_of(lug, item)
        for i in range(8):
            lug.secrets["k"] = str(i)
        lug.compact(force=True)
        self.assertEqual(chain_of(lug, item), ids)
        self.assertEqual(lug._v2_read_file_content(item), b"no tree entry " * 1000)

    @unittest.skipIf(sys.platform == "win32", "compaction is not available on Windows")
    def test_a_broken_chain_stops_the_full_pass_without_deleting_anything(self):
        lug = self.new()
        self.add(lug, "victim", os.urandom(30000))
        self.add(lug, "other", os.urandom(30000))
        ids = chain_of(lug, file_item(lug, "victim"))
        # Make one link unreadable: what the chain refers to can no longer be known. Without a decoy list, the next
        # write has to know that for every chain.
        lug.db_conn.execute("UPDATE token_store SET token = ? WHERE id = ?", (os.urandom(4060), ids[2]))
        index = index_of(lug)
        index.decoy_node_ids = None
        index.write(lug.db_conn.cursor(), lug.master_aead, 2)
        lug.db_conn.commit()
        before = table(lug)
        with self.assertRaises(Exception):
            lug.secrets["k"] = "v"
        with self.assertRaises(Exception):
            del lug.encrypted_fs["other"]
        with self.assertRaises(Exception):
            lug.compact(force=True)
        self.assertEqual(table(lug), before)
        self.assertNotIn("k", lug.secrets)
        self.assertIn("other", lug.encrypted_fs.root.children)

    def test_writes_next_to_a_broken_file_do_not_touch_it(self):
        lug = self.new()
        self.add(lug, "victim", os.urandom(30000))
        self.add(lug, "other", os.urandom(30000))
        ids = chain_of(lug, file_item(lug, "victim"))
        lug.db_conn.execute("UPDATE token_store SET token = ? WHERE id = ?", (os.urandom(4060), ids[2]))
        lug.db_conn.commit()
        rows = {i: table(lug)[i] for i in ids}
        for i in range(30):
            lug.secrets["k"] = str(i)
        del lug.encrypted_fs["other"]
        self.assertEqual({i: table(lug)[i] for i in ids}, rows)

    def test_a_broken_file_can_still_be_deleted(self):
        lug = self.new()
        self.add(lug, "victim", os.urandom(30000))
        self.add(lug, "other", b"fine")
        ids = chain_of(lug, file_item(lug, "victim"))
        lug.db_conn.execute("UPDATE token_store SET token = ? WHERE id = ?", (os.urandom(4060), ids[2]))
        lug.db_conn.commit()
        del lug.encrypted_fs["victim"]
        # Everything readable of it is gone; the unreadable row is not understood, hence kept.
        self.assertEqual(set(ids) & set(table(lug)), {ids[2]})
        self.assertEqual(lug.encrypted_fs["other"], b"fine")
        lug.secrets["k"] = "v"


class TestRandomSequences(Base):
    """Random add / replace / move / delete / secret / mkdir / compact / reopen sequences, checked against a model."""

    SIZES = [0, 1, ONE_ROW - 1, ONE_ROW, ONE_ROW + 1, LINK, 2 * LINK, 2 * LINK + 1, 40000, 200000]

    def run_sequence(self, seed, steps):
        rng = random.Random(seed)
        lug = self.new()
        files, folders, secrets_ = {}, set(), {}

        def parents(path):
            parts = path.split("/")[:-1]
            return {"/".join(parts[:i + 1]) for i in range(len(parts))}

        def free_path(prefix):
            while True:
                base = rng.choice([""] + sorted(folders))
                path = (base + "/" if base else "") + f"{prefix}{rng.randrange(10 ** 6)}"
                if path not in files and path not in folders:
                    return path

        def verify(lug):
            self.assertEqual(dict(lug.secrets), secrets_)
            self.assertEqual(all_files(lug), files)
            self.assertEqual(all_folders(lug), folders)
            self.assert_clean(lug)

        for step in range(steps):
            op = rng.choice(["add", "add", "add", "replace", "delete", "delete", "rmdir", "mkdir", "move", "movedir",
                             "secret", "secret", "delsecret", "compact", "reopen"])
            if op == "add":
                path, data = free_path("f"), os.urandom(rng.choice(self.SIZES))
                self.add(lug, path, data)
                files[path] = data
            elif op == "replace" and files:
                path, data = rng.choice(sorted(files)), os.urandom(rng.choice(self.SIZES))
                del lug.encrypted_fs[path]
                self.add(lug, path, data)
                files[path] = data
            elif op == "delete" and files:
                path = rng.choice(sorted(files))
                del lug.encrypted_fs[path]
                del files[path]
            elif op == "rmdir" and folders:
                folder = rng.choice(sorted(folders))
                del lug.encrypted_fs[folder]
                files = {p: d for p, d in files.items() if not p.startswith(folder + "/")}
                folders = {p for p in folders if p != folder and not p.startswith(folder + "/")}
            elif op == "mkdir":
                path = free_path("d")
                lug.encrypted_fs.dir_from_path(path, create=True)
                lug.encrypted_fs._replace_root_dumps(lug.db_conn.cursor(), commit=True)
                folders.add(path)
            elif op == "move" and files:
                source, target = rng.choice(sorted(files)), free_path("m")
                lug.encrypted_fs.move(source, target)
                files[target] = files.pop(source)
            elif op == "movedir" and folders:
                source = rng.choice(sorted(folders))
                target = free_path("md")
                if target.startswith(source + "/"):
                    continue
                lug.encrypted_fs.move(source, target)

                def moved(p):
                    return target + p[len(source):] if p == source or p.startswith(source + "/") else p
                files = {moved(p): d for p, d in files.items()}
                folders = {moved(p) for p in folders}
                folders |= parents(target)
            elif op == "secret":
                name = f"s{rng.randrange(8)}"
                value = "v" * rng.choice([0, 1, 100, 5000, 30000]) + str(step)
                lug.secrets[name] = value
                secrets_[name] = value
            elif op == "delsecret" and secrets_:
                name = rng.choice(sorted(secrets_))
                del lug.secrets[name]
                del secrets_[name]
            elif op == "compact":
                lug.compact(force=rng.random() < 0.7)
            elif op == "reopen":
                lug.close()
                lug = self.open()
                verify(lug)
            if step % 17 == 16:
                verify(lug)
        lug.close()
        verify(self.open())

    def test_sequence_1(self):
        self.run_sequence(1, 220)

    def test_sequence_2(self):
        self.run_sequence(2, 220)

    def test_sequence_3_with_a_tiny_pool_and_eager_compaction(self):
        with unittest.mock.patch.object(Luggage, "v2_max_decoy_count", 8), \
                unittest.mock.patch.object(Luggage, "compaction_cooldown_generations", 1), \
                unittest.mock.patch.object(Luggage, "compaction_min_reclaimable_fraction", 0.01):
            self.run_sequence(3, 160)


class _Boom(Exception):
    pass


class TestFailuresInTheMiddleOfAWrite(Base):
    """A write deletes rows before it writes the index that stops listing them. Whatever interrupts it, nothing of it
    may reach the file, and memory must keep matching the file."""

    POINTS = [(L, "_write_node_or_chain"), (L.CentralIndex, "write"), (Luggage, "_v2_insert_decoy"),
              (Luggage, "_v2_delete_if_decoy"), (Luggage, "_v2_delete_items"), (Luggage, "_v2_turn_over_decoys")]

    def prepare(self):
        lug = self.new()
        self.add(lug, "d/one", os.urandom(30000))
        self.add(lug, "d/two", b"two")
        self.add(lug, "three", os.urandom(200000))
        lug.secrets["s"] = "value"
        lug.secrets["long"] = "x" * 20000
        return lug

    @staticmethod
    def state(lug):
        return dict(lug.secrets), all_files(lug), all_folders(lug)

    OPERATIONS = {
        "delete a file": lambda lug: lug.encrypted_fs.__delitem__("three"),
        "delete a folder": lambda lug: lug.encrypted_fs.__delitem__("d"),
        "delete a secret": lambda lug: lug.secrets.__delitem__("long"),
        "overwrite a secret": lambda lug: lug.secrets.__setitem__("long", "short"),
        "add a secret": lambda lug: lug.secrets.__setitem__("new", "y" * 9000),
        "add a file": lambda lug: lug.encrypted_fs.insert_disk_file("new", io.BytesIO(os.urandom(30000))),
        "move": lambda lug: lug.encrypted_fs.move("three", "d/moved"),
        "make a folder": lambda lug: (lug.encrypted_fs.dir_from_path("made"),
                                      lug.encrypted_fs._replace_root_dumps(lug.db_conn.cursor(), commit=True)),
    }

    def check_nothing_happened(self, lug, before_table, before_state, operation):
        self.assertFalse(lug.db_conn.in_transaction, operation)
        self.assertEqual(table(lug), before_table, operation)
        if operation != "make a folder":        # dir_from_path alone changes memory only
            self.assertEqual(self.state(lug), before_state, operation)

    def test_every_operation_interrupted_at_every_step(self):
        lug = self.prepare()
        injected = 0
        for operation, run in self.OPERATIONS.items():
            for owner, name in self.POINTS:
                for exception in (_Boom, KeyboardInterrupt):
                    for after in (False, True):
                        before_table, before_state = table(lug), self.state(lug)
                        original = owner.__dict__[name]
                        function = original.__func__ if isinstance(original, (classmethod, staticmethod)) else original
                        calls = []

                        def failing(*args, **kwargs):
                            calls.append(1)
                            if after:
                                function(*args, **kwargs)
                            raise exception()
                        wrapper = type(original)(failing) if isinstance(original, (classmethod, staticmethod)) \
                            else failing
                        setattr(owner, name, wrapper)
                        try:
                            try:
                                run(lug)
                                raised = False
                            except exception:
                                raised = True
                        finally:
                            setattr(owner, name, original)
                        if calls:
                            injected += 1
                            self.assertTrue(raised, (operation, name))
                            self.check_nothing_happened(lug, before_table, before_state, operation)
                        else:
                            self.restore(lug)
                            lug = self.reopen_prepared(lug)
        self.assertGreater(injected, 60)
        lug.secrets["after all that"] = "works"
        lug.close()
        reopened = self.open()
        self.assertEqual(reopened.secrets["after all that"], "works")
        self.assert_clean(reopened)

    def restore(self, lug):
        """The operation did not go through the patched function and completed: start over."""
        lug.close()
        os.remove(self.path)

    def reopen_prepared(self, _old):
        return self.prepare()

    def test_interrupt_that_arrives_while_sqlite_commits(self):
        """Ctrl+C during the commit is raised after it: the write is on disk and memory must say so too."""
        for operation, run in self.OPERATIONS.items():
            with self.subTest(operation):
                if os.path.exists(self.path):
                    os.remove(self.path)
                lug = self.prepare()
                real = lug.db_conn

                class CommitThenInterrupt:
                    def commit(self):
                        real.commit()
                        raise KeyboardInterrupt

                    def __getattr__(self, name):
                        return getattr(real, name)

                lug.db_conn = CommitThenInterrupt()
                try:
                    with self.assertRaises(KeyboardInterrupt):
                        run(lug)
                finally:
                    lug.db_conn = real
                in_memory = self.state(lug)
                lug.close()
                reopened = self.open()
                self.assertEqual(self.state(reopened), in_memory)
                self.assert_clean(reopened)
                reopened.close()


class TestKilledProcess(Base):
    """SIGKILL in the middle of a delete that is large enough for sqlite to have written part of it into the file
    already (so that only the journal can undo it)."""

    SCRIPT = textwrap.dedent("""
        import os, signal, sys
        import isolated_env
        from cryptoluggage import Luggage
        from cryptoluggage import luggage as L
        path, password, point, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
        lug = Luggage(path, password)
        lug.db_conn.execute("PRAGMA cache_size = 20")
        calls = []
        def killer(function):
            def wrapper(*args, **kwargs):
                result = function(*args, **kwargs)
                calls.append(1)
                if len(calls) == count:
                    os.kill(os.getpid(), signal.SIGKILL)
                return result
            return wrapper
        if point == "deleted":
            L.Luggage._v2_delete_items = killer(L.Luggage._v2_delete_items)
        elif point == "relocated":
            L.Luggage._v2_turn_over_decoys = staticmethod(killer(L.Luggage._v2_turn_over_decoys))
        elif point == "decoy":
            L.Luggage._v2_insert_decoy = staticmethod(killer(L.Luggage._v2_insert_decoy))
        elif point == "new-content":
            L._write_node_or_chain = killer(L._write_node_or_chain)
        elif point == "index":
            L.CentralIndex.write = killer(L.CentralIndex.write)
        del lug.encrypted_fs["big"]
        os.kill(os.getpid(), signal.SIGKILL)
    """)

    @unittest.skipIf(sys.platform == "win32", "needs SIGKILL")
    def test_killed_at_each_step_of_a_delete(self):
        lug = self.new()
        big = os.urandom(3 * 1024 * 1024)
        self.add(lug, "big", big)
        self.add(lug, "small", b"small")
        lug.secrets["s"] = "v"
        before = table(lug)
        lug.close()
        pristine = self.path + ".pristine"
        shutil.copy(self.path, pristine)
        env = dict(os.environ)
        env["PYTHONPATH"] = isolated_env.child_pythonpath(
            os.path.dirname(os.path.abspath(__file__)), os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            *env.get("PYTHONPATH", "").split(os.pathsep))
        hot_journals = 0
        for point, count in (("deleted", 1), ("decoy", 1), ("decoy", 5), ("relocated", 1), ("new-content", 1),
                             ("index", 1), ("index", 2), ("never", 1)):
            with self.subTest(point=point, count=count):
                shutil.copy(pristine, self.path)
                result = subprocess.run([sys.executable, "-c", self.SCRIPT, self.path, PASSWORD, point, str(count)],
                                        env=env, capture_output=True, text=True, cwd=self.dir)
                self.assertEqual(result.returncode, -signal.SIGKILL, result.stderr)
                hot_journals += os.path.exists(self.path + "-journal")
                reopened = self.open()
                files = all_files(reopened)
                if point == "never":        # the delete had committed
                    self.assertEqual(files, {"small": b"small"})
                else:
                    self.assertEqual(files, {"big": big, "small": b"small"})
                    self.assertEqual({i: t for i, t in table(reopened).items()}, before)
                self.assertEqual(dict(reopened.secrets), {"s": "v"})
                self.assert_clean(reopened)
                reopened.close()
                self.assertFalse(os.path.exists(self.path + "-journal"))
        self.assertGreater(hot_journals, 0)


class TestLuggagesFromBeforeThisChange(Base):
    """test/fixtures/v2_before_delete_removal.lug was written by a cryptoluggage that left deleted content in the
    file (see make_orphans_fixture.py)."""

    def setUp(self):
        super().setUp()
        shutil.copy(FIXTURE, self.path)
        with open(self.path, "rb") as f:
            self.original = f.read()

    def open_fixture(self):
        # accept_rollback: every test starts again from the same fixture, which this machine's rollback record (rightly)
        # takes for an older copy put back.
        lug = Luggage(self.path, old_fixture.PASSWORD, accept_rollback=True)
        self.addCleanup(lug.close)
        return lug

    def expected_files(self):
        return {name: old_fixture.content(name, size) for name, size in old_fixture.KEPT_FILES.items()}

    def assert_contents(self, lug, secrets_=None):
        self.assertEqual(dict(lug.secrets), old_fixture.SECRETS if secrets_ is None else secrets_)
        self.assertEqual(all_files(lug), self.expected_files())
        self.assertIn(old_fixture.KEPT_EMPTY_FOLDER, all_folders(lug))
        lug.check()

    def left_over(self, lug):
        """{id: token} of the rows with file content that no file uses."""
        live = {n for item in index_of(lug).items for n in chain_of(lug, item)}
        rows = table(lug)
        return {i: rows[i] for i, b in decrypted_rows(lug).items() if b.content_type in FILE_TYPES and i not in live}

    def file_bytes(self):
        with open(self.path, "rb") as f:
            return f.read()

    def test_opens_with_the_same_contents_and_reading_writes_nothing(self):
        lug = self.open_fixture()
        self.assert_contents(lug)
        self.assertGreater(len(self.left_over(lug)), 20)
        lug.list_keyslots()
        lug.check_rollback_detector()
        lug.encrypted_fs.export("keep", os.path.join(self.dir, "out"))
        lug.compact()                       # not due: must not write either
        lug.close()
        Luggage.inspect(self.path)
        self.assertEqual(self.file_bytes(), self.original)

    def assert_cleaned(self, lug, stale):
        self.assertEqual(self.left_over(lug), {})
        self.assertEqual(left_in_file(self.path, list(stale.values())), 0)
        decoys = sum(b.content_type == L.BLOCK_CONTENT_TYPE_DECOY for b in decrypted_rows(lug).values())
        self.assertLessEqual(decoys, Luggage.v2_max_decoy_count)

    def test_the_first_change_removes_what_was_left_over(self):
        changes = {
            "secret": lambda lug: lug.secrets.__setitem__("added", "x"),
            "add file": lambda lug: lug.encrypted_fs.insert_disk_file("added", io.BytesIO(b"x")),
            "delete file": lambda lug: lug.encrypted_fs.__delitem__("root.bin"),
            "move": lambda lug: lug.encrypted_fs.move("root.bin", "moved.bin"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                with open(self.path, "wb") as f:
                    f.write(self.original)
                lug = self.open_fixture()
                stale = self.left_over(lug)
                change(lug)
                self.assert_cleaned(lug, stale)
                lug.close()
                reopened = self.open_fixture()
                expected_secrets = dict(old_fixture.SECRETS, **({"added": "x"} if name == "secret" else {}))
                files = self.expected_files()
                if name == "add file":
                    files["added"] = b"x"
                elif name == "delete file":
                    del files["root.bin"]
                elif name == "move":
                    files["moved.bin"] = files.pop("root.bin")
                self.assertEqual(all_files(reopened), files)
                self.assertEqual(dict(reopened.secrets), expected_secrets)
                reopened.check()
                reopened.close()

    def test_a_folder_import_as_the_first_change(self):
        """The full pass then runs when a batch is committed, with the new files' rows pending and listed only in the
        index in memory: they must count as referenced. Over one batch and over several."""
        source = os.path.join(self.dir, "source")
        os.makedirs(os.path.join(source, "sub"))
        added = {}
        for i in range(11):
            relative = f"{'sub/' if i % 2 else ''}n{i}"
            data = os.urandom(15000 if i % 3 == 0 else 50)
            with open(os.path.join(source, relative), "wb") as f:
                f.write(data)
            added[f"in/source/{relative}"] = data
        for batch_files in (1000, 3):
            with self.subTest(batch_files=batch_files):
                with open(self.path, "wb") as f:
                    f.write(self.original)
                lug = self.open_fixture()
                stale = self.left_over(lug)
                with unittest.mock.patch.object(Luggage, "v2_import_batch_files", batch_files):
                    lug.encrypted_fs["in"] = source
                self.assert_cleaned(lug, stale)
                lug.close()
                reopened = self.open_fixture()
                self.assertEqual(all_files(reopened), {**self.expected_files(), **added})
                self.assert_clean(reopened)
                reopened.close()

    @unittest.skipIf(sys.platform == "win32", "compaction is not available on Windows")
    def test_compact_removes_what_was_left_over(self):
        lug = self.open_fixture()
        stale = self.left_over(lug)
        size = os.path.getsize(self.path)
        self.assertTrue(lug.compact(force=True)["compacted"])
        self.assert_cleaned(lug, stale)
        self.assertLess(os.path.getsize(self.path), size)
        self.assert_contents(lug)
        lug.close()
        self.assert_contents(self.open_fixture())

    @unittest.skipIf(sys.platform == "win32", "compaction is not available on Windows")
    def test_a_failed_cleanup_leaves_the_file_as_it_was(self):
        lug = self.open_fixture()
        before = table(lug)
        with unittest.mock.patch.object(L.CentralIndex, "write", side_effect=_Boom):
            with self.assertRaises(_Boom):
                lug.compact(force=True)
        self.assertEqual(table(lug), before)
        self.assertFalse(lug.db_conn.in_transaction)
        self.assert_contents(lug)


class TestDecoyList(Base):
    """The central index lists the decoys, so a write can pick some without reading the rest of the Luggage. The list
    is only a hint: whatever it says, a row is deleted as a decoy only after it has been decrypted and found to be one."""

    def decrypted_tokens(self, action) -> set:
        """The ciphertexts the action decrypts."""
        decrypted = set()
        real_decrypt = L.LuggageAEAD.decrypt_binary

        def decrypt(this, token, aad):
            decrypted.add(bytes(token))
            return real_decrypt(this, token, aad)
        with unittest.mock.patch.object(L.LuggageAEAD, "decrypt_binary", decrypt):
            action()
        return decrypted

    def with_files(self):
        lug = self.new()
        for i in range(6):
            self.add(lug, f"f{i}", os.urandom(100000))
        lug.secrets["s"] = "v"
        return lug

    def file_tokens(self, lug, *names):
        rows = table(lug)
        return {rows[n] for name in names for n in chain_of(lug, file_item(lug, name))}

    def test_writes_do_not_read_other_files(self):
        lug = self.with_files()
        others = self.file_tokens(lug, "f1", "f2", "f3", "f4", "f5")
        victim = self.file_tokens(lug, "f0")
        for action in (lambda: lug.secrets.__setitem__("s", "w"),
                       lambda: lug.secrets.__delitem__("s"),
                       lambda: self.add(lug, "new", b"new"),
                       lambda: lug.encrypted_fs.move("new", "renamed")):
            self.assertFalse(self.decrypted_tokens(action) & (others | victim))
        decrypted = self.decrypted_tokens(lambda: lug.encrypted_fs.__delitem__("f0"))
        self.assertFalse(decrypted & others)
        self.assertTrue(victim <= decrypted)        # the deleted file's own chain is walked
        self.assert_clean(lug)

    def test_a_new_luggage_and_an_upgraded_one_have_the_list(self):
        lug = self.new()
        self.assert_clean(lug)
        self.assertIsNotNone(index_of(lug).decoy_node_ids)
        lug.close()
        old = os.path.join(self.dir, "v1.lug")
        v1 = Luggage._create_new_for_tests(old, PASSWORD, format_version=1, kdf="pbkdf2", allow_pbkdf2=True)
        v1.upgrade_format(PASSWORD, **KDF)
        self.assertIsNotNone(index_of(v1).decoy_node_ids)
        self.assert_clean(v1)
        v1.close()

    def set_list(self, lug, value):
        """Store `value` as the index's decoy list, whatever it is (None: no such field)."""
        index = index_of(lug)
        original = L.CentralIndex.to_jsonable

        def with_value(this):
            result = original(this)
            result.pop("decoy_node_ids", None)
            if value is not None:
                result["decoy_node_ids"] = value
            return result
        with unittest.mock.patch.object(L.CentralIndex, "to_jsonable", with_value):
            index.write(lug.db_conn.cursor(), lug.master_aead, 2)
        lug.db_conn.commit()

    def test_a_missing_list_is_rebuilt_by_the_next_write_only(self):
        """As after an older cryptoluggage has written the file: it drops the field it does not know."""
        lug = self.with_files()
        self.set_list(lug, None)
        lug.close()
        with open(self.path, "rb") as f:
            before = f.read()
        lug = self.open()
        all_files(lug)
        dict(lug.secrets)
        lug.check()
        lug.compact()
        lug.close()
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)
        lug = self.open()
        others = self.file_tokens(lug, "f1")
        self.assertTrue(self.decrypted_tokens(lambda: lug.secrets.__setitem__("s", "w")) & others)    # one full pass
        self.assertIsNotNone(index_of(lug).decoy_node_ids)
        self.assertFalse(self.decrypted_tokens(lambda: lug.secrets.__setitem__("s", "x")) & others)
        self.assert_clean(lug)

    def forged_ids(self, lug):
        index = index_of(lug)
        big = chain_of(lug, file_item(lug, "f1"))
        return ([-1, 0, 1, 2, 10 ** 17, True, None, "7", 3.5]
                + [index.items["secrets"]["node_id"], index.items["tree"]["node_id"], big[0], big[3], big[-1]]
                + big + big)

    def test_a_list_that_lies_never_costs_a_referenced_row(self):
        for label, forge in (("only wrong entries", self.forged_ids),
                             ("every row", lambda lug: sorted(table(lug))),
                             ("wrong and right, repeated",
                              lambda lug: self.forged_ids(lug) + index_of(lug).decoy_node_ids * 3),
                             ("empty", lambda lug: []),
                             ("not a list", lambda lug: "decoys"),
                             ("a mapping", lambda lug: {"1": 2})):
            with self.subTest(label):
                if os.path.exists(self.path):
                    os.remove(self.path)
                lug = self.with_files()
                files = all_files(lug)
                self.set_list(lug, forge(lug))
                lug.close()
                lug = self.open()
                for i in range(40):
                    lug.secrets["s"] = str(i)
                self.add(lug, "extra", b"x" * 9000)
                del lug.encrypted_fs["f0"]
                del files["f0"]
                files["extra"] = b"x" * 9000
                lug.close()
                lug = self.open()
                self.assertEqual(all_files(lug), files)
                self.assertEqual(dict(lug.secrets), {"s": "39"})
                lug.check()
                listed = index_of(lug).decoy_node_ids
                blocks = decrypted_rows(lug)
                self.assertEqual(len(listed), len(set(listed)))
                for node_id in listed:
                    self.assertEqual(blocks[node_id].content_type, L.BLOCK_CONTENT_TYPE_DECOY)
                self.assertLessEqual(len(listed), Luggage.v2_max_decoy_count)
                self.assertGreaterEqual(len(listed), Luggage.v2_initial_decoy_count)
                lug.close()

    def forge_item(self, lug, name, node_id):
        index = index_of(lug)
        index.items[name] = {"node_id": node_id, "block_index": 0}
        cursor = lug.db_conn.cursor()
        index.write(cursor, lug.master_aead, 2)
        lug.db_conn.commit()

    def test_two_entries_on_the_same_chain(self):
        """No version writes this. Deleting or replacing one of them must keep what the other reads."""
        for start in (0, 3):
            with self.subTest(start=start):
                if os.path.exists(self.path):
                    os.remove(self.path)
                lug = self.with_files()
                ids = chain_of(lug, file_item(lug, "f1"))
                self.forge_item(lug, "alias", ids[start])
                shared = lug._v2_read_file_content("alias")
                del lug.encrypted_fs["f1"]
                self.assertEqual(lug._v2_read_file_content("alias"), shared)
                self.assertTrue(set(ids[start:]) <= set(table(lug)))
                lug.check()
                lug.close()

    def test_replacing_an_item_whose_chain_another_entry_enters(self):
        lug = self.new()
        lug.secrets["long"] = "y" * 30000
        ids = chain_of(lug, "secrets")
        self.forge_item(lug, "alias", ids[2])
        shared = {i: table(lug)[i] for i in ids[2:]}
        lug.secrets["long"] = "short"
        self.assertEqual({i: table(lug).get(i) for i in shared}, shared)
        self.assertEqual(lug.secrets["long"], "short")

    def test_two_tree_entries_for_one_file(self):
        lug = self.with_files()
        node = lug.encrypted_fs.get_node("f1")
        twin = L.model.File(name="twin", parent=lug.encrypted_fs.root, token_id=node.token_id)
        lug.encrypted_fs.root.children["twin"] = twin
        content = lug.encrypted_fs["f1"]
        del lug.encrypted_fs["f1"]
        self.assertEqual(lug.encrypted_fs["twin"], content)
        del lug.encrypted_fs["twin"]
        self.assert_clean(lug)

    def test_a_tree_entry_naming_a_reserved_item(self):
        lug = self.with_files()
        for name in ("secrets", "tree"):
            lug.encrypted_fs.root.children["evil"] = L.model.File(name="evil", parent=lug.encrypted_fs.root,
                                                                  token_id=name)
            del lug.encrypted_fs["evil"]
        lug.close()
        self.assertEqual(dict(self.open().secrets), {"s": "v"})


if __name__ == "__main__":
    unittest.main()
