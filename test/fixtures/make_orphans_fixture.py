"""Writes v2_before_delete_removal.lug: a format_version 2 Luggage made by a cryptoluggage that did NOT yet remove
deleted content, so it still holds the rows of its deleted files (and has no list of decoys in its index).

Run it with such a tree on PYTHONPATH (commit 323d44d or earlier), never with the current one:

    PYTHONPATH=<old tree> python3 test/fixtures/make_orphans_fixture.py test/fixtures/v2_before_delete_removal.lug

test/test_delete_space.py builds the same contents from the functions below and compares. Throw-away passphrase,
cheapest allowed Argon2id cost, nothing secret."""
import io
import random
import sys

PASSWORD = "fixture-throwaway-passphrase"
SECRETS = {"mail": "kept-secret-value", "long": "line of a long kept secret\n" * 300, "empty": ""}


def content(name: str, size: int) -> bytes:
    return random.Random(name).randbytes(size)


# path -> size. The kept ones are the expected contents; the deleted ones are what the old code left in the file:
# one-row files, chains, and in all more rows than the decoy pool may keep.
KEPT_FILES = {"keep/small.txt": 100, "keep/chain.bin": 30000, "keep/deep/er/one-row.bin": 4000, "root.bin": 5000}
DELETED_FILES = {"gone/small.txt": 200, "gone/chain.bin": 90000, "gone/sub/other.bin": 80000, "keep/old.bin": 9000}
KEPT_EMPTY_FOLDER = "keep/empty"
DELETED_SECRET = "gone-secret"


def main(path: str) -> None:
    from cryptoluggage import Luggage
    lug = Luggage.create_new(path, PASSWORD, argon2_memory_cost_kib=8192, argon2_time_cost=1, argon2_parallelism=1)
    for name, size in {**KEPT_FILES, **DELETED_FILES}.items():
        lug.encrypted_fs.insert_disk_file(name, io.BytesIO(content(name, size)))
    lug.encrypted_fs.dir_from_path(KEPT_EMPTY_FOLDER, create=True)
    lug.secrets[DELETED_SECRET] = "deleted secret value"
    for name, value in SECRETS.items():
        lug.secrets[name] = value
    del lug.secrets[DELETED_SECRET]
    # A folder, then single files. The writes in between turn a few of the left-over rows into decoys, as they did.
    del lug.encrypted_fs["gone/chain.bin"]
    del lug.encrypted_fs["gone"]
    del lug.encrypted_fs["keep/old.bin"]
    lug.close()


if __name__ == "__main__":
    main(sys.argv[1])
