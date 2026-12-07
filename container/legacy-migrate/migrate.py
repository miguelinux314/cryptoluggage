#!/usr/bin/env python3
"""Runs inside the sandboxed container built from this directory's Containerfile (see
ROADMAP.md item 17 and migrate-legacy.sh). Performs the one-time --legacy migration of a
pre-3.1.0 Luggage: opens it with legacy=True (restricted-unpickle of the params row), which
on success immediately rewrites the params row in the safe JSON format. Everything this
script can reach is limited to the single Luggage file mounted into the container, on a
network-disabled container - see migrate-legacy.sh for the isolation this relies on.
"""

import sys

import cryptoluggage
from cryptoluggage.__main__ import getpass_bytes, zero_bytearray


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-luggage-inside-container>", file=sys.stderr)
        return 2

    path = sys.argv[1]
    try:
        passphrase = getpass_bytes("Passphrase: ")
    except (KeyboardInterrupt, EOFError):
        print()
        return 1

    try:
        try:
            luggage = cryptoluggage.Luggage(path=path, passphrase=passphrase, legacy=True)
        except cryptoluggage.BadPasswordOrCorruptedException:
            print(f"Cannot open {path}: wrong passphrase, or the file is corrupted/tampered with.")
            return 1
        except cryptoluggage.InvalidLuggageParamsError as ex:
            print(f"Cannot open {path}: {ex}")
            return 1
    finally:
        zero_bytearray(passphrase)

    luggage.close()
    print(f"{path} has been migrated to the non-legacy (JSON) params format. "
          f"--legacy will not be needed again for this file.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
