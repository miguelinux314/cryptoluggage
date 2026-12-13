#!/usr/bin/env bash
# One-time, sandboxed migration of a pre-3.1.0 ("--legacy") Luggage to the safe JSON params
# format. See ROADMAP.md item 17: `cl open --legacy` refuses to run directly on the host
# because unpickling the params row is never fully safe against a tampered file, even through
# the restricted unpickler; this script does the same migration inside a network-disabled
# container instead (podman or docker), so a worst-case exploit is confined to that one mounted file.
#
# Usage: container/legacy-migrate/migrate-legacy.sh <path-to-luggage.lug>
# The container engine is podman if installed, else docker; force one with CONTAINER=docker (or podman).
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <path-to-luggage.lug>" >&2
    exit 2
fi

LUGGAGE_PATH="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
if [[ ! -f "$LUGGAGE_PATH" ]]; then
    echo "Error: $LUGGAGE_PATH does not exist or is not a regular file." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
IMAGE_TAG="cryptoluggage-legacy-migrate"

CONTAINER="${CONTAINER:-}"
if [[ -z "$CONTAINER" ]]; then
    if command -v podman >/dev/null 2>&1; then CONTAINER=podman
    elif command -v docker >/dev/null 2>&1; then CONTAINER=docker
    else
        echo "Error: neither podman nor docker is installed (or set CONTAINER=<engine>)." >&2
        exit 1
    fi
fi

CONFIRMATION_SENTENCE="I confirm this Luggage was created with cryptoluggage < 3.1.0, I am ENTIRELY SURE it has not been tampered with, and I understand that migrating it is unsafe otherwise"

echo "This loads $LUGGAGE_PATH's stored parameters through a restricted unpickler, inside an"
echo "isolated, network-disabled $CONTAINER container. This is only safe if the file has not been"
echo "tampered with by someone without the passphrase. To proceed, type the following"
echo "sentence exactly:"
echo
echo "  $CONFIRMATION_SENTENCE"
echo
read -r -p "> " TYPED
if [[ "$TYPED" != "$CONFIRMATION_SENTENCE" ]]; then
    echo "Confirmation sentence did not match. Aborting; nothing was touched."
    exit 1
fi

BACKUP_PATH="${LUGGAGE_PATH}.bak"
# An existing backup is never replaced: O_EXCL creates the file exclusively, so it also refuses a link (dangling or
# not) and a FIFO, in one step. (Python rather than dd: dd's conv=excl is GNU only, macOS does not have it.)
if ! python3 -I -c 'import os, shutil, sys
with open(sys.argv[1], "rb") as source:
    target = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(target, "wb") as copy:
        shutil.copyfileobj(source, copy)' "$LUGGAGE_PATH" "$BACKUP_PATH"; then
    echo "Error: could not write $BACKUP_PATH (does it exist already? Move it away first)." >&2
    echo "Nothing was migrated." >&2
    exit 1
fi
touch -r "$LUGGAGE_PATH" "$BACKUP_PATH"
echo "Backed up $LUGGAGE_PATH to $BACKUP_PATH before migrating."

"$CONTAINER" build -q -f "$SCRIPT_DIR/Containerfile" -t "$IMAGE_TAG" "$REPO_ROOT" >/dev/null

# --network none: the container cannot reach anything outside itself even in a worst case.
# Only the single target file is mounted (read-write, since the migration rewrites it in
# place) - nothing else on the host is reachable from inside the container.
"$CONTAINER" run --rm -i --network none \
    -v "$LUGGAGE_PATH:/data/luggage.lug" \
    "$IMAGE_TAG" /data/luggage.lug
