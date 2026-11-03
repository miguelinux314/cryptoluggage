#!/bin/sh
# Runs on every container start, before the command (`mkdocs build ...` by default). The repository only exists
# as a bind mount at run time, so the editable install lives here, not in the Containerfile. The dependencies are
# already in the image, so this is a quick, offline step (--no-deps --no-build-isolation).
set -eu
pip install --quiet --no-deps --no-build-isolation --editable /work
exec "$@"
