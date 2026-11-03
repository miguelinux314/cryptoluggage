#!/bin/sh
# Runs on every container start, before the command (`mkdocs build ...` by default). The repository only exists
# as a bind mount at run time, so the editable install lives here, not in the Containerfile. The dependencies are
# already in the image, so this is a quick, offline step (--no-deps --no-build-isolation).
set -eu
# The install leaves a cryptoluggage.egg-info/ next to the source; it is not needed once installed, so remove it
# unless it was already there (a host `pip install -e .` may own one).
had_egg_info=0
[ -e /work/cryptoluggage.egg-info ] && had_egg_info=1
pip install --quiet --no-deps --no-build-isolation --editable /work
[ "$had_egg_info" = 1 ] || rm -rf /work/cryptoluggage.egg-info
exec "$@"
