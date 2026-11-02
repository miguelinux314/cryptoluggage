@cut ^Get:1 .*InRelease | ^Installing: => [... apt update runs ...]
@cut ^Suggested packages: | ^Summary: => -
@cut ^Get:1 .*libsystemd-shared | ^Collecting cryptoluggage => [... apt install runs ...]
@cut ^Collecting cryptoluggage | ^Successfully installed => [... pip install runs ...]
@drop ^(Trying to pull|Getting image|Copying (blob|config)|Writing manifest|WARNING: apt)
@clean-env
@fresh
$ sudo apt update \
  && sudo apt install -y python3-venv tpm2-tools libu2f-udev \
  && python3 -m venv venv \
  && . venv/bin/activate \
  && pip install cryptoluggage
% run env -u XDG_DATA_HOME -u XDG_CONFIG_HOME -u XDG_CACHE_HOME -u XDG_STATE_HOME HOME="$CL_REAL_HOME" XDG_RUNTIME_DIR="/run/user/$(id -u)" podman run --rm docker.io/library/debian:13 bash -c 'sudo() { "$@"; }; export DEBIAN_FRONTEND=noninteractive; sudo apt update && sudo apt install -y python3-venv tpm2-tools libu2f-udev && python3 -m venv venv && . venv/bin/activate && pip install cryptoluggage'
