#!/bin/sh
# Installs and starts the user service that runs `cl gui` with its tray icon from login on.
# User scope: no sudo. Run it yourself; uninstall with
#   systemctl --user disable --now cryptoluggage-gui.service && rm ~/.config/systemd/user/cryptoluggage-gui.service
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cl=$(command -v cl) || { echo "cl is not on the PATH: activate the environment it is installed in first." >&2; exit 1; }
cl=$(readlink -f "$cl")
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$unit_dir"
sed "s|@CL@|$cl|" "$here/cryptoluggage-gui.service" > "$unit_dir/cryptoluggage-gui.service"
systemctl --user daemon-reload
systemctl --user enable --now cryptoluggage-gui.service
echo "Installed $unit_dir/cryptoluggage-gui.service (runs: $cl gui --no-browser)."
echo "Status: systemctl --user status cryptoluggage-gui.service"
