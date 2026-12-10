#!/usr/bin/env bash
# Creates clickable launchers (app menu + Desktop) for the Hall Watchdog.
set -euo pipefail
DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
APPS="$HOME/.local/share/applications"
DESK="$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")"
mkdir -p "$APPS"
write() { # name file args comment
  cat > "$APPS/$2" <<DESKTOP
[Desktop Entry]
Type=Application
Name=$1
Comment=$4
Exec=$DIR/run.sh $3
Icon=$DIR/assets/watchdog.svg
Terminal=false
Categories=Utility;Security;
StartupWMClass=ghostpaper-watchdog
DESKTOP
  chmod +x "$APPS/$2"
  if [ -d "$DESK" ]; then
    cp "$APPS/$2" "$DESK/$2"; chmod +x "$DESK/$2"
    gio set "$DESK/$2" metadata::trusted true 2>/dev/null || true
  fi
}
chmod +x "$DIR/run.sh"
write "Ghost Paper Watchdog" ghostpaper-watchdog.desktop "" "RF / Wi-Fi / Bluetooth exam-hall intrusion monitor (dspR-A100 SDR)"
write "Ghost Paper Watchdog (simulated radio)" ghostpaper-watchdog-sim.desktop "--simulate" "Hall watchdog with a simulated radio, for rehearsal without the SDR"
update-desktop-database "$APPS" 2>/dev/null || true
echo "Installed launchers in $APPS and $DESK"
