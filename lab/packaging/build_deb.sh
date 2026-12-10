#!/bin/sh
# Build the three Ubuntu 24.04 packages into lab/dist/.  Usage: lab/packaging/build_deb.sh
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
LAB=$(dirname "$HERE")
ROOT=$(dirname "$LAB")
VERSION=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$LAB/ghostpaper_lab/common.py")
OUT="$LAB/dist"
BUILD=$(mktemp -d)
trap 'rm -rf "$BUILD"' EXIT
mkdir -p "$OUT"
MAINT="Ghost Paper team <ghostpaper@localhost>"

control() { # name depends recommends description
  mkdir -p "$BUILD/$1/DEBIAN"
  cat > "$BUILD/$1/DEBIAN/control" <<CTL
Package: $1
Version: $VERSION
Architecture: all
Maintainer: $MAINT
Depends: $2
${3:+Recommends: $3
}Section: education
Priority: optional
Homepage: https://localhost/ghostpaper
Description: $4
CTL
}

# ---- common: program code + unmodified Ghost Paper crypto module
C="$BUILD/ghostpaper-lab-common"
control ghostpaper-lab-common "python3 (>= 3.12), python3-cryptography (>= 41)" "" "Ghost Paper CBT lab edition - shared code
 Two-factor lab vault, pinned-TLS station protocol, signed answers and the
 Ghost Paper release-token verification used by the lab master and stations."
mkdir -p "$C/usr/lib/ghostpaper-lab/ghostpaper/crypto" "$C/usr/share/doc/ghostpaper-lab-common"
cp -r "$LAB/ghostpaper_lab" "$C/usr/lib/ghostpaper-lab/"
: > "$C/usr/lib/ghostpaper-lab/ghostpaper/__init__.py"
cp "$ROOT"/backend/ghostpaper/crypto/*.py "$C/usr/lib/ghostpaper-lab/ghostpaper/crypto/"
cp "$HERE/files/run.py" "$C/usr/lib/ghostpaper-lab/run.py"
cp "$LAB/README.md" "$C/usr/share/doc/ghostpaper-lab-common/"
find "$C" -name __pycache__ -prune -exec rm -rf {} +

# ---- master
M="$BUILD/ghostpaper-lab-master"
control ghostpaper-lab-master "ghostpaper-lab-common (= $VERSION), xdg-utils" "firefox | chromium-browser" "Ghost Paper CBT lab master (invigilator console)
 Unlocked by a lab key pendrive plus a passphrase. Discovers and pairs exam
 stations on the LAN, opens the paper only with the 3-of-5 trustee release
 token, runs the exam and exports station-signed responses."
mkdir -p "$M/usr/bin" "$M/usr/share/applications" "$M/usr/share/doc/ghostpaper-lab-master"
printf '#!/bin/sh\nexec /usr/bin/python3 -I /usr/lib/ghostpaper-lab/run.py master "$@"\n' > "$M/usr/bin/gp-lab-master"
chmod 755 "$M/usr/bin/gp-lab-master"
cp "$HERE/files/ghostpaper-lab-master.desktop" "$M/usr/share/applications/"
cp "$LAB/README.md" "$M/usr/share/doc/ghostpaper-lab-master/"

# ---- node
N="$BUILD/ghostpaper-lab-node"
control ghostpaper-lab-node "ghostpaper-lab-common (= $VERSION), nftables, adduser" "gnome-kiosk-script-session, firefox, rfkill" "Ghost Paper CBT exam station
 Pairs with the lab master (6-digit code on both screens), signs every answer,
 keeps a local journal, reports integrity findings (remote-access tools, second
 display, USB devices, tethering) and applies a reversible exam lockdown."
mkdir -p "$N/usr/bin" "$N/usr/lib/systemd/system" "$N/usr/share/doc/ghostpaper-lab-node"
printf '#!/bin/sh\nexec /usr/bin/python3 -I /usr/lib/ghostpaper-lab/run.py node "$@"\n' > "$N/usr/bin/gp-lab-node"
chmod 755 "$N/usr/bin/gp-lab-node"
cp "$HERE/files/ghostpaper-lab-node.service" "$HERE/files/ghostpaper-lab-firewall.service" "$N/usr/lib/systemd/system/"
cp "$LAB/README.md" "$N/usr/share/doc/ghostpaper-lab-node/"
cat > "$N/DEBIAN/postinst" <<'SH'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  if ! getent passwd gp-candidate >/dev/null; then
    adduser --disabled-password --gecos "Exam candidate" --shell /bin/bash gp-candidate >/dev/null
  fi
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now ghostpaper-lab-node.service >/dev/null 2>&1 || true
  fi
fi
SH
cat > "$N/DEBIAN/prerm" <<'SH'
#!/bin/sh
set -e
# Never leave a station locked down after the software is removed.
if [ "$1" = remove ] || [ "$1" = purge ]; then
  /usr/bin/gp-lab-node lockdown revert >/dev/null 2>&1 || true
  if [ -d /run/systemd/system ]; then
    systemctl disable --now ghostpaper-lab-node.service ghostpaper-lab-firewall.service >/dev/null 2>&1 || true
  fi
fi
SH
cat > "$N/DEBIAN/postrm" <<'SH'
#!/bin/sh
set -e
if [ "$1" = purge ]; then
  rm -rf /var/lib/ghostpaper-lab/node
  deluser --remove-home gp-candidate >/dev/null 2>&1 || true
fi
SH
chmod 755 "$N/DEBIAN/postinst" "$N/DEBIAN/prerm" "$N/DEBIAN/postrm"

for p in ghostpaper-lab-common ghostpaper-lab-master ghostpaper-lab-node; do
  find "$BUILD/$p" -type d -exec chmod 755 {} +
  dpkg-deb --root-owner-group -Zxz --build "$BUILD/$p" "$OUT/${p}_${VERSION}_all.deb" >/dev/null
done
( cd "$OUT" && sha256sum ./*.deb > SHA256SUMS )
ls -l "$OUT"
