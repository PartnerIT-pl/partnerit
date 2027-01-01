#!/usr/bin/env bash
# Starts the window of the built snap in a clean ubuntu:24.04 container under Xvfb and takes a picture of it: a quick
# check without snapd (the snap is unpacked where snapd would mount it). Usage: packaging/snap/smoke.sh <file.snap> <out-directory>
# IMAGE=ubuntu:26.04 DESKTOP=1 packaging/snap/smoke.sh ...: another system, with GTK, its modules and Mesa of its own as a desktop has.
set -euo pipefail
snap=$(realpath "${1:?the snap is missing}")
out=$(realpath -m "${2:?the folder for the picture is missing}"); mkdir -p "$out"; chmod 777 "$out"
docker rm -f partnerit-snap-smoke partnerit-snap-core24 >/dev/null 2>&1 || true
trap 'docker rm -f partnerit-snap-smoke partnerit-snap-core24 >/dev/null 2>&1 || true' EXIT
# The base snap, from Snapcraft's own image.
docker create --name partnerit-snap-core24 ghcr.io/canonical/snapcraft:8_core24 >/dev/null
docker run -d --name partnerit-snap-smoke --memory 3g -v "$snap:/p.snap:ro" -v "$out:/out" -e DESKTOP="${DESKTOP:-}" "${IMAGE:-ubuntu:24.04}" sleep infinity >/dev/null
docker exec partnerit-snap-smoke mkdir -p /snap/partnerit
docker cp -q partnerit-snap-core24:/snap/core24 - | docker cp -q - partnerit-snap-smoke:/snap
docker exec -i partnerit-snap-smoke bash -s <<'E'
export DEBIAN_FRONTEND=noninteractive
(apt-get -qq update; apt-get -qq install -y --no-install-recommends xvfb imagemagick squashfs-tools dbus procps strace fonts-dejavu-core) >/dev/null 2>&1
[ -z "$DESKTOP" ] || apt-get -qq install -y libgtk-3-0t64 librsvg2-common libcanberra-gtk3-module ibus-gtk3 libegl-mesa0 libgl1-mesa-dri dconf-gsettings-backend glib-networking gvfs adwaita-icon-theme >/dev/null 2>&1
. /etc/os-release; echo "$PRETTY_NAME, $(ldd --version | head -1)"
echo "WebKitGTK or GTK packages in the container: $(dpkg -l | grep -c -E 'libwebkit2gtk|libgtk-3' || true)"
unsquashfs -q -n -d /snap/partnerit/x1 /p.snap >/dev/null; ln -s x1 /snap/partnerit/current
# Every desktop has this list of EGL vendors (libglvnd reads only the computer's); the driver it names comes from the snap.
mkdir -p /usr/share/glvnd/egl_vendor.d
[ -e /usr/share/glvnd/egl_vendor.d/50_mesa.json ] || echo '{"file_format_version":"1.0.0","ICD":{"library_path":"libEGL_mesa.so.0"}}' > /usr/share/glvnd/egl_vendor.d/50_mesa.json
/snap/partnerit/current/usr/bin/partnerit-core --version
useradd -m u; cat > /tmp/u.sh <<'U'
export HOME=/home/u XDG_RUNTIME_DIR=/tmp/xdg DISPLAY=:9; mkdir -p -m 700 $XDG_RUNTIME_DIR; cd
Xvfb :9 -screen 0 1280x800x24 >/dev/null 2>&1 & sleep 2
dbus-run-session -- ${PRE:-} /snap/partnerit/current/usr/bin/partnerit-app > /out/app.log 2>&1 & sleep 25
ps -eo pid,args | grep -E 'partnerit|WebKit' | grep -v -E 'grep|dbus-run|strace' | cut -c1-140
import -window root /out/window.png; identify -format '%k colours in the picture\n' /out/window.png
for p in $(pgrep 'partnerit-app|WebKit'); do sed -n 's|.* \(/[^ ]*\.so[^ ]*\)$|\1|p' /proc/$p/maps; done | sort -u | grep -v '^/snap/' | sed 's|^|from the computer: |'
echo "log:"; tail -25 /out/app.log | cut -c1-220
U
su u -s /bin/bash -c 'bash /tmp/u.sh'
chmod 666 /out/*
E
