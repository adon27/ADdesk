#!/usr/bin/env bash
# Builds dist/ADdesk-<version>-x86_64.AppImage (the Linux viewer).
#
# Run on the oldest Linux you want to support: the AppImage needs a glibc at
# least as new as the build machine's. Ubuntu 20.04 (glibc 2.31) covers
# Ubuntu 20.04+, Debian 11+, Fedora 32+, RHEL/Rocky 9, openSUSE 15.3+, Arch.
# Needs: Rust, build-essential, pkg-config, nasm, cmake, clang, the X11,
# xkbcommon, wayland and fontconfig dev packages (see docs/linux.md), wget,
# file and ImageMagick (`convert`, for the icon).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
ARCH="$(uname -m)"
VERSION="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"
WORK="$ROOT/target/appimage"
TOOLS="$ROOT/target/appimage-tools"
mkdir -p "$TOOLS" dist
rm -rf "$WORK"
mkdir -p "$WORK"

cargo build --release --locked -p addesk-desktop

# linuxdeploy from its official releases. Set LINUXDEPLOY_SHA256 to pin the
# exact build (the hash used for a release is in docs/linux.md).
LD="$TOOLS/linuxdeploy-$ARCH.AppImage"
if [ ! -x "$LD" ]; then
  wget -q -O "$LD" "https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-$ARCH.AppImage"
  chmod +x "$LD"
fi
if [ -n "${LINUXDEPLOY_SHA256:-}" ]; then
  echo "$LINUXDEPLOY_SHA256  $LD" | sha256sum -c -
fi
sha256sum "$LD"

convert -background none -resize 256x256 packaging/linux/addesk.svg "$WORK/addesk.png"

# Libraries the window system loads at run time (dlopen) are not bundled in
# usr/lib: Wayland, X11 and GL must be the system's own, and so should
# xkbcommon, as a bundled old one could not read openSUSE Tumbleweed's newer
# keyboard (Compose) files (checked 2026-11-22). But a minimal X11 system may
# lack libxkbcommon-x11, and winit then stops. So xkbcommon goes in
# usr/fallback, and AppRun adds the pair only when the system lacks either
# (the two must be the same version).
fallback() { # <dir> <soname>...
  mkdir -p "$WORK/AppDir/usr/fallback/$1"
  local dir="$1"; shift
  for lib in "$@"; do
    p="$(ldconfig -p | awk -v l="$lib" '$1==l && /x86-64|AArch64/ {print $NF; exit}')"
    [ -n "$p" ] || { echo "missing on the build machine: $lib" >&2; exit 1; }
    cp -L "$p" "$WORK/AppDir/usr/fallback/$dir/$lib"
  done
}
fallback xkbcommon libxkbcommon.so.0 libxkbcommon-x11.so.0 libxcb-xkb.so.1

# --appimage-extract-and-run: works without FUSE (containers, WSL, CI).
# PAM (the session broker, phase 6) must be the system's own: its modules and
# /etc/pam.d are the system's, and a bundled libpam would not match them.
OUTPUT="dist/ADdesk-$VERSION-$ARCH.AppImage" \
  "$LD" --appimage-extract-and-run \
  --appdir "$WORK/AppDir" \
  --exclude-library 'libpam.so*' \
  --executable target/release/addesk-desktop \
  --desktop-file packaging/linux/addesk.desktop \
  --icon-file "$WORK/addesk.png" \
  --custom-apprun packaging/linux/AppRun \
  --output appimage

if find "$WORK/AppDir" -name 'libpam*' | grep -q .; then
  echo "libpam was bundled; it must come from the system" >&2
  exit 1
fi
ls -l "dist/ADdesk-$VERSION-$ARCH.AppImage"
