# ADdesk on Linux

Date: 2026-11-22
Status: Linux works as **viewer and host** (X11) and ships as an AppImage. The Wayland host is phase 14.

## What works on Linux today

| Mode | Linux | Notes |
|---|---|---|
| `view <ID or IP>` | yes | The full viewer: window, mouse and keyboard to the host, stats overlay, ICE restart on network change, password check, host identity and known keys. |
| `view-snapshot <ID or IP> [path]` | yes | Saves the first decoded frame to a PNG; useful for checks without a screen. |
| `account …`, `peers …`, `info` | yes | Same as on Windows. |
| no arguments | the app | Opens ADdesk (Home: your ID and password, connect to another device). Without any display it asks on the console which device to view. |
| `view-snapshot … --type TEXT` | yes | Types TEXT and Enter on the host, then saves the picture: a headless input check. |
| `host`, `host-lan` | yes, on X11 | Shares the X11 screen (all monitors as one picture) and takes mouse and keyboard through XTEST. It needs `DISPLAY` and an X11 session; in a Wayland session it says so and stops (Wayland is phase 14). Phase 5, see `phase-5-tasks.md`. |
| `loopback`, `snapshot`, `probe-host`, `latency-probe`, `inject-selftest` | not yet | Windows-only test tools. |

## The AppImage

`dist/ADdesk-<version>-x86_64.AppImage`, one file, no install:

```sh
chmod +x ADdesk-0.0.1-x86_64.AppImage
./ADdesk-0.0.1-x86_64.AppImage view 123 456 789   # view another device
./ADdesk-0.0.1-x86_64.AppImage host               # share this X11 screen
```

**Which systems.** It is built on Ubuntu 20.04, so it needs glibc 2.31 or newer: Ubuntu 20.04+, Debian 11+, Fedora 32+, RHEL / Rocky / Alma 9+, openSUSE Leap 15.3+ and Tumbleweed, Arch, Manjaro, Mint 20+, Pop!_OS 20.04+. It runs under X11 and Wayland (through XWayland or natively; winit picks Wayland when `WAYLAND_DISPLAY` is set).

**What it needs from the system** (present on any desktop install): the X11 or Wayland client libraries, OpenGL / EGL (Mesa or a vendor driver), fontconfig and freetype. The window system is the system's own. The one exception is xkbcommon: the AppImage carries libxkbcommon and libxkbcommon-x11 as a matched pair, used only when the system lacks either (`packaging/linux/AppRun`); some minimal X11 systems lack the -x11 one. Without OpenGL (some VMs) start it with `SLINT_BACKEND=winit-software`.

**FUSE.** AppImages mount themselves with FUSE 2 (`libfuse2`). Ubuntu 22.04+ no longer installs it by default; either install it (`sudo apt install libfuse2t64`, or `libfuse2` on older releases) or run without FUSE:

```sh
./ADdesk-0.0.1-x86_64.AppImage --appimage-extract-and-run view 123 456 789
```

**ARM64.** Not built yet. The same script works on an ARM64 Linux machine (`uname -m` picks the architecture); there is no cross-build.

## Building it

On Ubuntu 20.04 (a WSL distro works; that is how the first one was built):

```sh
sudo apt install build-essential pkg-config nasm cmake clang curl wget file imagemagick rsync \
  libfontconfig1-dev libfreetype6-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev \
  libx11-dev libx11-xcb-dev libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
  libxcursor-dev libxrandr-dev libxi-dev libgl1-mesa-dev libegl1-mesa-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
bash packaging/linux/build-appimage.sh
```

The script builds the release binary, fetches linuxdeploy (official `continuous` release; set `LINUXDEPLOY_SHA256` to pin a build), renders the icon from `packaging/linux/addesk.svg` and writes the AppImage to `dist/`. Build on the oldest system you want to support: a newer build machine raises the glibc floor.

From Windows with WSL: copy the source to the Linux file system first (building on `/mnt/d` is slow), as in

```sh
rsync -a --exclude target --exclude dist --exclude .git /mnt/d/ADdesk/ ~/addesk/
cd ~/addesk && bash packaging/linux/build-appimage.sh
```

## Checks done (2026-11-22)

All against a Windows host by ID through the live Worker, from WSL distros on the same PC. The network was a slow mobile link, so some attempts timed out before reaching the server; those are not counted below.

| Where | What | Result |
|---|---|---|
| Ubuntu 20.04 (build machine), release binary and AppImage | `view-snapshot` | 2560x1440 picture, every time the session paired |
| Ubuntu 20.04 | `view` window (WSLg, X11) | Window shows the picture. Pixels read back with `xwd`: stddev 0.14, not blank. |
| openSUSE Tumbleweed (glibc 2.44, runtime libraries only, no build tools) | AppImage `info`, `view-snapshot` | Works; picture. |
| Tumbleweed **without** libxkbcommon-x11 | AppImage `view` window | Bundled pair used; picture (stddev 0.13). The old xkbcommon prints 5 harmless Compose warnings (one rare dead key). |
| Tumbleweed **with** libxkbcommon-x11 | AppImage `view` window | System pair used; picture; no warnings. |
| Tumbleweed | no arguments | Asks for the ID; a bad entry is explained and asked again. |

**Learned the hard way:**
- A bundled libxkbcommon in `usr/lib` overrides the system's newer one and cannot read its Compose files.
- A bundled libxkbcommon-x11 alone, next to the system's newer core library, **crashes** (it uses the core library's internals).
- Hence the matched-pair fallback.

**Not tried:** a real Linux desktop on real hardware, native Wayland (WSLg ran it through XWayland), FUSE mounting (WSL has no FUSE; `--appimage-extract-and-run` was used), ARM64.
