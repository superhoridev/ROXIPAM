# noVNC (vendored)

- Package: noVNC 1.7.0, from the release tarball (`github.com/novnc/noVNC/archive/refs/tags/v1.7.0.tar.gz`), unmodified.
- Copied: `core/` (the library), `vendor/pako/` (its zlib, MIT), `LICENSE.txt`, `AUTHORS`, and the licence texts
  `docs/LICENSE.MPL-2.0`, `docs/LICENSE.BSD-2-Clause`, `docs/LICENSE.BSD-3-Clause` (`vendor/pako/LICENSE` is in its folder).
- License: the core library is MPL-2.0 (file-level copyleft: these files stay under MPL-2.0 and unmodified); see `LICENSE.txt`.
  The noVNC app (`app/`, `vnc.html`) is not included.
- Used by `public/assets/console.js`, the Proxmox console page (`/console/proxmox/{id}`), served from this server (no CDN).
  It connects only to the console relay on the panel's own origin.

To update: download the new release tarball, replace `core/` and `vendor/pako/` and the licence files here, change the version
in this file, and run `scripts/check-console-relay.sh` (its render check drives the page in Chromium).
