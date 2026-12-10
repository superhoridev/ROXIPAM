# Mermaid (vendored)

- Package: `mermaid` 11.17.2 from npm, file `dist/mermaid.min.js`, unmodified.
- License: MIT, see `LICENSE` in this folder (bundled third-party notices are kept inside `mermaid.min.js`).
- Used by `public/assets/pages/help.js` to draw the ```mermaid blocks on the /help pages. It is loaded
  only on pages that contain a diagram, from this server (no CDN).

To update: `npm pack mermaid@<version>`, copy `package/dist/mermaid.min.js` and `package/LICENSE` here,
then change the version in `MERMAID_SRC` in `public/assets/pages/help.js` and in this file.
