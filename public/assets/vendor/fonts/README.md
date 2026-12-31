# Web fonts (vendored)

- Fonts: Michroma 400 (Google Fonts v21), Rajdhani 500/600/700 (v17), Share Tech Mono 400 (v16) and
  Titillium Web 300/400/600 (v19), the unmodified `woff2` files Google Fonts serves, in every subset it
  serves (latin, latin-ext, and devanagari for Rajdhani). File names: `<family>-<version>-<subset>-<weight>.woff2`.
- `fonts.css`: the `@font-face` rules of the same Google Fonts stylesheet (same `unicode-range` and
  `font-display: swap`), with only the file addresses changed. A browser downloads only the subsets a page uses.
- License: SIL Open Font License 1.1, one text per family: `OFL-Michroma.txt`, `OFL-Rajdhani.txt`,
  `OFL-ShareTechMono.txt`, `OFL-TitilliumWeb.txt` (from `github.com/google/fonts`, `ofl/<family>/OFL.txt`).
- Used by every page (`src/views/app/layout.php`, `login-head.php`, `src/views/setup/admin.php`), served from
  this server (no CDN), so no visitor's address or browser details go to Google.

To update: open this address with a current browser's User-Agent, save the `woff2` files it names under the
new version, copy its rules into `fonts.css` with the local file names, then run `php tests/vendored-assets-lint.php`:
`https://fonts.googleapis.com/css2?family=Michroma&family=Rajdhani:wght@500;600;700&family=Share+Tech+Mono&family=Titillium+Web:wght@300;400;600&display=swap`
