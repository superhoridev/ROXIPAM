# Font Awesome Free (vendored)

- Package: `@fortawesome/fontawesome-free` 6.7.2 from npm, unmodified: `css/all.min.css` and the `woff2` files
  in `webfonts/`. The stylesheet also names `.ttf` files, for browsers without `woff2`; none that can run the
  panel needs them, so they are not included.
- License: icons CC BY 4.0, fonts SIL OFL 1.1, code MIT; see `LICENSE.txt`.
- Used by every page (`src/views/app/layout.php`, `login-head.php`, `src/views/setup/admin.php`), served from
  this server (no CDN), so no visitor's address or browser details go to Cloudflare.

To update: `npm pack @fortawesome/fontawesome-free@<version>`, copy `package/css/all.min.css`,
`package/webfonts/*.woff2` and `package/LICENSE.txt` here, then change the version in this file and the version
and hash in `tests/vendored-assets-lint.php`, and run it and `scripts/check-scan-depth.sh`.
