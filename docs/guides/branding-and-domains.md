# Branding and domains

Make ROXIPAM look like your own product: name, colours, logo and favicon per organisation, several domains on one install, and optional one-click nginx and HTTPS setup for each domain.

## Branding your organisation

Administration → **Branding** (needs `branding` write; admins have it). Branding belongs to the current [tenant](tenants.md), so each organisation on the install can look different.

![The Branding page](../assets/branding.png)

You can change:

- **Identity:** site name (browser tab, login page, sidebar), tagline (under the name in the sidebar), login subtitle, footer text.
- **Brand colours:** primary and accent.
- **Theme palette:** the accent colours used across the interface (status badges, links, charts).
- **Background and text:** page and panel shades and text colours. These change the whole theme, so keep them readable. Each colour has its own reset.
- **Logo** (PNG, JPG, SVG or WEBP) and **favicon** (ICO or PNG), up to 3 MB each. An SVG must be a plain picture: one with scripts, event handlers (`onload=`...), embedded HTML (`foreignObject`), links to anything but itself or an inline PNG/JPEG/GIF/WEBP, animation of attributes, a DOCTYPE or entities, or CSS that imports or loads a URL is refused with the reason. Shapes, text, gradients, filters, `<style>` and editor metadata (Inkscape, Illustrator) are fine.
- **Text limits:** site name 100 characters, tagline 150, login subtitle 200, footer text 500.

A **Live Preview** shows the result before you save. Changes apply straight away, with nothing to rebuild. **Reset to Defaults** restores the ROXIPAM look and removes uploaded images.

The uploaded images are stored outside the web root (`storage/branding/`) and served only at `/logo.png` and `/favicon.ico`, with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox` and `nosniff`, so even an image opened on its own as a page cannot run script. The text and colours are at `GET /api/branding`. If you write your own nginx config, do not serve those two paths as static files (they must go through PHP so branding can replace them), and answer `/uploads/` with 404. Files an older version stored under `public/uploads/branding/` are moved to `storage/branding/` on the next request; an SVG with active content or any non-image file goes to `storage/branding-quarantine/` instead and is never served.

## Installing it as an app

ROXIPAM is an installable web app (a PWA). On a phone, Chrome and Edge offer **Install app** in their menu (Android may also show its own install banner), and Safari on iPhone and iPad uses **Share → Add to Home Screen**. On a desktop, Chrome and Edge show an install button in the address bar. The panel never shows a prompt of its own.

The installed app opens in its own window without the browser bar, and takes everything from the domain it was installed from:

- **Name:** the site name (the home-screen label uses its first word when the name is longer than 12 characters).
- **Colours:** the primary colour for the status bar, the page background for the splash screen.
- **Icon:** the uploaded logo, centred on the page background colour, at 192 and 512 px, a 512 px *maskable* version that Android can crop to a circle or squircle, and a 180 px icon for iOS. Without a logo, the default ROXIPAM mark is used. PNG logos always work; JPG, WEBP and GIF logos need the PHP `gd` extension, and SVG and ICO logos are not used for icons. Without a usable logo, the icon falls back to the default mark on your colours.

Each domain has its own app, so per-domain branding gives each domain its own name and icon. A super-admin working in another tenant does not change what gets installed: the app always shows the domain's own branding. After a branding change, phones pick up the new icon and name the next time they check the app, which can take a day; reinstalling shows it at once.

**What works offline:** nothing that shows data. Every page and every API call goes to the server each time; nothing signed-in is stored on the device. With no connection, a page load shows a short *You are offline* page in your colours (it checks every few seconds and reloads by itself once the server answers), and a page that is already open says it is offline at the bottom of the screen. The only things stored on the device are that offline page and the panel's own CSS and JavaScript files (the same for everyone), which are deleted at logout and whenever a new version of the panel is deployed.

The app is served from these paths, which must reach PHP (do not serve them as static files in your own nginx config): `/manifest.webmanifest`, `/sw.js`, `/offline`, `/pwa/*.png`, `/apple-touch-icon.png`. Installing needs HTTPS (or `localhost`).

## Domains: which address lands where

One install can answer on many domains. Each domain is **mapped** to a tenant: visitors on it land in that tenant, see its branding, and its users log in there. Hosts that match no domain (the server's IP, `localhost`, a tailnet name) land in the **default tenant**.

Domains are managed by a super-admin on **Platform → Domains**:

![The Domains page](../assets/domains.png)

- **Map a domain:** type it, pick the tenant, optionally tick **Primary domain of that tenant** and **Provision now** (when provisioning is on, below). DNS must already point at the server.
- **Tenant dropdown** on a row moves the domain to another tenant. Its users then log in there, and existing sessions of the old tenant's users on that domain end.
- **Make primary:** the tenant's main address.
- **Unmap:** requests to it land in the default tenant again, and its per-domain branding is deleted. With provisioning on, its nginx config and certificate are removed too. No IPs or other data change.

The Branding page lists the domains that point at the current organisation.

### Per-domain branding

A super-admin sees an **Editing** dropdown at the top of the Branding page: **Default (all domains)** applies to the whole tenant, and each of its domains can override any field. Fields left blank on a domain fall back to Default. Logos and favicons are stored per domain.

For this to work behind a reverse proxy, the real `Host` header must reach PHP. The generated nginx config below already sends `fastcgi_param HTTP_HOST $host;`; keep that line in hand-written configs.

## Wiring nginx and HTTPS for a domain

Two ways:

### 1. Nginx config generator (you run certbot)

At the bottom of **Domains**, the **Nginx config generator** writes a config for every mapped domain: an HTTP-to-HTTPS redirect and a TLS server block each (PHP-FPM via `fastcgi_pass`), plus the exact `certbot` commands. Fill in the web root, the PHP-FPM socket or port, and your Let's Encrypt email, then **Download nginx config** (`ipam-nginx.conf`).

### 2. One-click provisioning (the app does it)

When enabled, **Provision** and **Cert** buttons appear next to each domain, and a **Provision now** box when mapping one:

- **Provision:** writes the nginx site file (generated by the root helper itself) to `sites-available`, links it into `sites-enabled`, gets a Let's Encrypt certificate with certbot, and reloads nginx. Safe to press again; it keeps a certificate that is still valid.
- **Cert:** forces a new certificate now (`certbot --force-renewal`) and reloads nginx. This counts against Let's Encrypt rate limits, so do not press it repeatedly.
- **Unmap** (with provisioning on) also deletes the site file and link and the certificate (`certbot delete` plus its `live`, `archive` and `renewal` files).

Certbot needs DNS already pointing at the server and port 80 reachable. If the certificate cannot be issued yet, the domain is still served over HTTP; press Provision again once DNS has propagated. Renewals are handled by certbot's own systemd timer (check it with `certbot renew --dry-run`). Every provision, renewal and removal is in the audit log (`domain.provision`, `domain.renew_cert`, `domain.deprovision`, `domain.delete`).

#### Turning provisioning on

This runs privileged commands for the web app, so it is **off by default** and needs an explicit sudoers rule. The installer can do all of this with `--with-provisioning` (see the [installer reference](../reference/installer.md)). By hand, on Debian/Ubuntu:

1. Check that the helper, the app's `public/` directory and every directory above them are owned by root and writable by nobody else. Whoever can change the helper is root, and the helper refuses a web root the web user could change:

   ```bash
   namei -l /var/www/ipam/bin/provision-domain.sh /var/www/ipam/public/index.php
   ```

   Every line must show owner `root` and no `w` for group or others (`drwxr-xr-x root root`, `-rwxr-xr-x root root`).

2. Install the narrow sudoers rule (lets `www-data` run **only** the provisioning helper as root, and only with `add`, `renew` or `remove`):

   ```bash
   sudo install -o root -g root -m 0440 deploy/ipam-provision.sudoers /etc/sudoers.d/ipam-provision
   sudo visudo -c
   ```

   Edit the path or user in that file if you did not install to `/var/www/ipam` or PHP-FPM does not run as `www-data`. It reads:

   ```text
   Cmnd_Alias ROXIPAM_PROVISION = /var/www/ipam/bin/provision-domain.sh add *, \
                                  /var/www/ipam/bin/provision-domain.sh renew *, \
                                  /var/www/ipam/bin/provision-domain.sh remove *
   www-data ALL=(root) NOPASSWD: ROXIPAM_PROVISION
   ```

3. Make the helper executable and install certbot:

   ```bash
   sudo chmod 0755 /var/www/ipam/bin/provision-domain.sh
   sudo apt install -y certbot
   ```

4. Set these in `.env`:

   ```ini
   PROVISION_ENABLED=true
   PROVISION_WEBROOT=/var/www/ipam/public
   PROVISION_FPM=unix:/run/php/php8.3-fpm.sock
   PROVISION_LE_EMAIL=you@example.com
   PROVISION_HELPER=/var/www/ipam/bin/provision-domain.sh
   PROVISION_LISTEN_ADDR=
   PROVISION_LISTEN_ADDR6=
   ```

   - `PROVISION_WEBROOT`: the app's document root (your nginx `root`). It must be root-owned and hold `index.php`.
   - `PROVISION_FPM`: what the generated config puts in `fastcgi_pass`: a socket under `/run` or `/var/run` ending in `.sock` (like `unix:/run/php/php8.3-fpm.sock`), or `127.0.0.1:<port>`.
   - `PROVISION_LE_EMAIL`: certbot's expiry-notice email; blank registers without one. An address the helper does not accept as a plain email makes Provision fail with "invalid --email".
   - `PROVISION_HELPER`: absolute path of the helper; must match the sudoers rule exactly.
   - `PROVISION_LISTEN_ADDR` / `PROVISION_LISTEN_ADDR6`: leave blank. The provisioner then copies the bind address your other nginx sites use (for example `listen 192.0.2.10:80;`). This matters because nginx matches the most specific `listen` address before `server_name`: if your other sites are bound to an IP and a new one used plain `listen 80`, requests would hit the wrong site (wrong certificate, odd redirects). Set them only to force a specific address.

5. Restart PHP-FPM. The buttons appear.

With provisioning off, Provision and Cert are hidden and Unmap only removes the database row and per-domain branding; you manage nginx and certbot yourself with the generator.

#### How the helper stays safe

The only privileged entry point is `bin/provision-domain.sh`, and it treats its caller (the web server user) as hostile:

- It takes plain values only: `add <domain> --root <dir> --fpm <socket> [--email <addr>] [--listen4 <ip>] [--listen6 <ip>]`, `renew <domain> [--email <addr>]`, `remove <domain>`. Each value is checked against a strict pattern (no spaces, `;`, braces or quotes can reach nginx), unknown or repeated options are refused, and the web root must be a root-owned directory holding `index.php`.
- It writes the nginx config **itself** from its own template. It never reads a file or path the caller names, so the web user cannot get a config of its choosing (an `access_log` into `/etc/cron.d`, say) loaded by root.
- `renew` and `remove` only act on domains it provisioned (its `ipam-<domain>.conf` exists), so they cannot delete or hammer another site's certificate.
- certbot gets the email as one quoted argument after a strict email check, so it cannot carry certbot options.
- Its scratch files (nginx test output, certbot log) live in a directory made with `mktemp -d` (mode 0700) for each run and removed at exit; nothing uses a fixed name in `/tmp`.
- It runs `nginx -t` before every reload and rolls the site file back if the test fails, so a bad config cannot take nginx down. That is a last check, not the security boundary.
- The sudoers rule lets the web user run only this helper, and only with `add`, `renew` or `remove`.

`scripts/check-server-security.sh` attacks the helper and its sudoers rule as `www-data` in a container with real nginx and sudo (see [Testing](../developers/testing.md)).

## Permissions

`branding` read shows the page; `branding` write saves and resets. Mapping domains, per-domain branding, the nginx generator and provisioning are super-admin only.
