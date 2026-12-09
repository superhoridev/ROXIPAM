# ROXIPAM - PHP Edition

A self-hosted IP Address Management system: subnet and IP tracking, a
confidence-scored network scanner (nmap + TCP/ICMP + RIPE Atlas), ping
monitoring, IP history, audit logging, API keys, role-based access, Virtualizor
sync, and a white-label admin panel.

This is a PHP rewrite of the original Node.js/Express application. The frontend
is server-rendered PHP with a vanilla-JS layer that talks to the JSON API, so
there is no Node build step and nothing to compile. Data lives in MySQL/MariaDB
instead of SQLite.

There are two ways to run it:

- **Bare metal / VM** with nginx + PHP-FPM and systemd services - full walkthrough below.
- **Docker Compose** - the whole stack (app, database, scan worker, ping monitor) in one command.

Both are documented in full. Use whichever you prefer.

---

## Contents

- [What changed from the Node version](#what-changed-from-the-node-version)
- [Requirements](#requirements)
- [Installation - bare metal (nginx + PHP-FPM + systemd)](#installation--bare-metal-nginx--php-fpm--systemd)
- [Installation - Docker Compose](#installation--docker-compose)
- [Scan types and custom scans](#scan-types-and-custom-scans)
- [Importing existing data (SQLite to MySQL)](#importing-existing-data-sqlite-to-mysql)
- [Rebranding (white-label)](#rebranding-white-label)
- [Virtualizor integration (optional)](#virtualizor-integration-optional)
- [Role permissions (ACL)](#role-permissions-acl)
- [Configuration reference](#configuration-reference)
- [Updating](#updating)
- [Security notes](#security-notes)
- [Project structure](#project-structure)

---

## What changed from the Node version

| Area | Original | This port |
|------|----------|-----------|
| Runtime | Node.js / Express | PHP 8.1+ (front controller + bramus/router) |
| Database | SQLite (better-sqlite3) | MySQL 8+ / MariaDB 10.5+ (PDO) |
| Config | mixed / hard-coded | `.env` via vlucas/phpdotenv |
| Background scans | in-process scheduler | `bin/worker.php` (CLI daemon, pcntl concurrency) |
| Ping monitor | in-process | `bin/ping-monitor.php` (CLI daemon) |
| Rebranding | none | in-app **Branding** page (name, colours, logo, favicon) |

Fixes and hardening carried over during the rewrite:

- **API keys now authenticate.** The original hashed new keys with bcrypt but
  looked them up by SHA-256, so keys created in the panel never worked. Both
  paths now use SHA-256, which is also correct for an indexed equality lookup.
- **Virtualizor credentials moved to `.env`.** Server IPs, API keys and passwords
  were hard-coded in the old `virtualizor.js`; they are now `VIRTUALIZOR_*` env vars.
- **No shell interpolation in scans.** `nmap`, `mtr` and `ping` are launched with
  argument arrays via `proc_open` (no shell), and target IPs are validated first.

---

## Requirements

- PHP **8.1 or newer** with these extensions: `pdo_mysql`, `mysqli`, `sockets`
  (UDP game-server probe), `curl` (RIPE Atlas / Virtualizor), `mbstring`.
  `pdo_sqlite` is required **only** to import the old SQLite database.
- MySQL **8+** or MariaDB **10.5+**
- Composer
- nginx (or Apache) and PHP-FPM
- On the host that runs the scan worker: `nmap`, `mtr` (`mtr-tiny`) and `ping`
  (`iputils-ping`)

---

## Installation - bare metal (nginx + PHP-FPM + systemd)

This walkthrough assumes Debian or Ubuntu, an install path of `/var/www/ipam`,
and that the app runs as the `www-data` user. Adjust to taste.

### 1. Install system packages

```bash
sudo apt update
sudo apt install -y nginx mariadb-server \
  php8.3-fpm php8.3-cli php8.3-mysql php8.3-curl php8.3-mbstring \
  php8.3-xml php8.3-sockets php8.3-sqlite3 \
  nmap mtr-tiny iputils-ping unzip git curl
```

The `php8.3-sockets` extension powers the UDP game-server probe; `php8.3-sqlite3`
is only needed to import the old SQLite database and can be omitted otherwise.
`fileinfo` (used to validate uploaded logos) ships enabled in `php8.3-common`,
which the packages above pull in.

Install Composer:

```bash
curl -sS https://getcomposer.org/installer | php
sudo mv composer.phar /usr/local/bin/composer
```

### 2. Get the code

```bash
sudo mkdir -p /var/www/ipam
sudo chown -R "$USER":"$USER" /var/www/ipam
# copy the project here, or extract the release archive:
tar -xzf ipam-php.tar.gz --strip-components=1 -C /var/www/ipam
cd /var/www/ipam
```

### 3. Install PHP dependencies

```bash
composer install --no-dev --optimize-autoloader
```

### 4. Configure the environment

```bash
cp .env.example .env
```

Edit `.env` and set at least:

```
APP_ENV=production
APP_URL=https://ipam.example.com
SESSION_SECRET=<a long random string>
DB_HOST=127.0.0.1
DB_DATABASE=roxy_ipam
DB_USERNAME=roxy_ipam
DB_PASSWORD=<a strong password>
```

Generate a session secret with `openssl rand -hex 32`.

### 5. Set up the database

Installing `mariadb-server` usually starts it, but make sure it is enabled on
boot, then secure it:

```bash
sudo systemctl enable --now mariadb
sudo mysql_secure_installation
```

`mysql_secure_installation` is interactive: set a root password (or keep unix
socket auth), and answer "yes" to removing anonymous users, disallowing remote
root login, removing the test database, and reloading privileges.

MariaDB defaults are fine for this app (the schema is `utf8mb4` and InnoDB). No
`my.cnf` changes are required for a standard install. If MariaDB and the app run
on different hosts, bind MariaDB to the right address in
`/etc/mysql/mariadb.conf.d/50-server.cnf` (`bind-address`) and grant the app user
from the app host instead of `127.0.0.1`.

Create the database and application user (use the password you put in `.env`):

```bash
sudo mysql <<'SQL'
CREATE DATABASE roxy_ipam CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'roxy_ipam'@'127.0.0.1' IDENTIFIED BY 'the password from .env';
GRANT ALL PRIVILEGES ON roxy_ipam.* TO 'roxy_ipam'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL
```

### 6. Create the schema and seed defaults

```bash
php database/migrate.php
```

This creates all tables and seeds the default admin (`admin` / `admin`), default
settings and default tags. To migrate your existing SQLite data instead of
starting empty, see [Importing existing data](#importing-existing-data-sqlite-to-mysql).

### 7. Set permissions

The web server writes to `storage/` (rate-limit cache) and
`public/uploads/branding/` (uploaded logos):

```bash
sudo chown -R www-data:www-data /var/www/ipam/storage /var/www/ipam/public/uploads
```

### 8. Obtain a TLS certificate

```bash
sudo apt install -y certbot python3-certbot-nginx
sudo certbot certonly --nginx -d ipam.example.com
```

If you do not have a domain or certificate yet, you can run HTTP-only by keeping
only the first `server` block from the nginx config below (pointed at the app
root) and removing the SSL block.

### 9. Configure nginx

Create `/etc/nginx/sites-available/ipam` with the following. Replace every
`ipam.example.com` with your domain (or IP), and confirm the PHP-FPM socket path
matches your installed version (`ls /run/php/`).

```nginx
server {
    listen 80;
    server_name ipam.example.com;
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name ipam.example.com;

    root /var/www/ipam/public;
    index index.php;

    access_log /var/log/nginx/ipam.app-access.log;
    error_log  /var/log/nginx/ipam.app-error.log error;

    client_max_body_size 100m;
    client_body_timeout 120s;

    sendfile off;

    ssl_certificate /etc/letsencrypt/live/ipam.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/ipam.example.com/privkey.pem;
    ssl_session_cache shared:SSL:10m;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384";
    ssl_prefer_server_ciphers on;

    add_header X-Content-Type-Options nosniff;
    add_header X-XSS-Protection "1; mode=block";
    add_header X-Robots-Tag none;
    add_header Content-Security-Policy "frame-ancestors 'self'";
    add_header X-Frame-Options DENY;
    add_header Referrer-Policy same-origin;

    location /assets/ {
        alias /var/www/ipam/public/assets/;
        expires 7d;
        add_header Cache-Control "public";
        access_log off;
    }

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        fastcgi_split_path_info ^(.+\.php)(/.+)$;
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param PHP_VALUE "upload_max_filesize = 100M \n post_max_size=100M";
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param HTTP_PROXY "";
        fastcgi_intercept_errors off;
        fastcgi_buffer_size 16k;
        fastcgi_buffers 4 16k;
        fastcgi_connect_timeout 300;
        fastcgi_send_timeout 300;
        fastcgi_read_timeout 300;
    }

    location ~ /\.ht {
        deny all;
    }
}
```

Enable it and reload:

```bash
sudo ln -s /etc/nginx/sites-available/ipam /etc/nginx/sites-enabled/ipam
sudo nginx -t && sudo systemctl reload nginx
```

Notes specific to this app:

- The document root is `public/`; every request is routed through
  `public/index.php`.
- The frontend is server-rendered PHP. Page views live in `src/views/app/` and
  the CSS/JS live in `public/assets/` (`app.css`, `app.js`, and one file per page
  under `public/assets/pages/`). Each page is a thin shell whose JavaScript calls
  the JSON API. The `location /assets/` block lets nginx serve those static files
  directly for speed; everything else goes through the front controller. Do not
  add a static alias for `/logo.png` or `/favicon.ico` - those must pass through
  PHP so the rebranding panel can override them.
- The live scan output and traceroute endpoints stream their responses and send
  `X-Accel-Buffering: no`, so nginx does not buffer them. No extra config needed.

### 10. Install the systemd services (worker + ping monitor)

Background scanning runs outside the web process. Without the worker running,
scans are queued but never execute. The ping monitor is the same idea for uptime
checks. Create both units.

`/etc/systemd/system/ipam-worker.service`:

```ini
[Unit]
Description=ROXIPAM scan worker
After=network-online.target mariadb.service
Wants=network-online.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/var/www/ipam
ExecStart=/usr/bin/php /var/www/ipam/bin/worker.php
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=30
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
```

### Privileged scans (SYN, OS detection, ICMP ping)

The preset scans (Quick, Standard, Deep) use a TCP connect scan (`-sT`) and do
not need elevated privileges. A Custom scan that selects a raw technique (SYN,
ACK, FIN, Null, Xmas), OS detection (`-O`), or ICMP/TCP host discovery needs raw
socket access, and nmap will otherwise print "You are not root" and quit.

The worker runs as `www-data`. There are two verified ways to enable privileged
scans; pick one.

**Option A - Linux capabilities (recommended, no sudo).** Grant the nmap binary
the capabilities it needs:

```bash
sudo apt install -y libcap2-bin
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)
getcap $(which nmap)   # should print the three capabilities
```

That is all that is required. When a scan uses a privileged option, the worker
automatically adds nmap's `--privileged` flag so nmap uses the granted
capabilities instead of checking for a root uid. Preset scans run without it.
Leave `NMAP_SUDO=false` (the default) for this mode. If nmap lives at a
non-standard path, set `NMAP_PATH` in `.env` and run `setcap` against that same
path.

**Option B - sudo mode.** If you would rather use sudo (both methods are
verified to work), the important thing is that the worker unit must **not** set
`AmbientCapabilities`. That directive forces `NoNewPrivileges=yes`, and under
`NoNewPrivileges` sudo cannot elevate and fails with "sudo: unable to change to
root gid: Operation not permitted" / "error initializing audit plugin
sudoers_audit". This is the single most common reason sudo scans fail.

Steps:

1. Add a scoped, passwordless sudoers rule for nmap only:

   ```bash
   echo 'www-data ALL=(root) NOPASSWD: /usr/bin/nmap' | sudo tee /etc/sudoers.d/ipam-nmap
   sudo chmod 440 /etc/sudoers.d/ipam-nmap
   sudo visudo -c -f /etc/sudoers.d/ipam-nmap   # should print "parsed OK"
   ```

2. Set `NMAP_SUDO=true` in `.env` (and `SUDO_PATH` if sudo is not at
   `/usr/bin/sudo`). The worker will run `sudo -n nmap ...`.

3. Edit `/etc/systemd/system/ipam-worker.service` and **remove** these two
   lines, then `sudo systemctl daemon-reload && sudo systemctl restart
   ipam-worker`:

   ```ini
   AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
   CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
   ```

   With sudo mode, nmap runs as real root so it does not need those
   capabilities. If you want the extra hardening back, you can instead keep the
   worker unprivileged and add `NoNewPrivileges=no` explicitly, but the simplest
   working setup is just to drop the two lines above.

Do not enable both Option A capabilities and Option B sudo at once. Pick one.

If you configure neither, preset scans still work; only the privileged custom
options fail with the "not root" message.

`/etc/systemd/system/ipam-ping-monitor.service`:

```ini
[Unit]
Description=ROXIPAM ping monitor
After=network-online.target mariadb.service
Wants=network-online.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/var/www/ipam
ExecStart=/usr/bin/php /var/www/ipam/bin/ping-monitor.php
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW

[Install]
WantedBy=multi-user.target
```

Enable and start them:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ipam-worker ipam-ping-monitor
sudo journalctl -u ipam-worker -f
```

Details worth knowing:

- `KillMode=mixed` and `TimeoutStopSec=30` let the worker catch `SIGTERM` and
  finish in-flight child scans before systemd stops the rest of the group.
- `CAP_NET_RAW` covers ICMP ping on hardened or minimal hosts. On a standard
  Debian/Ubuntu box `/bin/ping` already carries that file capability, so the two
  cap lines are belt-and-braces. `nmap -sT`, the UDP probe and `mtr` need nothing
  special.
- Do not point systemd's `EnvironmentFile` at `.env`. The app loads `.env`
  itself; just make sure `.env` is readable by `www-data`.

### 11. First login

Browse to your domain and sign in with `admin` / `admin`. Change the password
immediately from the user menu.

---

## Installation - Docker Compose

The compose stack runs four services: the app (Apache + PHP), MariaDB, the scan
worker, and the ping monitor. The app image already contains nmap, mtr and ping.

### 1. Configure

```bash
cp .env.example .env
```

Set `SESSION_SECRET`, `DB_PASSWORD`, and a `DB_ROOT_PASSWORD` in `.env`. Leave
`DB_HOST` as-is; compose overrides it to the `db` service for the containers.

### 2. Start

```bash
docker compose up -d --build
```

The app comes up on `http://localhost:8080` (override with `APP_PORT`). The `app`
service runs `database/migrate.php` on start, so the schema and default admin are
created automatically. Sign in with `admin` / `admin` and change the password.

### 3. Watch the workers

```bash
docker compose logs -f worker ping-monitor
```

### Scanning your LAN from a container

On the default bridge network the worker can reach routable hosts but not your
local subnet. To scan the LAN, put the worker on the host network by adding this
to the `worker` service in `docker-compose.yml`:

```yaml
    network_mode: "host"
```

Host networking removes service-name DNS, so the worker can no longer reach the
database as `db`. Point it at the host instead: set `DB_HOST=127.0.0.1` for that
service and publish MariaDB by adding `ports: ["3306:3306"]` to the `db` service
(or run MariaDB on the host). If scans sit in `pending` forever after switching
to host networking, this database-reachability change is almost always why.

### Put a TLS reverse proxy in front (optional)

The container serves plain HTTP on `APP_PORT`. For public deployments, run nginx
on the host (or another container) as an HTTPS reverse proxy to
`http://127.0.0.1:8080` using the same certificate and security-header setup as
the bare-metal nginx config above.

---

## Scan types and custom scans

The Scan page offers four scan types. Quick, Standard, and Deep are presets with
fixed port sets and detection levels. Custom exposes a builder where every nmap
parameter is a typed field, a toggle, or a dropdown:

- Scan technique (dropdown): TCP Connect, SYN, ACK, FIN, Null, or Xmas. The raw
  socket techniques (SYN/ACK/FIN/Null/Xmas) need the worker to have CAP_NET_RAW.
- Timing template (dropdown): T0 through T5.
- Host discovery (dropdown): skip (-Pn), ICMP, TCP SYN, or TCP ACK ping.
- Port selection (dropdown): common, service, web, database, game, top 100, top
  1000, or all 65535.
- Custom ports (typed): a comma-separated list of ports and ranges such as
  `22,80,443,8000-8100` that overrides the port dropdown when set.
- Flags (toggles): service/version detection (-sV), OS detection (-O), and no
  DNS resolution (-n).
- Version intensity (slider), host timeout, and max retries (typed).

A live preview shows the exact nmap command as you build it. Every value is
validated server-side against a strict allowlist before it reaches nmap: only
known flags, valid port numbers and ranges, and clamped numeric bounds are
accepted, so no arbitrary arguments or shell input can be injected. Arguments are
passed to nmap as an argument array (never a shell string).

Every completed scan stores a result summary (hosts found, open ports, OS
breakdown, per-host detail). Open it from the Info button on any row in Recent
Scans; the details dialog has Overview, Results, and Parameters tabs.

---

## Importing existing data (SQLite to MySQL)

Migrate your production data from the old SQLite database into MySQL. The importer
ensures the schema exists (without seeding), clears existing rows so the import
replaces the target, then copies every table in FK-safe order, preserving primary
keys and normalising timestamps. It is idempotent - re-running it re-imports
cleanly. It needs the `pdo_sqlite` extension.

**Your original SQLite database is bundled with this package in the `data/` directory.**
Because the importer looks there by default, you can run it with no arguments.

**Bare metal:**

```bash
php database/import_sqlite.php
```

To import a different file, pass its path:
`php database/import_sqlite.php /path/to/legacy.db` (or set the `SQLITE_PATH` env var).

Once you have imported successfully you can delete the bundled copy:
`rm data/*.db`.

**Docker:** the database ships inside the image, so import it directly:

```bash
docker compose exec app php database/import_sqlite.php
```

To import a file from elsewhere on the host instead:

```bash
docker compose cp /path/to/legacy.db app:/tmp/legacy.db
docker compose exec app php database/import_sqlite.php /tmp/legacy.db
```

Example output:

```
  ip_addresses       80 rows
  scan_jobs          991 rows
  ip_history         1449 rows
  ping_history       40320 rows
  ...
Import complete. 44052 rows across 15 tables.
```

After importing, the default `admin` / `admin` account is replaced by your real
users - log in with your existing credentials.

---

## Rebranding (white-label)

Open **Branding** in the sidebar (admin only). It is part of the main app and
shares your login, styled in the same theme as the rest of the interface. You can
change:

- Site name and tagline (browser tab, login screen, sidebar)
- Login subtitle and footer text
- Primary and accent colours (with live preview)
- Logo and favicon uploads (PNG/JPG/SVG/WEBP/ICO, max 3 MB)

Changes apply immediately with no rebuild. Uploaded images are served at the same
paths the frontend already requests (`/logo.png`, `/favicon.ico`), and branding
text and colours are exposed to the SPA at `GET /api/branding`. "Reset to
defaults" restores the original identity and removes uploaded images.

### Multi-domain white-labeling (one install, many brands)

The **Branding** page has a **Domains** section. Add every domain this single
install answers on (for example `ipam.example.com` and `ipam.example.com`). The
same database, the same IPs, the same everything - only the branding and the URL
differ per domain.

Pick which profile you are editing with the **Editing** dropdown at the top of
the page: **Default** applies to every domain, and each domain can override any
field. Fields left blank on a domain profile fall back to Default. Branding is
resolved per request from the incoming `Host` header, so a visitor on
`ipam.example.com` sees that domain's name, colours, logo and favicon, while
`ipam.example.com` sees its own. Per-domain logos and favicons are stored separately.

For this to work behind nginx, the real `Host` header must reach PHP. The
generated config (below) already includes `fastcgi_param HTTP_HOST $host;` - keep
that line if you hand-write your own config.

There are two ways to wire up a new domain's nginx + TLS: the **nginx config
generator** (you download a config and run certbot yourself) or **one-click
auto-provisioning** (the panel does it for you). Both are described below.
Domains can also be removed - along with their nginx config and certificate when
auto-provisioning is on - from the same list.

### Nginx config generator

The **Nginx Config Generator** on the Branding page emits a ready-to-use nginx
configuration for all your domains: an HTTP-to-HTTPS redirect block and a TLS
server block per domain (PHP-FPM via `fastcgi_pass`), plus the exact `certbot`
commands to issue Let's Encrypt certificates. Set the web root, the PHP-FPM
socket/port and your Let's Encrypt email, then download `ipam-nginx.conf`.

### One-click auto-provisioning (optional)

If you enable it, three buttons appear next to each domain in the **Domains**
list (and a "Provision now" checkbox when adding one), each running the whole
flow for you from the panel:

- **Provision** - writes the nginx site file to `sites-available`, symlinks it
  into `sites-enabled`, obtains a Let's Encrypt certificate with certbot, and
  reloads nginx. Safe to click again on an existing domain (idempotent); it keeps
  the existing certificate if one is already valid.
- **Regen cert** - force-regenerates the Let's Encrypt certificate immediately
  (`certbot --force-renewal`) and reloads nginx. Use this if a certificate is
  broken or you want to reissue it. It counts against Let's Encrypt rate limits,
  so do not click it repeatedly.
- **Remove** - deletes everything for that domain: the nginx site file and
  symlink, the Let's Encrypt certificate (via `certbot delete` plus removal of
  the `live`, `archive` and `renewal` files), the per-domain branding, and the
  domain row in the database. Your IPs and all other data are untouched. nginx is
  reloaded afterwards.

This executes privileged system commands from the web app, so it is **off by
default** and gated behind an explicit sudoers grant. To enable it on
Debian/Ubuntu:

1. Install the tightly-scoped sudoers rule (grants `www-data` NOPASSWD on **only**
   the provisioning helper, nothing else):

   ```
   sudo cp deploy/ipam-provision.sudoers /etc/sudoers.d/ipam-provision
   sudo chmod 0440 /etc/sudoers.d/ipam-provision
   sudo visudo -c
   ```

   Adjust the path/user in that file if you did not install to `/var/www/ipam` or
   your PHP-FPM pool does not run as `www-data`.

2. Make the helper executable and ensure certbot is installed:

   ```
   sudo chmod +x /var/www/ipam/bin/provision-domain.sh
   sudo apt install -y certbot
   ```

3. Set the provisioning variables in `.env`:

   ```
   PROVISION_ENABLED=true
   PROVISION_WEBROOT=/var/www/ipam/public
   PROVISION_FPM=unix:/run/php/php8.3-fpm.sock
   PROVISION_LE_EMAIL=you@example.com
   PROVISION_HELPER=/var/www/ipam/bin/provision-domain.sh
   PROVISION_LISTEN_ADDR=
   PROVISION_LISTEN_ADDR6=
   ```

   - `PROVISION_WEBROOT` is the app document root (matches your nginx `root`).
   - `PROVISION_FPM` is the PHP-FPM socket or address the generated config uses in
     `fastcgi_pass` (e.g. `unix:/run/php/php8.3-fpm.sock` or `127.0.0.1:9000`).
   - `PROVISION_LE_EMAIL` is the email certbot registers for expiry notices. Leave
     it blank to register without an email.
   - `PROVISION_HELPER` is the absolute path to the helper script; it must match
     the path in the sudoers rule exactly.
   - `PROVISION_LISTEN_ADDR` / `PROVISION_LISTEN_ADDR6` control which address the
     generated server blocks bind to. Leave both blank and the provisioner
     auto-detects it: if your other nginx sites bind to a specific IP (for example
     `listen 192.0.2.144:80;`), new domains bind to the same IP so nginx routes
     them correctly. Set these only to force a specific bind address and override
     the auto-detection. This matters because nginx matches the most specific
     `listen` address before it looks at `server_name`; if existing blocks are
     IP-bound and a new block uses the wildcard `listen 80`, requests to that IP
     hit the existing block instead of the new one (you would get the wrong
     certificate or an unexpected redirect). Auto-detection prevents that.

4. Restart PHP-FPM. The Provision, Regen cert and Remove controls now appear.

The single privileged entry point is `bin/provision-domain.sh`, which accepts
exactly three actions - `add`, `renew`, `remove` - and nothing else. Safety
properties baked into it: it validates its own domain argument against a strict
regex before touching anything (so a compromised web process cannot inject
shell), it runs `nginx -t` before every reload and rolls the site file back if
the test fails (so a bad config cannot take nginx down), and every action is
idempotent. Certbot needs DNS for the domain already pointing at the server and
port 80 reachable; if the cert cannot be issued during Provision the domain is
still served over HTTP and you can retry once DNS propagates. Every
provision, renewal and removal is written to the audit log
(`domain.provision`, `domain.renew_cert`, `domain.deprovision`, `domain.delete`).

Certificate auto-renewal for issued certs is handled by certbot's own systemd
timer (installed with the certbot package); the Regen cert button is only for
forcing an immediate reissue. Verify the timer with `certbot renew --dry-run`.

If auto-provisioning is left disabled, the Provision and Regen cert controls are
hidden, Remove only deletes the database row and branding (it does not touch
nginx or certificates), and you manage nginx config and certbot yourself using
the config generator.

---

## Virtualizor integration (optional)

If you run Virtualizor hypervisors, ROXIPAM can pull VPS data into the IP
inventory and give admins a one-click SSO button into the Virtualizor panel.

### What it does

- **Sync:** for each configured server, the app lists the VPSes over the Admin
  API and files each VPS IP into whichever subnet's CIDR contains it (status,
  hostname, OS, VM ID, and the owning server name are recorded). Sync appends and
  updates in place; it never creates duplicates. IPs outside every configured
  subnet are skipped and counted in the result.
- **Admin SSO:** on an IP that is linked to a VPS, an admin sees a button that
  opens a Virtualizor admin session in a new tab (via the Admin API `act=sso`
  call). This logs you into the Virtualizor panel itself. The button is
  **admin-only** by design: Virtualizor's admin SSO logs in as the API key owner
  (an administrator), so it is gated server-side with an admin check and hidden in
  the UI for non-admins.

### Setup

1. In the Virtualizor master admin panel, go to **Configuration > API
   Credentials** (or **Server Info** on older builds) and create an **Admin API**
   key + password pair. Note them.

2. Give that API key the ACL permissions it needs:
   - `vs` (List Virtual Servers) - required for sync.
   - `sso` (Single Sign On) - required for the SSO button.

3. If the API key has an **IP restriction**, add the IPAM server's outbound IP to
   the allow list. If the key is restricted and your server's IP is not listed,
   both sync and SSO calls are rejected.

4. Add one block per server to `.env`, numbered from 1:

   ```
   VIRTUALIZOR_1_NAME=Virt-2
   VIRTUALIZOR_1_IP=virt2.example.com
   VIRTUALIZOR_1_KEY=your_admin_api_key
   VIRTUALIZOR_1_PASS=your_admin_api_pass

   VIRTUALIZOR_2_NAME=Virt-1
   VIRTUALIZOR_2_IP=virt1.example.com
   VIRTUALIZOR_2_KEY=...
   VIRTUALIZOR_2_PASS=...
   ```

   - `_NAME` is a label shown in the UI and recorded as the server each IP belongs
     to.
   - `_IP` is the hostname or IP the panel is reached at (no `https://`, no port).
     The integration always uses HTTPS on port 4085 (the Admin API port).
   - Slots are numbered 1 through 10; leave a block out to disable that server.

5. Restart PHP-FPM (or the container). The Virtualizor page in the app can now
   list servers and run a sync, and SSO buttons appear for admins on VPS-linked
   IPs.

Notes: the integration talks to the **Admin API on 4085**, not the enduser API on
4083. Self-signed panel certificates are accepted. If a plain "manage VPS" link
opens the wrong page on your Virtualizor version, set `VIRTUALIZOR_VPS_ACT`
(default `managevps`, some builds use `vpsmanage`). The SSO button logs you into
the panel; it does not deep-link to a specific VM.

---

## Role permissions (ACL)

The Permissions page (admin only, under Administration) controls what each role
can do, per resource, with three action levels:

- **Read** - view the resource.
- **Write** - create, edit, and delete.
- **Execute** - run actions like scans, traceroutes, Virtualizor SSO, and domain
  provisioning.

Resources cover subnets, IP addresses, scans, groups, tags, history, audit log,
ping monitor, network tools, custom ports, Virtualizor, settings, branding,
users, and API keys.

### How it works

- The **Admin** role always has full access and cannot be edited (it is locked in
  the UI and rejected server-side).
- The built-in **operator**, **viewer**, and **client** roles ship with sensible
  defaults that match the app's original behavior. You can change any of their
  Read/Write/Execute toggles and click Save.
- You can create **custom roles** with the New Role button, set their permissions,
  and assign users to them from the Users page. A custom role cannot be deleted
  while users are still assigned to it.
- Permission changes take effect immediately (no restart). Enforcement happens
  server-side on every API call, so hiding a nav item is not the security
  boundary; the API check is.

### Migration note

The permissions system adds two tables (`roles` and `role_permissions`). After
updating an existing install, run the migration to create them:

```
php database/migrate.php
```

The migration is idempotent and safe to run on a live database. Until it is run,
the app falls back to the built-in default permissions, so nothing breaks.

---

## Configuration reference

All configuration is in `.env` (see `.env.example`). Key settings:

- `APP_ENV`, `APP_DEBUG` - set `APP_DEBUG=true` to include stack traces in error responses.
- `APP_PORT` - port the built-in server / container listens on.
- `SESSION_SECRET` - set to a long random string in production.
- `SESSION_LIFETIME`, `SESSION_COOKIE` - session cookie tuning.
- `DB_HOST`, `DB_PORT`, `DB_DATABASE`, `DB_USERNAME`, `DB_PASSWORD`, `DB_CHARSET` - database connection.
- `NMAP_PATH`, `MTR_PATH`, `PING_PATH` - tool locations for the worker.
- `SCAN_CHUNK_SIZE` - IPs per nmap invocation.
- `WORKER_POLL_SECONDS` - how often the worker checks the queue.
- `STUCK_SCAN_TIMEOUT_MIN` - a running job older than this is auto-failed.
- `CORS_ORIGINS` - comma-separated allowed origins for the dev SPA.
- `VIRTUALIZOR_n_NAME` / `_IP` / `_KEY` / `_PASS` - one block per Virtualizor server, numbered from 1. Leave blank to disable sync. The `_IP` field accepts a hostname or an IP; use whatever your panel is reached at (for example `virt1.example.com`). The integration connects over HTTPS on port 4085 and authenticates with a Virtualizor **Admin API** key and password (generate these in the Virtualizor admin panel under API Credentials). Self-signed certificates are accepted.
- `VIRTUALIZOR_VPS_ACT` - the Virtualizor action used when building a plain "manage VPS" link (default `managevps`). If your Virtualizor version opens the VPS management page under a different action name, set it here (for example `vpsmanage`). Only lowercase letters and underscores are accepted.
- `PROVISION_ENABLED` - master switch for the one-click domain auto-provisioning feature (default `false`). See the auto-provisioning section for the full setup.
- `PROVISION_WEBROOT` - the app document root, used in the generated nginx config and as the certbot webroot parent.
- `PROVISION_FPM` - the PHP-FPM socket or address the generated config points `fastcgi_pass` at (for example `unix:/run/php/php8.3-fpm.sock` or `127.0.0.1:9000`).
- `PROVISION_LE_EMAIL` - email certbot registers for expiry notices; leave blank to register without one.
- `PROVISION_HELPER` - absolute path to `bin/provision-domain.sh`; must match the path in the sudoers rule exactly.
- `PROVISION_LISTEN_ADDR` / `PROVISION_LISTEN_ADDR6` - IP address the generated server blocks bind to. Leave blank to auto-detect from your existing nginx sites (recommended). See the auto-provisioning section for why this matters.

Virtualizor sync appends rather than replaces. An IP reported by a hypervisor
that already exists is updated in place (status, hostname, OS, manage link). An IP
that does not yet exist is added to whichever subnet's CIDR contains it. A
reported IP that falls outside every configured subnet is skipped and counted in
the sync result, since there is no subnet to file it under. Re-running a sync is
idempotent and never creates duplicate rows.

Runtime scanner behaviour (auto-scan interval, RIPE Atlas keys, ping monitor
toggle, concurrency limit, and so on) lives in the Settings table and is edited
from the app UI.

---

## Updating

**Bare metal:**

```bash
cd /var/www/ipam
# replace the code, then:
composer install --no-dev --optimize-autoloader
php database/migrate.php          # safe to re-run; only adds what is missing
sudo systemctl restart ipam-worker ipam-ping-monitor php8.3-fpm
```

**Docker:**

```bash
docker compose up -d --build
```

---

## Security notes

- Change the default `admin` password immediately after first login.
- Set a strong `SESSION_SECRET` and serve over HTTPS in production.
- The scan worker needs `CAP_NET_RAW` (or root) for ICMP ping. Grant only that
  capability rather than running the web app as root.
- Keep `.env` out of version control (it already is) and off the web root. The
  document root is `public/`, and the nginx config denies dotfiles.

---

## Project structure

The repository root is the deployable root: `composer.json` autoloads `App\`
from `src/`, and `public/` is the only directory served to the web.

```
ipam/
├── public/
│   ├── index.php           front controller: boot, security headers, static files, router
│   ├── .htaccess           Apache rewrite of every request to index.php
│   ├── assets/             app.css, app.js, pages/*.js, brand/ (default logo + favicon)
│   └── uploads/            uploaded branding images
├── src/
│   ├── Controllers/        one controller per API area, plus FrontendController
│   ├── Scanner/            Scanner, UdpScanner, ScanProfile, RipeAtlas
│   ├── Support/            Database, Auth, Acl, Http, Settings, Branding, IpUtils, and so on
│   ├── views/
│   │   ├── app/            server-rendered frontend: layout, login, one view per page
│   │   └── admin/          white-label admin panel: layout, login, branding
│   └── routes.php          route table (loaded by public/index.php)
├── bin/
│   ├── worker.php          scan queue daemon (pcntl fan-out)
│   ├── ping-monitor.php    ping monitor daemon
│   └── provision-domain.sh nginx + certbot helper called by auto-provisioning
├── database/
│   ├── schema.sql          MySQL schema
│   ├── migrate.php         creates/updates the schema and seeds defaults
│   └── import_sqlite.php   SQLite to MySQL importer
├── deploy/
│   └── ipam-provision.sudoers  sudoers rule for one-click domain provisioning
├── storage/
│   ├── cache/              generated files (writable)
│   └── logs/               application logs (writable)
├── data/                   optional SQLite file to import (not tracked)
├── bootstrap.php           composer autoload, .env loading, error settings, storage dirs
├── composer.json
├── Dockerfile
└── docker-compose.yml
```
