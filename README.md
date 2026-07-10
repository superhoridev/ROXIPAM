# Acme Hosting IPAM — PHP Edition

A self-hosted IP Address Management system: subnet and IP tracking, a
confidence-scored network scanner (nmap + TCP/ICMP + RIPE Atlas), ping
monitoring, IP history, audit logging, API keys, role-based access, Virtualizor
sync, and a white-label admin panel.

This is a PHP rewrite of the original Node.js/Express application. The compiled
frontend (a Next.js single-page app) is served unchanged, so the existing
dashboard works as-is against the new backend. Data lives in MySQL/MariaDB
instead of SQLite.

There are two ways to run it:

- **Bare metal / VM** with nginx + PHP-FPM and systemd services — full walkthrough below.
- **Docker Compose** — the whole stack (app, database, scan worker, ping monitor) in one command.

Both are documented in full. Use whichever you prefer.

---

## Contents

- [What changed from the Node version](#what-changed-from-the-node-version)
- [Requirements](#requirements)
- [Installation — bare metal (nginx + PHP-FPM + systemd)](#installation--bare-metal-nginx--php-fpm--systemd)
- [Installation — Docker Compose](#installation--docker-compose)
- [Importing existing data (SQLite to MySQL)](#importing-existing-data-sqlite-to-mysql)
- [Rebranding (white-label) panel](#rebranding-white-label-panel)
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
| Rebranding | none | `/admin` panel (name, colours, logo, favicon) |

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

## Installation — bare metal (nginx + PHP-FPM + systemd)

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
DB_DATABASE=acme_ipam
DB_USERNAME=acme_ipam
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
CREATE DATABASE acme_ipam CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'acme_ipam'@'127.0.0.1' IDENTIFIED BY 'the password from .env';
GRANT ALL PRIVILEGES ON acme_ipam.* TO 'acme_ipam'@'127.0.0.1';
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

    location /_next/ {
        alias /var/www/ipam/frontend/out/_next/;
        expires 1y;
        add_header Cache-Control "public, immutable";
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
- The SPA build lives in `frontend/out/` (outside the web root) and is served by
  the app. The `location /_next/` block lets nginx serve those immutable,
  content-hashed assets directly for speed; everything else goes through the
  front controller. Do not add a static alias for `/logo.png` or `/favicon.ico`
  — those must pass through PHP so the rebranding panel can override them.
- The live scan output and traceroute endpoints stream their responses and send
  `X-Accel-Buffering: no`, so nginx does not buffer them. No extra config needed.

### 10. Install the systemd services (worker + ping monitor)

Background scanning runs outside the web process. Without the worker running,
scans are queued but never execute. The ping monitor is the same idea for uptime
checks. Create both units.

`/etc/systemd/system/ipam-worker.service`:

```ini
[Unit]
Description=ACME IPAM scan worker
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
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/ipam-ping-monitor.service`:

```ini
[Unit]
Description=ACME IPAM ping monitor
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

## Installation — Docker Compose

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

## Importing existing data (SQLite to MySQL)

Migrate your production data from the old SQLite database into MySQL. The importer
ensures the schema exists (without seeding), clears existing rows so the import
replaces the target, then copies every table in FK-safe order, preserving primary
keys and normalising timestamps. It is idempotent — re-running it re-imports
cleanly. It needs the `pdo_sqlite` extension.

**Your original SQLite database is bundled with this package at `data/acme.db`.**
Because that is the importer's default path, you can run it with no arguments.

**Bare metal:**

```bash
php database/import_sqlite.php
```

To import a different file, pass its path:
`php database/import_sqlite.php /path/to/acme.db` (or set the `SQLITE_PATH` env var).

Once you have imported successfully you can delete the bundled copy:
`rm data/acme.db`.

**Docker:** the database ships inside the image, so import it directly:

```bash
docker compose exec app php database/import_sqlite.php data/acme.db
```

To import a file from elsewhere on the host instead:

```bash
docker compose cp /path/to/acme.db app:/tmp/acme.db
docker compose exec app php database/import_sqlite.php /tmp/acme.db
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
users — log in with your existing credentials.

---

## Rebranding (white-label) panel

Browse to `/admin` and sign in with an admin account. You can change:

- Site name and tagline (browser tab, login screen, top bar)
- Primary and accent colours (with live preview)
- Logo and favicon uploads (PNG/JPG/SVG/WEBP/ICO, max 3 MB)

Changes apply immediately with no rebuild. Uploaded images are served at the same
paths the frontend already requests (`/logo.png`, `/favicon.ico`), and branding
text and colours are exposed to the SPA at `GET /api/branding`. "Reset to
defaults" restores the original identity and removes uploaded images.

---

## Configuration reference

All configuration is in `.env` (see `.env.example`). Key settings:

- `APP_ENV`, `APP_DEBUG` — set `APP_DEBUG=true` to include stack traces in error responses.
- `APP_PORT` — port the built-in server / container listens on.
- `SESSION_SECRET` — set to a long random string in production.
- `SESSION_LIFETIME`, `SESSION_COOKIE` — session cookie tuning.
- `DB_HOST`, `DB_PORT`, `DB_DATABASE`, `DB_USERNAME`, `DB_PASSWORD`, `DB_CHARSET` — database connection.
- `NMAP_PATH`, `MTR_PATH`, `PING_PATH` — tool locations for the worker.
- `SCAN_CHUNK_SIZE` — IPs per nmap invocation.
- `WORKER_POLL_SECONDS` — how often the worker checks the queue.
- `STUCK_SCAN_TIMEOUT_MIN` — a running job older than this is auto-failed.
- `CORS_ORIGINS` — comma-separated allowed origins for the dev SPA.
- `VIRTUALIZOR_n_NAME` / `_IP` / `_KEY` / `_PASS` — one block per Virtualizor server, numbered from 1. Leave blank to disable sync.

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

```
ipam/
├── public/                 web root: index.php front controller, .htaccess, assets, uploads
├── src/
│   ├── Controllers/        one controller per API area (~20)
│   ├── Scanner/            Scanner, UdpScanner, RipeAtlas
│   ├── Support/            Database, Auth, Http, Settings, Branding, Spa, IpUtils, and so on
│   ├── views/              admin panel: layout, login, branding
│   └── routes.php          route table
├── bin/                    worker.php, ping-monitor.php (CLI daemons)
├── database/               schema.sql, migrate.php, import_sqlite.php
├── data/                   bundled acme.db (your original SQLite data, for import)
├── frontend/out/           compiled SPA, served by the app
├── bootstrap.php           autoload, environment, paths
├── composer.json
├── Dockerfile
└── docker-compose.yml
```
