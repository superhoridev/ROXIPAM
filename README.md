# ROXIPAM - PHP Edition

A self-hosted IP Address Management system: subnet and IP tracking, a
confidence-scored network scanner (nmap + TCP/ICMP + RIPE Atlas), ping
monitoring, IP history, audit logging, API keys, role-based access, Virtualizor
sync, and a white-label admin panel.

This is a PHP rewrite of the original Node.js/Express application. The frontend
is server-rendered PHP with a vanilla-JS layer that talks to the JSON API, so
there is no Node build step and nothing to compile. Data lives in MySQL/MariaDB
instead of SQLite.

There are three ways to run it:

- **[Quick install](#quick-install)** - `install.sh` turns a fresh Ubuntu/Debian
  server into a working bare-metal install in one command, and upgrades it later.
- **Bare metal / VM** with nginx + PHP-FPM and systemd services - full walkthrough below
  (what the installer automates).
- **Docker Compose** - the whole stack (app, database, scan worker, ping monitor) in one command.

---

## Quick install

`install.sh` at the repository root installs everything the
[bare-metal walkthrough](#installation--bare-metal-nginx--php-fpm--systemd)
describes: nginx, PHP-FPM, MariaDB, Composer, nmap, mtr and certbot; a database
and user with a random password; `.env` with generated secrets; the schema; the
first admin; the nginx site; the `ipam-worker` and `ipam-ping-monitor` units;
and optionally a Let's Encrypt certificate. Running it again upgrades the
install in place.

**Supported:** Ubuntu 22.04, Ubuntu 24.04 and Debian 12, on x86_64 or aarch64,
with systemd. Anything else (including Rocky/Alma) is refused with a message;
follow the manual walkthrough there. PHP is the distro's own (8.1 on 22.04, 8.2 on
Debian 12, 8.3 on 24.04) unless a newer `phpX.Y-fpm` is already installed (for
example from the ondrej PPA), which is then used.

### Once the repository is public

```bash
curl -fsSL https://raw.githubusercontent.com/superhoridev/roxipam/main/install.sh \
  | sudo bash -s -- --domain ipam.example.com --admin-email you@example.com
```

Point the domain's DNS at the server first so certbot can get a certificate.
Leave out the flags to be asked for everything instead (the prompts read from
the terminal, so they work through the pipe too).

### While the repository is private

The installer needs a way to read the code. Pick one:

- **Deploy key (recommended for servers).** Create a key on the server and add
  the `.pub` as a read-only deploy key under the repository's Settings › Deploy
  keys. The installer remembers the key, so later upgrades need nothing else.

  ```bash
  sudo ssh-keygen -t ed25519 -N '' -C "roxipam@$(hostname)" -f /root/.ssh/roxipam_deploy
  sudo cat /root/.ssh/roxipam_deploy.pub          # add this on GitHub
  # get install.sh onto the server (gh, scp, or curl with a token), then:
  sudo bash install.sh --repo git@github.com:superhoridev/roxipam.git \
    --deploy-key /root/.ssh/roxipam_deploy --domain ipam.example.com --admin-email you@example.com
  ```

- **HTTPS token.** A fine-grained token with read access to the repository's
  contents. It is used for that run only and never written to disk, so pass it
  again on each upgrade. Keep it out of the command line:

  ```bash
  read -rs ROXIPAM_GIT_TOKEN && export ROXIPAM_GIT_TOKEN
  curl -fsSL -H "Authorization: Bearer $ROXIPAM_GIT_TOKEN" \
    https://raw.githubusercontent.com/superhoridev/roxipam/main/install.sh -o install.sh
  sudo --preserve-env=ROXIPAM_GIT_TOKEN bash install.sh --domain ipam.example.com --admin-email you@example.com
  ```

- **A checkout you already have.** Clone with your own credentials and run the
  installer from inside it; it copies that tree to `/var/www/ipam`. To upgrade,
  `git pull` in the checkout and run it again.

  ```bash
  git clone https://github.com/superhoridev/roxipam.git && cd roxipam
  sudo ./install.sh --domain ipam.example.com --admin-email you@example.com
  ```

- **A release tarball:** `--tarball-url https://.../roxipam.tar.gz` (a token in
  `ROXIPAM_GIT_TOKEN` is sent as a bearer token).

### What you get

At the end the installer checks that `/login` answers 200 and that the services
are active, then prints the URL, the admin username and password (a generated
password is printed only during that run, right after it is created and again in
the summary, and stored nowhere), where `.env` is, and how to
update. Without `--admin-password` the password is generated; to set your own
non-interactively, export `ROXIPAM_ADMIN_PASSWORD` rather than passing the flag,
so it does not show up in the process list. Migrations never create a user, so
the admin the installer sets up is the only account; until it exists, nginx
serves only the ACME challenge (everything else answers 503), so nobody else can
reach the [first-run page](#automatic-setup-and-first-run).

| Path | What |
|------|------|
| `/var/www/ipam` | the app (a git checkout with the git source); owned by root, `storage/` and `public/uploads/` by www-data |
| `/var/www/ipam/.env` | secrets: `SESSION_SECRET`, `DEPLOY_SECRET_KEY`, DB password. Mode 640, root:www-data |
| `/etc/roxipam/install.conf` | the options this install was made with (no secrets), reused by upgrades |
| `/etc/roxipam/managed.sha256` | checksums of the config files the installer wrote, to spot hand edits |
| `/etc/nginx/sites-available/ipam` | the vhost (HTTP, or HTTP→HTTPS redirect plus TLS once a certificate exists) |
| `/etc/systemd/system/ipam-worker.service`, `ipam-ping-monitor.service` | the two daemons |
| `/root/ipam-backup-<UTC time>/db.sql` | the database dump taken before each upgrade (mode 600) |

The stock PHP-FPM `www` pool (www-data, `/run/php/phpX.Y-fpm.sock`) is used as
is; no pool changes are needed. Back up `DEPLOY_SECRET_KEY` somewhere other than
your database dumps: without it, stored deploy credentials cannot be decrypted.

### Updating (re-running)

```bash
sudo bash /var/www/ipam/install.sh --yes            # git source: same repo and ref as last time
sudo bash /var/www/ipam/install.sh --yes --ref v1.2 # or move to another branch/tag/commit
cd ~/roxipam && git pull && sudo ./install.sh --yes # local-checkout source: run it from the checkout
sudo bash /var/www/ipam/install.sh --yes --tarball-url https://.../roxipam-1.3.tar.gz   # tarball source
```

The summary at the end of every run prints the right command for that install.

A re-run detects the existing install (its `.env`) and upgrades it:

1. Installs any missing packages (packages already installed are not upgraded).
2. Dumps the database to `/root/ipam-backup-<time>/db.sql`, with the previous
   commit in `code-commit.txt` next to it.
3. Stops `ipam-worker` and `ipam-ping-monitor` (in-flight scans get 30 s).
4. Updates the code: `git fetch` plus a fast-forward (it refuses if tracked
   files have local changes), or a fresh copy of the tarball/checkout.
5. Runs `composer install --no-dev` and `php database/migrate.php`.
6. Restarts PHP-FPM, then starts the worker and ping monitor, then reloads nginx.

It never regenerates secrets, never recreates the database and never rewrites
`.env`. When `.env.example` gained keys your `.env` lacks, it names them. nginx
files, units and sudoers rules it wrote itself are updated only if nobody edited
them since; an edited one is kept, the installer prints a diff and saves its
own version under `/etc/roxipam/proposed/`. If something fails after the
services were stopped, it starts them again and tells you where the backup is.
Re-running after a failed first run resumes where it stopped.

An install made by hand from the walkthrough below (no `/etc/roxipam`) is
adopted: the installer updates code, dependencies and schema and restarts the
services, but leaves its `.env`, nginx config, units and sudoers files alone
(showing diffs). The privileged-scan mode is detected from `NMAP_SUDO` and
nmap's capabilities.

### Options

| Option | Default | Meaning |
|--------|---------|---------|
| `-y`, `--yes`, `--non-interactive` | ask | Never prompt; use flags, environment and defaults. |
| `--domain NAME` | (required on first install) | Domain the panel is served on. An IP address or `localhost` works with `--no-tls`. |
| `--admin-user NAME` | `admin` | First admin. No other account is created. |
| `--admin-email EMAIL` | none | Stored on the admin account; also used for Let's Encrypt and `PROVISION_LE_EMAIL`. |
| `--admin-password PASS` | generated | At least 8 characters. Prefer `ROXIPAM_ADMIN_PASSWORD`. Given on a re-run, it sets that account's password (the way back in if it was lost). |
| `--no-tls` | TLS on | HTTP only; no certbot. |
| `--tls-email EMAIL` | `--admin-email` | Let's Encrypt account email. |
| `--db local\|external` | `local` | `local` installs MariaDB and creates the database and user. `external` uses an existing database (it must already exist). |
| `--db-host`, `--db-port` | `127.0.0.1`, `3306` | For `--db external`. |
| `--db-name`, `--db-user` | `roxy_ipam` | Database and user names. |
| `--db-password PASS` | generated (local) | For `--db external`; prefer `ROXIPAM_DB_PASSWORD`. |
| `--privileged-scans caps\|sudo\|off` | `caps` | How the local worker runs raw-socket nmap; see [Privileged scans](#privileged-scans-syn-os-detection-icmp-ping). `caps` also adds an apt hook that re-applies the capabilities when nmap is upgraded. `off` gives the worker no raw-socket capabilities at all. |
| `--with-provisioning` / `--without-provisioning` | off | One-click domain provisioning: installs the sudoers rule for `bin/provision-domain.sh` and sets `PROVISION_ENABLED=true`. Refused unless root alone can modify the helper. |
| `--with-tailnet-listener` / `--without-tailnet-listener` | off | Agent-only nginx listener on `tailscale ip -4` (port 80, `/api/agent/` only) and an nginx drop-in ordering it after `tailscaled`. |
| `--install-dir DIR` | `/var/www/ipam` | Install path. |
| `--php-version X.Y` | see above | PHP version to install and use. |
| `--source git\|local\|tarball` | auto | Last run's source; else git if the install dir is a checkout; else `local` when run from inside a checkout; else git. |
| `--repo URL` | `https://github.com/superhoridev/roxipam.git` | Git URL (https or `git@`). |
| `--ref REF` | `main` | Branch, tag or commit. |
| `--git-token TOKEN` | none | HTTPS token for a private repo. Prefer `ROXIPAM_GIT_TOKEN`. Not stored. |
| `--deploy-key PATH` | none | SSH key for a `git@` URL; stored as `core.sshCommand` in the checkout for upgrades. |
| `--tarball-url URL` | none | Install from a `.tar.gz` (implies `--source tarball`). |
| `--no-backup` | backup | Skip the pre-upgrade database dump. |
| `--backup-dir DIR` | `/root` | Where the `ipam-backup-*` directories go. |

Environment variables: `ROXIPAM_DOMAIN`, `ROXIPAM_ADMIN_USER`,
`ROXIPAM_ADMIN_EMAIL`, `ROXIPAM_ADMIN_PASSWORD`, `ROXIPAM_DB_PASSWORD`,
`ROXIPAM_GIT_TOKEN`, `ROXIPAM_REPO`, `ROXIPAM_REF`, `ROXIPAM_INSTALL_DIR`.
Flags win over them.

### Removing an install

The installer has no uninstall mode. To remove ROXIPAM by hand (back up the
database and `.env` first if you may want them):

```bash
sudo systemctl disable --now ipam-worker ipam-ping-monitor
sudo rm -f /etc/systemd/system/ipam-worker.service /etc/systemd/system/ipam-ping-monitor.service
sudo rm -rf /etc/systemd/system/nginx.service.d/roxipam-tailnet.conf
sudo systemctl daemon-reload
sudo rm -f /etc/nginx/sites-enabled/ipam /etc/nginx/sites-available/ipam \
           /etc/nginx/sites-enabled/ipam-agent-tailnet /etc/nginx/sites-available/ipam-agent-tailnet
sudo systemctl reload nginx
sudo rm -f /etc/sudoers.d/ipam-nmap /etc/sudoers.d/ipam-provision /etc/apt/apt.conf.d/99roxipam-nmap-caps
sudo setcap -r "$(readlink -f "$(command -v nmap)")" 2>/dev/null || true
sudo mysql -e "DROP DATABASE roxy_ipam; DROP USER 'roxy_ipam'@'localhost', 'roxy_ipam'@'127.0.0.1';"
sudo certbot delete --cert-name ipam.example.com      # if a certificate was issued
sudo rm -rf /var/www/ipam /etc/roxipam
```

Packages (nginx, PHP, MariaDB, nmap, certbot) stay installed; remove them with
apt if nothing else uses them. Backups in `/root/ipam-backup-*` are left for you
to delete.

---

## Contents

- [Quick install](#quick-install)
- [What changed from the Node version](#what-changed-from-the-node-version)
- [Requirements](#requirements)
- [Installation - bare metal (nginx + PHP-FPM + systemd)](#installation--bare-metal-nginx--php-fpm--systemd)
- [Installation - Docker Compose](#installation--docker-compose)
- [Automatic setup and first run](#automatic-setup-and-first-run)
- [Scan types and custom scans](#scan-types-and-custom-scans)
- [Distributed scanner nodes](#distributed-scanner-nodes)
- [Exposure analysis (inside vs outside)](#exposure-analysis-inside-vs-outside)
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
  php8.3-xml php8.3-sockets \
  nmap mtr-tiny iputils-ping unzip git curl
```

The `php8.3-sockets` extension powers the UDP game-server probe.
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

Create the application user (use the password you put in `.env`) and its
database. If you skip the `CREATE DATABASE` line but keep the grant, the app
creates the database itself on first use; if it cannot, its setup page prints
the exact SQL to run.

```bash
sudo mysql <<'SQL'
CREATE DATABASE roxy_ipam CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'roxy_ipam'@'127.0.0.1' IDENTIFIED BY 'the password from .env';
GRANT ALL PRIVILEGES ON roxy_ipam.* TO 'roxy_ipam'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL
```

### 6. Create the schema (optional)

```bash
php database/migrate.php
```

This creates all tables and seeds the default settings, tags and sensitive-port
rules. It is optional: the app does the same on its first request (or when the
worker starts), see [Automatic setup](#automatic-setup-and-first-run). Running it
by hand shows the output and stops on errors. It never creates a user.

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
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE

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

The worker unit's `CapabilityBoundingSet` must include every capability you
gave nmap (all three above, as in the unit shown earlier). If it leaves one out,
the kernel refuses to execute nmap at all, and every scan, presets included,
fails with "nmap exited with code 127".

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
   CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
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

Browse to your domain. Until an admin account exists, every page redirects to
the first-run page (`/setup`), which asks for the admin's username, email
(optional) and password, signs you in, and then locks itself for good. There is
no default account. On a server reachable from the internet, do this right away,
or set `SETUP_TOKEN` in `.env` first (see [Automatic setup](#automatic-setup-and-first-run)).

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

The app comes up on `http://localhost:8080` (override with `APP_PORT`). The schema
is created by the first request (or the worker, whichever comes first); open the
app and create the admin on the first-run page.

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

## Automatic setup and first run

The app sets up and maintains its own database; there is no import or manual
migration step.

- **Database.** If the database named in `DB_DATABASE` does not exist and the DB
  user may create it, it is created (`utf8mb4` / `utf8mb4_unicode_ci`). If it may
  not, every page shows a setup page with the exact SQL to run as the MySQL root
  user (API routes answer 503 JSON with the same SQL). The password is never shown.
- **Schema.** The code carries a schema version (`App\Support\Migrator::VERSION`);
  the database stores the version it was last migrated to in `schema_meta`. When
  the stored version is missing or older, the first web request, `bin/worker.php`
  or `bin/ping-monitor.php` runs the same idempotent steps as
  `php database/migrate.php`: `database/schema.sql`, added columns and indexes,
  data backfills, the system settings, and each tenant's missing default
  settings, tags and sensitive-port rules. A MySQL
  named lock (`GET_LOCK`) makes sure exactly one process migrates; others wait up
  to 10 seconds (web) or 5 minutes (daemons), and a web request still waiting
  after that gets a 503 "upgrading" page (JSON on `/api/*`) with `Retry-After`.
  Each run is logged to `storage/logs/schema.log`. When the version is current
  this costs one small query per request.
- **First admin.** No user is ever created by migrations. Until an account with
  the `admin` role exists, pages redirect to `/setup` and API calls answer 503;
  `/setup` creates the admin (CSRF-protected, serialised by a named lock so two
  submissions cannot both win) and is closed from then on. Set `SETUP_TOKEN` in
  `.env` to require that value on the form, for servers that are public before
  you get to them. `install.sh` creates the admin itself before the site is served,
  through `bin/create-admin.php` (password on stdin). Both go through
  `Setup::createFirstAdmin()`, which in one transaction creates the default tenant,
  its default settings, tags, sensitive-port rules and the `local` scanner node, and
  the admin (a super-admin) in it.
- **Tenants.** Every row belongs to a tenant (`tenants`; `tenant_id` on every data
  table, with `(tenant_id, parent_id)` foreign keys so a row can never point into
  another tenant). Tenant settings and branding live in `tenant_settings`; the
  `settings` table keeps only the install-wide keys (`App\Support\SystemSettings`).
  A web request starts in the tenant its host points at (`domains`; unmapped hosts
  such as the bare IP land in the default tenant), so the login page carries that
  tenant's branding. Users log in only at their own tenant's hosts; anywhere else
  they get the same "Invalid credentials" as a wrong password. A super-admin
  (`users.is_super_admin`) logs in at any host, acts as admin in the host's tenant,
  and switches tenants with `POST /api/tenants/switch`. An `X-Api-Key` request runs in
  the key's tenant and is refused (403) at another tenant's host; a super-admin's key
  follows an `X-Tenant: <slug>` header. A suspended tenant's users get 403. The worker and ping monitor
  claim work across tenants and then run each job or target inside its own tenant;
  an agent runs in its node's tenant. Each connection carries the tenant in the
  `@tenant` session variable, every query filters on it, and `App\Support\TenantGuard`
  refuses any statement that is not tied to a tenant with a `TenantScopeError`
  (HTTP 500, written to the PHP error log and `storage/logs/tenant-guard.log`).
  `TENANT_GUARD=log` in `.env` is the emergency switch back to logging those
  statements and letting them run. `php tests/tenant-sql-lint.php` checks every SQL
  statement in the code statically, and `scripts/check-tenant-isolation.sh` drives
  every route as one tenant against another holding the same CIDRs. Tenants are
  created and managed with `php bin/tenant.php` (create, map/unmap a domain, rename,
  suspend/resume, super-admin add/remove, sharing a scanner node with every tenant
  (`node share|unshare`), and moving users, nodes, Virtualizor
  servers, groups and subnets between tenants, one by one or as a plan with
  `apply-plan`; see [docs/acme-split.md](docs/acme-split.md)). Two tenants may hold the same CIDR and the same IPs.
  A shared node is scanned with by every tenant and managed only by its owner; its
  results for a tenant land in that tenant. Schema version 3 (shared nodes) can be
  reversed with `php database/migrate.php --down 2`, which unshares every node first;
  schema version 2 (tenants) with `--down 1` while no other tenant owns rows: stop the
  web server and daemons first, and check out the matching release right after.
- **Daemons.** The worker and ping monitor check the deployed code's schema
  version every loop. When a deploy brings a newer one, they stop taking new work,
  let running scans finish, and exit cleanly; systemd (`Restart=always`) or Docker
  (`restart: unless-stopped`) starts them again on the new code, which migrates
  if nobody has yet.

Developers: bump `Migrator::VERSION` with every change to `database/schema.sql` or
`src/Support/Migrator.php`, so existing installs pick the change up.

**Fresh installs start empty.** `scripts/check-fresh-install.sh` runs the setup above against a throwaway MariaDB in Docker (or point `php tests/fresh-install-check.php` at an empty database through `DB_*`) and fails unless every table except the system settings and `schema_meta` holds zero rows, and unless the first admin (through `/setup`'s `Setup::createFirstAdmin()`, and in install.sh's order through `bin/create-admin.php`) adds exactly one default tenant with its default settings, tags, sensitive-port rules and the `local` scanner node.

**The tenancy migration is reversible.** `scripts/check-tenancy-migration.sh` loads `tests/fixtures/v1-sample.sql` (a synthetic schema-version-1 database shaped like a real install) into a throwaway MariaDB (`MARIADB_IMAGE`, default `mariadb:10.6`), then migrates up, re-runs, migrates down and up again, comparing `SHOW CREATE TABLE` and row checksums at each step, and checks that a fresh install has the same columns, keys and foreign keys as a migrated one. `--scale=live` grows the fixture to a production-sized database first and reports the timing.

**Coming from the Node.js version?** Its SQLite database cannot be loaded by this
release. The SQLite importer (`database/import_sqlite.php`) was removed after
commit `6c07d1f`: check out that commit (or any earlier one), import with it as
its README describes, then update to the current release, whose auto-setup
upgrades the imported database.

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

## Distributed scanner nodes

By default every scan runs from one vantage point: the main server's worker.
A firewall, a routing quirk or a rate limit between that box and the target looks
exactly like a host being down. **Scanner nodes** add more vantage points. Any
Linux box with `php-cli` and `nmap` (another server, a VPS in a different region,
a box inside a customer's network) runs a small agent, takes scan assignments
from the main server, and reports what *it* sees. The server keeps every node's
view separately, shows them side by side, and derives the final IP status from
all of them.

- **Pull, not push.** The agent calls home over HTTPS (or your tailnet). Nothing
  inbound is opened on the node, it works behind NAT, and it never holds database
  credentials: only its own token.
- **Same scanner.** The agent runs the same nmap + TCP banner + ICMP + UDP probes
  as the worker (`Scanner::observeChunk`). It only observes; the server persists.
  RIPE Atlas verification stays on the main server.
- **The server decides what gets scanned.** An agent cannot pick targets. It
  receives assignments created from the Scan page, and each node can be limited
  to a subnet allowlist that the server enforces when the node claims work and
  again on every result it posts.
- **`local` is a node too.** The main server's worker is the built-in node
  called `local`. It appears on the Scanners page (online while the worker runs)
  and in every comparison.

### How a multi-node scan runs

1. On the Scan page, tick more than one node under **Scanner Nodes** (`local` is
   preselected; leaving only `local` runs the classic single-node scan, unchanged).
2. The server creates the scan job plus one *assignment* per node. The local
   worker claims the `local` assignment; each agent claims its own on its next poll.
3. Each node scans the target in chunks of `SCAN_CHUNK_SIZE` IPs and posts its
   observations per chunk (status, open ports with service and banner, latency,
   OS guess, nmap reason, and the confidence inputs), which also reports progress.
   The job's progress is the average of its assignments.
4. When every assignment has completed, failed, been cancelled, or timed out, the
   worker **reconciles** the observations into `ip_addresses`, records history
   and an audit entry, and writes the result summary.
5. Scan details for the job get two extra tabs: **Nodes** (per-node status,
   progress, errors) and **Comparison**, an IP x node matrix with status, open
   ports and latency per cell, disagreements highlighted, a "disagreements only"
   toggle, and the reconciled result column.

An assignment a node never claims, or one with no progress for
`STUCK_SCAN_TIMEOUT_MIN` minutes, is marked `timeout`; reconciliation then uses
the nodes that did finish. If none finished, the job fails.

### Consensus modes

Set under **Settings > Scanning > Multi-node Consensus** (`scanner_consensus`).
The mode is captured on the job when it is created.

| Mode | An IP is `in_use` when | Notes |
|------|------------------------|-------|
| `majority` (default) | more than half of the nodes that finished saw it up | On a tie, `local`'s view wins; without `local` in the job a tie stays up. |
| `any` | at least one node saw it up | Best for "is anything reachable from anywhere". |
| `local_authoritative` | `local` saw it up | Remote nodes only annotate ports. Falls back to `majority` if `local` was not part of the job. |

In every mode the stored open ports are the **union** across nodes, and each
port carries `seen_by` / `nodes` (for example `22/tcp` open from 2 of 3 nodes).
The existing reset-to-free behaviour (status `free`, ports and latency cleared)
applies only to IPs that **no** node saw up. Reserved IPs stay reserved.

### Installing an agent

There are two ways to put an agent on a box: **Deploy** it from the Scanners page
over SSH (below), or paste the install snippet by hand.

1. **Scanners** (Administration) > **Add Node**: give it a name, optionally its
   public addresses (a 1:1 NAT or floating IP that is not on an interface), a
   fallback perspective (leave it on *Auto*; inside or outside is
   [derived per target](#perspective-inside-or-outside-is-per-node-and-target)
   once the node reports its network), optionally a subnet allowlist (one CIDR
   or IP per line; empty means any target) and its
   [Server URL](#server-url-and-private-transport-tailnet).
   All of these, and enabled, can be changed later with **Edit**. The local node
   takes only public addresses and the fallback.
   **Create & deploy** goes straight to the deploy dialog; **Create & show install
   snippet** shows the manual steps.
2. For a manual install the token is shown **once** with a copy-paste snippet. On the node:

```bash
sudo apt-get install -y php-cli php-xml nmap iputils-ping curl
sudo useradd --system --home-dir /opt/roxipam-agent --shell /usr/sbin/nologin roxipam-agent
sudo mkdir -p /opt/roxipam-agent/releases/1.1.0-manual
curl -fsSL -H 'Authorization: Bearer <token>' https://ipam.example.com/api/agent/bundle \
  | sudo tar -xz -C /opt/roxipam-agent/releases/1.1.0-manual
sudo ln -sfn /opt/roxipam-agent/releases/1.1.0-manual /opt/roxipam-agent/current
sudo chown -R roxipam-agent:roxipam-agent /opt/roxipam-agent
sudo tee /etc/roxipam-agent.env >/dev/null <<'ENV'
AGENT_URL=https://ipam.example.com
AGENT_TOKEN=<token>
AGENT_POLL_SECONDS=10
ENV
sudo chmod 600 /etc/roxipam-agent.env
sudo cp /opt/roxipam-agent/current/deploy/roxipam-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now roxipam-agent
journalctl -u roxipam-agent -f
```

The `releases/<version>` directory plus a `current` symlink, owned by the
`roxipam-agent` user, is what lets the agent [update itself](#agent-self-update).
Agents installed by hand with the older flat layout (`/opt/roxipam-agent/bin/agent.php`)
keep working but report that they cannot self-update; one **Deploy** converts them.

The bundle endpoint returns only the agent and the scanner classes it needs
(`bin/agent.php`, `src/Scanner/*`, `src/Support/IpUtils.php`, `helpers.php`, the
systemd unit). No Composer, no `vendor/`, no database driver. A full git checkout
works too: `php bin/agent.php` with `AGENT_URL` and `AGENT_TOKEN` in the
environment or in the checkout's `.env`.

The agent heartbeats its version and capabilities (nmap version, privileged nmap
yes/no, IPv6 route, UDP probe support), claims an assignment, runs it, posts
results, and repeats. If the server is unreachable it backs off exponentially (up
to 5 minutes) and keeps retrying; result posts for a running assignment are
retried for up to `AGENT_RESULT_RETRY_MINUTES` (default 30). If the agent restarts
mid-scan it re-claims its running assignment and starts it over.

By default the agent runs unprivileged, which covers the Quick, Standard and Deep
profiles (`-sT` connect scans) and ICMP via the setuid/capability `ping`. Custom
scans that need raw sockets (`-sS`, `-O`, ICMP discovery) are refused for nodes
that reported `privileged: false`; to allow them, turn on
[Privileged scans](#privileged-scans-on-a-node) for the node.

### Deploying a node from the UI

**Deploy** (rocket icon) on a node, or **Create & deploy** on Add Node, installs or
updates the agent on a Linux box over SSH. Pick a method:

| Method | You give | Notes |
|---|---|---|
| SSH key | host, port, user, pasted private key (OpenSSH, PEM or PuTTY), optional passphrase | Add a sudo password if the user is not root and sudo asks for one. |
| SSH password | host, port, user, password | The same password is used for `sudo` when the user is not root. |
| Tailscale SSH | tailnet name or 100.x address, user | No secret. The main server connects through its own `tailscaled` (`tailscale nc`) to the node's Tailscale SSH server; the tailnet policy decides. |

The deploy runs as a background job (`bin/deploy.php`, started detached by the
web request), never inside the request. The dialog streams its progress and log.
On the node it runs one idempotent script as root (directly, through passwordless
`sudo`, or through `sudo -S` with the password on stdin):

1. checks for systemd, then installs `php-cli`, `php-xml` and `nmap` if missing
   (`apt-get` on Debian/Ubuntu, `dnf`/`yum` on RHEL, Rocky, Alma and Fedora;
   Alpine has no systemd and is refused with a clear message),
2. creates the `roxipam-agent` system user,
3. downloads the bundle from the node's Server URL with a fresh token
   (so it also proves that the node can reach the server), lints it with `php -l`,
   runs `agent.php --self-test`, unpacks it into `/opt/roxipam-agent/releases/<version>-<timestamp>`
   and flips the `current` symlink atomically (older releases beyond the last
   three are pruned),
4. writes `AGENT_URL` and `AGENT_TOKEN` into `/etc/roxipam-agent.env` (mode 600),
   keeping any other lines you added there (for example `AGENT_AUTO_UPDATE=false`),
5. installs, enables and restarts `roxipam-agent.service`.

The bundle is linted, self-tested (as `roxipam-agent`) and its systemd unit
installed from a root-owned staging directory; the release is then copied into
`/opt/roxipam-agent` and activated as `roxipam-agent`. Root never runs anything
from the agent-owned tree, so a compromised agent cannot use a redeploy to gain root.

The deploy succeeds only when the freshly installed agent sends its first
heartbeat with its new token (within `DEPLOY_HEARTBEAT_TIMEOUT`, default 120 s).
If it never connects, the last lines of `journalctl -u roxipam-agent` are added
to the log. Redeploying over an existing install updates it in place: the old
agent keeps working with its old token until the new one connects.

**Credentials are use-once.** They travel from the browser to the deploy job over
a pipe, are used for that one SSH session and are then dropped. They are never
written to the database, to a file, to the audit log or to process arguments,
and every deploy log line is scrubbed of the password, passphrase, private key
and agent token before it is stored. The audit log records who deployed which
node, the method, target, user and host key fingerprint, nothing else.

**Remember for redeploys** (optional) stores the credentials encrypted with
XChaCha20-Poly1305 under `DEPLOY_SECRET_KEY`, bound to the node, so the next
**Deploy** can reuse them. They are also bound to the method, host, port, user and
pinned host key of the deploy that saved them: a redeploy with saved credentials
goes only to that target, and stops before logging in if the host presents any
other key. The option is greyed out until the key is set.
Generate the key once and keep it out of the database backups:

```bash
php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'
# DEPLOY_SECRET_KEY=<that value> in .env
```

Losing or changing the key only makes the saved credentials unreadable (the
dialog says so and asks for them again). **Forget saved credentials** in the
deploy dialog deletes them; removing the node deletes them too.

**Host keys are trusted on first use.** The first successful login pins the
SSH host key fingerprint (`SHA256:...`) for that host and port; it is shown in
the deploy dialog. A later deploy that sees a different key stops before sending
any credential (`host_key_changed`). If you reinstalled the node or rotated its
keys yourself, **Re-trust** clears the pin (audited as `scanner.host_key_retrust`)
and the next deploy pins the new key. Re-trust also forgets the node's saved
credentials, which were bound to the old key.

**Tailscale SSH needs a policy rule.** The tailnet policy must let the main
server's Tailscale identity SSH to the node as the chosen user with action
`accept` (not `check`, which needs a browser). Without it the deploy fails with
`tailscale_policy` and tells you what to add. Tailscale SSH must be enabled on the
node (`tailscale up --ssh`).

Permissions: deploying needs `scanners` **execute**; re-trusting a host key,
forgetting saved credentials and changing the Server URL need `scanners` **write**.

Runner settings: `PHP_CLI_PATH` (the PHP CLI binary used to start the job when
the app runs under PHP-FPM or Apache; default: `php` in the running PHP's bin
directory, then `/usr/bin/php`, then `/usr/local/bin/php`), `TAILSCALE_PATH` (default:
`tailscale` from `PATH`), `DEPLOY_HEARTBEAT_TIMEOUT` (seconds, default 120) and
`DEPLOY_SCRIPT_TIMEOUT` (seconds, default 900). The worker fails deploys whose job
never started or died. Restarting PHP-FPM kills a deploy that is running, so do
not restart it mid-deploy.

### Privileged scans on a node

Each node has a **Privileged scans** switch (Capabilities column; changing it
needs `scanners` **write**). On, it lets that node's agent send raw packets
(SYN/ACK/FIN scans, ICMP discovery) and do OS fingerprinting.

It is applied by a deploy, which:

- installs `libcap2-bin` (Debian/Ubuntu) or `libcap` (RHEL family) if `setcap` is missing,
- copies the node's nmap binary to `/usr/local/lib/roxipam-agent/nmap`, owned
  `root:roxipam-agent`, mode `0750`, with
  `cap_net_raw,cap_net_admin,cap_net_bind_service+eip` file capabilities,
- sets `NMAP_PATH` to that copy in `/etc/roxipam-agent.env`,
- checks that `roxipam-agent` can run a SYN probe with it, that other users
  cannot run it at all, and that the unit does not run with `NoNewPrivileges`
  (which disables file capabilities),
- succeeds only when the agent's first heartbeat reports privileged nmap.

Only the agent user gets raw sockets: `/usr/bin/nmap` and every other user on the
box are unchanged, and nothing runs as root. The copy is made from the system
nmap at deploy time, so an `apt-get install --reinstall nmap` or an nmap upgrade
does not touch it; deploy again after an nmap upgrade to refresh the copy.
Turning the switch off and deploying removes the copy and the `NMAP_PATH`
line, so the agent uses `/usr/bin/nmap` without raw sockets again.

Applying it: when the node can be redeployed without typing a secret (Tailscale
SSH, or saved credentials with `DEPLOY_SECRET_KEY` set) and you have `scanners`
**execute**, flipping the switch starts that deploy at once. Otherwise the Deploy
dialog opens so you can enter credentials. Until a deploy applies it the switch
shows **pending**.

What the badge shows is always what the agent *reports*, not what was asked for.
The agent probes it every ten minutes, and at once when the nmap binary changes:

- `root` when the agent runs as root,
- `sudo` with `NMAP_SUDO`,
- `caps` when `NMAP_PATH` can really open a raw socket (a SYN probe of 127.0.0.1).

So if someone strips the capabilities, the node turns unprivileged on its next
heartbeat and the switch shows pending. Raw-technique scans only go to nodes that
report privileged.

**Manual alternative (sudo): root-equivalent.** You can instead set
`NMAP_SUDO=true` in `/etc/roxipam-agent.env` and add
`roxipam-agent ALL=(root) NOPASSWD: /usr/bin/nmap` to sudoers. Be aware that
nmap run through sudo can execute arbitrary code as root (NSE scripts,
`--interactive` in old versions), so this makes the agent user effectively
root. The switch does not manage this setup. Turning the switch on replaces it
(the deploy removes `NMAP_SUDO` and tells you to delete the sudoers rule). With
the switch off, a node privileged through sudo is reported as such.

The built-in local node's privileges come from the worker's own setup
([Privileged scans](#privileged-scans-syn-os-detection-icmp-ping)); its switch
only shows what it reports.

### Agent self-update

Every heartbeat reply carries the server's agent version. When it differs from
the agent's own, an agent installed with the release layout downloads the
bundle, unpacks it next to the running release, lints every file, runs the new
agent's `--self-test`, then swaps the `current` symlink atomically and restarts
itself into the new release. Any failure leaves the old release running and is
shown in the **Version** column (the agent retries that version after an hour).
If the new release crashes three times in a row before it ever reaches the
server, the agent switches back to the previous release and stops trying that
version for a day. So once a node is deployed, upgrading the main server is
enough: no SSH, no credentials. Set `AGENT_AUTO_UPDATE=false` in
`/etc/roxipam-agent.env` to opt a node out.

### Server URL and private transport (tailnet)

Each node has a **Server URL**: the `AGENT_URL` it talks to.

- **Public** (default): `APP_URL` from `.env`.
- **Tailnet**: the main server's tailnet address. **Detect** fills it in from
  `tailscale status --json` (the MagicDNS name, for example
  `http://ipam.tailnet-name.ts.net`) or `tailscale ip -4`; you can edit it, add a
  port, or switch to the 100.x IP if MagicDNS is off on the node.
- **Custom**: any URL the node can reach.

The Scanners page shows each node's transport, the URL it is configured for, the
address it last connected from, and any problem the agent reports.

Changing a node's Server URL needs no redeploy. The new URL goes out in the next
heartbeat reply; the agent first sends a heartbeat through the new URL and only
switches when that works, keeping the old one as a fallback. If the new URL does
not answer, the agent stays on the working one, reports
`Cannot reach <url> (...)` (shown in red under Transport) and retries every ten
minutes. If the URL in use later stops answering (three failures in a row), the
agent falls back to the previous working URL or to the `AGENT_URL` it was
installed with, and reports that too. The agent keeps this state in
`/opt/roxipam-agent/state.json`.

This only changes how each node reaches the main server. Nodes never talk to
each other.

**Plain `http://` over the tailnet is fine.** Tailscale carries the traffic
inside WireGuard tunnels that are encrypted and authenticated end to end
between the two machines, so TLS on top adds nothing an attacker on the network
could defeat. Use `https://` anyway if you prefer (a certificate from
`tailscale cert`, for example); both work.

To serve agents on the tailnet, give nginx a listener on the main server's
tailnet address that exposes only the agent API. With PHP-FPM as in
[Configure nginx](#9-configure-nginx), and `100.x.y.z` replaced by the output of
`tailscale ip -4`:

```nginx
server {
    listen 100.x.y.z:80;
    server_name _;

    root /var/www/ipam/public;

    access_log /var/log/nginx/ipam.agent-tailnet-access.log;
    error_log  /var/log/nginx/ipam.agent-tailnet-error.log error;

    client_max_body_size 8m;

    location ^~ /api/agent/ {
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root/index.php;
        fastcgi_param SCRIPT_NAME /index.php;
        fastcgi_param HTTP_PROXY "";
        fastcgi_read_timeout 300;
    }

    location / {
        return 404;
    }
}
```

nginx must start after `tailscaled` has brought the address up; if `nginx -t`
complains that it cannot bind, add `After=tailscaled.service` to an nginx
drop-in, or set `net.ipv4.ip_nonlocal_bind=1`.

### Security model

- Tokens are 48 random hex characters prefixed `rxa_`, stored only as SHA-256
  (like API keys). **Rotate** issues a new token and invalidates the old one at
  once; **Revoke** clears the token, disables the node, and cancels its pending
  and running assignments. Disabling a node cancels its assignments too.
  **Remove** takes the node off the list and kills its token. A node with scan
  history is kept in the database so old comparisons still show its column;
  adding a node with the same name later restores it with a fresh token.
- `/api/agent/*` accepts only node tokens (`Authorization: Bearer` or
  `X-Agent-Token`). Sessions and user API keys do not work there, and node tokens
  do not work anywhere else. No session is started for agent requests.
- A node only ever receives its own assignments. A claim for a target outside its
  allowlist is refused and the assignment fails. Results are accepted only for an
  assignment the node itself has claimed and that is still running; every IP must
  belong to that assignment's target **and** the node's allowlist, otherwise the
  whole batch is rejected (HTTP 422) and an audit entry is written.
- Payloads are validated (IPv4 only, `up`/`down`, ports 1-65535 tcp/udp, string
  fields truncated, at most 1024 observations and 512 ports per host, 4 MB per
  request). Each node is limited to 120 requests per minute, and five bad tokens
  from one IP lock that IP out of the agent API for 15 minutes.
- ACL resource `scanners`: **read** shows the Scanners page and comparison
  matrices, **write** adds, edits, rotates, revokes and removes nodes, changes their
  Server URL, re-trusts host keys and forgets saved deploy credentials, **execute**
  allows scans on more than one node and deploys nodes over SSH. Defaults: operator
  read + execute, viewer read, client none, admin everything.
- A deploy issues a new token but stores only its hash as *pending*. The pending
  token can download the bundle; the agent's first heartbeat with it promotes it
  and retires the old token. A failed deploy discards the pending token.

---

## Exposure analysis (inside vs outside)

A multi-node scan already tells you what each scanner node can see. The
**Exposure** page turns that into the question that matters: what answers from
outside that should only answer from inside, and what has *started* answering
from outside. Exposure analysis runs when a multi-node scan reconciles and needs
at least one node that looks at the target from outside. Single-node scans and
local-only auto-scans are unchanged and produce no findings.

### Perspective: inside or outside is per node and target

A node is not inside or outside in general. It is inside one network and outside
another, so the perspective is worked out for every node and target. The target
is the subnet when it has a CIDR. A custom pool has no CIDR, and a loose IP is
in no subnet, so for those the perspective is worked out **per IP**, with the
same rules applied to the single address:

1. An **IP override** (IP page › Scanner Perspective, or the finding's
   *Node perspectives* button) wins, then a **subnet override** (subnet page ›
   Scanning nodes and perspective).
2. **Internal** when one of the node's own addresses is inside the subnet, or is
   the IP. Its own addresses are its interface addresses, a remote node's source
   address as the server sees it, its configured **public addresses**, and for
   the local node the address `APP_URL` resolves to.
3. **Internal** when the node sits on a link that overlaps the target (for
   example a hypervisor bridged into its VPS's /24).
4. **Internal** when the node reaches the target through a specific route rather
   than the default route: a VPN or VPC route into a private range, a Tailscale
   subnet route, or a routed hypervisor's per-VPS routes. Anything wider than a
   /8 does not count. A tailnet address is internal to a node on the tailnet.
5. **External** otherwise: traffic to the target leaves through the default
   route.
6. Only a node that has not reported its network (agents older than 1.3.0) falls
   back to its **fallback perspective** from the Scanners page. New nodes default
   to *Auto*: until they report, their results count for neither side. The value
   says nothing about where a node really is once it reports.

Agents 1.3.0 and later send their IPv4 interface addresses and non-default
routes (all routing tables, so Tailscale's table 52 counts) with every
heartbeat (1.3.1 and later: up to 1024 of each, enough for a routed
hypervisor's per-VPS routes). The server pushes new agent versions to
self-updating agents on its own. The
comparison view of a multi-node scan shows each node's perspective in its column
header (for a pool, "mixed" when it differs per IP); hover it for the reason.
The evidence of each finding shows the node's perspective on that IP. For a
pool, the subnet page summarises each node per IP, for example
`internal for 19/19 (on-link)` or `external for 19/19 (default route)`.

**Public addresses (1:1 NAT).** Clouds with 1:1 NAT (Oracle, AWS, GCP) do not
put the public IP on an interface. Add it under Scanners › Edit › Public
addresses, so the node counts as inside it. Scanning your own public IP from the
same host goes through the provider's NAT and is not an outside view. For the
local node (the main server), the address `APP_URL` resolves to is counted on
its own; it is shown in the same dialog.

### Policy: what must not be public

A global list of sensitive ports is seeded on the first migration:

| Ports | Service | Severity |
|---|---|---|
| 3306, 5432, 6379, 27017, 9200, 11211 | MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Elasticsearch, Memcached | alert |
| 2375, 2376 | Docker API (plain, TLS) | alert |
| 4081-4085 | Virtualizor panel | alert |
| 8006, 10000, 9090 | Proxmox VE, Webmin, Cockpit | alert |
| 3389, 5900 | RDP, VNC | alert |
| 10250, 10255, 2379-2380 | Kubelet API and read-only port, etcd | alert |
| 22 | SSH | warn |

Names come from Custom Ports when a port has one there. On the Policy tab you can
add rules at three scopes: **global**, **subnet** and **single IP**. Each rule is
either *sensitive* (alert or warn) or *allowed public*, an exception for a
service that is meant to be public. The narrowest scope with a rule for a port
decides, and inside one scope an allowed-public exception beats a sensitive
rule. An allowed-public port raises no findings at all. Policy changes apply
from the next scan.

Exposure only knows about ports a scan covered. The quick and standard types
check about 30 ports, including 22, 3306, 3389, 4085, 5432, 8006, 9090 and
27017. **Deep** adds 5900, 6379 and 10000. For 9200, 11211, 2375/2376,
4081-4084, 10250/10255 and etcd, use a custom scan: the `db` preset, top 1000,
or your own list.

### Findings

For every TCP port the scan covered, on every IP at least one external node
reported on:

- **exposed_sensitive**: a sensitive port is open from at least one external
  node. The severity comes from the rule (alert, or warn for SSH).
- **new_external** (warn): any other port is open from outside and was not open
  from outside at the previous external check of that IP that covered the port.
  The first external check of an IP is its baseline and raises no new_external.
  Only a check where an external node port-scanned the IP counts as "closed from
  outside": when host discovery got no answer, the node records no closed ports
  and no coverage, so the first real port scan from outside is still the
  baseline. A port where that node's follow-up TCP probe got a banner still
  counts as open from outside (sensitive ports alert on it); a silent connect
  from the follow-up probe does not count.
- **internal_only** (info): open from inside, closed or filtered from every
  external node. This is the healthy state. It is shown but never alerts.

There is one finding per IP, port and kind. Each keeps the evidence matrix of its
last scan: every node, its perspective and why, whether the port was open, and
the service and banner it saw. It also keeps first seen, last seen, when it last
opened and when it resolved. A finding stays open while scans show the condition
and **resolves on its own** (with `resolved_at`) once a scan that covered the
port shows it closed or filtered from every external node. A scan that did not
cover the port, or had no external node, leaves it alone.

Only a node that looked can clear what it saw. The app remembers which external
nodes saw each port open. If one of them failed, timed out, was not part of the
scan, or never port-scanned the host (nmap's host discovery got no answer, so
only the follow-up probes saw it), the port stays as it was (counted as *indeterminate* in the scan's
summary) until that node reports it closed or filtered, or the node is disabled,
deleted or no longer external for the subnet.

**Confidence.** "Open" has two levels and both are shown:

- *Service identified*: nmap matched the service, or it sent a banner.
- *Handshake, no banner*: the TCP handshake completed but nothing identified the
  service. Either nmap fell back to its port table, or the peer closed at once
  (nmap's `tcpwrapped`). It can be the real service holding its greeting, a
  load balancer with no backend, or a tarpit. A MariaDB that completes the
  handshake on a public IP but never sends its greeting lands here. Treat it as
  reachable until you know otherwise.

**Acknowledge** marks an open finding as seen, with an optional note. **Accept as
intended** takes an optional reason. It records who accepted it and the service
fingerprint at that moment, and moves the finding out of the open list. An
accepted finding does not alert again while it closes and reopens, unless the
service changes:
an external node identifies a product, version or banner that was not in the
fingerprint at accept time. It is compared only on scans that ran version
detection. Then it reopens and alerts. A node dropping out, or seeing only a
handshake, is not a change. **Reopen** undoes an accept. Every action is in the
audit log.

To act on many findings at once, tick them in the findings list (the header box
selects every finding the current filters show) and use **Acknowledge** or
**Accept as intended** in the bar that appears. One optional note or reason goes
on every selected finding. Findings the action does not apply to are skipped and
counted: already accepted, already acknowledged, resolved or internal only. Each
finding that changes gets its own audit entry, marked `bulk`, so its history
reads the same as a single action. The API is
`POST /api/exposure/findings/bulk` with `{"action": "accept" | "acknowledge",
"ids": [...], "note": "..."}`, at most 500 ids per call, applied in one
transaction. It returns the `updated` and `skipped` counts, `skipped_reasons`
and the ids on each side.

### Alerts

Findings notify through the normal notifications (the bell and the Alerts page):

- exposed_sensitive notifies as *danger*, or *warning* for SSH.
- new_external notifies as *warning*.

A notification is sent only on the transition to open: when a finding first
appears, when a resolved one reopens, or when an accepted one's service changes.
A repeat scan with no change sends nothing. Every exposure notification carries
`group_key = exposure:<ip>:<port>` and links to the finding.

### Continuous coverage

Exposure is only as fresh as the last scan with an external node, so each subnet
chooses which nodes run its scheduled scan (subnet page, *Scanning nodes and
perspective*):

- Nothing selected and *Include external nodes* off means the local worker
  alone. That is the default and exactly the old single-node auto-scan.
- Tick nodes to run the scheduled scan on them. Any set other than "local only"
  becomes a multi-node scan, so the exposure analysis runs on schedule.
- *Include external nodes* adds every enabled, online node (heartbeat within 10
  minutes) whose perspective on that subnet is external when the scan is due
  (for a custom pool: external for at least one of its IPs). Offline, disabled and out-of-allowlist nodes are skipped and logged by the
  worker. If none are left, the scan falls back to the local worker.

The worker's existing auto-scan schedule (Settings) decides *when*. This only
decides *where*. The Coverage tab of the Exposure page and the subnet page show
each subnet's **last external check**.

### Getting real external coverage

- Run at least one node **on a different provider or network** from the targets:
  a cheap VPS elsewhere, a home line, a node in another cloud. A node in the same
  VPC or on the same hypervisor bridge is inside, and the derivation says so.
- Two external nodes on different providers are better than one. Upstream
  filtering, rate limits and geo-blocking differ, and the evidence matrix shows
  where they disagree.
- External nodes do not need privileges. The default connect scan is enough.
- Give external nodes an allowlist of your public ranges only.

### Limits

- **A port filtered from your external nodes is not proof it is filtered from
  the whole internet.** Firewalls can allow some sources (an office IP, a
  partner, a country) and not others. The analysis can only say what your
  external nodes saw.
- Only TCP is analysed. UDP exposure (memcached UDP, SNMP, DNS amplification) is
  out of scope.
- Exposure is IPv4 only, like the rest of the app.
- Only ports the scan covered count, and an IP no external node reported on is
  left as it was.
- Custom scans with the ACK, NULL, FIN or Xmas technique never report a port as
  open, so they do not count as an external check at all.

### Permissions

ACL resource `exposure`: **read** shows the Exposure page, the IP badge and the
dashboard tile. **write** acknowledges, accepts and reopens findings, edits the
policy and sets per node × subnet perspective overrides. Choosing a subnet's
scheduled-scan nodes needs `subnets` write. Defaults: operator read + write,
viewer read, client none, admin everything.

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
install answers on (for example `ipam.example.com` and `ipam.example.net`). The
same database, the same IPs, the same everything - only the branding and the URL
differ per domain.

Pick which profile you are editing with the **Editing** dropdown at the top of
the page: **Default** applies to every domain, and each domain can override any
field. Fields left blank on a domain profile fall back to Default. Branding is
resolved per request from the incoming `Host` header, so a visitor on
`ipam.example.com` sees that domain's name, colours, logo and favicon, while
`ipam.example.net` sees its own. Per-domain logos and favicons are stored separately.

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

- **Sync:** for each server the app pages through the Admin API's VPS list
  (`act=vs`, 50 per page, until a short page; capped at `VIRTUALIZOR_MAX_PAGES`)
  and links every VPS IPv4 address to its VPS: VM ID, VPS hostname, server and OS
  are recorded on the IP, and an IP that is not in IPAM yet is added to whichever
  subnet's CIDR contains it (IPs outside every subnet are skipped and counted).
  An IP that moved to another VPS or another server is relinked, with the move in
  its history. An empty hostname is filled from the VPS hostname; a hostname that
  is already set (typed by hand or found by a scan) is never overwritten.
- **VPS records:** each VPS is stored with its name, hostname, state (running,
  stopped, suspended, network-suspended, bandwidth-suspended, locked, rescue,
  unknown), suspend reason, plan, vCPU/RAM/disk, bandwidth used and limit, owner
  email, OS, its IPv6 addresses/prefixes and its live usage. The Virtualizor page
  shows them per server with state badges and All / Running / Stopped /
  Suspended / Orphaned filters (plus Unknown when any VPS has no power state);
  an IP's detail page shows its VPS.
- **Power state and usage:** the VPS list does not carry power state
  (`machine_status` is `0` on every VPS and the list's `status` is empty), so
  after paging the list the sync asks the panel with `act=vs&vs_status=<ids>`
  (GET, 50 ids per request to keep the URL short). `1` is running, `0` stopped,
  `2` suspended. Suspension and lock flags win over power: `suspended`,
  `nw_suspended` or `network_status`, `band_suspend`, then `locked` or
  `lock_status`. The same answer gives CPU %, RAM used, disk used, bandwidth
  used and the network in/out of the last sample; they are shown in the VPS
  table's **Usage** column and on IP detail, and a VPS at 80% of its bandwidth
  limit is flagged **Near limit** (**Over limit** at 100%). If that call fails
  or leaves a VPS out, the VPS reads **unknown** (never stopped) and keeps its
  last usage sample; the server row shows "power: N unknown". This call is
  display data only: it never marks the server's sync as failed and has no
  effect on reconciliation.
- **IPv6:** ROXIPAM's subnets and IP addresses are IPv4-only, so IPv6 is not
  filed into IPAM. Each VPS's IPv6 addresses and prefixes (for example
  `2001:db8:14:3::/64`) are kept on the VPS record and shown with it.
- **Stale links:** after a server returns its **complete** VPS list, IPs still
  linked to a VPS on that server that it no longer reports (the VPS was deleted,
  or the IP was taken off it) are handled by the stale policy setting:
  - **Flag orphaned for review** (default): the link stays, the IP gets an
    Orphaned badge, and the Orphaned filter lists them with **Free** / **Unlink**
    buttons.
  - **Unlink and mark free:** the link is removed and the IP is set to free.
  - **Leave linked:** nothing changes (the count shows in the sync result).

  Each change is written to the IP's history, each server's batch to the audit
  log, and one notification summarises the run. A server whose fetch failed or
  came back incomplete (a page error, a repeated page, the page cap) is never
  reconciled, and neither is one that reports zero VPS while IPs are linked to it.
- **Reserved IPs are never changed** by sync or reconciliation: not their status,
  link or hostname.
- **Scheduled sync:** the worker (`bin/worker.php`) runs a sync every
  *Scheduled sync* minutes (default 15, `0` = off), in a child process so scans
  are not held up. A MySQL named lock means a scheduled and a manual sync never
  overlap; the second one is refused ("already running"). Each server's last sync
  time, result (OK / Incomplete / Failing) and error are shown on the
  Virtualizor page. A notification fires when a server starts failing and once
  more when it recovers, not on every run.
- **Admin SSO:** on an IP that is linked to a VPS, users with the `virtualizor`
  **execute** permission (admins by default) get a button that opens a
  Virtualizor admin session in a new tab (via the Admin API `act=sso` call). This
  logs you into the Virtualizor panel itself as the API key owner, which is why
  it is not given to other roles by default.

Servers are matched exactly: each linked IP stores the id of the server it came
from. Links made before this existed are moved to server ids by `migrate.php`,
matching the link's host exactly against a server host, then the stored server
name; a link that matches nothing is counted and left alone.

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

4. Add the server, either in the app or in `.env`.

   **In the app** (needs `DEPLOY_SECRET_KEY`, see below): on the Virtualizor page,
   **Add Server**, enter a name, the host and the key/password, press **Test**
   (it reports how many VPS the API returned), then **Add**. Servers can be
   edited, tested and removed there. The key and password are encrypted at rest
   (XChaCha20-Poly1305 under `DEPLOY_SECRET_KEY`, bound to the server and its
   host) and are never shown again; changing a server's host requires entering
   them again. Without `DEPLOY_SECRET_KEY` the Add button is disabled and the page
   says why. Adding, editing and removing need the `virtualizor` **write**
   permission; Test and Sync need **execute**.

   **In `.env`**, one block per server, numbered from 1:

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
   - `.env` servers appear on the Virtualizor page marked **from .env** and are
     read-only there. Their credentials stay in `.env` and are never copied into
     the database.

5. Restart PHP-FPM (or the container) and the worker after changing `.env`. Set
   the sync interval and stale policy under **Servers** on the Virtualizor page.

Notes: the integration talks to the **Admin API on 4085**, not the enduser API on
4083. Virtualizor only accepts the Admin API key and password as URL query
parameters (a POST body is ignored), so every request URL carries them; the app
never writes those URLs to logs, error messages, audit entries or API responses,
and errors are reduced to a status or a scrubbed message. Self-signed panel
certificates are accepted when `VIRTUALIZOR_VERIFY_TLS=false`. If a plain
"manage VPS" link opens the wrong page on your Virtualizor version, set
`VIRTUALIZOR_VPS_ACT` (default `managevps`, some builds use `vpsmanage`). The SSO
button logs you into the panel; it does not deep-link to a specific VM.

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
users, API keys, scanner nodes, and exposure.

### How it works

- The **Admin** role always has full access and cannot be edited (it is locked in
  the UI and rejected server-side).
- The built-in **operator**, **viewer**, and **client** roles ship with sensible
  defaults that match the app's original behavior. You can change any of their
  Read/Write/Execute toggles and click Save.
- You can create **custom roles** with the New Role button, set their permissions,
  and assign users to them from the Users page. A custom role cannot be deleted
  while users are still assigned to it.
- The **client** role sees only the IPs of its group (its dashboard, IP pages and
  notifications are narrowed to them). That narrowing only exists for IP addresses,
  so a client can be granted IP permissions and nothing else: saving any other grant
  for it is refused, and a stored one is ignored.
- Permission changes take effect immediately (no restart). Enforcement happens
  server-side on every API call, so hiding a nav item is not the security
  boundary; the API check is.

### Migration note

The permissions system adds two tables (`roles` and `role_permissions`). They are
created by the [automatic setup](#automatic-setup-and-first-run) on the first
request after updating (or by `php database/migrate.php`). Until they exist, the
app falls back to the built-in default permissions, so nothing breaks.

---

## Configuration reference

All configuration is in `.env` (see `.env.example`). Key settings:

- `APP_ENV`, `APP_DEBUG` - set `APP_DEBUG=true` to include stack traces in error responses.
- `APP_PORT` - port the built-in server / container listens on.
- `SESSION_SECRET` - set to a long random string in production.
- `SESSION_LIFETIME`, `SESSION_COOKIE` - session cookie tuning.
- `SETUP_TOKEN` - optional; when set, the [first-run page](#automatic-setup-and-first-run) asks for this value before it creates the first admin.
- `DB_HOST`, `DB_PORT`, `DB_DATABASE`, `DB_USERNAME`, `DB_PASSWORD`, `DB_CHARSET` - database connection.
- `NMAP_PATH`, `MTR_PATH`, `PING_PATH` - tool locations for the worker.
- `TENANT_GUARD` - `enforce` (default) refuses any SQL statement that is not tied to the current tenant; `log` is an emergency switch that only writes such statements to `storage/logs/tenant-guard.log` and lets them run. Restart PHP-FPM, the worker and the ping monitor after changing it.
- `SCAN_CHUNK_SIZE` - IPs per nmap invocation.
- `WORKER_POLL_SECONDS` - how often the worker checks the queue.
- `STUCK_SCAN_TIMEOUT_MIN` - a running job older than this is auto-failed. For multi-node scans it applies per node: an assignment that is not claimed, or sends no progress, for this long is timed out.
- `AGENT_ONLINE_SECONDS` - a scanner node counts as online if it sent a heartbeat within this many seconds (default 90).
- `AGENT_URL`, `AGENT_TOKEN`, `AGENT_POLL_SECONDS`, `AGENT_RESULT_RETRY_MINUTES` - used only by `bin/agent.php` on a scanner node (see [Distributed scanner nodes](#distributed-scanner-nodes)).
- `AGENT_AUTO_UPDATE` - agent side, default `true`; `false` stops a node from [updating itself](#agent-self-update).
- `DEPLOY_SECRET_KEY` - 32 random bytes, base64 (`php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'`). Enables "Remember for redeploys"; unset means deploy credentials are never stored.
- `PHP_CLI_PATH` - PHP CLI binary that starts `bin/deploy.php` when the app runs under PHP-FPM or Apache (default: found next to the running PHP, then `/usr/bin/php`, `/usr/local/bin/php`).
- `TAILSCALE_PATH` - `tailscale` binary for Tailscale SSH deploys and tailnet address detection (default: found in `PATH`).
- `DEPLOY_HEARTBEAT_TIMEOUT`, `DEPLOY_SCRIPT_TIMEOUT` - seconds a deploy waits for the agent's first heartbeat (default 120) and for the install script (default 900).
- `CORS_ORIGINS` - comma-separated allowed origins for the dev SPA.
- `VIRTUALIZOR_n_NAME` / `_IP` / `_KEY` / `_PASS` - one block per Virtualizor server, numbered 1 to 10; shown in the app as read-only "from .env" servers. Leave blank to disable that slot (servers can also be added in the app). The `_IP` field accepts a hostname or an IP; use whatever your panel is reached at (for example `virt1.example.com`). The integration connects over HTTPS on port 4085 and authenticates with a Virtualizor **Admin API** key and password (generate these in the Virtualizor admin panel under API Credentials).
- `VIRTUALIZOR_VERIFY_TLS` - verify the panel's TLS certificate (default `true`). Set `false` for Virtualizor's stock self-signed certificate.
- `VIRTUALIZOR_VPS_ACT` - the Virtualizor action used when building a plain "manage VPS" link (default `managevps`). If your Virtualizor version opens the VPS management page under a different action name, set it here (for example `vpsmanage`). Only lowercase letters and underscores are accepted.
- `VIRTUALIZOR_PAGE_SIZE` - VPS per Admin API page during sync (default 50, 5 to 500).
- `VIRTUALIZOR_MAX_PAGES` - page cap per server per sync (default 100). Hitting it marks the server's sync Incomplete, so it is not reconciled.
- `DEPLOY_SECRET_KEY` also encrypts the API credentials of Virtualizor servers added in the app; without it, only `.env` servers can be used.
- `PROVISION_ENABLED` - master switch for the one-click domain auto-provisioning feature (default `false`). See the auto-provisioning section for the full setup.
- `PROVISION_WEBROOT` - the app document root, used in the generated nginx config and as the certbot webroot parent.
- `PROVISION_FPM` - the PHP-FPM socket or address the generated config points `fastcgi_pass` at (for example `unix:/run/php/php8.3-fpm.sock` or `127.0.0.1:9000`).
- `PROVISION_LE_EMAIL` - email certbot registers for expiry notices; leave blank to register without one.
- `PROVISION_HELPER` - absolute path to `bin/provision-domain.sh`; must match the path in the sudoers rule exactly.
- `PROVISION_LISTEN_ADDR` / `PROVISION_LISTEN_ADDR6` - IP address the generated server blocks bind to. Leave blank to auto-detect from your existing nginx sites (recommended). See the auto-provisioning section for why this matters.

Virtualizor sync updates in place and never creates duplicate rows: an IP that
already exists is relinked to the VPS that reports it, a new one is added to the
subnet whose CIDR contains it, and one outside every subnet is skipped and
counted. Stale links are handled by the stale policy (default: flag orphaned for
review), only after a complete fetch of that server. The sync interval
(`virtualizor_sync_interval`, minutes, default 15, `0` = off) and stale policy
(`virtualizor_stale_policy`: `orphan`, `free` or `leave`) are settings edited on
the Virtualizor page.

Runtime scanner behaviour (auto-scan interval, RIPE Atlas keys, ping monitor
toggle, concurrency limit, and so on) lives in the Settings table and is edited
from the app UI.

---

## Updating

**Installed with `install.sh`:** run it again (`sudo bash /var/www/ipam/install.sh --yes`);
see [Updating (re-running)](#updating-re-running). It also works on an install
made by hand from the walkthrough, and does the steps below for you, with a
database backup first.

**Bare metal (by hand):**

```bash
cd /var/www/ipam
git pull                          # or replace the code
composer install --no-dev --optimize-autoloader
sudo systemctl restart php8.3-fpm ipam-worker ipam-ping-monitor
```

Migrations run themselves: the first request or daemon start on the new code
brings the schema up to date (see [Automatic setup](#automatic-setup-and-first-run)),
and the order of the restarts does not matter. The worker and ping monitor would
also restart on their own once they notice the new version. To see the migration
output, or to fail before restarting anything, run `php database/migrate.php`
(as the app user) between `composer install` and the restart; it is safe to
re-run.

**Docker:**

```bash
docker compose up -d --build
```

---

## Security notes

- There is no default account: create the admin on the first-run page as soon as
  the app is reachable, or set `SETUP_TOKEN` in `.env` beforehand.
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
│   │                       (ScannerController = node admin, ScannerDeployController = SSH
│   │                       deploys, AgentController = /api/agent/*)
│   ├── Deploy/             SSH deploys: SshSession (phpseclib), RemoteScript, Deployer,
│   │                       Credentials (sodium), Tailnet, ServerUrl, Launcher
│   ├── Scanner/            Scanner (observe + persist), UdpScanner, ScanProfile, RipeAtlas,
│   │                       FanOut (multi-node jobs + reconciliation), Consensus, NodeInfo
│   ├── Support/            Database, Auth, Acl, Http, Settings, Branding, IpUtils, Setup
│   │                       (auto-setup) and Migrator (schema version + migrations), ...
│   ├── views/
│   │   ├── app/            server-rendered frontend: layout, login, one view per page
│   │   └── admin/          white-label admin panel: layout, login, branding
│   └── routes.php          route table (loaded by public/index.php)
├── bin/
│   ├── worker.php          scan queue daemon (pcntl fan-out), runs local assignments and reconciles
│   ├── agent.php           scanner node agent (no DB, no Composer needed; self-updating)
│   ├── deploy.php          runs one scanner node deploy (started detached by the web app)
│   ├── ping-monitor.php    ping monitor daemon
│   ├── create-admin.php    creates or resets an admin (install.sh; password on stdin)
│   └── provision-domain.sh nginx + certbot helper called by auto-provisioning
├── database/
│   ├── schema.sql          MySQL schema
│   └── migrate.php         optional CLI for the auto-setup (App\Support\Migrator)
├── scripts/
│   ├── check-fresh-install.sh     fresh-install check in a throwaway MariaDB (Docker)
│   └── check-tenancy-migration.sh schema v1 -> v2 -> v1 -> v2 check on the v1 fixture (Docker)
├── tests/
│   ├── fresh-install-check.php    asserts a new install holds no data until the first admin
│   ├── tenancy-migration-check.php up / re-run / down / up with SHOW CREATE TABLE and checksums
│   └── fixtures/                  v1-sample.sql (synthetic v1 database) and its generator
├── deploy/
│   ├── ipam-provision.sudoers  sudoers rule for one-click domain provisioning
│   └── roxipam-agent.service   systemd unit for a scanner node agent
├── storage/
│   ├── cache/              generated files (writable)
│   └── logs/               application logs (writable)
├── bootstrap.php           composer autoload, .env loading, error settings, storage dirs
├── composer.json
├── Dockerfile
└── docker-compose.yml
```
