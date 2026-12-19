# Manual install (nginx, PHP-FPM, systemd)

Install ROXIPAM by hand, step by step. This is what the [installer](../getting-started/install.md) automates; use this page on systems the installer does not support, or if you want to know exactly what goes where.

This walkthrough assumes Debian or Ubuntu, an install path of `/var/www/ipam`,
and that the app runs as the `www-data` user. Adjust to taste.

## 1. Install system packages

```bash
sudo apt update
sudo apt install -y nginx mariadb-server \
  php8.3-fpm php8.3-cli php8.3-mysql php8.3-curl php8.3-mbstring php8.3-xml \
  nmap mtr-tiny iputils-ping unzip git curl
```

Use your distribution's PHP version in place of `8.3` (8.1 on Ubuntu 22.04, 8.2
on Debian 12). The `sockets` extension (UDP game-server probe), `fileinfo`
(logo upload checks), `sodium` (encrypted deploy credentials) and `pcntl` (the
worker's parallel scans) come with `php8.3-common` and `php8.3-cli`, which the
packages above pull in.

Install Composer:

```bash
curl -sS https://getcomposer.org/installer | php
sudo mv composer.phar /usr/local/bin/composer
```

## 2. Get the code

```bash
sudo mkdir -p /var/www/ipam
sudo chown -R "$USER":"$USER" /var/www/ipam
git clone https://github.com/superhoridev/ROXIPAM.git /var/www/ipam
# or extract a release archive:
# tar -xzf roxipam.tar.gz --strip-components=1 -C /var/www/ipam
cd /var/www/ipam
```

## 3. Install PHP dependencies

```bash
composer install --no-dev --optimize-autoloader
```

## 4. Configure the environment

```bash
cp .env.example .env
```

Edit `.env` and set at least:

```
APP_ENV=production
APP_URL=https://ipam.example.com
DB_HOST=127.0.0.1
DB_DATABASE=roxy_ipam
DB_USERNAME=roxy_ipam
DB_PASSWORD=<a strong password>
```

Also set `DEPLOY_SECRET_KEY` (32 random bytes, base64) if you want to save SSH
credentials for node deploys or add Virtualizor servers in the app:
`php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'`. Keep a copy of it
outside your database backups. `.env.example` also lists `SESSION_SECRET`; the
current code does not read it, so its value does not matter. Make `.env` readable
by the web server but nobody else: `sudo chown root:www-data .env && sudo chmod 640 .env`.

## 5. Set up the database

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

## 6. Create the schema (optional)

```bash
php database/migrate.php
```

This creates all tables and seeds the default settings, tags and sensitive-port
rules. It is optional: the app does the same on its first request (or when the
worker starts), see [Automatic setup](../developers/migrations.md#automatic-setup-on-boot). Running it
by hand shows the output and stops on errors. It never creates a user.

## 7. Set permissions

The web server writes to `storage/` (rate-limit cache) and
`public/uploads/branding/` (uploaded logos):

```bash
sudo chown -R www-data:www-data /var/www/ipam/storage /var/www/ipam/public/uploads
```

## 8. Obtain a TLS certificate

```bash
sudo apt install -y certbot python3-certbot-nginx
sudo certbot certonly --nginx -d ipam.example.com
```

If you do not have a domain or certificate yet, you can run HTTP-only by keeping
only the first `server` block from the nginx config below (pointed at the app
root) and removing the SSL block.

## 9. Configure nginx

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
  PHP so the rebranding panel can override them. The same goes for the
  installable app's files: `/manifest.webmanifest`, `/sw.js`, `/offline`,
  `/pwa/*.png` and `/apple-touch-icon.png`.
- The live scan output and traceroute endpoints stream their responses and send
  `X-Accel-Buffering: no`, so nginx does not buffer them. No extra config needed.

## 10. Install the systemd services (worker + ping monitor)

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

### Console relay

Optional: it lets the Proxmox **Console** button open a VM's console without a Proxmox login ([Proxmox VE, Console](../guides/proxmox.md#console)). Without it the button opens the guest's page in Proxmox.

`/etc/systemd/system/ipam-console-relay.service`:

```ini
[Unit]
Description=ROXIPAM console relay (Proxmox VM consoles over the panel's own origin)
After=network-online.target mariadb.service
Wants=network-online.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/var/www/ipam
ExecStart=/usr/bin/php /var/www/ipam/bin/console-relay.php
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=10
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
```

Then paste the block from `deploy/nginx-console-relay.conf` into the site's `server { }` (next to `location / { ... }`), and:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ipam-console-relay
sudo nginx -t && sudo systemctl reload nginx
curl -s http://127.0.0.1:8095/health      # roxipam-console-relay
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

## Privileged scans (SYN, OS detection, ICMP ping)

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

## 11. First login

Browse to your domain. Until an admin account exists, every page redirects to
the first-run page (`/setup`), which asks for the admin's username, email
(optional) and password, signs you in, and then locks itself for good. There is
no default account. On a server reachable from the internet, do this right away,
or set `SETUP_TOKEN` in `.env` first (see [First login](../getting-started/first-login.md)).

## Next

- [First login](../getting-started/first-login.md) and [your first scan](../getting-started/first-scan.md).
- Updating later: [Upgrading](upgrading.md).
- Every `.env` setting: [Configuration reference](../reference/configuration.md).
