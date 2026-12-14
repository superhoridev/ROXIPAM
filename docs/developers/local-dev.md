# Local development

This page gets a working ROXIPAM on your own machine: a throwaway database in Docker, the web app on `php -S`, the worker and ping monitor, a scanner agent, and the fake `nmap`, `ping` and Virtualizor stubs that let you scan without touching a real network.

Everything here was run on Ubuntu 24.04 with PHP 8.3 and Docker. It is meant for development only; for a real install see [Install](../getting-started/install.md) or [Manual install](../operations/manual-install.md).

## What you need

- **PHP 8.1 or newer** (the CLI) with the `pdo_mysql`, `mbstring`, `curl` and `sodium` extensions. `pcntl` and `posix` are optional but recommended: with `pcntl` the worker runs several scans at once. On Ubuntu: `sudo apt install php8.3-cli php8.3-mysql php8.3-mbstring php8.3-curl php8.3-xml php8.3-zip`.
- **Composer** 2.
- **Docker**, for the database and for the [test scripts](testing.md).
- **Node.js** (any recent version), only if you want to syntax-check the page scripts with `node --check`.
- Optional: `nmap`, `ping` and `mtr` if you want to scan for real. You do not need them with the stubs below.

## 1. Start a database

Both MariaDB 10.6 (what production installs run) and MariaDB 11 work; the test scripts default to 10.6 for migration checks and 11 for the fresh-install check, and all of them pass on both.

```bash
docker run -d --name roxipam-db \
  -e MARIADB_ROOT_PASSWORD=root \
  -e MARIADB_DATABASE=roxy_ipam \
  -p 127.0.0.1:3306:3306 \
  mariadb:10.6          # or mariadb:11
```

Wait until it is ready:

```bash
until docker exec roxipam-db healthcheck.sh --connect --innodb_initialized; do sleep 2; done
```

If port 3306 is taken on your machine, publish another one (`-p 127.0.0.1:3307:3306`) and set `DB_PORT=3307` below.

The database does not even have to exist: if `DB_DATABASE` is missing and the user may create databases (root can), ROXIPAM creates it on first start.

## 2. Install the PHP dependencies

```bash
composer install
```

This fills `vendor/` (bramus/router, vlucas/phpdotenv, phpseclib, league/commonmark).

## 3. Configure

Copy the example file and point it at your database:

```bash
cp .env.example .env
```

Then change at least these lines in `.env`:

```dotenv
APP_DEBUG=true
APP_URL=http://127.0.0.1:8080

DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=roxy_ipam
DB_USERNAME=root
DB_PASSWORD=root

NMAP_PATH=/path/to/roxipam/tests/stubs/nmap
PING_PATH=/path/to/roxipam/tests/stubs/ping
```

`bootstrap.php` loads `.env` with `createImmutable()`, so **a variable already exported in your shell wins over `.env`**. That is handy for one-off overrides (`DB_DATABASE=scratch php database/migrate.php`), and a trap when a stale `export DB_HOST=...` in your shell points somewhere you did not expect. Check with `env | grep '^DB_'` when something connects to the wrong place.

Every setting is described in [Configuration](../reference/configuration.md).

## 4. Create the schema and the first admin

The app migrates itself on the first request, so this step is optional, but running it by hand shows the output:

```bash
php database/migrate.php
```

Then create the first admin. The password comes on stdin (8 characters or more), and `--org` names the first tenant:

```bash
printf '%s\n' 'dev-password-1' | php bin/create-admin.php admin admin@example.com --org="Acme Hosting"
```

This creates the default tenant "Acme Hosting" (slug `acme-hosting`), its default settings, tags and sensitive-port rules, the `local` scanner node, and the user `admin` as admin and super-admin. You can also skip this and use the `/setup` page in the browser instead.

## 5. Run the web app

```bash
php -S 127.0.0.1:8080 -t public public/index.php
```

Pass `public/index.php` as the router script. It serves the files under `public/` itself (it returns `false` to the built-in server for them) and sends everything else through the router. This is the same command the test suites use.

Open <http://127.0.0.1:8080> and log in. To use the API from the command line, send `X-Requested-With: XMLHttpRequest` along with the session cookie, or an `X-Api-Key` header; a bare `curl` to `/api/...` gets `403 Direct API access is not allowed`.

```bash
curl -s -c cookies -H 'X-Requested-With: XMLHttpRequest' -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"dev-password-1"}' http://127.0.0.1:8080/api/auth/login
curl -s -b cookies -H 'X-Requested-With: XMLHttpRequest' -H 'Content-Type: application/json' \
  -d '{"name":"Lab","cidr":"192.0.2.0/28"}' http://127.0.0.1:8080/api/subnets
```

Leave `php -S` running in its own terminal. PHP picks up code changes on the next request; there is nothing to rebuild.

## 6. Run the worker and the ping monitor

Scans are only queued by the web app; the worker runs them. In a second terminal:

```bash
php bin/worker.php          # or: composer worker
```

For one pass that handles what is queued and then exits, which is handy while debugging:

```bash
php bin/worker.php --once
```

The ping monitor works the same way (`php bin/ping-monitor.php`, `composer ping-monitor`, or `--once`). It only pings targets of tenants whose **Ping monitor** setting is on (`ping_monitor_enabled`, off by default; turn it on in Settings) and only targets added on the IP page.

Both daemons migrate the schema on start if needed, and exit by themselves when you change `Migrator::VERSION` on disk (see [Migrations](migrations.md)). Just start them again.

## 7. Use the stubs instead of real tools

`tests/stubs/` holds fake tools that never touch the network. They are what the test suites use, and they are just as useful by hand.

### Fake nmap: `tests/stubs/nmap`

Point `NMAP_PATH` at it. It writes nmap XML in the format the scanner reads. By default the `.1` and `.2` address of every target is "up" with `22/tcp` (OpenSSH) and `3306/tcp` (MySQL) open.

- `STUB_NMAP_HOSTS=192.0.2.5,192.0.2.9` makes exactly those hosts up instead (when they are inside the target).
- `STUB_NMAP_LOG=/tmp/nmap-calls.log` appends each call's arguments, so you can see what the scanner asked for.

### Fake ping: `tests/stubs/ping`

Point `PING_PATH` at it. By default every host answers in 1.23 ms.

- `STUB_PING_HOSTS=192.0.2.1,192.0.2.2`: only these answer (keeps a scan's ping check from marking every address as in use).
- `STUB_PING_DOWN=192.0.2.7`: these never answer.
- `STUB_PING_LATENCY=5.0`: the reported time in milliseconds.

A complete fake scan of a `/28`:

```bash
export NMAP_PATH=$PWD/tests/stubs/nmap PING_PATH=$PWD/tests/stubs/ping STUB_PING_HOSTS=192.0.2.1,192.0.2.2
php bin/worker.php --once
# [Scan 1] Layer 1 (nmap): parsed 2 hosts
# [Scan 1] Scoring complete: 2 in_use / 0 free
```

Both stubs are PHP scripts with a `#!/usr/bin/env php` line, so they must be executable (they are in git) and `php` must be on your `PATH`.

### Fake Virtualizor: `tests/stubs/virtualizor-api.php`

Answers the Admin API calls ROXIPAM makes (`act=vs`, paged, `vs_status`, `act=sso`) with VPS lists from a JSON file. ROXIPAM only speaks HTTPS to port 4085, so run the stub as its own TLS server (it makes a self-signed certificate on start):

```bash
cat > /tmp/vps.json <<'JSON'
{"key-acme": [{"vpsid": 101, "hostname": "web1.example.com", "ips": ["192.0.2.1", "192.0.2.2"]}]}
JSON
STUB_VPS_FILE=/tmp/vps.json php tests/stubs/virtualizor-api.php --tls --listen=127.0.0.1:4085
```

The keys of the JSON object are API keys, so different servers (or tenants) can get different lists from one stub; `"*"` answers any key. The file is re-read on every request, so you can edit it between syncs. Then point a server at it. The stub's certificate is self-signed, so turn TLS verification off for this development database first:

```bash
mysql roxy_ipam -e "INSERT INTO settings (\`key\`, value) VALUES ('virtualizor_verify_tls', 'false') ON DUPLICATE KEY UPDATE value = VALUES(value)"
```

ROXIPAM refuses to send hypervisor credentials to loopback addresses unless told otherwise, so also add `HYPERVISOR_ALLOW_LOOPBACK=true` to your development `.env` (never in production; see [Hypervisor security](hypervisor-security.md)). The same applies to `tests/fake-proxmox.php` on `127.0.0.1`.

With `DEPLOY_SECRET_KEY` set in `.env`, press **Add Server** on the Virtualizor page: name `Lab panel`, host `127.0.0.1`, API key `key-acme`, any password. **Test** should report one VPS. Press **Sync now**, or let the worker's scheduler do it. The full option list is in the comment at the top of the stub.

## 8. Run a scanner agent locally

You can run a second scanner node on the same machine to try multi-node scans and exposure analysis:

1. On the **Scanners** page, add a node (for example `lab-node-1`, kind *External*) and copy its token. The token starts with `rxa_`.
2. Run the agent against your dev server:

   ```bash
   AGENT_URL=http://127.0.0.1:8080 AGENT_TOKEN=rxa_... AGENT_POLL_SECONDS=2 AGENT_AUTO_UPDATE=false \
   NMAP_PATH=$PWD/tests/stubs/nmap PING_PATH=$PWD/tests/stubs/ping \
   php bin/agent.php
   ```

   `AGENT_AUTO_UPDATE=false` stops it from replacing itself with the bundle the server offers.
3. Start a scan with both `local` and `lab-node-1` selected, and keep `php bin/worker.php` running. The worker runs the local share, the agent claims and runs its own, and once both are done the worker reconciles them.

With the stub nmap and an *External* node, this produces `exposed_sensitive` findings for SSH and MySQL on the Exposure page, which is a quick way to see the whole [exposure pipeline](architecture.md#exposure-pipeline).

## Resetting

- Start over with an empty database: `docker rm -f roxipam-db` and go back to step 1, or `DROP DATABASE roxy_ipam;` (the app recreates it).
- Logs: `storage/logs/schema.log` (migrations) and `storage/logs/tenant-guard.log` (tenant guard), plus whatever `php -S` prints.

## Advanced: the Docker Compose stack

`docker-compose.yml` runs the real thing (Apache + PHP 8.3, MariaDB 11, the worker and the ping monitor in separate containers) from your working copy. It is closer to production but slower to iterate on, because code is copied into the image at build time:

```bash
cp .env.example .env     # set DB_PASSWORD and DB_ROOT_PASSWORD
docker compose up -d --build
```

See [Docker Compose](../operations/docker-compose.md).

## Next steps

- [Testing](testing.md): what to run before you open a pull request.
- [Tenant guard](tenant-guard.md): read this before you write any SQL.
