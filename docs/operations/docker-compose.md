# Docker Compose

Run ROXIPAM and its database in containers with one command. Good for trying it out, or if you already run everything in Docker.

## What you get

`docker-compose.yml` starts four services:

| Service | What it is |
|---|---|
| `app` | The web app (Apache + PHP 8.3). nmap, mtr and ping are built in. |
| `db` | MariaDB 11, data in the `db_data` volume. |
| `worker` | The scan worker (`bin/worker.php`), with `NET_RAW` and `NET_ADMIN` for privileged scans. |
| `ping-monitor` | The ping monitor (`bin/ping-monitor.php`). |

## 1. Configure

```bash
git clone https://github.com/superhoridev/ROXIPAM.git && cd ROXIPAM
cp .env.example .env
```

Edit `.env` and set at least `DB_PASSWORD` and `DB_ROOT_PASSWORD` (the database container uses them on its first start), and `APP_URL` (the address you will open, for example `http://192.0.2.10:8080`). Leave `DB_HOST` as it is: Compose points the containers at the `db` service. Generate `DEPLOY_SECRET_KEY` too if you want to save SSH credentials for node deploys or add Virtualizor servers in the app:

```bash
php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'   # or: openssl rand -base64 32
```

## 2. Start

```bash
docker compose up -d --build
```

The app listens on `http://localhost:8080` (change it with `APP_PORT`). The database schema is created by the first request or by the worker, whichever comes first. Open the app and create your admin on the [setup page](../getting-started/first-login.md#if-you-installed-by-hand-or-with-docker-the-setup-page).

## 3. Watch the background services

```bash
docker compose logs -f worker ping-monitor
```

## Scanning your LAN from a container

On Docker's default bridge network the worker reaches routable hosts but not your local network. To scan the LAN, put the worker on the host network by adding this to the `worker` service:

```yaml
    network_mode: "host"
```

Host networking removes the service-name DNS, so the worker can no longer reach the database as `db`. Point it at the host instead: set `DB_HOST=127.0.0.1` for that service and publish MariaDB by adding `ports: ["127.0.0.1:3306:3306"]` to the `db` service (or run MariaDB on the host). **If scans sit in *Pending* forever after switching to host networking, this is almost always why.**

## HTTPS

The `app` container serves plain HTTP. For anything public, put a reverse proxy with TLS in front (nginx on the host, Caddy, Traefik) that forwards to `http://127.0.0.1:8080` and passes the original `Host` header (needed for [per-domain branding and tenants](../guides/branding-and-domains.md)). The security headers in the [manual install's nginx config](manual-install.md#9-configure-nginx) are a good template.

## Updating

```bash
git pull
docker compose up -d --build
```

The schema is migrated automatically on start. Back up first (below).

## Backups

```bash
docker compose exec db sh -c 'mariadb-dump --single-transaction -uroot -p"$MARIADB_ROOT_PASSWORD" roxy_ipam' > roxipam-$(date +%F).sql
```

Also keep `.env` and the `storage/branding/` folder (logos; older versions kept them in `public/uploads/`). See [Backups and restore](backups.md).

## Notes

- `storage/` (logs, and the uploaded logos in `storage/branding/`) and `public/uploads/` (where older versions kept logos; the app moves them into `storage/` on its next request) are bind-mounted from the project folder, so logs and logos survive rebuilds.
- Scanner nodes work against a Docker install as long as they can reach its URL, and SSH key or password deploys run from the `app` container. One-click domain provisioning, Tailscale SSH deploys and the tailnet listener need nginx, certbot or `tailscaled` on the same system and are meant for the bare-metal install.
