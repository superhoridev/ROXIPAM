# Backups and restore

What to back up, how often, and how to bring an install back from a backup.

## What to keep

| What | Where (default install) | Why |
|---|---|---|
| **The database** | MariaDB database `roxy_ipam` | Everything: subnets, IPs, history, users, nodes, findings, settings, branding text. |
| **`.env`** | `/var/www/ipam/.env` | Database password and the keys below. |
| **`APP_KEY`** | inside `.env` | Encrypts users' authenticator-app (TOTP) secrets. Back it up **with** the database and never change it: without it, authenticator codes stop working (recovery codes and passkeys still do). |
| **`DEPLOY_SECRET_KEY`** | inside `.env` | Decrypts saved SSH deploy credentials, every hypervisor server's API credentials and the SMTP relay's password. Keep a copy **somewhere other than your database backups**: whoever has both can read those credentials. |
| **Uploaded logos** | `/var/www/ipam/storage/branding/` | Branding images (older versions kept them in `public/uploads/`; they are moved on the first request after the upgrade). |
| **Installer settings** | `/etc/roxipam/` | The options your install was made with (no secrets). |
| **nginx and systemd files** | `/etc/nginx/sites-available/ipam*`, `/etc/systemd/system/ipam-*.service` | Only if you edited them; the installer can recreate them. |

You do not need to back up scanner nodes: a redeploy recreates them.

## Taking a backup

```bash
sudo mkdir -p /root/roxipam-backups
sudo sh -c 'mysqldump --single-transaction --routines roxy_ipam | gzip > /root/roxipam-backups/db-$(date +%F).sql.gz'
sudo tar -czf /root/roxipam-backups/files-$(date +%F).tar.gz -C /var/www/ipam .env storage/branding
sudo chmod 600 /root/roxipam-backups/*
```

`--single-transaction` gives a consistent snapshot without stopping anything. On MariaDB 11 the command is also available as `mariadb-dump`. Run it from cron daily and copy the files off the server.

The [installer](upgrading-with-installer.md) also dumps the database to `/root/ipam-backup-<UTC time>/db.sql` (mode 600) before every upgrade, with the previous code commit in `code-commit.txt` next to it.

Docker: see [Docker Compose → Backups](docker-compose.md#backups).

## Restoring

1. Install the **same ROXIPAM version** (or newer) on the target server, by the [installer](../getting-started/install.md) or [by hand](manual-install.md). Do not create an admin on the new install's setup page, the restored database already has your users.
2. Stop the background services and PHP:

   ```bash
   sudo systemctl stop ipam-worker ipam-ping-monitor php8.3-fpm
   ```

3. Load the database into an empty database of the same name:

   ```bash
   sudo mysql -e 'DROP DATABASE IF EXISTS roxy_ipam; CREATE DATABASE roxy_ipam CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;'
   gunzip -c db-2026-12-01.sql.gz | sudo mysql roxy_ipam
   ```

4. Put back `.env` (or at least copy `APP_KEY`, `DEPLOY_SECRET_KEY` and your settings into the new one, keeping the new database password) and `storage/branding/` (or an old backup's `public/uploads/`, which the app moves on its first request), then fix ownership:

   ```bash
   sudo chown root:www-data /var/www/ipam/.env && sudo chmod 640 /var/www/ipam/.env
   sudo chown -R www-data:www-data /var/www/ipam/public/uploads /var/www/ipam/storage
   ```

5. Start everything. A newer code version migrates the restored database on start.

   ```bash
   sudo systemctl start php8.3-fpm ipam-worker ipam-ping-monitor
   ```

Everyone has to sign in again after a restore on a new server (sessions are kept on the old machine's disk).

## Checking a backup

A backup you have never restored is a hope. Once in a while, load a dump into a throwaway MariaDB (for example `docker run --rm -e MARIADB_ROOT_PASSWORD=x -p 3307:3306 mariadb:11`) and check that `SELECT COUNT(*) FROM ip_addresses;` looks right.
