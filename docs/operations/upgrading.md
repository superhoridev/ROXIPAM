# Upgrading

How to move to a newer ROXIPAM version, whichever way you installed it. Upgrades keep your data; the database is migrated automatically.

## Installed with the installer

Run the installer again. It backs up the database first, updates the code, migrates and restarts everything:

```bash
sudo bash /var/www/ipam/install.sh --yes
```

Details, options and what it does step by step: [Upgrading with the installer](upgrading-with-installer.md). It also works on an install made by hand.

## Installed by hand

```bash
cd /var/www/ipam
sudo mysqldump --single-transaction roxy_ipam > /root/roxipam-before-upgrade.sql   # backup first
git pull                                    # or replace the code with a new release
composer install --no-dev --optimize-autoloader
sudo -u www-data php database/migrate.php   # optional: see the migration output now
sudo systemctl restart php8.3-fpm ipam-worker ipam-ping-monitor
```

Migrations run themselves: the first web request or daemon start on the new code brings the schema up to date, and the order of the restarts does not matter. The worker and ping monitor would also restart on their own once they notice the new version (they finish running scans first). Running `php database/migrate.php` between `composer install` and the restart shows the output and stops on errors before anything restarts; it is safe to run more than once.

## Docker Compose

```bash
git pull
docker compose up -d --build
```

## Scanner nodes

Nothing to do. Agents installed with the release layout update themselves after the main server is upgraded (see [Agent self-update](../guides/scanner-nodes.md#agent-self-update)). Nodes still on the old flat layout show "redeploy to update" on the Scanners page; one **Deploy** fixes that.

## New settings

When a release adds settings, they appear in `.env.example`. The installer lists keys your `.env` lacks; by hand, compare the two files:

```bash
diff <(grep -o '^[A-Z_0-9]*=' .env.example | sort) <(grep -o '^[A-Z_0-9]*=' .env | sort)
```

See the [configuration reference](../reference/configuration.md) for what each one does.

## Going back

Restore the database backup and check out the previous version. Some schema versions can also be reversed in place with `php database/migrate.php --down <version>`; see [Migrations](../developers/migrations.md) and the [CLI reference](../reference/cli.md) before using it.
