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
sudo systemctl restart php8.3-fpm ipam-worker ipam-ping-monitor ipam-console-relay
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

## UUIDs after upgrading to schema version 18

Schema version 18 gives every tenant and user a permanent `uuid` (see the [API reference](../reference/api.md#uuids)). There is nothing to do: existing rows get theirs during the migration, and ids, sign-ins, sessions, API keys and API paths stay as they were.

To go back to a version 17 release, run `php database/migrate.php --down 17` first. Its code does not know the column, so on a version 18 database it could not create users or tenants. This drops the UUIDs; upgrading again makes new ones.

## Health and ping history retention after upgrading to schema version 16

Schema version 16 adds the global `daemon_heartbeats` table (the scan worker's and ping monitor's last run for the [Health](../guides/health.md) page) and the `ping_history (tenant_id, checked_at)` index used by retention pruning. It also introduces per-organisation ping history retention and health stale thresholds. Nothing else needs changing, but two things are worth knowing:

- **Daemons and heartbeats.** Restart the worker and the ping monitor as in the upgrade steps above. They write a heartbeat on every loop and round; until each has run once, **Administration → Health** (admins and operators) shows it as **Never ran**, and warns. The Health page is read-only and needs no configuration.
- **Ping history.** The ping monitor no longer deletes ping history itself. The scan worker prunes each active organisation's ping history every 5 minutes using its retention settings: automatic pruning on, keep 30 days, no row cap by default. These are code defaults, not seeded rows. On the worker's first sweep after the upgrade, **rows older than 30 days are deleted**. If you need to keep older history, set a larger `ping_history_keep_days` (1 to 3650), or turn automatic pruning off for the organisations, before the new worker starts — or export/copy `ping_history` before upgrading. For example, to keep one year for every existing organisation:

  ```sql
  INSERT INTO tenant_settings (tenant_id, `key`, value)
  SELECT id, 'ping_history_keep_days', '365' FROM tenants
    ON DUPLICATE KEY UPDATE value = VALUES(value);
  ```

  After the upgrade the same limits are on **Settings → Ping Monitor**, with **Prune now** to prune immediately, and on **Settings → Health** for the stale thresholds (60 seconds by default). See [Settings](../reference/settings.md#ping-history-retention) and [Ping history retention](../guides/monitoring-and-tools.md#ping-history-retention). **Going back:** `php database/migrate.php --down 15` drops the heartbeat table, the index and those settings; a release before schema version 16 keeps its old fixed 7-day pruning in the ping monitor.
## Notification delivery after upgrading to schema version 15

Schema version 15 adds two empty tables for [sending notifications by email or webhook](../guides/notifications.md#sending-notifications-by-email-or-webhook). Both channels start off in every organisation, so nothing is sent until an admin turns one on. If someone had put a Discord URL into the old, unused `discord_webhook` setting with SQL, it is now the (encrypted) webhook URL, also turned off. The worker does the sending, so restart it with the upgrade as usual.


## Accounts after upgrading to schema version 13

Schema version 13 adds the list of signed-in sessions, revocable API keys on record, custom roles on accounts and the per-organisation sign-in policy. Nobody is signed out, and two-factor sign-in stays optional until an admin turns it on under **Settings > Sign-in Policy** (see [Require two-factor sign-in](../guides/account-security.md#require-two-factor-sign-in)). Three things to know:

- Alerts are now a permission of their own. Operators and viewers keep them; a custom role gets them only when ticked.
- The dashboard's **Recent Activity** follows the History and Audit Log permissions, so a viewer no longer sees audit entries there unless you grant Audit Log read.
- Someone who was granted Users write without being an admin can no longer give out, or manage an account with, a role that can do more than their own.

## Guest addresses after upgrading to schema version 9

Schema version 9 adds one column, `virtualizor_vps.ip_read_at`, so Proxmox guests can keep their last known addresses (see [Proxmox VE: when Proxmox cannot read a guest](../guides/proxmox.md#when-proxmox-cannot-read-a-guest)). Nothing to do: the first sync after the upgrade stamps every guest it can read, and a guest it cannot read keeps what it already had with an unknown age until a read succeeds. To change how old a set may get before it is marked stale, open the **Proxmox VE** page and set **Addresses older than (hours)** (default 24, `0` never marks one stale).

## Power and console after upgrading to schema version 7

Schema version 7 adds a **Power controls** and a **Console access** switch to every Proxmox VE and Virtualizor server, and both start **off**, on existing servers too. Until an admin turns them on, the power buttons and the console are locked on every guest, including Proxmox servers where they used to be available, and the IP page's Virtualizor **Admin SSO** button opens the panel's login page instead of a session. After upgrading, edit each server where you want them (**Edit** → **Guest controls on this server**) and turn them on. Stats, notes and tags need nothing.

For Proxmox, also check the token's role against [Required privileges](../guides/proxmox.md#required-privileges): **Test** on the server's row lists what it holds and misses. Restart the worker after upgrading, as for every release (`systemctl restart ipam-worker`, or let it restart itself when it sees the new schema).

## Moving Virtualizor servers from `.env` to the app

Since schema version 6, Virtualizor servers live only in the database: the `VIRTUALIZOR_n_*` lines in `.env` (and `VIRTUALIZOR_VERIFY_TLS`, `VIRTUALIZOR_VPS_ACT`, `VIRTUALIZOR_PAGE_SIZE`, `VIRTUALIZOR_MAX_PAGES`) are no longer read. Every server needs its API key and password stored encrypted with `DEPLOY_SECRET_KEY`. Either path below works; nothing is lost on either.

**After upgrading (simplest).** The upgrade keeps every `.env` server as a normal server with the same id, VPS records and IP links, but without credentials (the migration prints one line per server). Its syncs fail with "no API credentials are stored" until you finish:

1. If `.env` has no `DEPLOY_SECRET_KEY`, generate one (`php -r 'echo base64_encode(random_bytes(32)), PHP_EOL;'`), add it to `.env`, and restart PHP-FPM (or the container) and the worker.
2. On the Virtualizor page, **Edit** each server, enter its Admin API key and password, press **Test**, then **Save**.
3. Delete the `VIRTUALIZOR_` lines from `.env`.

**Before upgrading**, on the old release:

1. Set `DEPLOY_SECRET_KEY` as above and restart.
2. Delete the `VIRTUALIZOR_n_*` lines from `.env` and restart PHP-FPM and the worker. The next page load removes those servers and their VPS records; linked IPs keep their VPS id and name but lose the server. (The old release refuses a second server with the same host in a tenant, so the lines go first.)
3. On the Virtualizor page, **Add Server** for each one, with the same host, and press **Sync now**.

The re-added servers get new ids. The sync re-attaches each linked IP to its server by the host in its VPS link (then by server name), and links the VPS it finds again; IPs whose VPS no longer exists stay flagged **Orphaned** for review, as on any sync.

**Tuning keys.** If `.env` set `VIRTUALIZOR_VERIFY_TLS=false` (or changed one of the other three), set the matching [system setting](../reference/settings.md#system-settings-super-admin) (`virtualizor_verify_tls`, `virtualizor_vps_act`, `virtualizor_page_size`, `virtualizor_max_pages`) after upgrading; the defaults are the same as before.

**Going back** from version 6: `php database/migrate.php --down 5` restores the `env_slot` column and puts every server that still has no credentials back on its `.env` slot, so an older release finds it again (the `.env` lines must still be there). Servers you already gave credentials stay ordinary servers.

## Going back

Restore the database backup and check out the previous version. Some schema versions can also be reversed in place with `php database/migrate.php --down <version>`; see [Migrations](../developers/migrations.md) and the [CLI reference](../reference/cli.md) before using it.
