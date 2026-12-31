# Migrations

This page explains how ROXIPAM keeps its database schema up to date by itself, and what you must do when you change the schema: where the change goes, how to make it reversible, and how to prove it works.

If you are upgrading an install rather than writing code, see [Upgrading](../operations/upgrading.md) instead.

## Automatic setup on boot

ROXIPAM sets up and maintains its own database. There is no import step and, in normal operation, no manual migration step.

- **The database.** If the database named in `DB_DATABASE` does not exist and the database user may create it, it is created (`utf8mb4`, `utf8mb4_unicode_ci`). If the user may not, or the login is refused, every page shows a setup page with the exact SQL to run as the MySQL root user (`CREATE DATABASE`, `CREATE USER`, `GRANT`), and API routes answer `503` with the same SQL in JSON. The password is never shown.
- **The schema version.** The code carries a schema version, `App\Support\Migrator::VERSION` (currently **18**). The database stores the version it was last migrated to in the `schema_meta` table (row `name = 'version'`). A missing table counts as version 0.
- **Who migrates.** When the stored version is missing or lower than the code's, the first web request, or `bin/worker.php` or `bin/ping-monitor.php` starting up, runs the same idempotent steps as `php database/migrate.php` (listed [below](#what-a-migration-run-does)). When the version is current, this costs one small query per request.
- **Only one at a time.** A MySQL named lock (`GET_LOCK`) makes sure exactly one process migrates. The others wait up to **10 seconds** (web requests) or **5 minutes** (daemons and `migrate.php`). A web request still waiting after that gets a `503` "upgrading" page, or JSON on `/api/*`, with a `Retry-After: 5` header. A daemon that gives up exits with status 1 and is restarted by systemd or Docker. Once a process gets the lock it checks the version again, so the processes that waited do not migrate a second time.
- **The log.** Every run is written to `storage/logs/schema.log`, one timestamped line per step:

  ```text
  [2026-12-10 09:32:23] ping-monitor pid 21579: migrating schema v3 -> v4
  [2026-12-10 09:32:23]   → Applying schema...
  [2026-12-10 09:32:23]     schema OK (39 statements applied)
  [2026-12-10 09:32:23]   ✓ Migration complete (schema version 4).
  [2026-12-10 09:32:23] ping-monitor pid 21579: migration done in 0.17s
  ```

  A failed run logs `migration FAILED: <error>`. The web page then says "Database setup failed" and points at this log; run `php database/migrate.php` on the server to see the error directly.
- **The first admin.** Migrations never create a user. Until an admin or super-admin exists, pages redirect to `/setup` and API calls answer `503`. `/setup` (or `bin/create-admin.php`, which the installer uses) creates the default tenant, its defaults and the first admin in one transaction. See [First login](../getting-started/first-login.md).
- **Daemons and new code.** On every loop the worker and the ping monitor compare the `VERSION` in `src/Support/Migrator.php` *on disk* (`Migrator::diskVersion()`) with the version they were started with. When a deploy brings a newer one, they stop taking new work (the worker lets its running scans finish) and exit cleanly with status 0:

  ```text
  [Worker] Deployed code is at schema v5 (this process runs v4); finishing running scans, then exiting for a restart
  ```

  systemd (`Restart=always` in the units the installer writes) or Docker (`restart: unless-stopped`) starts them again on the new code, which migrates if nobody has yet. If you run the daemons by hand in development, start them again yourself.
- **Fresh installs start empty.** A new install holds no data at all until the first admin exists: every table is empty apart from the install-wide settings and the schema version. `scripts/check-fresh-install.sh` proves it (see [Testing](testing.md#fresh-install-check)).
- **Coming from the Node.js version?** Its SQLite database cannot be loaded by this release. The SQLite importer (`database/import_sqlite.php`) was removed after commit `6c07d1f`: check out that commit (or an earlier one), import with it as its README describes, then update to the current release, whose automatic setup upgrades the imported database.

## Schema versions so far

| Version | What it added | Code | Reversed by |
|---|---|---|---|
| 1 | The original single-organisation schema | `database/schema.sql` at the time | (no earlier version) |
| 2 | Tenants: `tenants`, `tenant_settings`, `tenant_id` and composite `(tenant_id, parent_id)` foreign keys on every data table, per-tenant unique keys; all existing rows moved into one default tenant | `App\Support\TenancyMigration` | `--down 1` |
| 3 | Shared scanner nodes: `scanner_nodes.is_shared` | `Migrator::COLUMNS` | `--down 2` |
| 4 | Sign-in factors: `user_totp`, `user_recovery_codes`, `webauthn_credentials`, `auth_throttle` | `Migrator::V4_TABLES` (tables in `database/schema.sql`) | `--down 3` |
| 5 | Proxmox VE: `virtualizor_servers.provider`, `api_port`, `token_name`, `verify_tls` and the guest columns on `virtualizor_vps` | `Migrator::V5_COLUMNS` | `--down 4` |
| 6 | Virtualizor servers from the database only: `.env`-slot rows become servers without credentials (slot kept as an `env-slot:<n>` marker in `credentials`), `virtualizor_servers.env_slot` and `uniq_virt_env_slot` dropped, `CHECK (source = 'ui')` | `App\Virtualizor\Migration` | `--down 5` |
| 7 | Guest features: `virtualizor_servers.power_enabled` and `console_enabled` (default 0, so existing servers get both off), `virtualizor_vps.notes`, `stats_cache` and `stats_at` | `Migrator::V7_COLUMNS` | `--down 6` |
| 8 | Guest-aware alerting: `ip_addresses.guest_alert` (the last guest condition raised for the address) and `notifications.guest`, `guest_power` (the guest and power state an alert was about). Allocation and power themselves are joined from `virtualizor_vps` at read time, not stored | `Migrator::V8_COLUMNS` | `--down 7` |
| 9 | The guest address cache read time: `virtualizor_vps.ip_read_at` | `Migrator::V9_COLUMNS` | `--down 8` |
| 10 | Email sign-in: `users.email_verified_at` and `email_2fa`, tables `email_verifications` (verification links, as SHA-256) and `email_login_codes` (emailed sign-in codes, as salted HMACs) | `Migrator::V10_TABLES`, `Migrator::V10_COLUMNS` | `--down 9` |
| 11 | Scan depth and OS provenance: `ip_addresses.os_source` (who set the OS: `scan`, `virtualizor`, `proxmox`, `manual`, NULL when unknown), `ip_addresses.host_details` and `scan_observations.host_details` (per-host scan facts: OS matches, MAC, uptime, distance, host scripts). Existing rows are backfilled: scanned addresses not linked to a guest become `scan`, linked addresses never scanned get their server's provider; the rest stay NULL (the next scan or sync claims them) | `Migrator::V11_COLUMNS` | `--down 10` |
| 12 | Services inventory: tables `ip_services` and `ip_service_hosts`, filled once from each address's `open_ports` | `Migrator::V12_TABLES` | `--down 11` |
| 13 | Account and access: table `user_sessions` (one row per browser sign-in: SHA-256 of a random key kept in the session, address, user agent, method, times, `revoked_at`), `users.sessions_revoked_at`, `api_keys.revoked_at` and `revoked_by` (a revoked key keeps its row), `users.role` widened to 64 characters like `roles.name`. The sign-in policy is `tenant_settings` keys (`SignInPolicy::KEYS`) and needs no row | `Migrator::V13_TABLES`, `V13_COLUMNS`, `V13_ROLE` | `--down 12` |
| 14 | Address lifecycle: `ip_addresses.reserved_until` and `reservation_notice` (what was last announced about the reservation) with `idx_ip_reserved_until`; the per-subnet schedule `subnets.auto_scan_mode` (default `inherit`), `auto_scan_interval`, `auto_scan_time` and `auto_scan_type`; `subnets.client_requests` (default 0); table `ip_requests`; `ip_group_members.from_request` (the membership came from an approved request); `virtualizor_vps.ip_complete` (the stored addresses are all the Proxmox guest has; 0 until the next sync). Existing reservations get no end date and existing subnets keep following the tenant's schedule | `Migrator::V14_TABLES`, `Migrator::V14_COLUMNS` | `--down 13` |
| 15 | Notification delivery: `notification_outbox` (notifications waiting to go out, one row per channel) and `notification_deliveries` (the delivery log). A `discord_webhook` value that is an allowed URL becomes the sealed webhook URL, turned off | `Migrator::V15_TABLES`, `Notify\DeliveryConfig::adoptDiscordWebhook()` | `--down 14` |
| 16 | Health daemon heartbeats (`daemon_heartbeats` global table) and the `ping_history (tenant_id, checked_at)` index for retention pruning; adds the retention and health threshold settings as code defaults (not seeded) | `Migrator::V16_TABLES`, index in `Migrator::apply()` | `--down 15` |
| 17 | Single sign-on: tables `oidc_providers` (an organisation's providers, client secret sealed) and `user_identities` (which account a provider's subject signs in to) | `Migrator::V17_TABLES` (tables in `database/schema.sql`) | `--down 16` |
| 18 | A stable identifier: `tenants.uuid` and `users.uuid` (`CHAR(36) NOT NULL`, unique, a version 4 UUID made by `App\Support\Uuid::v4()`). Existing rows are given one in place; ids and every other column stay as they are | `Migrator::V18_TABLES`, `Migrator::upUuid()` | `--down 17` |

Smaller column and index additions listed in `Migrator::COLUMNS` and `Migrator::INDEXES` have no version number of their own: every run applies whichever are missing (see below).

## `database/schema.sql` and the Migrator

There are two descriptions of the schema, and they must always agree:

- **`database/schema.sql`** is the complete, current schema, written as `CREATE TABLE IF NOT EXISTS ...`. A fresh install is built from it.
- **`App\Support\Migrator`** (with `TenancyMigration` and `Virtualizor\Migration`) contains the steps that bring an *older* database to the same shape.

`scripts/check-tenancy-migration.sh` compares the two: a database built fresh from `schema.sql` must have exactly the same columns, keys and foreign keys as one migrated up from version 1, and the `schema.sql` of every older commit in git history must upgrade to that same shape. So when you change one, you change the other.

### What a migration run does

`Migrator::run()` always runs every step, inside `Tenant::system()` (the tenant guard is off for the whole run). Each step checks `INFORMATION_SCHEMA` before it acts, so a run that is interrupted or repeated picks up where it stopped and a second run changes nothing:

1. **Apply `schema.sql`.** Every statement is executed. Existing tables are left alone (`IF NOT EXISTS`); tables the database lacks are created. If a new table has a foreign key to a table that still has an older shape (no `tenant_id` yet, for example), that foreign key is left out and added in step 5. "Already exists", "Duplicate column", "Duplicate key name" and "Multiple primary key" errors are ignored.
2. **Add missing columns** from `Migrator::COLUMNS` (`[table, column, definition]`), and drop the ones in `DROPPED_COLUMNS`.
3. **Add missing indexes** from `Migrator::INDEXES`.
4. **`TenancyMigration::up()`**: the version 2 conversion (a no-op once done).
5. **Add the deferred foreign keys** from step 1.
6. **Data backfills**: notification groups (`Notifications::backfill()`), Virtualizor server ids (`Virtualizor\Migration::apply()`), and the UUIDs of users without one (`Migrator::upUuid()`; the tenants' come before step 4, which may insert the default tenant).
7. **Seeds** (skipped with `--schema-only`): missing install-wide settings (`SystemSettings::DEFAULTS`, `INSERT IGNORE`), and for each tenant its missing default settings, tags and sensitive-port rules, plus the `local` scanner node for the default tenant.
8. **Stamp** `schema_meta.version = Migrator::VERSION`. Only a complete run with seeds stamps the version.

### Where a change goes

| Change | `database/schema.sql` | Migrator | Bump `VERSION` |
|---|---|---|---|
| New table | Add the `CREATE TABLE IF NOT EXISTS` | Nothing (step 1 creates it) | Yes |
| New column | Add it to the table | Add `[table, column, definition]` to `COLUMNS` | Yes |
| Drop a column | Remove it | Add `[table, column]` to `DROPPED_COLUMNS` | Yes |
| New index | Add it to the table | Add `[table, name, definition]` to `INDEXES` | Yes |
| Change a column type, rename, move data | Change it | A new idempotent step in `Migrator::apply()` that checks `INFORMATION_SCHEMA` first | Yes |
| New default setting | No | `SystemSettings::DEFAULTS` or `Settings::TENANT_DEFAULTS` | Yes, so existing installs seed it |

**Bump `Migrator::VERSION` with every change to `database/schema.sql` or to the migration code.** Existing installs only migrate when their stored version is lower than the code's; without the bump they never pick your change up. Keep the line exactly `public const VERSION = N;`, because `Migrator::diskVersion()` reads it with a regular expression.

**Inserting a tenant or a user.** `tenants.uuid` and `users.uuid` have no default, so every `INSERT` into those tables, tests included, must set `uuid` to `Uuid::v4()`; without it MariaDB refuses the row. Never update a `uuid` and never read one from a request. `scripts/check-tenant-user-uuid.sh` checks both.

New tenant tables also need everything on the [tenant guard checklist](tenant-guard.md#checklist): `tenant_id`, composite foreign keys, an entry in `TenantGuard::TABLES`.

## Running migrations by hand

```bash
php database/migrate.php                # create the database if allowed, migrate, seed
php database/migrate.php --schema-only  # migrate without seeding; the version is not stamped
php database/migrate.php --down 17      # reverse version 18 (UUIDs of tenants and users)
php database/migrate.php --down 16      # reverse version 17 (single sign-on)
php database/migrate.php --down 15      # reverse version 16 (daemon heartbeats, retention index and settings)
php database/migrate.php --down 14      # reverse version 15 (notification delivery)
php database/migrate.php --down 13      # reverse version 14 (reservation expiry, IP requests, subnet scan schedules)
php database/migrate.php --down 12      # reverse version 13 (sessions, API key revocation, sign-in policy)
php database/migrate.php --down 11      # reverse version 12 (services inventory)
php database/migrate.php --down 10      # reverse version 11 (scan depth and OS provenance)
php database/migrate.php --down 9       # reverse version 10 (email sign-in codes and address verification)
php database/migrate.php --down 8       # reverse version 9 (the guest address cache)
php database/migrate.php --down 7       # reverse version 8 (guest-aware alerting)
php database/migrate.php --down 6       # reverse version 7 (guest features)
php database/migrate.php --down 5       # reverse version 6 (Virtualizor servers from the database only)
php database/migrate.php --down 4       # reverse version 5 (Proxmox VE)
php database/migrate.php --down 3       # reverse version 4 (sign-in factors)
php database/migrate.php --down 2       # reverse version 3 (shared scanner nodes)
php database/migrate.php --down 1       # reverse to version 1 (also undoes version 2)
php database/migrate.php --help
```

It takes the same lock as the app (waiting up to 5 minutes), prints every step, and exits 0 on success and 1 on failure. It is safe to re-run. The installer runs it during upgrades before it restarts the services; see [CLI reference](../reference/cli.md).

## Going back down: `--down N`

A downgrade takes the schema back to version `N` so that an older release can run on it. It is meant for a bad upgrade, not for everyday use.

How to use it:

1. Stop the web server, the worker and the ping monitor. Anything still running new code would migrate straight back up.
2. Take a backup ([Backups](../operations/backups.md)).
3. Run `php database/migrate.php --down N`.
4. Check out a release of schema version `N` **right away**, before anything serves a request.

What exists today:

- **`--down 17`** removes version 18: the `uuid` columns of `tenants` and `users` with their indexes, nothing else. The UUIDs are lost: migrating up again gives every tenant and user a new one, so anything outside ROXIPAM that stored them no longer matches. Run it before going back to a version 17 release, whose code does not set `uuid` and so could not create users or tenants.
- **`--down 16`** removes version 17 (single sign-on): the `user_identities` and `oidc_providers` tables with their sealed secrets, and every tenant's `sso_password_login` setting, so passwords and passkeys work everywhere again. It prints how many accounts have no password: they stay, but cannot sign in until an admin sets one.
- **`--down 15`** removes version 16: the `daemon_heartbeats` table, the `ping_history (tenant_id, checked_at)` index and every tenant's ping history retention and health threshold settings (the code defaults apply again). A version 15 release then keeps its old fixed 7-day pruning in the ping monitor.
- **`--down 14`** removes version 15 (notification delivery), after version 16 if present: the `notification_outbox` and `notification_deliveries` tables (what still waited to go out, and the delivery log) and every tenant's `notify_delivery*` settings. A webhook URL in Discord format goes back to `discord_webhook`, in clear, as it was before. Notifications themselves stay.
- **`--down 13`** removes version 14 (address lifecycle), after versions 16 and 15 if present: the `ip_requests` table, the `Migrator::V14_COLUMNS`, the index, and every tenant's reservation and IP request settings. It prints how many reservations lose their end date and how many subnets lose their own schedule. Reserved addresses stay reserved, addresses handed out to a client stay in the client's group, and every subnet follows its tenant's schedule again.
- **`--down 12`** removes version 13 (account and access), after versions 16 to 14 if present: `user_sessions`, `users.sessions_revoked_at`, `api_keys.revoked_at` and `revoked_by`, and every tenant's sign-in policy settings. Revoked API keys are **deleted** first, because the older release would accept them again; live keys stay. Two-factor sign-in is then required nowhere, and open sessions stay signed in without being listed. It **refuses** while a user has a role whose name is longer than 32 characters, which the older column cannot hold: give them another role first.
- **`--down 11`** removes version 12 (services inventory), after versions 16 to 13 if present: the `ip_services` and `ip_service_hosts` tables and every tenant's `service_change_alerts` and `cert_expiry_alerts` settings. Lost are when each service was first seen and which certificate alerts were already sent; each address keeps its `open_ports`, and upgrading again fills the inventory from them.
- **`--down 10`** removes version 11 (scan depth and OS provenance): `ip_addresses.os_source` and `host_details`, `scan_observations.host_details`, and every tenant's `scan_nse_metadata` setting. It prints how many scan-detected OS values lose their protection (the values stay; a version 10 sync may overwrite them again) and how many addresses lose their host details. The richer per-port data inside `open_ports` stays: older releases read the keys they know and ignore the rest.
- **`--down 9`** removes version 10 (email sign-in): the `email_verifications` and `email_login_codes` tables and `users.email_verified_at` and `email_2fa`. It prints how many users lose email codes (they then sign in with their password alone; their recovery codes stay) and how many verified addresses lose their verification. The addresses themselves stay in `users.email`.
- **`--down 8`** removes version 9 (the guest address cache): `virtualizor_vps.ip_read_at` only. The cached address sets themselves stay, so the older release shows the same addresses without their read time.
- **`--down 7`** removes version 8 (guest-aware alerting): `ip_addresses.guest_alert`, `notifications.guest` and `guest_power`, and every tenant's `guest_stopped_alerts` setting. It prints how many notifications lose their guest first; the notifications themselves stay, and their titles and messages still name the guest. A version 7 release then alerts on stopped guests' addresses again.
- **`--down 6`** removes version 7 (guest features): the power and console switches and the guests' notes, stats cache and stats time. It prints how many notes and switched-on servers it drops first. Proxmox notes and tags stay on Proxmox (they are the guests' description and tags); Virtualizor notes and tags kept in ROXIPAM are lost, so export them first if they matter. An older release then offers Proxmox power and console without switches again.
- **`--down 5`** removes version 6 (and version 7 first if present): `virtualizor_servers.env_slot` and its unique key come back, `chk_virt_source` goes, and each server still carrying an `env-slot:<n>` marker is put back on slot `n` as a `source = 'env'` row. Servers someone has entered credentials for stay `ui`. Each step checks first, so a run that stopped half way can simply be run again.
- **`--down 4`** removes version 5 (Proxmox VE): the Proxmox bookkeeping settings and the `Migrator::V5_COLUMNS`. It **refuses** while any Proxmox server is configured in any tenant (`provider` other than `virtualizor` in `virtualizor_servers`), before changing anything, because version 4 has nowhere to keep their tokens, guests' IP overrides and links. Remove them on the Proxmox VE page first (that deletes their guest records and unlinks their addresses, which keep their status). Virtualizor is untouched.
- **`--down 3`** removes version 4 (sign-in factors): every authenticator-app enrolment, recovery code and passkey, and the sign-in throttle. Users sign in with a password only.
- **`--down 2`** removes version 3. Every shared node is unshared first, which fails other tenants' queued or running scans on it, then `scanner_nodes.is_shared` is dropped and the version is stamped 2.
- **`--down 1`** also removes version 2 (tenants). It **refuses** while any tenant other than the default owns a row (`TenancyMigration::assertReversible()`), because there would be nowhere to put that data. Move or delete the other tenants first (`bin/tenant.php`).

Rules for writing a down step:

- **Restore exactly the old shape.** After `up` then `down`, `SHOW CREATE TABLE` and a checksum of every row must equal the database before `up`. The tenancy migration check tests exactly this.
- **Refuse rather than lose data.** If the old schema cannot hold what is there now, stop with a clear message before changing anything.
- **Undo newest first.** `Migrator::down()` peels versions off one at a time, from the newest down to the target, stamping each version as it goes, so an interrupted downgrade can be resumed.
- **Be idempotent.** Check `INFORMATION_SCHEMA` (`Database::tableExists()`, `columnExists()`) before each step, like `up` does.
- **Run under the lock and in system context.** `Setup::migrateDownCli()` takes the schema lock, and `Migrator::down()` wraps everything in `Tenant::system()`; put your step inside it.
- **Extend the accepted targets.** `Migrator::down()` refuses targets it does not know. When you add version 4, `--down 3` must become valid.

## Locks

| Lock | Held by | Wait |
|---|---|---|
| `roxipam:schema:<hash>` | Web upgrades, daemon start-up upgrades, `migrate.php`, `migrate.php --down` | 10 s web, 300 s CLI and daemons |
| `roxipam:setup:<hash>` | Creating the first admin | 10 s |

`<hash>` is the first 24 hex characters of the SHA-1 of `DB_HOST/DB_DATABASE`, so two installs sharing one MariaDB server do not block each other. Named locks belong to a connection and are released automatically if the process dies.

## Proving a migration works

The [tenancy migration check](testing.md#tenancy-migration-check) is the test for schema work:

```bash
scripts/check-tenancy-migration.sh                 # MariaDB 10.6, about 25 s
MARIADB_IMAGE=mariadb:11 scripts/check-tenancy-migration.sh
scripts/check-tenancy-migration.sh --scale=live    # production-sized data, with timings
```

It loads a synthetic version 1 database (`tests/fixtures/v1-sample.sql`) and runs up, re-run, `--down 16`, up, `--down 15`, up, `--down 14`, up, `--down 13`, up, `--down 12`, up, `--down 11`, up, `--down 10`, up, `--down 2`, up, a refused `--down 1`, `--down 1`, up, comparing structure and row checksums at every step, then compares a fresh `schema.sql` install with the migrated database. Run the [fresh-install check](testing.md#fresh-install-check) too, and the [tenant isolation suite](testing.md#tenant-isolation-suite) if you added a tenant table.

Use `--scale=live` when your change touches large tables (`ping_history`, `scan_jobs`, `ip_history`, `audit_log`): the web request that happens to run the upgrade holds every other request for up to 10 seconds, so a slow `ALTER TABLE` turns into 503 pages. The current migrations take under two seconds at that size.

## Worked example: a contacts table

This continues the example from [Tenant guard](tenant-guard.md#worked-example-contacts-on-an-ip-address), which adds a table of contact people per IP address. Version 3 becomes version 4.

**1. `database/schema.sql`**: add the `CREATE TABLE IF NOT EXISTS ip_contacts (...)` with its composite foreign key to `ip_addresses(tenant_id, id)`.

**2. `src/Support/Migrator.php`**: bump the version.

```php
public const VERSION = 4;
```

Nothing else is needed for `up`: step 1 of every run creates missing tables.

**3. The down step.** Without one, the tenancy migration check fails, because `--down 1` cannot remove the tenant keys while the new table's foreign key still uses them:

```text
  FAIL down exited with 1
  FAIL down vs original v1: unexpected table ip_contacts
  FAIL down vs original v1: unexpected table tenants
```

So `Migrator::down()` learns to reverse version 4 first, and to accept `--down 3`:

```php
if ($target < 1 || $target > 3) {
    throw new RuntimeException("Only --down 3, --down 2 or --down 1 is supported (schema version {$target} requested)");
}
Tenant::system(static function () use ($say, $target): void {
    if ($target === 1 && Database::tableExists('tenants')) {
        TenancyMigration::assertReversible($say);
    }
    if (Database::tableExists('ip_contacts')) {
        $say('→ Reversing schema version 4 (IP contacts)...');
        Database::exec('DROP TABLE ip_contacts');
        $say('  dropped table ip_contacts');
        self::stamp(3);
        $say('✓ Schema is at version 3.');
    }
    if ($target === 3) {
        $say('Check out a release of schema version 3 now.');
        return;
    }
    // ... the existing version 3 and version 2 steps follow unchanged
```

Note the order: the refusal check for `--down 1` still runs before anything is dropped. Also update the `--help` text in `database/migrate.php` and the check's description if the steps change.

**4. Run the checks.**

```text
$ scripts/check-tenancy-migration.sh
     |   added foreign key ip_contacts.fk_contact_ip_t
     | ✓ Migration complete (schema version 4).
     | → Reversing schema version 4 (IP contacts)...
     |   dropped table ip_contacts
PASS: v1 -> v3 -> re-run -> v2 -> v3 -> v1 -> v3 on MariaDB 10.6.28-MariaDB-ubu2204
```

(The "added foreign key" line is step 5 at work: when upgrading from version 1, `ip_addresses` has no `(tenant_id, id)` key yet when the new table is created, so its foreign key is added after the tenancy conversion. The `PASS` line's version labels are fixed text in the check.)

`scripts/check-fresh-install.sh` and `scripts/check-tenant-isolation.sh` pass as well.

## Checklist for a schema change

- [ ] `database/schema.sql` updated (the fresh-install shape).
- [ ] Matching Migrator step (`COLUMNS`, `DROPPED_COLUMNS`, `INDEXES`, or an idempotent step in `apply()`), unless it is a new table.
- [ ] `Migrator::VERSION` bumped, line format unchanged.
- [ ] Down step in `Migrator::down()` that restores the previous version exactly (or refuses), and the new `--down` target accepted.
- [ ] New tenant table: `tenant_id`, composite foreign keys, `TenantGuard::TABLES` ([Tenant guard](tenant-guard.md#checklist)).
- [ ] `scripts/check-tenancy-migration.sh` passes on `mariadb:10.6` and `mariadb:11`; `--scale=live` for big tables.
- [ ] `scripts/check-fresh-install.sh` passes.
- [ ] `scripts/check-tenant-isolation.sh` passes if routes or tenant tables changed.
- [ ] Upgrade notes for operators if the migration is slow or the downgrade loses something ([Upgrading](../operations/upgrading.md)).
