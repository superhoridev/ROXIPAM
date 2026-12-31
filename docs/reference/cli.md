# Command-line reference

This page documents every command-line tool that ships with ROXIPAM: the daemons in `bin/`, the admin and tenant tools, and the database migration script.

All commands run from the install directory (for example `/var/www/ipam`) with the PHP command-line binary. Run them as the user the app runs as (often `www-data`), so files they create under `storage/` stay writable for the web app:

```bash
cd /var/www/ipam
sudo -u www-data php bin/tenant.php list
```

In Docker Compose, prefix them with `docker compose exec app`, for example `docker compose exec app php bin/tenant.php list`.

Every command reads `.env` (see [Configuration](configuration.md)). Except `bin/agent.php`, they all need a working database connection.

| Command | What it is |
|---|---|
| [`bin/worker.php`](#binworkerphp) | Scan queue daemon (runs scans, automatic scans, Virtualizor and Proxmox VE sync) |
| [`bin/ping-monitor.php`](#binping-monitorphp) | Ping monitor daemon |
| [`bin/console-relay.php`](#binconsole-relayphp) | Console relay daemon (Proxmox VM and Virtualizor VPS consoles) |
| [`bin/agent.php`](#binagentphp) | Scanner node agent (runs on remote nodes) |
| [`bin/create-admin.php`](#bincreate-adminphp) | Create or reset an admin account |
| [`bin/tenant.php`](#bintenantphp) | Tenant, domain, super-admin and node-sharing administration |
| [`bin/deploy.php`](#bindeployphp) | Internal: runs one scanner node SSH deploy |
| [`bin/provision-domain.sh`](#binprovision-domainsh) | Internal root helper: nginx + Let's Encrypt for a domain |
| [`database/migrate.php`](#databasemigratephp) | Create or upgrade (or downgrade) the database schema |

Test and check scripts in `tests/` and `scripts/` are described in [Testing](../developers/testing.md).

## bin/worker.php

The scan worker. It runs forever and, every `WORKER_POLL_SECONDS` (default 5):

- marks the `local` node as alive (its heartbeat) and records its own heartbeat for the Health page,
- fails scans stuck longer than `STUCK_SCAN_TIMEOUT_MIN`, times out silent multi-node assignments and reconciles finished multi-node scans,
- every 5 minutes prunes each active tenant's ping history with its retention settings (`ping_history_prune_enabled`, `ping_history_keep_days`, `ping_history_max_rows`; see [Settings](settings.md#ping-history-retention)),
- fails SSH deploys whose runner died,
- queues automatic subnet scans that are due, by each subnet's own schedule or its tenant's,
- once a minute, sends reservation reminders and handles reservations that have ended,
- starts queued scans (up to the `max_concurrent_scans` system setting at once, in forked child processes when the PHP `pcntl` extension is available),
- runs due Virtualizor and Proxmox VE syncs.

```bash
php bin/worker.php          # run forever (what the ipam-worker service does)
php bin/worker.php --once   # one pass, wait for the scans it started, then exit
```

| Flag | Effect |
|---|---|
| `--once` | Do one loop iteration, wait for child scans to finish, then exit. Handy for debugging. |

On start it brings the database schema up to date (waiting up to 300 s if another process is migrating) and marks scans that were running when it stopped as failed ("Scan interrupted (worker restarted)"). When it notices that newer code with a higher schema version was deployed under it, it finishes running scans and exits so systemd (or Docker) restarts it on the new code. `SIGTERM`/`SIGINT` stop it cleanly.

## bin/ping-monitor.php

Pings every enabled ping target of every active tenant whose `ping_monitor_enabled` setting is on, each one every `ping_monitor_interval` seconds of its tenant (default 30; Settings > Ping Monitor > Ping interval, see [Settings](settings.md#ping-monitor)). It wakes at least every 5 seconds, reads the targets and every tenant's interval again each time (a change applies without a restart), pings the targets that are due in parallel batches with the tenants taking turns, records each result, raises "unreachable" / "back online" notifications on state changes, and records its heartbeat after each round for the Health page. It does not prune ping history: the scan worker does that using each tenant's retention settings. `--once` pings every target once, records its heartbeat, and exits.

```bash
php bin/ping-monitor.php          # run forever (ipam-ping-monitor service)
php bin/ping-monitor.php --once   # one round, then exit
```

It needs `ping` (`PING_PATH`) to be allowed to send ICMP (the stock `ping` binary normally is). Like the worker it migrates the schema on start and exits for a restart when newer code is deployed.

## bin/agent.php

The scanner node agent. It runs on a remote node (see [Scanner nodes](../guides/scanner-nodes.md)), normally as the `roxipam-agent` systemd service, and talks to the server only over the [agent API](api.md#agent-api). It needs only `php-cli`, `php-xml` and `nmap`; no database, Composer or other PHP extension (it uses `sockets` for the extra UDP probes and `curl` for RIPE Atlas when present, and never `mbstring`).

```bash
sudo systemctl status roxipam-agent
journalctl -u roxipam-agent -f
php /opt/roxipam-agent/current/bin/agent.php --self-test
```

| Flag | Effect |
|---|---|
| (none) | Run the agent loop: heartbeat, follow server URL changes, self-update if the server has a newer agent version, claim an assignment, scan, post results, repeat. |
| `--self-test` | Check that the scanner classes load and that SimpleXML (`php-xml`) is present, clean hostile scan data (invalid UTF-8, control characters, oversized service details and port changes) the way every scan does, print `roxipam-agent <version> on PHP <version>` (followed by `(without ...)` naming any of sockets, posix, pcntl, curl and mbstring PHP lacks), and exit 0 (1 on failure). The agent runs this on a new release before switching to it during self-update. |

Exit codes: `2` when `AGENT_URL` or `AGENT_TOKEN` is missing, or `php-xml` is missing; `0` on a clean stop (`SIGTERM`).

Configuration comes from `/etc/roxipam-agent.env`, see [agent settings](configuration.md#scanner-node-agent-etcroxipam-agentenv). The agent keeps its state (current server URL, update status) in `/opt/roxipam-agent/state.json` when installed in the release layout (`/opt/roxipam-agent/releases/<version>` plus a `current` symlink). A flat manual install works but cannot update itself.

When the server is unreachable the agent backs off exponentially up to 5 minutes; after three failures in a row it tries the previous server URL if there was one. A rejected token (HTTP 401/403) is retried every 60 seconds.

## bin/create-admin.php

Creates or resets an admin account. The installer uses it; you can use it to recover a lost password.

```bash
printf '%s\n' 'a-long-password' | php bin/create-admin.php <username> [<email>] [--org=<organisation name>]
```

The password is read from standard input (8 to 1024 characters), never from the command line.

| Argument | Meaning |
|---|---|
| `<username>` | 1 to 64 letters, digits or `_ . @ -`. |
| `<email>` | Optional, must be a valid address. |
| `--org=<name>` | Name of the default tenant if this run creates it (default `Default`). Its slug is derived from the name, for example `Example Networks` becomes `example-networks`. Ignored if the default tenant exists. |

What it does:

- **Fresh install (no admin yet):** creates the default tenant with its default settings, tags, exposure rules and the `local` scanner node, plus this user as `admin` **and super-admin**.
- **Username exists:** sets the new password, the `admin` role and **super-admin** on it (in whatever tenant it belongs to).
- **Otherwise:** adds a new admin **and super-admin** to the default tenant.
- If a leftover account named `admin` still has the password `admin`, it gets a random password nobody knows.

Examples:

```bash
# First admin of a new install
printf '%s\n' 'correct-horse-battery' | sudo -u www-data php bin/create-admin.php alice alice@example.com --org="Example Networks"

# Forgot your password
printf '%s\n' 'new-long-password' | sudo -u www-data php bin/create-admin.php alice
```

The schema must exist first (`php database/migrate.php`); otherwise it exits with an error. Exit codes: `0` ok, `1` error, `2` usage.

## bin/tenant.php

Super-admin operations from the shell: tenants, domains, super-admins, shared scanner nodes, copying settings and moving things between tenants. Background on tenants is in the [Tenants guide](../guides/tenants.md).

```text
php bin/tenant.php list [--json]
php bin/tenant.php create <slug> <name> [--domain <host> [--adopt-branding]] [--scan-any-target]
php bin/tenant.php map <domain> --to <slug> [--primary]
php bin/tenant.php unmap <domain> --to <slug> [--return-branding]
php bin/tenant.php rename <slug> <name>
php bin/tenant.php suspend|resume <slug>
php bin/tenant.php super-admin add|remove <username>
php bin/tenant.php super-admin list
php bin/tenant.php node share|unshare <name> [--tenant <slug>]
php bin/tenant.php node list [--json]
php bin/tenant.php copy-settings --from <slug> --to <slug> <key>...
php bin/tenant.php move-user <username> --to <slug>
php bin/tenant.php move-node <name> --to <slug> [--from <slug>]
php bin/tenant.php move-virtualizor <server name> --to <slug> [--from <slug>]
php bin/tenant.php move-group <name> --to <slug> [--from <slug>]
php bin/tenant.php move-subnet <name|id> --to <slug> [--from <slug>]
php bin/tenant.php apply-plan <plan.json> [--reverse]
```

Rules that apply to every command that changes something:

- It runs in **one database transaction**: all or nothing.
- `--dry-run` does all the work, prints the per-table row counts, then rolls back.
- Running it again changes nothing ("no changes (already applied)").
- It writes a platform audit entry, plus one in each tenant it touches.
- Options take a value either as `--to acme` or `--to=acme`.

Output ends with a table of `change / table / rows` and `done` (or `dry run: rolled back, nothing changed`). Exit codes: `0` ok, `1` refused or failed (the message says why), `2` usage error. The commands need schema version 2 (`node` needs version 3): run `php database/migrate.php` first.

### list

Lists tenants: id, slug, name, whether it is the default, status (`active`/`suspended`), whether it may scan any target, counts of users, subnets, IPs and nodes, and its domains. `--json` prints the same as JSON.

```bash
php bin/tenant.php list
```

### create

Creates a tenant with its default settings, tags and exposure rules (no `local` node; that belongs to the default tenant).

| Argument / flag | Meaning |
|---|---|
| `<slug>` | Short id: lowercase letters, digits and dashes, up to 64 characters. Used in `X-Tenant` and other commands. |
| `<name>` | Display name, 1 to 191 characters. |
| `--domain <host>` | Also map this domain to the new tenant, as its primary domain. |
| `--adopt-branding` | With `--domain`: move the per-domain branding override that another tenant had for that domain into the new tenant as its own branding. |
| `--scan-any-target` | Allow this tenant to scan targets outside its own subnets. Off by default. |

Needs an existing default tenant (create the first admin first). If the slug exists with the same name, nothing changes; with a different name it refuses.

```bash
php bin/tenant.php create acme "Acme Hosting" --domain ipam.acme.example.com
php bin/tenant.php create globex "Globex Labs" --domain ipam.globex.example.net --dry-run
```

### map / unmap

`map` points a domain at a tenant. A domain the tenant did not have becomes its primary domain if it has none yet, or when `--primary` is given. Moving a domain away from another tenant promotes that tenant's next domain to primary. Domains are stored lower-case without a leading `www.`.

`unmap <domain> --to <slug>` hands a domain back to the tenant named by `--to` (usually the default tenant). With `--return-branding`, the leaving tenant's own branding goes back to that tenant as a per-domain override (the inverse of `create --adopt-branding`); this is refused while the leaving tenant still owns data.

```bash
php bin/tenant.php map portal.acme.example.com --to acme --primary
php bin/tenant.php unmap portal.acme.example.com --to example-networks
```

### rename, suspend, resume

```bash
php bin/tenant.php rename acme "Acme Hosting Ltd"
php bin/tenant.php suspend globex
php bin/tenant.php resume globex
```

A suspended tenant's users cannot log in (API answers 403 "This organisation is suspended") and its API keys stop working; the ping monitor and automatic scans skip it. The default tenant cannot be suspended. The slug never changes.

### super-admin

```bash
php bin/tenant.php super-admin list
php bin/tenant.php super-admin add bob
php bin/tenant.php super-admin remove bob
```

A super-admin can manage every tenant (see [Permissions](permissions.md#super-admin)). The last super-admin cannot be removed.

### node

```bash
php bin/tenant.php node list
php bin/tenant.php node share edge-fra-1
php bin/tenant.php node unshare edge-fra-1 --tenant acme
```

`share` lets every tenant use that scanner node; `unshare` stops it, which fails other tenants' queued and running work on the node and drops their per-node overrides and automatic-scan picks of it. `--tenant <slug>` names the owning tenant when several tenants have a node with that name. `node list` shows id, name, owning tenant, local/shared/enabled and last heartbeat; `--json` for JSON.

### copy-settings

Copies [tenant settings](settings.md#tenant-settings) by key from one tenant to another. Branding keys (`branding_*`) are refused. A key the source does not have is skipped with a note.

```bash
php bin/tenant.php copy-settings --from example-networks --to acme scanner_consensus default_scan_type auto_scan_enabled auto_scan_interval
```

### move-user, move-node, move-virtualizor, move-group, move-subnet

Move one item (and what belongs to it) to another tenant. `--to` is required; `--from` defaults to wherever the item is. API keys and audit entries move with their user; a subnet moves with its IPs and their history.

```bash
php bin/tenant.php move-subnet "Acme customer block" --from example-networks --to acme --dry-run
php bin/tenant.php move-user carol --to acme
php bin/tenant.php move-node edge-fra-1 --to acme
php bin/tenant.php move-group "Acme VPS" --to acme
php bin/tenant.php move-virtualizor "panel-1" --to acme
```

`move-subnet` accepts the subnet's name or numeric id. Before changing anything a move checks for references that would end up pointing across tenants and stops with the list of conflicts. Three kinds can be resolved explicitly with a flag:

| Flag | Resolves |
|---|---|
| `--drop-cross-group-members` | Remove group memberships whose group and IP would end up in different tenants. |
| `--clear-user-groups` | Clear a user's client group when user and group end up in different tenants. |
| `--unlink-vps` | Clear the Virtualizor link on IPs whose server ends up in another tenant. |

### apply-plan

Runs a JSON plan file: a list of steps (the same operations as above) applied in one transaction. `--reverse` applies the inverse plan (for undoing a split). The plan format and move rules are described in the [tenant split example](../operations/tenant-split-example.md); an example plan is [`docs/examples/tenant-split.plan.json`](../examples/tenant-split.plan.json).

```bash
php bin/tenant.php apply-plan split.plan.json --dry-run
php bin/tenant.php apply-plan split.plan.json
php bin/tenant.php apply-plan split.plan.json --reverse
```

## bin/deploy.php

Internal. The web app starts it in the background for each **Scanners > Deploy** and passes the SSH credentials over an inherited pipe (file descriptor 3), never on the command line or on disk.

```bash
php bin/deploy.php <deploy-id> [--stdin]
```

`--stdin` reads the JSON credentials from standard input instead (for debugging). Output goes to `storage/logs/deploy-runner.log`. Exit code `0` on success, `1` on failure, `2` usage. You normally never run it by hand. Related settings: `PHP_CLI_PATH`, `DEPLOY_HEARTBEAT_TIMEOUT`, `DEPLOY_SCRIPT_TIMEOUT`.

## bin/provision-domain.sh

Internal root helper for [domain auto-provisioning](../guides/branding-and-domains.md). The web app calls it through `sudo -n` (allowed by `deploy/ipam-provision.sudoers`, for these three actions only) when `PROVISION_ENABLED=true`. It treats every argument as hostile: each value is checked against a strict pattern, unknown or repeated options are refused, and the nginx config is generated by the helper itself, never read from a file the caller names. See [How the helper stays safe](../guides/branding-and-domains.md#how-the-helper-stays-safe).

| Action | Arguments | What it does |
|---|---|---|
| `add` | `<domain> --root <dir> --fpm <socket> [--email <addr>] [--listen4 <ipv4>] [--listen6 <ipv6>]` | Writes `/etc/nginx/sites-available/ipam-<domain>.conf` from its own template (HTTP first) and enables it, runs `nginx -t` and reloads (rolling back if the test fails), then gets a Let's Encrypt certificate with `certbot certonly --webroot -w /var/www/certbot` and switches to the HTTPS config. `<dir>` must be a root-owned directory holding `index.php`; `<socket>` is `unix:/run/...sock` (or `/var/run/...`) or `127.0.0.1:<port>`. Prints `PROVISIONED:` or `PARTIAL:` (HTTP works but no certificate yet). |
| `renew` | `<domain> [--email <addr>]` | Forces certificate renewal and reloads nginx, only for a domain it provisioned. Prints `RENEWED:`. |
| `remove` | `<domain>` | Removes the nginx site and deletes the certificate, only for a domain it provisioned. Prints `REMOVED:`. |

Scratch files go to a `mktemp -d` directory (mode 0700) removed at exit.

Requires `nginx`, `certbot` and `systemctl` on the host.

## database/migrate.php

Creates or upgrades the database schema. The app does the same automatically on the first web request or daemon start after an upgrade, so this is optional; run it to see the output and fail early.

```bash
php database/migrate.php                 # create database if allowed, apply schema, seed defaults
php database/migrate.php --schema-only   # schema without seeding
php database/migrate.php --down 17       # reverse schema version 18 -> 17 (UUIDs of tenants and users)
php database/migrate.php --down 16       # reverse schema version 17 -> 16 (single sign-on)
php database/migrate.php --down 15       # reverse schema version 16 -> 15 (daemon heartbeats, retention index and settings)
php database/migrate.php --down 14       # reverse schema version 15 -> 14 (notification delivery)
php database/migrate.php --down 13       # reverse schema version 14 -> 13 (reservation expiry, IP requests, subnet scan schedules)
php database/migrate.php --down 12       # reverse schema version 13 -> 12 (sessions, API key revocation, sign-in policy)
php database/migrate.php --down 11       # reverse schema version 12 -> 11 (services inventory)
php database/migrate.php --down 10       # reverse schema version 11 -> 10 (scan depth, OS provenance)
php database/migrate.php --down 9        # reverse schema version 10 -> 9 (email sign-in)
php database/migrate.php --down 8        # reverse schema version 9 -> 8 (guest address cache)
php database/migrate.php --down 7        # reverse schema version 8 -> 7 (guest-aware alerting)
php database/migrate.php --down 6        # reverse schema version 7 -> 6 (guest features)
php database/migrate.php --down 5        # reverse schema version 6 -> 5 (Virtualizor env_slot)
php database/migrate.php --down 4        # reverse schema version 5 -> 4 (Proxmox VE)
php database/migrate.php --down 3        # reverse schema version 4 -> 3 (sign-in factors)
php database/migrate.php --down 2        # reverse schema version 3 -> 2
php database/migrate.php --down 1        # reverse to version 1 (also undoes version 2)
php database/migrate.php --help
```

| Flag | Effect |
|---|---|
| (none) | Creates the database if it is missing and the database user may, applies `database/schema.sql` and every column/index change, seeds default settings, tags and sensitive-port rules, records the schema version. Safe to re-run. It never creates a user. |
| `--schema-only` | Applies the schema without seeding. The version is not recorded, so the app finishes the seeding itself later. |
| `--down 17` | Reverses schema version 18: drops the `uuid` columns of `tenants` and `users`. Nothing else changes; migrating up again gives every tenant and user a new UUID. |
| `--down 16` | Reverses schema version 17 (single sign-on): drops every organisation's providers, the account links and the password sign-in setting. Accounts stay; those without a password cannot sign in until an admin sets one. |
| `--down 15` | Reverses schema version 16 (Health and ping history retention): drops the `daemon_heartbeats` table, the `ping_history (tenant_id, checked_at)` index and the ping history retention and health threshold settings (defaults apply again). |
| `--down 14` | Reverses schema version 15 (notification delivery): drops what still waits to go out, the delivery log and every tenant's delivery settings. Notifications stay in the app. |
| `--down 13` | Reverses schema version 14: reservations lose their end date (the addresses stay reserved), every IP request is deleted (addresses already handed out stay in the client's group), and every subnet follows the organisation's scan schedule again. |
| `--down 12` | Reverses schema version 13 (account and access): drops the list of sessions and the sign-in policy, and deletes revoked API keys (live keys stay). Refuses while a user has a role name longer than 32 characters. |
| `--down 11` | Reverses schema version 12 (services inventory): drops the Inventory and Certificates data and the change and certificate alert settings. The open ports on each address stay, and upgrading again fills the inventory from them. |
| `--down 10` | Reverses schema version 11 (scan depth and OS provenance): drops the OS source and host detail columns and the `scan_nse_metadata` setting. |
| `--down 9` | Reverses schema version 10 (email sign-in): drops the email verification and login code tables and the two `users` columns. |
| `--down 8` | Reverses schema version 9 (guest address cache read time): drops `virtualizor_vps.ip_read_at`. |
| `--down 7` | Reverses schema version 8 (guest-aware alerting): drops `ip_addresses.guest_alert`, `notifications.guest` and `guest_power`, and `guest_stopped_alerts`. |
| `--down 6` | Reverses schema version 7 (guest features): drops the per-server power and console switches and the guests' notes and stats cache columns. Proxmox notes stay on Proxmox; Virtualizor notes and tags kept in ROXIPAM are lost. |
| `--down 5` | Reverses schema version 6 (Virtualizor servers from the database only): brings back `virtualizor_servers.env_slot` and puts every server that came from a `.env` slot and still has no credentials back on that slot. |
| `--down 4` | Reverses schema version 5 (Proxmox VE): drops the provider columns. Refuses, changing nothing, while any tenant still has a Proxmox server: remove them on the Proxmox VE page first. Virtualizor servers, VPS and links are untouched. |
| `--down 3` | Reverses schema version 4 (sign-in factors): drops every authenticator-app enrolment, recovery code and passkey, and the sign-in throttle. Users sign in with a password only. |
| `--down 2` | Reverses schema version 3 (shared scanner nodes): every shared node is unshared first, which fails other tenants' queued and running work on it, then the column is dropped. |
| `--down 1` | Reverses to version 1 (also undoes version 2, tenants). **Refused while any tenant other than the default owns rows.** |
| `-h`, `--help` | Usage. |

The current schema version is **18**. `--down 17` to `--down 1` are accepted ([what each one removes](../developers/migrations.md#going-back-down---down-n)); a lower target also reverses every version above it. Before a downgrade:

1. Stop the web server, the worker and the ping monitor (otherwise the next request or daemon start migrates up again).
2. Take a backup (see [Backups](../operations/backups.md)).
3. Run the `--down` command.
4. Check out the previous release right away.

All runs take a database lock so only one process migrates at a time; a second run waits up to 300 seconds. Errors are also written to `storage/logs/schema.log`. Exit code `0` on success, `1` on failure, `2` for a bad `--down` value. More in [Migrations](../developers/migrations.md) and [Upgrading](../operations/upgrading.md).

## bin/console-relay.php

```bash
php bin/console-relay.php                          # run forever (ipam-console-relay service)
php bin/console-relay.php --listen=127.0.0.1:8095  # another loopback port (also CONSOLE_RELAY_LISTEN)
```

Carries Proxmox VM consoles between the browser and Proxmox ([Proxmox VE, Console](../guides/proxmox.md#console)), and Virtualizor VPS consoles between the browser and the VPS's VNC server ([Virtualizor, Console](../guides/virtualizor.md#console)). Run it as the web server's user (`www-data`): it reads PHP's session files to know who is signed in, and refuses to run as root. It needs PHP's `pcntl` and `posix` extensions (part of Ubuntu's and Debian's `php-cli`). `GET /health` on its port answers `roxipam-console-relay`.
