# Architecture

This page explains how ROXIPAM is put together: which process does what, how a web request finds its tenant, and how scans, exposure findings and Virtualizor syncs flow through the system. Read it before changing anything larger than one controller.

If you only want to run ROXIPAM, start with [Install](../getting-started/install.md). For a file-by-file map, see [Project structure](project-structure.md).

## The big picture

ROXIPAM is a plain PHP application (PHP 8.1 or newer) backed by MariaDB or MySQL. There is no build step and no JavaScript framework: the server renders a page shell, and a small script per page talks to the JSON API.

It runs as a handful of processes that share one database:

| Process | Started by | What it does |
|---|---|---|
| Web app (`public/index.php`) | nginx + PHP-FPM, Apache, or `php -S` in development | Serves pages, static files and the `/api/*` JSON API, including the API that scanner agents call. |
| Scan worker (`bin/worker.php`) | systemd, or the `worker` service in Docker Compose | Runs queued scans, fans multi-node scans out, reconciles their results, queues auto-scans, starts Virtualizor syncs and cleans up stale deploys. |
| Ping monitor (`bin/ping-monitor.php`) | systemd, or the `ping-monitor` service | Pings every enabled ping target every 30 seconds and records the result. |
| Scanner agent (`bin/agent.php`) | systemd on a scanner node (`deploy/roxipam-agent.service`) | Runs on *other* machines. Polls the main server over HTTPS, scans from where it sits, and posts the results back. It needs no database and no Composer. |
| Deploy job (`bin/deploy.php`) | The web app, detached, when someone deploys a node from the Scanners page | Connects to the new node over SSH and installs the agent. One process per deploy. |

```mermaid
flowchart LR
    Browser["Browser<br/>(pages + public/assets JS)"] -->|HTTPS| Web["Web app<br/>public/index.php"]
    Agent["Scanner agents<br/>bin/agent.php on other hosts"] -->|"HTTPS /api/agent/*<br/>Bearer token"| Web
    Web --> DB[("MariaDB / MySQL")]
    Worker["Scan worker<br/>bin/worker.php"] --> DB
    Ping["Ping monitor<br/>bin/ping-monitor.php"] --> DB
    Web -->|"starts, detached"| Deploy["Deploy job<br/>bin/deploy.php"]
    Deploy -->|SSH| Node["New scanner node"]
    Deploy --> DB
    Worker -->|"nmap, ping, TCP"| Targets["Scanned networks"]
    Agent -->|"nmap, ping, TCP"| Targets
    Worker -->|"HTTPS :4085"| Virt["Virtualizor panels"]
    Worker -->|"HTTPS :8006"| PVE["Proxmox VE API"]
```

## Code layers

Everything under `src/` is autoloaded as the `App\` namespace (see `composer.json`).

- **Front controller** (`public/index.php`). Loads `bootstrap.php` (Composer autoload, `.env`, error settings, creates the `storage/` directories), starts the session (except for `/api/agent/*`), sends security and CORS headers, refuses forged cross-site writes (`Csrf::guard()`, see [Session login](../reference/api.md#session-login-browser-and-session-scripts)), serves real files that exist under `public/`, runs automatic setup (`Setup::web()`), resolves the tenant (`Auth::enterRequestTenant()`), then hands the request to the router.
- **Router** ([bramus/router](https://github.com/bramus/router)). Every route is one line in `src/routes.php` that maps a method and a path pattern to `SomeController@method`. Captured groups such as `(\d+)` become method arguments.
- **Controllers** (`src/Controllers/`). One class per area (subnets, IPs, scans, exposure, tenants and so on). A controller method checks permissions first (`Acl::require('tags', 'write')`, `Auth::requireAdmin()`, `Auth::requireSuperAdmin()`), reads input with `Http::input()` / `Http::query()`, runs SQL through `Database`, writes an audit entry, and ends with `Http::json(...)` or `Http::error(...)`. `FrontendController` renders the HTML pages; `AgentController` is the API scanner agents call.
- **Views and page scripts**. `src/views/app/layout.php` is the page shell and `src/views/app/<page>.php` the page body, both rendered with the `render()` helper from `src/Support/helpers.php`. Each page has a script in `public/assets/pages/<page>.js`; shared code lives in `public/assets/app.js` and styles in `public/assets/app.css`. `src/views/setup/` holds the first-run page and the "database problem" page.
- **Support** (`src/Support/`). Shared plumbing: `Database` (a thin PDO wrapper), `Auth`, `Acl`, `Http`, `Tenant`, `TenantGuard`, `Scope`, `Scoped`, `Settings` (per tenant) and `SystemSettings` (install-wide), `Branding`, `Audit`, `Notifications`, `Setup` and `Migrator` (the schema), `TenancyMigration`, `TenantMover` (moves data between tenants for `bin/tenant.php`), `Provisioner` (one-click domains) and `RateLimiter`.
- **Scanner** (`src/Scanner/`). `Scanner` runs and scores a single-node scan (nmap, then a TCP and ping check, optionally RIPE Atlas). `FanOut` splits a multi-node scan into per-node assignments and reconciles them; `Consensus` decides what is true when nodes disagree; `Exposure`, `ExposurePolicy`, `Perspective` and `PerspectiveMap` do the inside-versus-outside analysis; `Nodes` decides which nodes a tenant may use; `ServiceTracker` keeps the services inventory (`ip_services`) and finds what a scan changed, and `ServiceAlerts` turns that and certificate expiry (checked from the worker loop) into notifications; `AutoScan` plans scheduled scans; `ScanProfile` validates custom scan options.
- **Deploy** (`src/Deploy/`). Installing the agent on a node over SSH: `Launcher` starts `bin/deploy.php`, `Deployer` runs it, `SshSession` (phpseclib) connects, `RemoteScript` is the script it runs on the node, and `Credentials` optionally keeps encrypted credentials for redeploys.
- **Virtualizor** (`src/Virtualizor/`). `Client` talks to the Virtualizor Admin API, `Parser` normalises its answers, `Sync` links VPS records to IP addresses, `Scheduler` decides when each tenant's sync is due, `Servers` manages the server list, and `Migration` is its part of the schema upgrade.
- **Proxmox VE** (`src/Proxmox/`). `Client` talks to the Proxmox VE API with an API token and turns its errors into instructions, `Inventory` reads one server (nodes, guests, each guest's addresses), `Discovery` parses addresses out of guest configs and the guest agent, `Sync` links guests to IP addresses, `Servers` manages the server list.
- **Hypervisor** (`src/Hypervisor/`). What both integrations share: `Sealer` (credentials at rest), `ServerRegistry` (one provider's servers), `SyncProvider` and `Scheduler` (the worker starts each provider's due syncs), `Orphans` (resolving an orphaned link), `FreeGuard` (setting an IP free asks the owning hypervisor first), and the request path both clients go through: `Transport` (HTTPS only, no redirects, pinned DNS, size and time caps) with `Egress` (which destinations are refused), plus `ActionLimit` and `Backoff`. See [Hypervisor security](hypervisor-security.md). Both keep their servers in `virtualizor_servers` (column `provider`) and guests in `virtualizor_vps`.

## How a request finds its tenant

ROXIPAM is multi-tenant: one install can host several organisations ("tenants"), each with its own subnets, IPs, users and settings. Every request and every background job runs *inside exactly one tenant*, or explicitly in "system" mode for cross-tenant housekeeping.

The current tenant lives in two places at once: in PHP (`App\Support\Tenant`) and in a MySQL session variable called `@tenant` on the database connection. `Tenant::set()` keeps them in sync, and every tenant-aware query filters on `tenant_id = @tenant`. Before any statement runs, `TenantGuard` checks that it really does (see [Tenant guard](tenant-guard.md)).

```mermaid
flowchart TD
    Req["HTTP request"] --> AgentQ{"Path starts with<br/>/api/agent/ ?"}
    AgentQ -->|yes| AgentAuth["AgentController: Bearer token<br/>-> scanner_nodes row<br/>-> Tenant::set(node's tenant)"]
    AgentQ -->|no| Setup["Setup::web()<br/>schema current? first admin exists?"]
    Setup --> Host["Tenant::boot(host)<br/>host in domains table?<br/>yes: that tenant, no: default tenant"]
    Host --> Sess{"Session user?"}
    Sess -->|none| Anon["Stay in the host tenant<br/>(login page shows its branding)"]
    Sess -->|super-admin| Super["acting_tenant_id set by<br/>POST /api/tenants/switch,<br/>else the host tenant"]
    Sess -->|normal user| Own{"User's tenant is<br/>the host tenant?"}
    Own -->|no| Drop["Session ended"]
    Own -->|yes| Mine["User's own tenant<br/>(403 if suspended)"]
    Anon --> Router["Router -> controller"]
    Super --> Router
    Mine --> Router
    Router --> Key{"X-Api-Key header?<br/>(checked by requireAuth)"}
    Key -->|"normal user's key"| KeyT["Key's tenant<br/>(403 on another tenant's domain)"]
    Key -->|"super-admin's key"| KeyS["X-Tenant slug, else the mapped host,<br/>else the key's own tenant"]
    Key -->|no key| Ctx
    KeyT --> Ctx
    KeyS --> Ctx
    AgentAuth --> Ctx["Tenant::set(id)<br/>SET @tenant = id"]
    Ctx --> Guard["Every SQL statement:<br/>TenantGuard::check()"]
    Guard -->|"tied to @tenant"| DB[("Database")]
    Guard -->|"not tied"| Err["TenantScopeError -> HTTP 500<br/>+ storage/logs/tenant-guard.log"]
    DB --> Json["Http::json(...)"]
```

A few details worth knowing:

- **Domains decide the starting tenant.** The `domains` table maps host names (for example `ipam.example.com`) to tenants. Hosts that are not mapped (a bare IP address, `localhost`) fall back to the default tenant.
- **Normal users only work on their own tenant's hosts.** Logging in at another tenant's domain gets the same answer as a wrong password.
- **Super-admins** (`users.is_super_admin = 1`) can act in any tenant and act as `admin` there. The tenant they switched to is kept in the session as `acting_tenant_id`.
- **Clients** (the `client` role) are narrowed further, to the IPs in their own group. That narrowing is `Scope::clientIps()`, applied on top of the tenant filter.
- **API calls** need either an `X-Api-Key` header or `X-Requested-With: XMLHttpRequest` (the browser scripts send it). A plain `curl` to `/api/...` without either gets `403 Direct API access is not allowed`; only `GET` downloads under `/export` and `GET /api/nginx-config` are exempt. Every write also passes `Csrf::guard()` (`src/Support/Csrf.php`), which refuses a foreign `Origin` or a cross-site `Sec-Fetch-Site`.
- **Daemons** start tenantless (`Tenant::clear()`), find work with `Tenant::system(...)` queries, then handle each job inside its own tenant with `Tenant::run($tenantId, fn () => ...)`.

## Scan pipeline

A scan never runs inside the web request. `ScanController::store()` only queues it, and the worker picks it up within `WORKER_POLL_SECONDS` (5 seconds by default).

There are two kinds of scan:

- **Single-node** (the default): the local worker scans the target on its own. The job is a `scan_jobs` row with `multi_node = 0`.
- **Multi-node**: the user picked other scanner nodes too, or the subnet's auto-scan uses them. `FanOut::createJob()` creates the job with `multi_node = 1` plus one `scan_assignments` row per node, and every node scans the same target from where it sits.

```mermaid
sequenceDiagram
    autonumber
    participant UI as Browser (scan.js)
    participant API as ScanController
    participant DB as Database
    participant W as bin/worker.php
    participant A as Agent (bin/agent.php)
    participant F as FanOut + Consensus
    participant E as Exposure

    UI->>API: POST /api/scans {target, scan_type, nodes}
    alt local node only
        API->>DB: INSERT scan_jobs (multi_node = 0)
    else several nodes
        API->>F: FanOut::createJob()
        F->>DB: INSERT scan_jobs (multi_node = 1) + one scan_assignments row per node
    end
    API->>DB: audit scan.start
    loop every WORKER_POLL_SECONDS
        W->>DB: pick pending single-node jobs and local assignments (one forked child each)
        W->>W: Scanner: nmap, then TCP + ping check, then scoring
        W->>DB: single-node: ip_addresses, ip_history, scan_jobs
        W->>DB: local assignment: scan_observations
    end
    loop every AGENT_POLL_SECONDS on each node
        A->>API: POST /api/agent/heartbeat (capabilities, network)
        A->>API: POST /api/agent/claim
        API-->>A: assignment (target, ports, profile)
        A->>API: POST /api/agent/progress
        A->>API: POST /api/agent/results (observations)
        API->>DB: scan_observations, assignment finished
    end
    W->>F: FanOut::finalizeReady() once no assignment is pending or running
    F->>DB: scan_jobs.status = reconciling
    F->>F: Consensus::decide() per IP (majority, any or local_authoritative)
    F->>DB: Scanner::persistResults(): ip_addresses, ip_history
    F->>E: Exposure::analyze()
    E->>DB: exposure_findings, notifications
    F->>DB: scan_jobs completed + result_summary, audit scan.reconcile
```

On every loop the worker also:

- fails single-node scans that have run longer than `STUCK_SCAN_TIMEOUT_MIN`, and times out assignments that were never claimed or stopped sending progress (`FanOut::timeoutStale()`);
- heartbeats the `local` scanner node so it shows as online;
- queues subnets whose automatic scan is due (`AutoScan::schedule()` combines the subnet's own schedule with the tenant's settings, `AutoScan::plan()` picks the nodes);
- once a minute, sends reservation reminders and handles ended reservations for every active tenant (`Reservations`, which frees through `FreeGuard::apply` and never frees an address `Hypervisor\HeldAddresses` says a guest holds or may hold);
- runs `Deployer::sweepStale()` for deploys that never finished;
- starts due Virtualizor and Proxmox VE syncs (`Hypervisor\Scheduler::tick()`, one forked child per provider and tenant).

On start it marks scans left `running` by a previous worker as failed ("worker restarted"). It forks one child per running scan when the `pcntl` extension is available, so several scans run at once; without `pcntl` it runs them one after another.

**Shared scanner nodes.** A super-admin can mark a node as shared (`scanner_nodes.is_shared`). Other tenants can then pick it for scans, and its assignments and observations for them are stored in *their* tenant, not the owner's. `App\Scanner\Nodes` is the one place that decides which nodes the current tenant may use.

## Exposure pipeline

Exposure analysis answers "which ports can be reached from outside that should not be?". It runs at the end of a multi-node scan, when the scan covered TCP ports and the nodes' views can be told apart into inside and outside.

```mermaid
flowchart TD
    Obs["Reconciled observations<br/>per IP, per node"] --> PM["PerspectiveMap<br/>(one per scan target)"]
    PM --> P["Perspective::resolve() per node and IP:<br/>1. per-IP admin override<br/>2. per-subnet admin override<br/>3. derived: an address in the target, a shared link,<br/>a specific route or the tailnet = internal, else external<br/>4. fallback: the node's kind (auto = unknown)"]
    P --> Split{"Port open from<br/>an external node?"}
    Split -->|"no, only from inside"| Info["internal_only (info)"]
    Split -->|yes| Pol["ExposurePolicy::match()<br/>narrowest scope wins: ip, subnet, global<br/>'allow' beats 'sensitive' in one scope"]
    Pol -->|sensitive| Sens["exposed_sensitive (alert or warn)"]
    Pol -->|"not sensitive, newly open"| New["new_external (warn)"]
    Info --> Up["Exposure::upsert()"]
    Sens --> Up
    New --> Up
    Up --> Life

    subgraph Life["Finding lifecycle (exposure_findings.state)"]
        direction LR
        Open["open"] -->|"Acknowledge: sets acked_at,<br/>stays open"| Open
        Open -->|"Accept as intended"| Acc["accepted"]
        Acc -->|"Reopen in the UI"| Open
        Acc -->|"service fingerprint changed"| Open
        Open -->|"later scan: closed or filtered<br/>from every external node"| Res["resolved"]
        Acc -->|"later scan: closed"| Res
        Res -->|"open again from outside"| Open
        Res -->|"open again, same accepted service"| Acc
    end

    Life -->|"new, reopened or changed<br/>(never internal_only, never repeats)"| N["Audit::notify('exposure')<br/>-> Notifications::create()<br/>grouped per IP and port"]
```

Notes:

- `Perspective` and `PerspectiveMap` are pure CIDR arithmetic over the network each node reported in its heartbeat (`scanner_nodes.network`, `public_addresses`), so they need no extra probing.
- `ExposurePolicy` reads `exposure_rules`. Default sensitive ports (SSH, databases, RDP and so on) are seeded for every new tenant.
- A finding is one row per (IP, port, kind). Repeat scans update `last_seen` and the evidence but send nothing; only the transition to open (new, reopened, or a changed service on an accepted finding) notifies.
- Notifications are grouped (`Notifications`, `notification_groups`), so a burst of events for the same IP and port shows as one entry.
- Every new notification, whatever its type, is also captured for the channels the tenant turned on (`Notify\Outbox`); the scan worker sends them by email or webhook (`Notify\Dispatcher`). See [Notifications](../guides/notifications.md#sending-notifications-by-email-or-webhook).

See [Exposure](../guides/exposure.md) for the user-facing side.

## Virtualizor sync

When a tenant has Virtualizor servers (added on the Virtualizor page and stored in `virtualizor_servers`), ROXIPAM links each IP address to the VPS that uses it.

```mermaid
flowchart LR
    Tick["worker loop:<br/>Scheduler::tick()"] -->|"per active tenant,<br/>interval passed"| Fork["forked child<br/>Tenant::run(tenant)"]
    Manual["POST /api/virtualizor/sync<br/>(Sync now)"] --> Run
    Fork --> Run["Sync::run()<br/>GET_LOCK per tenant"]
    Run --> Fetch["Client: act=vs, paged<br/>each server: ok, partial or failed"]
    Fetch --> Upsert["upsert virtualizor_vps,<br/>link IPv4s on ip_addresses"]
    Upsert --> Stale{"server came back ok?"}
    Stale -->|yes| Rec["reconcile stale links<br/>(policy: orphan, free or leave)"]
    Stale -->|"partial or failed"| Skip["leave its links alone"]
```

Reserved IPs are never changed by a sync. Server credentials are encrypted with `DEPLOY_SECRET_KEY`; nothing about a server is read from `.env`. See [Virtualizor](../guides/virtualizor.md).

A Proxmox VE sync (`Proxmox\Sync::run()`, its own per-tenant lock) follows the same shape: `Inventory` reads `/cluster/resources`, `/nodes` and each guest's config (plus the guest agent or LXC interfaces), a server is ok, partial or failed, guests are upserted into `virtualizor_vps`, IPv4s linked, and only a server that came back ok is reconciled. A guest whose addresses could not be discovered keeps its links. See [Proxmox VE](../guides/proxmox.md).

## Schema auto-migration on boot

In normal operation there is no separate "run the migrations" step. The code carries a schema version (`App\Support\Migrator::VERSION`, currently 4), and the database remembers the last version it was migrated to (table `schema_meta`, row `version`).

```mermaid
flowchart TD
    Start["Web request: Setup::web()<br/>Daemon start: Setup::cli()"] --> Read["read schema_meta.version<br/>(no table = 0)"]
    Read --> Cmp{"stored < Migrator::VERSION ?"}
    Cmp -->|no| Go["continue (one query per request)"]
    Cmp -->|yes| Lock["GET_LOCK('roxipam:schema:...')<br/>web waits 10 s, daemons 300 s"]
    Lock -->|"not acquired"| Busy["web: 503 'upgrading' page<br/>daemon: exit 1"]
    Lock -->|acquired| Again{"still behind?<br/>(another process may have done it)"}
    Again -->|no| Rel["RELEASE_LOCK"]
    Again -->|yes| Mig["Migrator::run() inside Tenant::system():<br/>schema.sql, columns, indexes,<br/>TenancyMigration::up(), deferred FKs,<br/>backfills, seeds, stamp version"]
    Mig --> Log["storage/logs/schema.log"]
    Log --> Rel
    Rel --> Go
```

If the database itself is missing and the database user may create it, `Setup` creates it. If not, every page shows the exact SQL to run as the MySQL root user.

Running daemons watch for new code too: on every loop the worker and the ping monitor read `Migrator::VERSION` from the file on disk (`Migrator::diskVersion()`). When a deploy has put a newer version in place, they finish what they are doing and exit, and systemd or Docker starts them again on the new code. Details in [Migrations](migrations.md).

## SQL safety

Every value reaches MariaDB as a parameter of a prepared statement, never as SQL text:

- **Prepared statements everywhere.** `Database::get/scalar/all/run` prepare the statement and bind the values (`?`). The connection turns emulated prepares off (`PDO::ATTR_EMULATE_PREPARES => false`), so MariaDB itself receives the statement and the values separately, and throws on any error (`ERRMODE_EXCEPTION`). `Database::exec()` runs SQL text without parameters; only the schema migrations and fixed `SET` statements call it.
- **Charset.** The DSN sets the connection charset (`DB_CHARSET`, default `utf8mb4`); nothing runs `SET NAMES`. With real prepares the values never pass through string escaping, so a GBK-style multibyte trick has nothing to break, and the client and server agree on the charset from the handshake.
- **Identifiers are never input.** A table, column, `ORDER BY` or `LIMIT` cannot be a parameter. The code builds those parts only from literals and class constants: `Scoped` checks the table against `TenantGuard::TABLES` and the column list with `Sql::columns()`, the tenant mover and migrations read names from their own constants or `INFORMATION_SCHEMA`. No route takes a sort or column name from the request; if one ever needs to, map the request value through a whitelist of allowed values to literals and fall back to a default, never splice the value.
- **Lists.** An `IN (...)` list is `implode(',', array_fill(0, count($ids), '?'))` with the ids as parameters.
- **LIKE.** Search text goes through `Sql::contains()` into `LIKE ? ESCAPE '!'`, so `%`, `_` and `!` in the text match literally (backslash is not special under `ESCAPE '!'`, and the clause does not depend on `NO_BACKSLASH_ESCAPES`).
- **LIMIT / OFFSET** from the request go through `Sql::limit()`, `Sql::page()` and `Sql::offset()`: integers, clamped.
- **Bad input is a 4xx.** `public/index.php` answers 400 when MariaDB refuses a bound value as data (SQLSTATE class 22 or a strict-mode truncation), when a list or object arrives where text is expected, or when a password holds a NUL byte, and 409 for a duplicate key.

Two checks keep it that way: `tests/sql-injection-lint.php` reads the source and fails on any SQL string that splices in something that is not a literal, a safe shape or an entry of its small, commented allowlist (fail closed), and `scripts/check-sql-injection.sh` fuzzes every route with SQL meta-characters at run time. See [Testing](testing.md#sql-injection-lint).

## History: the port from Node.js

ROXIPAM started as a Node.js/Express application and was rewritten in PHP.

| Area | Original | Now |
|------|----------|-----|
| Runtime | Node.js / Express | PHP 8.1+ (front controller + bramus/router) |
| Database | SQLite (better-sqlite3) | MariaDB 10.5+ / MySQL 8+ (PDO); tested on MariaDB 10.6 and 11 |
| Config | mixed / hard-coded | `.env` via vlucas/phpdotenv |
| Background scans | in-process scheduler | `bin/worker.php` (CLI daemon, pcntl concurrency) |
| Ping monitor | in-process | `bin/ping-monitor.php` (CLI daemon) |
| Rebranding | none | in-app Branding page (name, colours, logo, favicon) |

Fixes made during the rewrite:

- **API keys authenticate.** The original hashed new keys with bcrypt but looked them up by SHA-256, so keys created in the panel never worked. Both sides now use SHA-256, which also suits an indexed equality lookup.
- **Virtualizor credentials left the source code.** Server addresses, API keys and passwords were hard-coded in the old `virtualizor.js`; they are now encrypted database rows.
- **No shell in scans.** `nmap`, `mtr` and `ping` are started with argument arrays via `proc_open` (no shell), and targets are validated first.

The old SQLite database cannot be loaded by current releases; see [Migrations](migrations.md#automatic-setup-on-boot) for the path through commit `6c07d1f`.

## Where to go next

- [Local development](local-dev.md): run all of this on your own machine.
- [Tenant guard](tenant-guard.md): the rules every new query and table must follow.
- [Migrations](migrations.md): changing the database schema.
- [Testing](testing.md): the checks that prove it all still works.
