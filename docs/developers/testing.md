# Testing

This page lists every check in the repository: what each one proves, what it needs, how long it takes and how to tell when it fails. Run the relevant ones before every pull request (see [Contributing](contributing.md#before-you-open-a-pull-request)).

ROXIPAM has no unit-test framework. Its tests are end-to-end checks: each one builds a real database in a throwaway Docker container, drives the real code (often through the real web app on `php -S`), and asserts on what ends up in the database and in the HTTP answers.

## At a glance

| Check | Proves | Needs | Time* |
|---|---|---|---|
| `php tests/tenant-sql-lint.php` | Every SQL statement in the code is tied to the current tenant | PHP, `composer install` | under 1 s |
| `php tests/sql-injection-lint.php` | No SQL string in the code splices in anything but literals and reviewed parts | PHP | under 1 s |
| `scripts/check-sql-injection.sh` | No route can be made to run SQL: every input fuzzed with SQL meta-characters | Docker, PHP, `composer install` | about 70 s |
| `php tests/agent-bundle-check.php` | The scanner agent bundle needs no PHP extension a node may lack: no shipped file calls mbstring, iconv, ctype, intl and the like, curl/sockets/posix/pcntl only behind `function_exists()`; the shipped files alone pass the agent self-test with those functions disabled; the deploy script installs `php-mbstring` and `php-curl` (apt and dnf, the node's PHP version) and fails only on a required extension | PHP | about 1 s |
| `php tests/ignored-ranges.php` | The ignored-address CIDR matcher and the setting's validation (boundaries, `/0`, `/32`, `/128`, IPv4-mapped, hostile input) | PHP, `composer install` | under 1 s |
| `php tests/opcache-jit-guard.php` | `bootstrap.php` switches PHP's opcache JIT off before the app loads, and every entry point requires it | PHP, `composer install` | under 1 s |
| `scripts/check-fresh-install.sh` | A new install starts empty; the first admin creates exactly one tenant and its defaults | Docker, PHP, `composer install` | 7-10 s |
| `scripts/check-tenancy-migration.sh` | Schema upgrades and downgrades are lossless and repeatable; `schema.sql` matches the migrated schema | same | 22-25 s |
| `scripts/check-tenancy-migration.sh --scale=live` | The same at production size, with timings | same | about 27 s |
| `scripts/check-tenant-split.sh` | The tenant split example works end to end, forwards and backwards | same | about 26 s |
| `scripts/check-tenant-isolation.sh` | No route, role, daemon or API key can read or change another tenant's data | same | about 60 s |
| `scripts/check-ping-monitor.sh` | The per-tenant ping interval: due-time scheduling against a fake clock, tenants independent, changes without a restart, the setting's validation and audit, alerts unchanged, and the real daemon on its interval | same | about 35 s |
| `scripts/check-small-finishes.sh` | Guest-held free addresses are counted as Offline (not Free) with totals that add up across subnet list/detail, dashboard and API; per-tenant ping history retention (settings validation and audit, age and row caps, ties, isolation, worker pruning, manual prune endpoint and audit, history views); worker and ping monitor heartbeats; Health permissions, tenant isolation, stale warnings, queues and no secrets; then the pages rendered in Chromium at desktop and phone widths | same, plus Playwright from `scripts/docs` | about 45 s |
| `scripts/check-guest-alerts.sh` | Alerts follow guest power state: stopped guests raise no outage, flapping folds into one group, per-tenant setting and isolation hold | same | about 15 s |
| `scripts/check-free-guard.sh` | Setting an address free asks its hypervisor first: running refuses, stopped keeps it as offline, gone frees, unknown never frees; bulk is all or nothing; no route around it | same (uses port 4085 for the Virtualizor stub) | about 15 s |
| `scripts/check-ip-lifecycle.sh` | Reservation end dates, reminders and auto-free (never an address a guest holds or may hold), client IP requests, per-subnet scan schedules, their settings, and the pages on a phone and a desktop | same (uses port 4085 for the Virtualizor stub), plus Playwright from `scripts/docs` | about 40 s |
| `scripts/check-pwa.sh` | The installable app: per-host manifest and icons, the service worker never caches `/api/` or a page, offline fallback, logout clears the caches, updates take over, two hosts never share a cache, safe areas | same, plus Playwright from `scripts/docs` | about 25 s |
| `scripts/check-hypervisor-security.sh` | Hostile hypervisors cannot steer requests, leak credentials, inject markup, exhaust the worker or act past roles and rate limits; no credential-shaped strings in the tree | same, plus Playwright from `scripts/docs` | about 30 s |
| `scripts/check-scan-depth.sh` | Deeper scans, OS provenance and the OS catalog: every OS key detected, hypervisor syncs never replace a scan-detected or manual OS (fake Proxmox and the Virtualizor stub), nmap scripts only from the fixed allowlist (and only safe or version scripts), Deep's top 1000 ports and privileged extras, fallbacks, a hostile nmap XML and a hostile agent cleaned and bounded, change history, exports, dashboard and the tenant switch, a real nmap scan of local services; the pages and every OS badge rendered in Chromium against Font Awesome 6.7.2 Free | same, plus nmap (the real-nmap part is skipped without it) and Playwright from `scripts/docs`; needs 127.0.0.1:4085, 2121, 2222 and 8080 free | about 2.5 min |
| `scripts/check-scan-intelligence.sh` | Services inventory, service-change alerts and certificate expiry alerts: what counts as a change and what does not (first scans, uncovered ports, timeouts, other nodes), every switch, thresholds without repeats, the settings and inventory APIs, exports, roles, tenants; the pages in Chromium on desktop and phone with hostile scan results | same, plus Playwright from `scripts/docs` | about 1 min |
| `scripts/check-console-relay.sh` | The Proxmox console relay: every refusal, the console itself, a fresh ticket per connection, hostile viewers and a hostile Proxmox, re-checks that end open consoles, no credential anywhere; nginx with the shipped block; the console page rendered in Chromium | same, plus nginx and Playwright from `scripts/docs` | about 25 s |
| `scripts/check-virtualizor-console.sh` | The Virtualizor console through the relay: every refusal, the console over Virtualizor's noVNC websocket and over the VNC port, fresh VNC details per connection, hostile viewers and a hostile Virtualizor, re-checks, the button and the page, no credential or VNC password anywhere; nginx with the shipped block | same, plus nginx; needs 127.0.0.1:4085 free | about 20 s |
| `scripts/check-mail.sh` | The Main SMTP and each organisation's own SMTP, the mailer and branded templates: the Main SMTP super-admin only, an organisation's relay its Settings write only and sealed to it, each tenant's mail through its own relay else the Main SMTP, the password sealed and never shown or logged, Test over STARTTLS and implicit TLS, every failure readable within `MAIL_TIMEOUT` and scrubbed, the rate limit, templates with no remote CSS, scripts or tracking, rendered in Chromium at desktop and phone width | same (plus the `openssl` command and PHP `pcntl`), plus Playwright from `scripts/docs` | about 30 s |
| `scripts/check-notification-delivery.sh` | Notifications by email and webhook: hostile webhook URLs and addresses refused, signature, formats and escaping, settings permissions and sealing, any notification type flows through, bursts, caps, digest time, quiet hours, retries, tests, the log and the worker itself; the panel driven in Chromium at desktop and phone width | same as the mail check, plus PHP `curl` | about 25 s |
| `scripts/check-email-auth.sh` | Email verification and email sign-in codes (through the organisation's own SMTP when set, the owner's too, else the Main SMTP, never a silent fallback): links only the signed-in owner can use, once, for the address they were sent to; codes mailed only after the password, single use, bound to the sign-in, expiring, burned after 5 tries, rate-limited; email codes refused or switched off with an authenticator app or passkey; no account enumeration; driven in Chromium | same as the mail check | about 40 s |
| `scripts/check-oidc-sso.sh` | Single sign-on against a fake identity provider (never a real one): who may set it up, secrets sealed to their tenant, internal issuers refused; PKCE, state and nonce, forged, replayed and misaddressed answers refused; linking only by addresses verified on both sides, never a super-admin; provisioning, domains, second factor, single sign-on only, sessions ended with the link; driven in Chromium | same as the mail check, plus Playwright | about 1 min |
| `scripts/check-account-access.sh` | Custom roles on accounts, API keys, the sign-in policy and the session list, over HTTP and in Chromium (see [Account and access](#account-and-access)) | same as the mail check | about 1.5 min |
| `scripts/check-tenant-user-uuid.sh` | The immutable UUID of every tenant and user: set on every way to create one, never taken from a request, shown read-only and never across tenants, unchanged by updates, moves and sign-ins, refused by the database when missing or duplicate; a version 17 database with users signed in upgrades on the first request with sessions, API keys and second steps working, and so does one made by the real version 17 release | Docker, PHP 8.1+ with `pdo_mysql` and `sodium`, `composer install`; git history for the version 17 release (skipped with a note without it) | about 10 s |
| `php tests/xss-sink-lint.php` | No event handler attribute, `javascript:` URL or inline `<script>` in the page scripts or views, and every `data-action` has a handler | PHP | under 1 s |
| `php tests/vendored-assets-lint.php` | No view, script or stylesheet loads anything from another host, the Content-Security-Policy names none, and the vendored fonts and Font Awesome are complete, unmodified and licensed | PHP, `composer install` | under 1 s |
| `scripts/check-browser-security.sh` | CSRF on every state-changing route, session flags, ids, rotation, lifetime and invalidation, delegated privileges, API keys, redirects, security headers, the sign-in lock and email header injection; then stored and reflected payloads in every free-text column on every page, forged cross-site requests, framing, the service worker's caches and the emails, in Chromium (see [Browser and identity security](security.md)) | same as the mail check, plus Playwright from `scripts/docs` | 4-6 min |
| `scripts/check-server-security.sh` | The server-side findings of ROX-103: the provisioning helper and its sudoers rule attacked as www-data (in a container with real nginx and sudo), hostile SVG uploads and the upload location, the scanner agent fed by a hostile panel, nmap temp files, the generated install command, no sudo for nmap, error answers and audit rows; then the branding image URLs in Chromium (see [Server-side security](security.md#server-side-security)) | Docker, PHP with `curl`, `composer install`, nmap (the real-nmap part is skipped without it), plus Playwright from `scripts/docs` | about 3 min (the first run builds a small Ubuntu image) |
| `scripts/check-security-sweep.sh` | The fixes of the ZOR-1104 security sweep, each against the attack that found it: an organisation's SMTP relay cannot reach loopback, private or metadata addresses or non-mail ports and gives one answer for every unreachable port, then pauses; a session or API key alone cannot add a passkey (Chromium, virtual authenticator: a planted passkey does not survive a password change), an authenticator app or an API key; a CIDR above `MAX_SUBNET_HOSTS` is refused before anything is stored or allocated; every CSV export cell is quoted and neutralised; IPv6 sign-in throttles count a /64; verification mail is capped per organisation and address; an unknown username takes as long as a known one; the process environment beats `.env` under `php -S`, the CLI and PHP-FPM; the link check refuses backslashes and control characters | same, plus Playwright from `scripts/docs`; PHP-FPM and `cgi-fcgi` (libfcgi-bin) for the FPM part (skipped with a note without them) | about 35 s |
| Syntax lint (`php -l`, `node --check`, `bash -n`, `shellcheck`) | Nothing is syntactically broken | PHP, Node.js, ShellCheck | a few seconds |

\*Measured on a 4-core cloud VM with the MariaDB images already pulled. The first run also downloads `mariadb:10.6` and `mariadb:11` (a few hundred MB). Times include starting the database container.

All the scripts in `scripts/` start their own MariaDB container on a random local port with a random root password, on a data volume named after the container and labelled `roxipam.check=1`, and remove the container and that volume when they exit, even on failure. They never touch your development database or anything your `.env` points at: they pass their own `DB_*` variables, which win over `.env`.

A check killed outright can leave a labelled `roxipam-*` container or data volume behind. `scripts/clean-check-volumes.sh` removes stale containers labelled `roxipam.check=1` whose script process (the `roxipam.pid` label, in the same PID namespace as the helper) is gone, with their labelled volumes, then dangling volumes labelled `roxipam.check=1`, oldest first, at most 200 per run and only those older than a minute. It never touches a container whose process is alive or cannot be checked (another PID namespace, missing `/proc`), a volume a container still references, or anything without the label, so it is safe to run between checks or while other checks and other projects use Docker; `--dry-run` lists what it would remove, and `CHECK_VOLUME_MIN_AGE` and `CHECK_VOLUME_MAX` adjust the limits. Volumes left by older check scripts are plain Docker anonymous volumes that cannot be told apart from other projects' data; `--legacy-anonymous` explicitly opts in to removing dangling anonymous volumes after the grace period.

Every check exits with status 0 on success and non-zero on failure, so they work in CI and in `&&` chains.

## Prerequisites for all checks

```bash
composer install          # every check loads vendor/autoload.php
docker info >/dev/null    # the scripts in scripts/ need a working Docker
php -m | grep pdo_mysql   # PHP 8.1+ with pdo_mysql
```

Run every command from the repository root. The scripts `cd` there themselves, so `scripts/check-fresh-install.sh` also works from elsewhere.

`MARIADB_IMAGE` picks the database image for any of the four scripts, for example `MARIADB_IMAGE=mariadb:11 scripts/check-tenancy-migration.sh`. Defaults: `mariadb:11` for the fresh-install check, `mariadb:10.6` (the version production installs run) for the other three. All four pass on both.

## SQL lint

```bash
php tests/tenant-sql-lint.php
php tests/tenant-sql-lint.php --stats    # also prints counts per file
```

**What it proves.** Every SQL statement written in PHP under `src/`, `bin/`, `public/` and `database/` passes the same rule that the [tenant guard](tenant-guard.md) enforces at run time: each tenant table it touches is anchored to `@tenant`, and each `INSERT` into a tenant table names `tenant_id`. It reads the source code only, so it catches a bad query even on a code path no test exercises.

**Prerequisites.** PHP and `composer install`. No database.

**Time.** Under a second.

**Success:**

```text
751 SQL statements checked in 118 files, 0 unanchored.
```

**Failure** lists each offending statement with its file and line, then exits 1:

```text
src/Controllers/WidgetController.php:42 unscoped widgets: SELECT * FROM widgets WHERE id = ?
1 SQL statements checked in 119 files, 1 unanchored.
```

How to fix each kind of message is explained in [Tenant guard](tenant-guard.md#the-rule-and-how-to-satisfy-it).

## SQL injection lint

```bash
php tests/sql-injection-lint.php
php tests/sql-injection-lint.php --inventory    # also lists every spliced part with its verdict
```

**What it proves.** It reuses the tokeniser of the tenant SQL lint (`tests/lib/sql-statements.php`) and looks at everything in an SQL string under `src/`, `bin/`, `public/` and `database/` that is not a literal: interpolations (`"... {$where}"`), concatenated operands (`'... IN (' . $marks . ')'`) and the SQL argument of every `Database::get/scalar/all/run/exec` and `->query/->exec/->prepare` call. Each part must be

- safe by shape: an `(int)` cast, a number, a class constant, `implode(',', array_fill(0, count($x), '?'))`, a ternary or concatenation of safe parts, a sanitizer (`Sql::columns()`, `Scope::clientIps()`);
- or listed in `ALLOW` at the top of the file, keyed by file and exact expression, with the reason it cannot carry request input.

For an allowlisted variable (`$where`, `$sets`, ...) it also follows every assignment to it in that file (`=`, `.=`, `[] =`, `+=`, `foreach ... as`), which must be built the same way, so a builder cannot quietly start collecting input. It fails closed: a new unexplained part fails, and so does an `ALLOW` entry that no longer matches anything. No database needed.

**Success:**

```text
115 SQL strings with 157 spliced parts checked, 80 allowlist entries, 0 findings.
```

**Failure** names the file, line and part, then exits 1:

```text
src/Controllers/ScanController.php:84 splices Http::query('sort') into SQL: SELECT * FROM scan_jobs WHERE tenant_id = @tenant ORDER BY __x__ DESC LIMIT ?
```

Fix the code (bind the value as `?`, or map it through a whitelist to a literal). Add an `ALLOW` entry only for a part that is built from code, never from input, and write down why.

## SQL injection fuzz

```bash
scripts/check-sql-injection.sh
MARIADB_IMAGE=mariadb:11 scripts/check-sql-injection.sh
scripts/check-sql-injection.sh --quick      # three payloads instead of fifteen, about 25 s
```

Runs `tests/sql-injection-fuzz.php` against a throwaway MariaDB, the real app (`php -S`, guard enforcing), the fake Proxmox API and the Virtualizor stub, with two tenants.

**What it proves.** Every route in `src/routes.php` (a new route without a case fails the run) gets, in every input it reads (query string, JSON body, form fields, path ids) and in the auth headers (`X-Api-Key`, `X-Tenant`, the agent token, `Host`, `X-Forwarded-For`, the session cookie), each of: `'`, `''`, `\`, `-- `, `#`, `/* */`, `'; SELECT SLEEP(1); -- `, `x' OR SLEEP(1) OR '`, `" OR "1"="1`, `1 OR 1=1`, `%_`, an 8 KB string, a NUL byte, invalid UTF-8 and a JSON object where a string is expected. It checks that no answer is a 5xx, none is more than 300 ms slower than the route's baseline (SLEEP never ran), a GET never returns more rows than without the parameter and never shows tenant B's rows, unknown `sort`/`order`/`dir`/`column`/`filter` parameters change nothing, free-text fields store and return each payload byte for byte, searches take `%`, `_`, `!` and `\` literally, tenant B's rows are unchanged, and no table was dropped or created.

**Time.** About 70 seconds (about 7,000 requests). **Success** ends with `OK: N checks, M fuzz requests`.

**Failure** prints `FAIL <route> <input>=<payload>: ...` lines and, at the end, the distinct PHP errors from the app log, which name the file and line behind a 500.

## Fresh-install check

```bash
scripts/check-fresh-install.sh
MARIADB_IMAGE=mariadb:10.6 scripts/check-fresh-install.sh
```

Runs `tests/fresh-install-check.php` against a new, empty MariaDB.

**What it proves.**

1. `php database/migrate.php` on an empty database creates the schema and nothing else: every table is empty apart from the install-wide settings and the schema version. No leftover sample data, users or tenants.
2. Creating the first admin (what `/setup` does) adds exactly one default tenant, one super-admin, that tenant's default settings, tags and sensitive-port rules, and the `local` scanner node. Running `migrate.php` again changes nothing.
3. The same holds for the installer's way of doing it: `migrate.php --schema-only`, then `bin/create-admin.php` with the password on stdin, then `migrate.php`.
4. The real `/setup` form (through `php -S`) refuses an empty organisation name, uses the name entered for the tenant, signs the admin in, and locks itself afterwards.

**Time.** 7-10 seconds.

**Success** ends with:

```text
PASS: fresh install holds no data (only the system settings and the schema version); the first admin, from /setup or install.sh, adds exactly one default tenant ...
```

**Failure** prints a table of row counts with `FAIL` next to each wrong table, or a line naming what differs (for example `expected one active default tenant ...`), and exits 1. You can also run `php tests/fresh-install-check.php` directly with `DB_*` pointing at a server where `DB_DATABASE` is missing or empty; it refuses to touch a database that already has tables.

## Tenancy migration check

```bash
scripts/check-tenancy-migration.sh
scripts/check-tenancy-migration.sh --scale=live
MARIADB_IMAGE=mariadb:11 scripts/check-tenancy-migration.sh
```

Loads `tests/fixtures/v1-sample.sql`, a synthetic database at schema version 1 (before tenants), then runs `tests/tenancy-migration-check.php`. Extra arguments are passed on to the PHP check.

**What it proves.** It snapshots every table (`SHOW CREATE TABLE`, row count, and a checksum of every row) and then runs `php database/migrate.php` through the whole version history:

| Step | Expectation |
|---|---|
| up (1 -> 18) | Row counts and all original columns unchanged; every tenant and user has its own version 4 UUID; every row now belongs to the one default tenant; settings split into install-wide keys and per-tenant `tenant_settings`; the fixture's `.env`-era Virtualizor server keeps its id without credentials, `env_slot` is gone, `source` only takes `'ui'`, and the UI-added server's sealed credentials still open |
| re-run | Nothing changes at all |
| `--down 17` | Only version 18 (UUIDs) is removed: both columns and their indexes; a migration that stopped in the middle finishes and keeps the UUIDs already given; going up again equals the first up but for the new UUIDs |
| `--down 16` | Only version 17 (single sign-on) is removed: the two tables and the password sign-in setting, saying how many accounts have no password; going up again equals the first up |
| `--down 15` | Version 17 objects are removed first if present, then only version 16: `daemon_heartbeats`, the `ping_history (tenant_id, checked_at)` index and the retention and health threshold settings; the version 15, 14, 13 and 12 objects stay; going up again equals the first up |
| `--down 14` | Version 16 objects are removed first if present, then only version 15 (notification delivery) tables and settings; going up again equals the first up |
| `--down 13` | Versions 16 and 15 objects are removed first if present, then only version 14 (reservation end dates, address requests, per-subnet scan schedules), counted, keeping every address reserved; going up again equals the first up; also proves an interrupted `--down 13` finishes when re-run |
| `--down 12` | Refused, changing nothing, while a user has a role name longer than 32 characters; then versions 16, 15 and 14 objects are removed first if present, then version 13 (account and access): `user_sessions`, the revocation columns, revoked keys and the sign-in policy, live keys kept; going up again equals the first up |
| `--down 11` | Versions 16, 15, 14 and 13 objects are removed first if present, then version 12 (services inventory) and the change and certificate alert settings; going up again fills it from the open ports as the first up did |
| `--down 10` | Versions 16 to 13 objects are removed first if present, then version 11 (scan depth, OS provenance) and its setting; going up again equals the first up |
| `--down 9` | Only version 10 (email sign-in) is removed: the two tables and the two `users` columns, saying how many users lose email codes; the address stays; going up again equals the first up |
| `--down 8`, `--down 7` | Only versions 9 and 8 respectively are removed; going up again equals the first up |
| `--down 6` | Only version 7 (guest features) is removed: the power and console switches and the notes and stats columns; going up again equals the first up, with both switches off |
| `--down 5` | Versions 7 and 6 are removed: `env_slot` and the `.env`-era server's slot come back; going up again equals the first up |
| `--down 4` | Refused, changing nothing, while a Proxmox VE server exists (`--down 5` still works then); once it is removed, versions 6 and 5 (Proxmox VE) are removed, the Virtualizor servers kept; going up again equals the first up |
| `--down 3` | Versions 6, 5 and 4 (sign-in factors) are removed; going up again equals the first up |
| `--down 2` | Only version 3 (shared scanner nodes) is removed; going up again equals the first up |
| `--down 1` | Refused while another tenant owns rows; otherwise every table is identical to the original version 1 database |
| up again | Identical to the first up |

It also checks that a fresh install from `database/schema.sql` ends with exactly the same columns, keys and foreign keys as the migrated database, and that the `schema.sql` of every older commit in git history upgrades to that same structure. This is the check that catches "I changed `schema.sql` but forgot the migration step" (or the other way round). See [Migrations](migrations.md).

`--scale=live` first grows the fixture to the size of a busy production install (about 60,000 ping history rows and 1,633 scan jobs with 27 MB of result summaries) and reports how long each migration took. Use it when your change touches big tables.

**Time.** 22-25 seconds; about 27 seconds with `--scale=live`.

**Success** ends with a line like:

```text
PASS: v1 -> v16 -> re-run -> v15 -> v16 -> v14 -> v16 -> v13 -> v16 -> v12 -> v16 -> v11 -> v16 -> v10 -> v16 -> v9 -> v16 -> v8 -> v16 -> v7 -> v16 -> v6 -> v16 -> v5 -> v16 -> v4 -> v16 -> v3 -> v16 -> v2 -> v16 -> v1 -> v16 on MariaDB 10.6.28-MariaDB-ubu2204
```

**Failure** prints `FAIL <what>` lines as it goes (for example a table whose checksum changed, or a key present in `schema.sql` but not in the migrated database), then `FAIL: N check(s) failed`, and exits 1.

## Tenant split check

```bash
scripts/check-tenant-split.sh
```

Runs `tests/tenant-split-check.php`, which rehearses the [tenant split example](../operations/tenant-split-example.md) with its plan `docs/examples/tenant-split.plan.json` on the synthetic fixture. The plan is written against the fixture's made-up names, so it runs unchanged.

**What it proves.**

1. `bin/tenant.php apply-plan` stops on conflicts it cannot resolve by itself (for example expected counts that do not match); `--dry-run` prints exact counts and changes nothing; applying works; a second apply is a no-op.
2. Row totals are unchanged apart from the new tenant's defaults, every moved row keeps its id and content and only changes `tenant_id`, and everything else stays where it was.
3. `apply-plan --reverse` restores every row exactly, and the plan applies cleanly again afterwards.
4. With the app running (`php -S`, guard enforcing): logins per host, the client role's narrowing, super-admin switching, a multi-node scan through the agent API, a classic scan, ping, notifications, exposure, entering the credentials of the fixture's `.env`-era Virtualizor server, re-pointing both servers at the stub and a sync all land in the right tenant, and nothing raises `TenantScopeError`.

**Time.** About 26 seconds.

**Success** ends with `N checks, 0 failed.` **Failure** prints `FAIL <what>` lines and ends with a non-zero failed count.

## Tenant isolation suite

```bash
scripts/check-tenant-isolation.sh
```

Runs `tests/tenant-isolation.php`, the most important check for anything that touches routes, queries or daemons.

**What it proves.** It builds two tenants that deliberately look alike (the same CIDR, the same IPs, the same group, tag and role names), starts the app with the tenant guard enforcing, then:

- calls **every route in `src/routes.php`** as every tenant-A role (`admin`, `operator`, `viewer`, `client`), both with a session and with an API key, using tenant B's ids, and checks that no answer is a 5xx, no answer contains tenant B's marker text, every route given B's ids answers 403 or 404 (400/409/422 when the id travels in the request body), and a checksum of every tenant-B row is unchanged after every write;
- fails if a route has no entry in its case table, so **a new route without an isolation case fails the run** (see [Tenant guard](tenant-guard.md#5-register-the-route-in-the-isolation-suite));
- runs a classic scan, a multi-node scan with an agent, the ping monitor, a Virtualizor sync and a Proxmox VE sync in tenant A with the stubs, and checks that only A changes;
- checks the agent API (node A's token cannot claim or post B's work), shared nodes (B's scans on A's shared node land in B), notification grouping per tenant, host-based tenant selection, wrong-domain logins, session and API-key behaviour across hosts, super-admin switching, suspended tenants, and every platform (super-admin) endpoint;
- proves that an unscoped statement really raises `TenantScopeError`, and that the guard log has no unexpected errors.

**Time.** About 60 seconds (about 1,700 HTTP requests and 5,000 checks).

**Success** ends with:

```text
5191 checks, 0 failed.
```

One `TenantScopeError: unscoped subnets at tests/tenant-isolation.php:...` line in the output is expected: it is the check that the guard fires.

**Failure** prints `FAIL <what>` lines (for example `FAIL the classic scan left tenant B unchanged: ...` followed by the rows that differ) and ends with a non-zero failed count. The `php -S` server log is written to the system temp directory as `roxipam-isolation-server-<pid>.log`; look there for the PHP error behind a 500.

It refuses to run with `TENANT_GUARD=log` and refuses to touch a database that already has tables. `ISOLATION_PORT` fixes the port of the app server if the random one clashes.

## Free guard

```bash
scripts/check-free-guard.sh
MARIADB_IMAGE=mariadb:11 scripts/check-free-guard.sh
```

Runs `tests/free-guard.php` against a throwaway MariaDB, the real app (`php -S`, guard enforcing), `tests/fake-proxmox.php` and the Virtualizor stub (TLS on `127.0.0.1:4085`, so never run it at the same time as another suite that starts the stub).

**What it proves.** Setting an address free ([Setting an address free](../guides/ip-addresses.md#setting-an-address-free)) through `PUT /api/ips/{id}`, `PUT /api/ips/bulk`, both orphan reviews and an API key: no guest link frees without a request; a running Proxmox guest and a running Virtualizor VPS answer 409 naming server, guest and state, change nothing and leave an audit entry with the hypervisor's answer; stopped and suspended (a paused VM, a suspended VPS) keep the address allocated and mark it offline, raise no notification, and a later scan holds while a start swallows the recovery; a guest gone (live) is freed and unlinked, through the orphan review too; a link to a server no longer configured is freed without a request; HTTP 500, connection refused, a 403, a Virtualizor API error and a server whose credentials no longer open are refused when the sync state is stale, while a fresh sync state stands in and the answer says so; a token that cannot see every guest never turns a missing guest into a gone one; unknown states are refused; a bulk update with two running guests changes nothing (not even the notes) and lists both; import never overwrites a linked row; a source scan pins every writer of `ip_addresses.status`, so a new writer fails the run until it goes through `FreeGuard`; another tenant's IPs are 404 and a link carrying another tenant's server id never uses that server's token; past 30 checks a minute the answer is 429.

**Time.** About 15 seconds. **Success** ends with `N checks, 0 failed.` **Failure** prints `FAIL <what>` lines with the HTTP answer.

## Address lifecycle

```bash
scripts/check-ip-lifecycle.sh
IL_NO_BROWSER=1 scripts/check-ip-lifecycle.sh     # without the render check
IL_SHOTS=/tmp/shots scripts/check-ip-lifecycle.sh # keep the screenshots
```

Runs `tests/ip-lifecycle.php` against a throwaway MariaDB, the real app, the real worker (`--once`) and the Virtualizor stub (TLS on `127.0.0.1:4085`, so never beside another suite that starts the stub), then `tests/ip-lifecycle-render-check.mjs` in Chromium at phone and desktop size.

**What it proves.** The last day of a reservation is inclusive in UTC; reminders and ended alerts are raised once, per subnet, and follow the tenant's settings; auto-free frees through `FreeGuard`, and keeps an address that is linked to a guest, listed by a stopped one, behind a failing or stale server, or in an ignored range while a Proxmox server exists, until the reason is gone; clients see only opened subnets and their own requests and can never decide one; approval takes only a truly free address, once; a subnet's own schedule and scan type win over Settings, and the rest keep following it; invalid values are refused; tenants stay apart.

**Success** ends with `N checks, 0 failed.` **Failure** prints `FAIL <what>` lines.

## Installable app

```bash
scripts/check-pwa.sh
MARIADB_IMAGE=mariadb:11 scripts/check-pwa.sh
PWA_NO_BROWSER=1 scripts/check-pwa.sh            # the PHP half only, loudly
RENDER_SHOTS=/tmp/pwa-shots scripts/check-pwa.sh # keep the screenshots
```

Runs `tests/pwa.php` against a throwaway MariaDB and the real app (`php -S`, guard enforcing) with two tenants on three hosts (`alpha.localhost` and `alpha2.localhost` for tenant A, the second with per-domain overrides; `beta.localhost` for tenant B with an uploaded PNG logo), then `tests/pwa-render-check.mjs` in Chromium. `*.localhost` hosts are secure contexts, so the service worker runs over plain HTTP.

**What it proves.** The PNG decoder matches Pillow on fixtures of every colour type and bit depth (`tests/fixtures/png`) and refuses oversized or broken files. Per host: the manifest is `application/manifest+json` with the host's name, short name, colours, `standalone`, start URL and scope `/`, and 192, 512 and maskable 512 icons that are valid PNGs at their sizes (chunk CRCs, GD and Chromium decode them), made from that host's logo on its background colour, the maskable one inside the safe circle; the apple-touch icon is 180 px. A super-admin acting in tenant B on A's host still gets A's manifest, worker and head tags. A branding change gives new icon URLs and a new worker; another host's worker stays byte-identical. `/sw.js` is `application/javascript` with `Cache-Control: no-cache` and `Service-Worker-Allowed: /`, valid JavaScript, and precaches only `/offline` and versioned shell files. With GD loaded, a second app server without GD (like production) still makes icons from a PNG logo and falls back to the default mark for a JPEG one. In Chromium: the worker registers with scope `/` and controls the page; Chromium reports the manifest installable; after signing in and opening pages and API calls, the cache holds only `/offline` and versioned `/assets/` files, never an `/api/` answer or a page; offline, a versioned asset comes from the cache and an API call fails, a page load shows the host's offline page, and an open page says it is offline; back online, the offline page reloads itself into the app; logout deletes every cache (including one planted by the test) and stores only the public shell again; a branding change ships a worker that takes over the open page and drops the old cache; the two hosts never see each other's caches or offline page; with safe-area insets emulated, the top bar, sidebar, content and console page clear the status bar, notch and home indicator, and on a desktop nothing moves; no page asks another host for anything; no console errors.

**What it cannot prove.** Real install prompts, the home-screen icon as the phone's launcher crops it, iOS Safari (Chromium only) and a real notch. Those need a phone; the deploy runbook in the pull request lists what to look at.

**Time.** About 25 seconds. **Success** ends with `OK: N checks` from each half. **Failure** prints `FAIL <what>` lines.

## Proxmox VE end to end

```bash
scripts/check-proxmox.sh
```

Runs `tests/proxmox-e2e.php` against a throwaway MariaDB, the real app (`php -S`, guard enforcing) and `tests/fake-proxmox.php`, a fake Proxmox VE API over self-signed TLS with a fixture cluster (2 nodes, 3 VMs, 2 containers, a template; a guest with the agent answering, one without, one with cloud-init, a container with a NIC bridged to nothing, an address no subnet owns; a full token, one without `VM.PowerMgmt`/`VM.Console`/`VM.Config.Options`, one with no privileges at all, and the narrower tokens the permission-gap step adds). Like Proxmox, the fake filters instead of refusing: without `VM.Audit` the guest list is empty (HTTP 200), without `Sys.Audit` nodes come without figures, and `/access/permissions` reports the token's privileges.

**What it proves.** Adding a server (a bad secret is a 401 with its message, TLS verification fails on the self-signed certificate with its message, the secret is sealed and never returned), a sync (nodes, guests, every IP source, links, "not in IPAM", nothing visible on the Virtualizor pages), the power and console switches (off on a new server, refused with nothing sent, turned on in the edit form), Test's permission table for each token, power actions and the 403 that names `VM.PowerMgmt`, the console link (a fresh ticket per click, none in the answer, the logs, the audit log or the cache; the fallback without `VM.Console`, without a ticket and on a refused ticket), the Open in Proxmox links, the guest detail (three requests, the cache, each timeframe, the fallback to the last sync), notes and tags (escaping, validation, the digest, auditing, a failed write that stores nothing), an IP override, a 500, a timeout, a cut-off and a non-JSON answer that each fail visibly without changing a row (and are retried once), a 500 on one guest that makes the sync incomplete without removing or orphaning anything, a vanished guest that is removed with its IP orphaned and resolved, an IP held by Virtualizor that is not taken over, permission gaps (a genuinely empty cluster reads as ok with no warning; a token without `VM.Audit` fails as a permission problem naming the privilege and the `pveum` fix, touches no row and keeps every counter; a failing permission check with guests stored is incomplete; missing `Sys.Audit` and guest-agent privileges are warnings; an empty list with `VM.Audit` keeps the stored guests behind the guard; server-row counters count stored rows), the worker scheduling the sync, the guest address cache (a read replaced at once, an absent agent that keeps the last known set and its read time, an explicit empty agent answer that is authoritative, an override that wins and survives a refresh, the staleness window and its 0, and a vanished guest whose cached address is still orphaned), the ignored address ranges (five Docker bridges and three link-local addresses beside one public address dropped at discovery with nothing linked or counted, an all-ignored guest flagged, a class switched off, a custom range, an empty box with every class off bringing everything back, reset to defaults, and hostile values refused with 422 without a 5xx), and removing the server.

**Time.** About 20 seconds. **Success** ends with `N checks, 0 failed.`

The fake runs on its own too, for poking at it or taking screenshots: `php tests/fake-proxmox.php --state=/tmp/pve.json --init` (see its header for the fixture and the fault keys).

## Console relay

```bash
scripts/check-console-relay.sh
MARIADB_IMAGE=mariadb:11 scripts/check-console-relay.sh
CONSOLE_NO_BROWSER=1 scripts/check-console-relay.sh    # without nginx and Chromium
RENDER_SHOTS=/tmp/console-shots scripts/check-console-relay.sh
```

Runs `tests/console-relay.php` against a throwaway MariaDB, the real app (`php -S`, guard enforcing), the real relay (`bin/console-relay.php`, re-checking every second) and `tests/stubs/pve-console.php`: a stub Proxmox over self-signed TLS that mints `vncproxy` tickets for the right token only, opens `vncwebsocket` only for the token **and** a ticket it issued for that guest and port, once (a reused ticket, the ticket alone and the token alone are refused, as on a real node), then serves RFB 3.8 with VNC Authentication under the one-time password and a 64x48 screen. When an `nginx` binary exists it also runs nginx in front with `deploy/nginx-console-relay.conf`, and `tests/console-render-check.mjs` drives the console page in Chromium through it.

**What it proves.** The relay answers its health check and refuses anything but a websocket upgrade to `/console-relay/proxmox/<id>`; no session is a 401 before any upgrade and writes nothing; a foreign, missing or wrong-scheme `Origin` is a 403 audited once; a viewer, an operator without the execute grant, the switch off, another tenant's guest (the same answer as a missing one), a container and a removed guest are each closed with a 44xx code and a reason, audited once as denied, and mint no ticket. The console: the relay does VNC Authentication, the viewer gets RFB without a password and the guest's ServerInit, an update request comes back as the guest's pixels, a key reaches the guest, pointer (both forms) and clipboard pass, an XVP power message does not; one ticket per connection, minted with `websocket=1` and nothing else; one open and one close line. Hostile viewers (a frame over 1 MiB, an unknown RFB message, oversized clipboard text, a text frame, an unmasked frame) end the session and reach nothing. A hostile Proxmox (a 401 echoing the token and ticket, a frame carrying them, a 64 MiB frame, a refused password) ends the session without passing either on. Signing out, the switch turned off, the execute grant revoked and the guest vanishing each end an open console within a re-check. The button and the relay share the action rate limit. The Console button opens the console page (relay up), the guest's page in Proxmox with why (a container, relay stopped); the console page escapes the guest name, carries a CSP that allows only this origin, serves the vendored noVNC, redirects when signed out, and refuses another tenant's guest; a `/console-relay/` request that reaches PHP (no nginx route) is a plain 503. No token secret, ticket or VNC password appears in the app log, the relay log, `storage/logs`, nginx's logs, the audit log or the page. Through nginx: `nginx -t` accepts the block, the route probe and a console work. In Chromium (1280 px and 390 and 360 px phones): noVNC connects, the guest's pixels are on screen, a typed key (and the phone keyboard button) and Esc reach the guest; on the phones the bar is one line with the keys folded behind **Controls** (one tap opens the dropdown with Keyboard, Esc, Tab, Ctrl+Alt+Del and Disconnect, each at least 44 px tall and on screen; a key sends and closes it; a tap outside closes it), and on desktop the keys stay in the bar; in a 568x240 landscape phone the dropdown stays inside the screen and scrolls, so Disconnect is reachable; no power or configuration control exists, every request stays on the panel's origin, no script error, no horizontal scrolling; without the nginx route the page says so and links the guest in Proxmox.

**What it cannot prove.** A real Proxmox: the stub follows qemu-server's `vncproxy`/`vncwebsocket` and the RFB spec, but the pixels and keyboard of a real VM, Proxmox's own ticket checks and a real QEMU VNC server are only exercised against a live node.

**Time.** About 25 seconds. **Success** ends with `N checks, 0 failed.` (and `N render checks, 0 failed.`).

## Virtualizor console

```bash
scripts/check-virtualizor-console.sh
MARIADB_IMAGE=mariadb:11 scripts/check-virtualizor-console.sh
```

Runs `tests/virtualizor-console.php` against a throwaway MariaDB, the real app, the real relay (re-checking every second), the fake Virtualizor (`tests/stubs/virtualizor-api.php` on 127.0.0.1:4085: `act=vnc` with a password it rotates on every call, and a `/novnc/?virttoken=<id>` websocket that bridges to the VNC port as Virtualizor's nginx and websockify do) and `tests/stubs/vnc-server.php` (plain-TCP RFB 3.8 with VNC Authentication under the current password). When an `nginx` binary exists it also opens a console through nginx with `deploy/nginx-console-relay.conf`. It uses the fixed port 4085, so never run it at the same time as another check that starts the Virtualizor stub.

**What it proves.** Only `/console-relay/virtualizor/<id>` websocket upgrades are taken; no session is a 401 and writes nothing; a foreign `Origin` is a 403; a viewer, an operator without `virtualizor` execute, the switch off, another tenant's row for the same VPS id (the same answer as a missing row), an OpenVZ container and a removed VPS are each closed with a 44xx code, audited once as denied, and never reach `act=vnc`. The console over noVNC: the relay does VNC Authentication, the viewer gets RFB without a password, pixels and a key flow, XVP does not, one open line (`upstream: novnc`) and one close line. One `act=vnc` per connection, and a password from an earlier connection no longer opens the VPS. With noVNC off the relay uses the VNC port on the server's own address (`upstream: vnc`), and refuses VNC details on another host (TEST-NET), on the metadata address or on a port outside 5900-65535 without dialling. Hostile viewers end the session. An `act=vnc` Access Denied page (the live Launch VNC refusal shape) is reported as a permission error naming Launch VNC, where to grant it, and quoting the scrubbed server message in the console close reason and the audit `.denied` line; a clean success with an empty `info` block keeps the "is VNC enabled" wording; a normal answer carries host, port and password; a refusal on the noVNC-off fallback still names Launch VNC and dials no VNC port; a 403 from the noVNC path falls back to the VNC port. A hostile Virtualizor (an `act=vnc` error echoing the request with the credentials, a refusal, a 200-byte password, a 401 carrying the VNC password, a 101 with a bad `Sec-WebSocket-Accept`, a 64 MiB frame, a frame carrying the API key, pass and VNC password, the pass split over writes or cut short, a refused password) never gets a credential to the viewer or into a reason. Sign-out, the switch, the grant and the VPS vanishing each end an open console; the button and the relay share the rate limit; the button opens the console page with the relay up and falls back to SSO with the reason otherwise; the page escapes the name, carries the CSP and leaks nothing for another tenant. No API key, pass or any issued VNC password appears in the app log, the relay log, `storage/logs`, nginx's logs or the audit log.

**What it cannot prove.** A real Virtualizor: the `act=vnc` answer shape follows Virtualizor's API docs, and the `/novnc/?virttoken=<vpsid>` websocket path follows how third-party Virtualizor modules open its noVNC, not Virtualizor's own source. Whether noVNC on port 4085 reaches a given VPS, whether its VNC port is reachable from ROXIPAM, and a real QEMU VNC handshake, screen and keyboard are only exercised against a live panel.

**Time.** About 20 seconds. **Success** ends with `N checks, 0 failed.`

## Guest-aware alerting

```bash
scripts/check-guest-alerts.sh
```

Runs `tests/guest-alerts.php` against a throwaway MariaDB, `tests/fake-proxmox.php`, the scanner's and the ping monitor's own code paths (`Scanner::persistResults`, `PingRecorder::record`) and the real app (`php -S`, guard enforcing), with two tenants.

**What it proves.** The Virtualizor and Proxmox states map to running, stopped and unknown; a sync never changes a linked address's status; a stopped guest's unreachable address raises nothing over a scan and 20 failed pings and counts no flap; a running guest's outage is raised by both producers and names the guest; a stopped guest's answering address raises one anomaly per transition; a guest started between the probe and the notification is alerted on with the state read at notification time; a revoked token, a token without `VM.Audit` and a state older than the freshness window read unknown and suppress nothing; a guest removed mid-flight is orphaned, alerted on and resolved as before; tenant B's *Notify and mark* and tenant A's *Suppress* never affect each other, a link carrying another tenant's server id resolves to nothing of that tenant, and no guest or server name crosses tenants in alerts; 200 up/down cycles inside the burst window are one group of 200 cycles stored as 3 items, which keeps counting without coming back unread and is still found by the flapping filter once dismissed; an address without a guest alerts exactly as before; the IP and notification APIs carry allocation, power and guest, and a bad `guest_stopped_alerts` is a 400; `--down 7` removes schema version 8 and an upgrade restores it.

**Time.** About 15 seconds. **Success** ends with `N checks, 0 failed.`

## Ping monitor schedule

```bash
scripts/check-ping-monitor.sh
scripts/check-ping-monitor.sh --no-live     # skip the 25 s wall-clock daemon run, about 8 s
```

Runs `tests/ping-monitor.php` against a throwaway MariaDB with two tenants, guard enforcing.

**What it proves.** Against a fake clock and a fake probe, through the real queries and `PingRecorder`: every target is pinged on first sight; a target is skipped until its tenant's `ping_monitor_interval` has passed since it was last pinged, then pinged; a late round or a slow probe moves the next due time to when the ping started; tenant A at 10 s and tenant B at 30 s each keep their own schedule; a setting changed between rounds (3600 s to 10 s, 10 s to 60 s, back to the default) applies on the next round; 70 newly due targets of A are probed in batches and B's due target still goes into the next round's first batch; a tenant switched off drops out and comes back; a round never prunes ping history (retention belongs to the worker); the daemon never sleeps past the next due target or longer than 5 s. Through the real app (`php -S`): the setting's round trip, 13 hostile values refused with 400 and nothing saved, a bad interval refusing the whole save, one audit entry in the right tenant, `GET /api/ping/targets` reporting the interval, and saving the interval alone pinging and raising nothing; down, repeat and up through the scheduler raise exactly one `ping_failed` and one `ping_recovered`. Then the real `bin/ping-monitor.php` with `tests/stubs/ping` for about 25 seconds: A at 10 s gets pings about 10 s apart, B at 3600 s switched to 10 s four seconds in follows at about 10 s without a restart, a disabled target is never pinged, and SIGTERM stops it within 2 s.

`scripts/check-tenant-isolation.sh` covers the setting across tenants and roles (only each tenant's admin can set it, and only for that tenant), and `scripts/check-guest-alerts.sh` drives the stopped-guest hold and the flap fold through the scheduler.

**What it cannot prove.** Real ICMP and timing on a loaded box: the live run uses the stub `ping`, and a real `ping -W 2` to a silent address takes up to 2 seconds per batch of 32.

**Time.** About 35 seconds (8 with `--no-live`). **Success** ends with `N checks, 0 failed`.

## Small finishes check

```bash
scripts/check-small-finishes.sh
scripts/check-small-finishes.sh --no-browser    # skip the Chromium render check, about 8 s
MARIADB_IMAGE=mariadb:11 scripts/check-small-finishes.sh
```

Runs `tests/small-finishes.php` against a throwaway MariaDB with two tenants, the tenant guard enforcing and the real app on `php -S`.

**What it proves.**

1. **Free counts.** A `/29` CIDR and a custom pool hold addresses in all four states, including free addresses linked to guest VM IDs. Subnet list and detail, the subnet's `/ips` endpoint, dashboard cards and `/api/dashboard/trends` current counts report `used_ips`, `reserved_ips`, `offline_ips` and `free_ips` that add up to `total_ips`; guest-held free addresses count as Offline, not Free, in both the API and the status filters (`status=offline` / `status=free`). Tenant B sees only its own counts and gets 404 for tenant A's subnet.
2. **Retention settings and pruning.** Defaults are enabled, 30 days, no row cap. Bounds and hostile values are refused with 400 and nothing saved; a good save is stored and audited. Age pruning deletes only rows older than the cutoff and keeps a row exactly at it; the max-rows cap keeps the newest rows and breaks timestamp ties by higher id; age then row cap apply together; tenant B is untouched. The manual prune endpoint needs settings write, is audited as `ping_history.prune`, and leaves targets, history and IP pages working. The real `bin/worker.php --once` leaves old rows when pruning is off and prunes the tenant's old rows when on; both worker and ping monitor write heartbeats.
3. **Health.** Permissions (admin and operator allowed; viewer, client and anonymous refused), tenant B seeing only its own nodes and queues while global daemons stay visible, queue counts and oldest pending/active ages, deploy queue and last deploy, offline node warning, stale worker and ping monitor warnings with tenant thresholds, fresh heartbeats returning `ok` with no warnings, and no token, credential, host, address or error detail anywhere in the answer. The `/health` page redirects other roles and is linked from the navigation, Settings and System.
4. **Renders.** `tests/small-finishes-render-check.mjs` loads the Dashboard, Subnets, Subnet detail, Settings → Ping Monitor and Health in Chromium at 390 px and 1280 px: Offline and Free appear as separate cards, columns and stats with the right numbers and filters; retention limits save through the page and **Prune now** confirms and posts; Health shows the stale-worker warning and an OK state, services, storage, queues, ping history and scanner nodes, with no script errors, no secrets and no horizontal scrolling. Set `SF_SHOTS=<dir>` to save the screenshots.

It refuses a database that already has tables. **Success** ends with `N checks, 0 failed.` (201 with the browser run, 118 of them render checks).

## Mail

```bash
scripts/check-mail.sh
MARIADB_IMAGE=mariadb:11 scripts/check-mail.sh
MAIL_NO_BROWSER=1 scripts/check-mail.sh            # without the Chromium render step
RENDER_SHOTS=/tmp/mail-shots scripts/check-mail.sh # keep the screenshots
```

Runs `tests/mail.php` against a throwaway MariaDB, the real app (`php -S`, guard enforcing, trusting a CA the check creates) and five instances of `tests/stubs/smtp-sink.php`, a fake SMTP server on random local ports that stores what it receives and can be told to misbehave (STARTTLS, implicit TLS, an untrusted self-signed certificate, plain without sign-in, and a second STARTTLS relay with its own credentials playing an organisation's own SMTP). It never talks to a real mail server.

**What it proves.** Scrubbing removes the username and password in clear, base64 and the AUTH PLAIN blob. Every template is one 600 px table with inline styles and no script, form, `<style>`, `<link>`, remote CSS, `@import` or tracking, carries a plain-text part, escapes a hostile site name, ignores a colour that is not `#rrggbb`, links only the tenant's host, and honours a per-domain branding override. The settings API answers 401 signed out and 403 to a tenant admin, a viewer, another tenant's admin, a request without the XHR header and one from another origin. Eighteen invalid values (a scheme or port in the host, a host list, header injection in the from name, username or password, credentials without encryption...) are each a 400 that saves nothing. The password is sealed (`v1:`), never in an answer, the audit log or the app log; a save without it keeps it; a changed host or username needs it again; without `DEPLOY_SECRET_KEY` it is refused with the reason; a re-run of `migrate.php` keeps the keys install-wide. **Send test** delivers exactly one message over STARTTLS and over implicit TLS, signed in, multipart with text and HTML, without `X-Mailer` or the server's host name. An unknown CA is refused while verification is on and accepted with it off. A refused sign-in that echoes the credentials, a refused sender, recipient or message, a missing STARTTLS, a closed connection, a refused port, an unresolvable host, a server that never greets and one that drips a byte a second each answer 502 with the right category inside `MAIL_TIMEOUT` (4 s in the check) and store nothing; a stored password that does not open and an empty relay answer 409. The sixth test in 15 minutes is a 429 and sends nothing. The preview needs Branding access, shows only the caller's tenant and its own domains, is served under a CSP that runs nothing, and opens every link in a new tab (`target="_blank" rel="noopener"`, preview only; the HTML that is sent is unchanged).

For an organisation's own SMTP (`/api/settings/mail`): 401 signed out, 403 to a viewer, 403 to write and test with Settings read only, 403 without the XHR header or from another origin, invalid values a 400 that saves nothing; the tenant admin's save is sealed in that tenant only (eight `tenant_smtp_*` keys, the Main SMTP untouched), audited there, never answers the password, keeps it on a save without one and asks for it on a host change; another tenant's admin sees only their own (empty) relay and cannot change it, also on the first tenant's host, and cannot touch the Main SMTP; a super-admin acting in a tenant saves and removes that tenant's relay, audited there as the super-admin's; a sealed password spliced into another tenant, from the Main SMTP into a tenant or the other way does not open, and `bin/tenant.php copy-settings` refuses it. Routing: the tenant's Test reaches its own relay only, signed in with its credentials and from its sender; `verify-email`, `two-factor-code` and `smtp-test` for a tenant with its own relay go through it, for one without through the Main SMTP, and install-wide mail through the Main SMTP; a tenant relay refusing the sign-in fails with the reason and nothing goes through the Main SMTP instead; the tenant Test has the same limit and input checks.

`tests/mail-render-check.mjs` then renders each template in Chromium at 1280 and 375 px wide: no horizontal scrolling, the frame 600 px on the desktop and inside the phone's screen, every visible text at 4.5:1 contrast or better, and still 4.5:1 with every CSS background removed (what a client that strips background styles shows). It also drives the preview page's Desktop/Phone switch, clicks a link inside a preview frame (a new tab opens, the frame stays on its preview), **System > Main SMTP**, where the password field stays empty and **Send test** against a relay that refuses the sign-in shows the reason, scrubbed, and **Settings > Mail** as a tenant admin (the organisation's relay loads without its password, **Send test** goes through it) and as a role with Settings read only (read-only, no Send test), with no Content Security Policy violation or page error on any of them.

**What it cannot prove.** A real provider: its TLS setup, whether it accepts the sign-in, whether its SPF/DKIM/DMARC let the mail into an inbox, and how Gmail, Outlook and Apple Mail draw the HTML (Chromium is not a mail client; the structure follows what those clients support). Pressing **Send test** after deploying with real details covers the first three.

**Time.** About 30 seconds. **Success** ends with `N render checks, 0 failed.` and `N checks, 0 failed`.

## Notification delivery

```bash
scripts/check-notification-delivery.sh
MARIADB_IMAGE=mariadb:11 scripts/check-notification-delivery.sh
NOTIFY_NO_BROWSER=1 scripts/check-notification-delivery.sh    # without the Chromium part
```

Runs `tests/notification-delivery.php` against a throwaway MariaDB, the real app on `php -S`, a fake webhook receiver (`tests/stubs/webhook-sink.php`) and the fake SMTP server, all on random local ports, then `tests/notification-delivery-render-check.mjs` in Chromium.

**What it proves.** About 40 hostile webhook URLs (schemes, credentials, disguised loopback, private, metadata, names that resolve inside) are refused, and metadata stays refused whatever the allowlist says. Settings need Settings read or write; about 35 invalid saves store nothing; the URL and secret are sealed to their tenant and appear in no answer, log row, audit entry or app log. A notification type the code has never seen goes out by both channels and appears in the settings; toggles, severities, repeats and flapping decide what leaves. A burst is one mail per verified recipient, the hourly cap holds the rest, a hostile title is escaped in the mail, Discord and Slack; the digest is due at the right moment across time zones and daylight saving; quiet hours span midnight. The HMAC verifies; 5xx, 429 with `Retry-After`, timeouts, final 4xx, redirects and huge answers each do what the guide says; a delivery cut off by a crash is resumed. `bin/worker.php` sends both for real, and `discord_webhook` migrates up and down.

## Virtualizor behaviour snapshot

```bash
php tests/virtualizor-snapshot.php --root=/path/to/other/checkout > old.json
php tests/virtualizor-snapshot.php --root=. > new.json
diff old.json new.json
```

Drives one checkout through a fixed Virtualizor scenario against the stub API (an `.env` and a UI server, two syncs with a dropped VPS and moved IPs, both orphan actions, a failing server, a scheduled sync, removal) and prints every API answer and the Virtualizor rows, normalised. An empty diff between two checkouts means Virtualizor behaves the same. `DB_*` must point at a MariaDB where it may create and drop a scratch database.

## Syntax lint

No build step means a typo only shows up when that file is loaded. These catch it first.

```bash
# PHP: every file outside vendor/ (about 3 s)
find . -path ./vendor -prune -o -name '*.php' -print0 | xargs -0 -n1 php -l | grep -v '^No syntax errors'

# The PHP stubs have no .php extension
php -l tests/stubs/nmap && php -l tests/stubs/ping

# Page scripts (about 1 s)
for f in public/assets/*.js public/assets/pages/*.js; do node --check "$f" || echo "FAIL $f"; done

# Shell scripts: syntax only
for f in install.sh bin/provision-domain.sh scripts/*.sh; do bash -n "$f" || echo "FAIL $f"; done

# Shell scripts: ShellCheck (about 2 s)
shellcheck install.sh scripts/*.sh bin/provision-domain.sh tests/provision-helper-check.sh
```

Each prints nothing (or only the PHP "No syntax errors" lines, filtered out above) when everything is fine. A failure names the file and line.

ShellCheck is clean on `install.sh`, `scripts/*.sh`, `bin/provision-domain.sh` and `tests/provision-helper-check.sh`. Do not add new findings; if a finding is intended, add a `# shellcheck disable=SCxxxx` line with a short reason.

Do not run `bash -n` or ShellCheck on `tests/stubs/nmap` and `tests/stubs/ping`: they are PHP scripts.

## Server-side security check

```bash
scripts/check-server-security.sh
MARIADB_IMAGE=mariadb:11 scripts/check-server-security.sh
SERVER_SECURITY_ONLY=helper scripts/check-server-security.sh   # only the provisioning helper, about 5 s
SERVER_SECURITY_ONLY=app scripts/check-server-security.sh      # only the app half
```

Before anything runs, it checks that `bin/provision-domain.sh` is tracked `100755` and executable in the working tree; `sudo` refuses the helper if a `git pull` resets it to `0644`.

Two halves. First `tests/provision-helper-check.sh` runs as root in a throwaway `ubuntu:24.04` container (built once as `roxipam-provision-test:1` with nginx, sudo, openssl and curl) with the checkout mounted read-only: it installs the helper and `deploy/ipam-provision.sudoers` as an install does, starts nginx, stubs certbot and `systemctl`, and attacks the helper as `www-data` through sudo. Then `tests/server-security.php` runs against a throwaway MariaDB and the real app on `php -S`, starts `bin/agent.php` against the hostile panel `tests/stubs/agent-panel.php`, and `tests/server-security-render-check.mjs` opens the branding image URLs in Chromium. The list of what each half attacks is in [Server-side security](security.md#server-side-security).

**Time.** About 3 minutes, most of it the real-nmap agent runs. **Success** ends with `PASS: provisioning helper, N checks`, `PASS: render check, N checks` and `PASS: server-side security (ROX-103 findings 3-9), N checks`.

**Failure** prints `FAIL <what>` lines and a count. Without nmap on the machine the real-nmap part is skipped with a note; `SERVER_SECURITY_NO_BROWSER=1` skips Chromium, and says so. The PHP half creates and removes files under `storage/branding/`, `storage/branding-quarantine/` and `public/uploads/branding/` in the checkout, so do not run it from a live install.

## Security sweep check

```bash
scripts/check-security-sweep.sh
MARIADB_IMAGE=mariadb:11 scripts/check-security-sweep.sh
SWEEP_NO_BROWSER=1 scripts/check-security-sweep.sh   # without the Chromium passkey part
```

Runs `tests/security-sweep.php` against a throwaway MariaDB, two copies of the real app on `php -S` (the default policy, and one with `TENANT_SMTP_ALLOWED_NETWORKS=127.0.0.0/8` to see what a reachable local port answers), two fake SMTP servers and small listeners that stay silent or answer like SSH. `tests/security-sweep-passkey.mjs` plays the ROX-117 passkey attack in Chromium with a virtual authenticator. Every section fails on the code before the fixes (74330f3). What each section proves is listed at the top of the test and in [Security](security.md#security-sweep-zor-1104).

**Time.** About 35 seconds, a third of it the `/16` subnet. **Success** ends with `PASS: N checks: SMTP egress and probe limits, ...`. **Failure** prints `FAIL <what>` lines and a count.

## Ignored address ranges

```bash
php tests/ignored-ranges.php
```

No database, no network. **What it proves:** the CIDR matcher behind **Settings > Ignored Address Ranges** — the first and last address inside every built-in class and its neighbours, `/0`, `/32` and `/128`, mixed-case IPv6, IPv4-mapped addresses never matching across families, custom-range parsing (trimming, `#` comments, blanks, canonical network, duplicates, the count and length caps), every invalid input the API must refuse (a bare address, an impossible prefix, a SQL fragment, markup, a 4 KB string, an unknown class) and that turning every class off with an empty box lets every address through again. The database round trip, the API and the filtered sync are in the Proxmox check below.

**Time.** Under a second. **Success** ends with `N checks, 0 failed.`

## Opcache JIT guard

```bash
php tests/opcache-jit-guard.php
```

No database, no network. **What it proves:** `bootstrap.php` switches the JIT of PHP's opcache off (`@ini_set('opcache.jit', 'off')`) before it loads the autoloader, every entry point (the web app, the daemons and the CLI tools) requires `bootstrap.php`, and a PHP process started with `opcache.jit=1235` and a 64 MB JIT buffer ends with the JIT off once `bootstrap.php` has run. PHP 8.1 to 8.3 crash in the JIT's function mode on code this app runs (`App\Sso\Providers::hydrate()` among it); the runtime half is skipped, with a note, when the PHP running the check has no opcache or no JIT.

**Time.** Under a second. **Success** ends with `OK: N checks, 0 failed.`

## Hypervisor security check

```bash
scripts/check-hypervisor-security.sh
HVSEC_NO_BROWSER=1 scripts/check-hypervisor-security.sh   # without the Chromium render step
RENDER_SHOTS=/tmp/shots scripts/check-hypervisor-security.sh   # also save a picture of the Virtualizor server list
```

Three steps, each mapped to the threat model in [Hypervisor security](hypervisor-security.md):

1. `tests/hypervisor-secret-scan.php` scans every tracked file for credential-shaped strings (private keys, cloud and chat tokens, Proxmox API tokens, Virtualizor credentials in a URL, filled-in `DEPLOY_SECRET_KEY`/`APP_KEY` values, token-like UUIDs that are not obviously fake). No database. It runs on its own too.
2. `tests/hypervisor-security.php` runs against a throwaway MariaDB, the real app and the two fake APIs made hostile. The fakes answer with redirects to metadata addresses, 401s that echo the credentials, bodies of 64 MiB, JSON 100,000 levels deep, 1 MiB of headers, one byte per second, `<img onerror>` in every string field, `../` in VM IDs and node names, and 1500 addresses per guest. It checks the egress policy, SSRF through the forms and through a re-pointed stored row, redirects, credential leaks into answers, rows, the audit log, notifications and the PHP log, the role matrix and CSRF on every hypervisor route, tenant isolation, power-action failure handling, auditing and rate limits, input validation, response limits, and the scheduled-sync backoff. For the guest features (schema 7) it also checks the switch defaults, the request allowlists of both clients (every destructive call refused before it is sent), the Open in Proxmox URL builder and guest API paths with hostile nodes, names and VM IDs, console and Open-in targets through the egress policy, the detail panel against hostile answers, its cache, lock and rate limit, and Virtualizor power, console, stats, notes and tags against a hostile panel, and the server row's Login (a good session, every way the panel can fail to give one, credentials that do not open, other tenants' and Proxmox servers, CSRF, the shared action limit). The Chromium step clicks Login with and without a session, and also renders both pages at 390 and 360 px wide: no horizontal scrolling, every row action on screen with a visible label, a console control (or its reason) on every guest row, and the drawer inside the screen; and at 1440 px, that the guest table keeps its header and icon-only actions.
3. `tests/hypervisor-render-check.mjs` opens the Proxmox, Virtualizor, IP detail, audit, alerts, history and dashboard pages, and the IP editor modal, in Chromium with those hostile strings stored. It asserts no injected markup exists or runs, and that the strings show as text. It needs Playwright from `scripts/docs` (`cd scripts/docs && npm ci && npx playwright install chromium`); without it the script stops and says so, unless `HVSEC_NO_BROWSER=1` skips the step, loudly.

It needs a free `127.0.0.1:4085` for the Virtualizor stub. **Time.** About 30 seconds, about 20 without the browser step. **Success** ends with `N render checks, 0 failed.` and `N checks, 0 failed.`

## Scan depth check

```bash
scripts/check-scan-depth.sh
SCAN_DEPTH_NO_BROWSER=1 scripts/check-scan-depth.sh   # without the Chromium render step
SCAN_DEPTH_SCREENSHOTS=/tmp/shots scripts/check-scan-depth.sh   # also save page screenshots
```

`tests/scan-depth.php` runs against a throwaway MariaDB and the real app, in seven parts:

1. **The OS catalog** (`src/Scanner/OsCatalog.php`): samples for every key from nmap OS matches, CPEs, service banners, Virtualizor templates and Proxmox OS types; derivatives refine their families (`ubuntu` refines `debian` and `linux`, never the reverse); the page catalog in `public/assets/app.js` lists exactly the PHP keys and labels.
2. **OS rules** as tables: what a hypervisor sync may do to each OS and source (fill, keep its own value current, refine a scan's generic reading, never replace a scan-detected or manual one) and what a scan does.
3. **The nmap command line**, with a stub nmap (`tests/stubs/nmap-xml`) that logs its arguments: Quick and Custom never get scripts, Standard and Deep get exactly the allowlist minus scripts the node's nmap lacks, Deep covers nmap's top 1000 TCP ports and adds `-sU -O` only on a privileged node, a context value other than `true` turns nothing on, a script engine failure and missing raw sockets fall back and say so. With nmap installed, every allowlisted script's categories are read from its `.nse` file: `safe` or `version`, never `intrusive`, `brute`, `auth`, `vuln`, `exploit`, `dos`, `fuzzer` or `malware`.
4. **A hostile nmap XML** (`tests/fixtures/nmap/hostile.xml`): markup, quotes, bidi and control characters in every field, a `javascript:` CPE, a bogus script id, and a 400-port host with 2 KB script outputs, which must fit the 56 KB budget.
5. **The app**: a two-node Standard scan (the local node through `bin/worker.php`, an agent through the agent API sending junk keys, bad CPEs, 20 KB values and a bogus MAC), the stored details and provenance, a rescan's opened/closed/changed history line (`tests/fixtures/nmap/hostile-rescan.xml`), the CSV and JSON exports (a formula in an OS match gets a leading apostrophe), the dashboard's services, the `scan_nse_metadata` switch reaching the local context and agent assignments, and a manual OS edit.
6. **Hypervisor syncs**: tests/fake-proxmox.php and the Virtualizor stub, each against scan-detected, generic, own and manual values.
7. **Real nmap** (skipped without nmap): a Standard and a Deep scan of a local web page with a hostile title and SSH and FTP banner servers on 127.0.0.1:8080, 2222 and 2121.

Then `tests/scan-depth-render-check.mjs` opens the IP detail page (every port row expanded), the subnet page, the dashboard and history in Chromium and asserts no injected markup exists or runs and the hostile values show as text. It renders the badge of every OS key and checks that the icon class is defined in the core or brands part of the vendored Font Awesome 6.7.2 stylesheet, that its glyph comes from the Free Solid or Brands font, and that the badge has a title and an `aria-label`.

It needs a free `127.0.0.1:4085` for the Virtualizor stub and free 2121, 2222 and 8080 for the real nmap part. **Time.** About 2.5 minutes (most of it the real Deep scan), about 1.5 minutes without nmap. **Success** ends with `PASS: render check, N checks` and `PASS: scan depth, OS provenance and the OS catalog, N checks`.

## Scan intelligence check

```bash
scripts/check-scan-intelligence.sh
SCAN_INTELLIGENCE_NO_BROWSER=1 scripts/check-scan-intelligence.sh   # without the Chromium render step
SCAN_INTELLIGENCE_SCREENSHOTS=/tmp/shots scripts/check-scan-intelligence.sh   # also save page screenshots
```

`tests/scan-intelligence.php` runs against a throwaway MariaDB and the real app:

1. **Changes:** the first scan and unchanged scans are silent; opened, closed, service, version, certificate, title, banner and OS changes each get their history line, notification type and severity.
2. **Coverage:** Quick after Deep, a port only Deep looks at, a host that timed out, a silent address, one lost UDP answer and another node's view never read as a change.
3. **Switches:** all off, one kind off, another severity, and the cap of 20 alerts per address and scan.
4. **Certificates:** thresholds, no repeats, the nearest threshold only, expired, a replaced certificate, offline addresses, four processes checking at once, two tenants.
5. **The APIs:** settings validation, audit and roles; a two-node scan through the worker and the agent API with hostile values; inventory filters, sorting, paging, exports and their row limit; clients refused; tenants apart.

Then `tests/scan-intelligence-render-check.mjs` opens Inventory, Certificates and the alert settings in Chromium at 1440 and 390 px wide: hostile values stay text, filters, sorting, tabs and saving work, and no page is wider than the screen.

**Time.** About a minute. **Success** ends with `PASS: render check, N checks` and `PASS: scan intelligence (inventory, change alerts, certificate expiry), N checks`.

## Email sign-in and verification

```bash
scripts/check-email-auth.sh
MARIADB_IMAGE=mariadb:11 scripts/check-email-auth.sh
EMAIL_AUTH_NO_BROWSER=1 scripts/check-email-auth.sh             # without the Chromium step
RENDER_SHOTS=/tmp/email-auth-shots scripts/check-email-auth.sh  # keep the screenshots
```

Runs `tests/email-auth.php` against a throwaway MariaDB at schema 10, the real app (`php -S`, guard enforcing) and `tests/stubs/smtp-sink.php` over STARTTLS with a CA the check creates. It reads the codes and links out of what the sink received, as a user would from their mailbox. It never talks to a real mail server.

**What it proves.** Verification: saving an address needs the password and sends one link to it, stored only as SHA-256 and bound to the user and address; signed out the link goes through the sign-in page and back; another user, another tenant's user, a used, rotated, expired or re-addressed link and malformed tokens all get the same "does not work" page; the GET verifies nothing and only the owner's CSRF-checked POST does, once; resending has a one-minute cooldown; an admin-created user starts unverified and is sent a link; the users list, the platform list, the Security page and the banner show the state. Email codes: refused server-side without a verified address, with an authenticator app on (an abandoned setup does not block it) or with a passkey; a flag left on beside a passkey is ignored; turning on gives recovery codes; the code is mailed only after the right password, stored as a salted HMAC, works once, only in its own sign-in, is replaced by the next one, expires, and is burned after 5 wrong tries; wrong codes lock like authenticator codes; resend has a cooldown and stops at five in 15 minutes; a recovery code still works; the JSON flow works; setting up an authenticator app, changing the address, turning it off and an admin reset all switch it off. A wrong password gives the same page for an email-code user, a password-only user and an unknown name, sends nothing, and still does with the relay failing; a relay refusing the code is the same redirect, a page that says so, an audit line and no valid code left behind. A user signed in through a `Host` header nobody configured gets links on `APP_URL`'s host, not that header's. Every message went to an address stored on a user. Per-organisation SMTP: with tenant A's own relay set (a second sink with its own credentials), the owner's verification link and sign-in code and another user's code all go through it (signed in with its credentials, from its sender) and none through the Main SMTP; tenant B, owner included, falls back to the Main SMTP; tenant A's sealed relay copied into B does not open, and B's mail then fails with the reason instead of going through the Main SMTP; tenant A's relay down fails olga's code (audited, scrubbed) without a fallback; removing it sends A's mail through the Main SMTP again.

`tests/email-auth-render-check.mjs` then drives Chromium at 1280 and 375 px: the Security page's Email panel with codes on, and unverified (banner, **Turn on** disabled with its reason), the verification page and its confirm button, and the sign-in with the emailed code read from the sink.

**What it cannot prove.** Delivery through a real provider and inbox placement; see [Mail](#mail).

**Time.** About 40 seconds. **Success** ends with `N render checks, 0 failed.` and `N checks, 0 failed`.

## Single sign-on

```bash
scripts/check-oidc-sso.sh
MARIADB_IMAGE=mariadb:11 scripts/check-oidc-sso.sh
OIDC_SSO_NO_BROWSER=1 scripts/check-oidc-sso.sh           # without the Chromium step
RENDER_SHOTS=/tmp/sso-shots scripts/check-oidc-sso.sh     # keep the screenshots
```

Runs `tests/oidc-sso.php` against a throwaway MariaDB, the real app (`php -S`, guard enforcing) and `tests/stubs/oidc-provider.php`, a fake identity provider over TLS on a random local port, with a CA the check creates. The app runs through `tests/stubs/oidc-hosts.php`, which sends Google's, Microsoft's and GitHub's host names to the fake one, so the presets run unchanged; the check stops if that redirection is not in effect.

**What it proves.** Everything in the header of `tests/oidc-sso.php`: settings and their permissions, the request to the provider, 18 kinds of bad ID token, state, code and issuer mix-ups, two tenants with a provider of the same name, linking and provisioning rules, the second step (the sign-in policy, the provider's switch, a passkey), single sign-on only, and when sessions end. `tests/oidc-sso-render-check.mjs` then drives the sign-in buttons, **Settings > Single sign-on** the Security page and the second step with a passkey on a virtual authenticator in Chromium at 1280 and 375 px, with markup in a provider's button text and a person's name.

**What it cannot prove.** That a real Google, Microsoft, GitHub or Keycloak application is set up correctly: sign in once with a real one.

**Time.** About 1 minute, 40 seconds without Chromium. **Success** ends with `N render checks, 0 failed` and `N checks, 0 failed`.

## Account and access

```bash
scripts/check-account-access.sh
MARIADB_IMAGE=mariadb:11 scripts/check-account-access.sh
ACCOUNT_ACCESS_NO_BROWSER=1 scripts/check-account-access.sh      # without the Chromium step
RENDER_SHOTS=/tmp/access-shots scripts/check-account-access.sh   # keep the screenshots
```

Runs `tests/account-access.php` against a throwaway MariaDB and the real app (`php -S`, guard enforcing).

**What it proves.** Roles: a custom role can be given to a user and applies at once, unknown and foreign ones are refused, a delegated user manager stays inside their own role, the only admin cannot be demoted. API keys: password needed, shown once, stored hashed, revoked at once and kept on record. Sign-in policy: off, admins, all, clients, email codes and days of grace; a session that owes a second step gets 403 from every API route outside the setup (read from `src/routes.php`, so a new route is covered on its own); password-only sessions of accounts that have one end; a passkey-only account cannot use its password; API keys are unaffected; the lifetime applies to open sessions. Sessions: listed without anything usable, ended one by one or all, by the user or an admin, also on an open live stream; sessions from before the register are adopted unless revoked since. Each with its audit row, and other users and tenants out of reach.

`tests/account-access-render-check.mjs` then drives those pages in Chromium at 1280 and 375 px, including the setup page with a real TOTP code and a passkey on a virtual authenticator.

**What it cannot prove.** Real authenticator devices and phones. That a revoked session also ends an open guest console is checked by `scripts/check-console-relay.sh`.

## Agent bundle

```bash
php tests/agent-bundle-check.php
```

**What it proves.** The files `AgentController::bundle()` ships (the agent on every scanner node) run on a PHP that has only its core, SimpleXML and Phar. It reads the bundle list from the controller, tokenises every shipped PHP file and fails on any call into an extension a node may lack (mbstring, iconv, ctype, intl, gmp, bcmath, sodium, openssl, zlib, ...) and on curl, sockets, posix or pcntl calls in a file that never checks `function_exists()` for them. It copies exactly the shipped files into an empty directory and runs `bin/agent.php --self-test` there with every mbstring, iconv, ctype, intl and curl function disabled; the self-test cleans hostile scan data, and the check also proves that a bundle calling `mb_*` fails it. Then it runs the deploy script's package step (`RemoteScript`) against stub `php`, `apt-get`, `dnf` and `nmap`: a node with `php-cli` but no mbstring or curl gets `php8.3-mbstring php8.3-curl` (its own PHP version) after `apt-get update`, a fresh node the generic packages (`php-process` too on dnf), a node with everything installs nothing, a node whose package manager cannot install `php-mbstring` still deploys with a note, a node that already runs the agent still deploys when `apt-get update` or every install fails, and a fresh node that cannot install `php-xml` (or update apt) fails with `packages_failed`.

**What it cannot prove.** Real package managers; the package step was run once by hand on `ubuntu:24.04` (with `php-cli`, `php-xml` and `nmap` but no mbstring) and `rockylinux:9` (fresh) containers when it was written (ZOR-1106).

**Time.** About a second. **Success** ends with `N checks, 0 failed.`

## Browser and identity security

```bash
php tests/xss-sink-lint.php
php tests/vendored-assets-lint.php
scripts/check-browser-security.sh
MARIADB_IMAGE=mariadb:11 scripts/check-browser-security.sh
BROWSER_SECURITY_NO_BROWSER=1 scripts/check-browser-security.sh             # without the Chromium step
RENDER_SHOTS=/tmp/browser-security-shots scripts/check-browser-security.sh  # keep the screenshots
```

The lint reads `public/assets/` and `src/views/`. Neither may contain an event handler attribute, a `javascript:` URL or (in views) an inline `<script>` block, so the CSP can refuse inline script. The vendored-assets lint reads the same files plus the vendored stylesheets: nothing may load from another host. The script builds the documentation demo install (`scripts/docs/seed-demo.php`) in a throwaway MariaDB, runs `tests/browser-security.php` against the real app (`php -S`, guard enforcing, sessions in a directory the check reads) and `tests/stubs/smtp-sink.php`, then fills every free-text column with payloads and runs `tests/browser-security-render-check.mjs`.

**What it proves.** See [Browser and identity security](security.md#the-checks) for the full list: headers, the CSRF matrix over every state-changing route, session flags, ids, rotation, lifetime and invalidation, delegated Users write, viewer and client sweeps, API keys, redirects, the sign-in lock, email header injection, and in Chromium the stored and reflected payloads on every page, no request to another host and every vendored font loading, forged cross-site requests, framing, the service worker's caches and the emails' HTML.

**What it cannot prove.** Other browser engines, a PWA installed on a real phone, and real email clients.

**Time.** 4 to 6 minutes, most of it in Chromium. **Success** ends with `OK: N render checks` and `OK: N checks`. **Failure** prints `FAIL` lines naming the page, the column (`table.column`) whose payload ran or became markup, and the handler or route.

## Which checks to run

| You changed | Run at least |
|---|---|
| Any SQL, a controller, a daemon | Tenant SQL lint, SQL injection lint, tenant isolation suite, SQL injection fuzz |
| A route in `src/routes.php` | Tenant isolation suite and SQL injection fuzz (and add the case to both) |
| `database/schema.sql`, `Migrator`, `TenancyMigration` | Fresh-install check, tenancy migration check (also `--scale=live` for big tables), tenant isolation suite |
| `bin/tenant.php`, `TenantMover` | Tenant split check, tenant isolation suite |
| `install.sh`, `bin/create-admin.php`, setup pages | Fresh-install check, `bash -n` and ShellCheck |
| `src/Hypervisor/`, `src/Virtualizor/`, `src/Proxmox/`, their controllers or pages | Hypervisor security check, Proxmox VE end to end, guest-aware alerting, Virtualizor snapshot, tenant isolation suite |
| `ServiceTracker`, `ServiceAlerts`, `InventoryController`, the scanner's persist step, `FanOut`, `UdpScanner` | Scan intelligence check, scan depth check, tenant isolation suite |
| Notifications, the scanner's persist step, the ping monitor | Guest-aware alerting, notification delivery check, tenant isolation suite |
| `src/Notify/`, its controller, page or templates | Notification delivery check, mail check, tenant isolation suite, SQL injection fuzz |
| `Reservations`, `IpRequests`, `HeldAddresses`, `FreeGuard`, `AutoScan`, their settings or pages | Address lifecycle check, free guard, tenant isolation suite |
| `src/Mail/`, the mail settings or a template | Mail check, tenant isolation suite, SQL injection fuzz |
| Sign-in, sessions, `Csrf`, `TwoFactor`, `EmailTwoFactor`, `EmailVerification`, the Security or Users page | Email sign-in check, browser security check, tenant isolation suite, SQL injection fuzz |
| `src/Sso/`, `SsoController`, the sign-in page | Single sign-on check, email sign-in check, tenant isolation suite, SQL injection fuzz |
| A page, a template, a route, `public/index.php` headers | Browser security check, `php tests/xss-sink-lint.php`, `php tests/vendored-assets-lint.php` |
| `public/assets/vendor/` | `php tests/vendored-assets-lint.php`, installable app check, browser security check |
| `src/Support/IgnoredAddresses.php` or the settings page | `php tests/ignored-ranges.php`, Proxmox VE end to end, tenant isolation suite |
| Anything in the agent bundle (`AgentController::bundle()`), `RemoteScript`, `Utf8` | `php tests/agent-bundle-check.php`, plus the rows below for the same files |
| `bin/provision-domain.sh`, `deploy/ipam-provision.sudoers`, `Provisioner`, `Scanner`, `ScanProfile`, `bin/agent.php`, `RemoteScript`, `ServerUrl`, branding uploads, `Audit` | Server-side security check, plus `shellcheck` for shell files |
| `Scanner`, `ServiceDetails`, `UdpScanner`, `OsCatalog`, `Consensus`, `FanOut`, the agent API, OS handling in the Virtualizor or Proxmox sync, the IP, subnet or dashboard pages | Scan depth check, server-side security check, tenant isolation suite |
| `bootstrap.php` | `php tests/opcache-jit-guard.php`, security sweep check |
| `Throttle`, `Login`, `Auth`, `Reauth`, `SecurityController`, `ApiKeyController`, `Csv` or an export, `IpUtils`, `SmtpEgress`, `SmtpTransport`, `helpers.php` | Security sweep check, plus the checks above for the same files |
| Only `public/assets/*.js` | `node --check`, `php tests/xss-sink-lint.php`, then the browser security check |
| Only docs | Nothing, but check your links |

When in doubt, run all of them: together they take about three minutes.

```bash
php tests/tenant-sql-lint.php \
  && php tests/sql-injection-lint.php \
  && php tests/opcache-jit-guard.php \
  && php tests/agent-bundle-check.php \
  && scripts/check-fresh-install.sh \
  && scripts/check-tenancy-migration.sh \
  && scripts/check-tenant-split.sh \
  && scripts/check-tenant-isolation.sh \
  && scripts/check-proxmox.sh \
  && scripts/check-guest-alerts.sh \
  && scripts/check-ip-lifecycle.sh \
  && scripts/check-hypervisor-security.sh \
  && scripts/check-scan-depth.sh \
  && scripts/check-scan-intelligence.sh \
  && scripts/check-mail.sh \
  && scripts/check-email-auth.sh \
  && scripts/check-oidc-sso.sh \
  && scripts/check-account-access.sh \
  && scripts/check-tenant-user-uuid.sh \
  && php tests/xss-sink-lint.php \
  && php tests/vendored-assets-lint.php \
  && scripts/check-browser-security.sh \
  && scripts/check-server-security.sh \
  && scripts/check-security-sweep.sh \
  && scripts/check-sql-injection.sh
```

## Troubleshooting the checks

- **`MariaDB did not become ready`**: the container did not start within about three minutes. The script prints the last 30 lines of its log. Usually Docker is out of disk space or memory.
- **`Cannot connect to the Docker daemon`**: Docker is not running, or your user is not in the `docker` group.
- **`Class "..." not found` or `vendor/autoload.php` missing**: run `composer install`.
- **`could not find driver`**: PHP has no `pdo_mysql`; install `php8.3-mysql` (or your version's package).
- **Leftover containers after a killed run** (`kill -9`, closed terminal): `docker ps -a --filter name=roxipam- ` and remove them with `docker rm -f`.
