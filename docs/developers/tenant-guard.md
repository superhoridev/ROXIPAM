# Tenant guard: adding routes and tables safely

This page is the rulebook for writing code that touches the database. One ROXIPAM install can hold several organisations (tenants), and two of them may well have the same subnet and the same IP addresses. Every new query, table and route must keep each tenant's data invisible to the others. Here is how, with a complete worked example at the end.

Background on how a request picks its tenant is in [Architecture](architecture.md#how-a-request-finds-its-tenant).

## The short version

1. Every table that holds a tenant's data has a `tenant_id` column, and every reference to a parent row is a **composite** foreign key `(tenant_id, parent_id)`.
2. The table is listed in `TenantGuard::TABLES`.
3. Every query on it says `tenant_id = @tenant` (or ties itself to another table that does), and every `INSERT` names `tenant_id` and writes `@tenant`.
4. Fetch rows by id with `Scoped::find()` / `Scoped::findOr404()`, which add the tenant filter for you.
5. Every new route gets a case in `tests/tenant-isolation.php`.
6. Run `php tests/tenant-sql-lint.php` and `scripts/check-tenant-isolation.sh` (see [Testing](testing.md)).

## How tenant scoping works

The current tenant is kept in PHP (`App\Support\Tenant`) and mirrored into a MySQL session variable on the connection:

```sql
SET @tenant = 7;
```

`Tenant::set()`, `Tenant::run()` and `Tenant::system()` keep the two in step. Queries do not pass the tenant id as a parameter; they compare against `@tenant` directly:

```php
Database::all('SELECT * FROM tags WHERE tenant_id = @tenant ORDER BY name');
Database::run('INSERT INTO tags (tenant_id, name, color) VALUES (@tenant, ?, ?)', [$name, $color]);
```

This has a useful failure mode: if code ever runs without a tenant, `@tenant` is `NULL`, so `tenant_id = @tenant` matches nothing and an `INSERT` of `@tenant` into a `NOT NULL` column fails. Mistakes come out as "nothing found" or an error, never as another tenant's data.

### The three contexts

| Context | How you enter it | `@tenant` | Guard |
|---|---|---|---|
| One tenant | Automatic for web requests and agents; `Tenant::run($id, fn () => ...)` in daemons and CLI tools | that tenant's id | checks every statement |
| No tenant | `Tenant::clear()` (daemons start like this) | `NULL` | checks every statement; tenant tables simply match nothing |
| System | `Tenant::system(fn () => ...)` | `NULL` | **skipped** |

`Tenant::system()` is for code that is cross-tenant by nature: the schema migration, a daemon looking for work in every tenant, the login lookup (a username is unique across the install), the platform admin pages. Keep these blocks small, and hand each piece of work to `Tenant::run()` as soon as you know whose it is. A typical daemon loop:

```php
$due = Tenant::system(static fn () => Database::all(
    "SELECT id, tenant_id FROM scan_jobs WHERE status = 'pending'"
));
foreach ($due as $job) {
    Tenant::run((int) $job['tenant_id'], static fn () => runJob((int) $job['id']));
}
```

## The rule and how to satisfy it

`App\Support\TenantGuard::check()` runs inside `Database` before every `get()`, `all()`, `scalar()` and `run()`. It reads the SQL text (it does not run it) and applies this rule:

> Every tenant table that appears after `FROM`, `JOIN`, `UPDATE` or `INTO` must be **anchored**.

A table reference is anchored when the statement contains one of:

- `alias.tenant_id = @tenant` (or `@tenant = alias.tenant_id`);
- `alias.tenant_id = other.tenant_id`, where `other` is itself anchored (this chains through any number of joins);
- for a table used without an alias, a bare `tenant_id = @tenant`, one per unaliased tenant table.

And:

- An `INSERT` / `REPLACE` into a tenant table must name `tenant_id` in its column list.
- Comma joins (`FROM a, b`) are refused outright; write `JOIN ... ON ...` so the guard can see the join condition.
- Tables outside `TenantGuard::TABLES` and anything in `information_schema` / `mysql` are ignored.

Here is what it says about some statements (real output of `TenantGuard::unanchored()`):

| Statement | Verdict |
|---|---|
| `SELECT * FROM subnets WHERE id = ?` | `subnets` (not anchored) |
| `SELECT * FROM subnets WHERE id = ? AND tenant_id = @tenant` | ok |
| `SELECT s.*, COUNT(ia.id) FROM subnets s LEFT JOIN ip_addresses ia ON ia.subnet_id = s.id WHERE s.tenant_id = @tenant ...` | `ip_addresses` (the join is not tied to a tenant) |
| the same with `ON ia.subnet_id = s.id AND ia.tenant_id = s.tenant_id` | ok |
| `SELECT * FROM subnets s, ip_addresses ia WHERE s.tenant_id = @tenant` | `comma join after subnets` |
| `INSERT INTO tags (name, color) VALUES (?, ?)` | `tags (INSERT without tenant_id)` |
| `INSERT INTO tags (tenant_id, name, color) VALUES (@tenant, ?, ?)` | ok |
| `UPDATE tags SET color = ? WHERE id = ? AND tenant_id = @tenant` | ok |
| `DELETE FROM tags WHERE id = ?` | `tags` |
| `SELECT * FROM settings` | ok (`settings` is install-wide) |

Why insist on the join condition even when the `WHERE` already filters the first table? Because ids are only unique *within* the relationship you think you have. Tying both sides with `x.tenant_id = y.tenant_id` makes it impossible for a join to wander into another tenant's rows, and it lets MariaDB use the `(tenant_id, ...)` indexes.

### Helpers

- **`Scoped::find($table, $id, $columns = '*')`** returns the row with that id in the current tenant, or `null`. Another tenant's row behaves exactly like a missing one.
- **`Scoped::findOr404($table, $id, 'Tag')`** does the same and answers `404 Tag not found` when there is no such row. Use it at the top of every controller method that takes an id from the URL or the body, *before* you act on it.
- **`Scoped::exists($table, $id)`** for a yes/no check, for example to validate ids in a request body.
- `Scoped` refuses table names that are not in `TenantGuard::TABLES`, so it cannot be pointed at a system table by mistake.
- **`Scope::clientIps('ia')`** is the extra narrowing for the `client` role (only the IPs in the client's group). Add it to queries over `ip_addresses` in resources clients may see (`Scope::CLIENT_RESOURCES`: `ips`, `dashboard`, `notifications`); `Scope::clientMayAccessIp($id)` is the one-row version. Not to be confused with `Scoped`, which is the tenant helper.

## Enforce and log modes

`TENANT_GUARD` in `.env` picks what happens to a statement that breaks the rule.

**`enforce`** (the default, and what every test runs with). The statement does not run. `TenantScopeError` is thrown, which the web app turns into an HTTP 500, and one line goes to the PHP error log and to `storage/logs/tenant-guard.log`:

```text
[2026-12-10 09:31:02] TenantScopeError: unscoped ip_contacts at src/Controllers/ContactController.php:19: SELECT c.id, c.name, c.email, c.created_at FROM ip_contacts c WHERE c.ip_id = ? ORDER BY c.name
```

The format is `[UTC time] TenantScopeError: unscoped <table or reason> at <file>:<line>: <first 300 characters of the SQL>`, where the file and line are the first caller outside `Database.php`.

**`log`** (emergency switch only). The statement runs anyway, and is written once to `storage/logs/tenant-guard.log`:

```text
[2026-12-10 09:31:02] src/Controllers/ContactController.php:19 unscoped ip_contacts: SELECT c.id, c.name, c.email, c.created_at FROM ip_contacts c WHERE c.ip_id = ? ORDER BY c.name
```

"Once" means once per call site and statement shape, across restarts: a marker file per pair is kept in `storage/cache/tenant-guard/`. Delete that directory to see repeats again.

Use `log` only when a production install hits a `TenantScopeError` on a path the tests missed and you need the page working while the fix ships:

1. Set `TENANT_GUARD=log` in `.env`.
2. Restart PHP-FPM (or Apache), the worker and the ping monitor; each process reads the setting when it starts.
3. Fix the query, deploy, set it back to `enforce` (or remove the line), and restart again.

While in `log` mode, a broken query can show or change another tenant's data. Treat the time spent in it as an incident.

## What the guard does not cover

- **`Database::exec()`** skips the guard. It exists for schema statements (`ALTER TABLE ...`) in the migrator; do not use it for data.
- **Tables not in `TenantGuard::TABLES`.** If you forget to add a new table there, nothing checks it.
- **System blocks.** Code inside `Tenant::system()` is trusted. Review it twice.
- **Logic.** The guard proves a query is tied to *a* tenant (the current one). It cannot tell whether an id that arrived in the request body belongs to this tenant before you write it into a row: that is what `Scoped::exists()` and the composite foreign keys are for.

## System-wide tables

These tables belong to the whole install, not to a tenant, and are not in `TenantGuard::TABLES`:

| Table | Holds | Notes |
|---|---|---|
| `tenants` | The organisations themselves | Read through `Tenant::find()`, `Tenant::activeIds()`; changed by super-admin endpoints and `bin/tenant.php` |
| `settings` | Install-wide settings (`App\Support\SystemSettings`) | Per-tenant settings live in `tenant_settings`, which *is* a tenant table (`App\Support\Settings`) |
| `schema_meta` | The schema version | Only the migrator writes it |
| `domains` | Host name to tenant mapping | Has a `tenant_id`, but every request must look up its host across all tenants (`Tenant::boot()`), so it is not guarded. Tenant-side code still filters `WHERE tenant_id = @tenant` by hand, and the isolation suite checksums it with the tenant tables |
| `daemon_heartbeats` | Last run and safe numeric details of the install-wide scan worker and ping monitor | No `tenant_id`: the daemons run for every tenant, and the Health page reads them for the acting tenant. Written only by `DaemonHeartbeat::beat()` in the daemons, never with tenant data |

`audit_log` is a tenant table whose `tenant_id` may be `NULL`: an audit entry written inside `Tenant::system()` (for example a login at the wrong domain) has no tenant and shows only in the super-admin's platform audit.

If you add a new install-wide table, leave it out of `TenantGuard::TABLES`, give it no `tenant_id`, and only change it from super-admin code (`Auth::requireSuperAdmin()`) or the CLI.

## Shared scanner nodes

`scanner_nodes` is a tenant table, but a super-admin can share a node (`is_shared = 1`) so that every tenant may scan with it. Rules for code around nodes:

- Ask `App\Scanner\Nodes` which nodes the current tenant may use (`Nodes::usable()`, `Nodes::findUsable($id)`, `Nodes::usableLocal()`). Those queries are written as `(n.tenant_id = @tenant OR n.is_shared = 1)`; do not write your own.
- Only the owner manages a node (rename, rotate token, deploy, delete). Use `Scoped::findOr404('scanner_nodes', ...)` there, which only finds your own.
- Work a shared node does for another tenant (`scan_assignments`, `scan_observations`, perspectives) is stored in *that* tenant. Agents authenticate as their node's tenant and `AgentController` switches to the assignment's tenant for its writes.
- Showing another tenant's node to a borrower: `Nodes::byIds()` reads across tenants on purpose. Return only owner facts (name, kind), never tokens, addresses or deploy data.

## Super-admin and platform code

- Platform endpoints (tenants, domains, super-admins, install-wide settings, moves) start with `Auth::requireSuperAdmin()`.
- A super-admin acting in a tenant is an ordinary admin there: their requests run in the acting tenant and go through the guard like everyone else's. Do not special-case `isSuperAdmin()` in tenant queries.
- Reach across tenants only inside `Tenant::system()`, and keep the result to what the platform page needs.
- Every platform endpoint needs an isolation case that proves it answers 403 to every tenant role and changes nothing.

## Worked example: contacts on an IP address

Say we want to store contact people per IP address: a new table `ip_contacts` and three routes. Every step below was run against the code; the outputs are real.

### 1. The table

Add it to `database/schema.sql`, before `schema_meta`:

```sql
CREATE TABLE IF NOT EXISTS ip_contacts (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id  INT NOT NULL,
    ip_id      INT NOT NULL,
    name       VARCHAR(191) NOT NULL,
    email      VARCHAR(191) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_ip_contacts_tenant_id (tenant_id, id),
    KEY idx_contact_t_ip (tenant_id, ip_id),
    CONSTRAINT fk_contact_ip_t FOREIGN KEY (tenant_id, ip_id)
        REFERENCES ip_addresses(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
```

What each part is for:

- `tenant_id INT NOT NULL`: every row belongs to exactly one tenant.
- `FOREIGN KEY (tenant_id, ip_id) REFERENCES ip_addresses(tenant_id, id)`: the **composite** foreign key. A plain `FOREIGN KEY (ip_id)` would let a contact in tenant A point at an IP in tenant B; this one makes that impossible in the database itself. The parent needs a unique key on `(tenant_id, id)`, which every parent table already has (`uniq_ip_addresses_tenant_id` here).
- `UNIQUE KEY (tenant_id, id)`: lets *other* tables point at this one with a composite key later.
- `KEY (tenant_id, ip_id)`: the index your queries will use.
- Unique names (if you need one) are unique per tenant: `UNIQUE KEY (tenant_id, name)`, never `UNIQUE (name)`.

Then bump `Migrator::VERSION` so existing installs create the table on their next start. See [Migrations](migrations.md#worked-example-a-contacts-table) for the full checklist, including the `--down` step this table needs.

### 2. Register the table with the guard

Add `'ip_contacts'` to `TenantGuard::TABLES` in `src/Support/TenantGuard.php` (the list is alphabetical). From now on every statement on it is checked, and `Scoped` accepts it.

### 3. The controller

`src/Controllers/ContactController.php`:

```php
<?php

namespace App\Controllers;

use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scope;
use App\Support\Scoped;

final class ContactController
{
    public function index(string $ipId): void
    {
        Acl::require('ips', 'read');
        Scoped::findOr404('ip_addresses', $ipId, 'IP', 'id');
        if (!Scope::clientMayAccessIp((int) $ipId)) {
            Http::error('Access denied', 403);
        }
        Http::json(Database::all(
            'SELECT c.id, c.name, c.email, c.created_at FROM ip_contacts c
             WHERE c.tenant_id = @tenant AND c.ip_id = ? ORDER BY c.name',
            [$ipId]
        ));
    }

    public function store(string $ipId): void
    {
        Acl::require('ips', 'write');
        $ip = Scoped::findOr404('ip_addresses', $ipId, 'IP', 'id, ip');
        if (!Scope::clientMayAccessIp((int) $ipId)) {
            Http::error('Access denied', 403);
        }
        $name = trim((string) Http::input('name', ''));
        if ($name === '') {
            Http::error('Name is required', 400);
        }
        $res = Database::run(
            'INSERT INTO ip_contacts (tenant_id, ip_id, name, email) VALUES (@tenant, ?, ?, ?)',
            [$ip['id'], $name, Http::input('email') ?: null]
        );
        Audit::log(Auth::id(), Auth::username(), 'ip.contact_add', $ip['ip'], ['name' => $name]);
        Http::json(Scoped::find('ip_contacts', $res->lastInsertRowid), 201);
    }

    public function destroy(string $id): void
    {
        Acl::require('ips', 'write');
        $contact = Scoped::findOr404('ip_contacts', $id, 'Contact');
        if (!Scope::clientMayAccessIp((int) $contact['ip_id'])) {
            Http::error('Access denied', 403);
        }
        Database::run('DELETE FROM ip_contacts WHERE id = ? AND tenant_id = @tenant', [$contact['id']]);
        Http::json(['ok' => true]);
    }
}
```

The pattern in every method: permission check first, then `Scoped::findOr404()` on every id that came from outside, then queries that each carry `tenant_id = @tenant`. The `Scope::clientMayAccessIp()` check matters because the `client` role has `ips` read by default and `Scoped` only checks the tenant: without it, a client could read contacts of IPs outside its group.

### 4. The routes

In `src/routes.php`:

```php
$router->get('/api/ips/(\d+)/contacts', 'ContactController@index');
$router->post('/api/ips/(\d+)/contacts', 'ContactController@store');
$router->delete('/api/contacts/(\d+)', 'ContactController@destroy');
```

### 5. Register the route in the isolation suite

Run the suite now and it fails, because the new routes have no isolation case:

```text
  FAIL route GET /api/ips/(\d+)/contacts has an isolation case
  FAIL route POST /api/ips/(\d+)/contacts has an isolation case
  FAIL route DELETE /api/contacts/(\d+) has an isolation case
5194 checks, 3 failed.
```

Open `tests/tenant-isolation.php`. First give both test tenants a contact, in the `$seed` function next to the other IP data:

```php
$t['contact'] = $ins('ip_contacts', ['tenant_id' => $tid, 'ip_id' => $t['ips'][1], 'name' => "NOC {$mark}", 'email' => "noc-{$low}@example.com"]);
```

The `{$mark}` marker matters: the suite fails if tenant B's marker ever shows up in an answer to tenant A.

Then add one entry per route to the `$cases` table, using tenant B's ids (`$b[...]`):

```php
'GET /api/ips/(\d+)/contacts' => [['GET', "/api/ips/{$b['ips'][1]}/contacts", null, 'deny']],
'POST /api/ips/(\d+)/contacts' => [['POST', "/api/ips/{$b['ips'][1]}/contacts", ['name' => 'hijack'], 'deny']],
'DELETE /api/contacts/(\d+)' => [['DELETE', "/api/contacts/{$b['contact']}", null, 'deny']],
```

The key must be exactly `METHOD /pattern` as written in `src/routes.php`. The last field is what must happen when tenant A's users try it:

| Expectation | Means |
|---|---|
| `'deny'` | 403 or 404: a tenant-B id in the URL |
| `'denyBody'` | 400, 403, 404, 409 or 422: a tenant-B id in the request body |
| `'any'` | Any status, as long as it is not a 5xx, leaks no tenant-B marker and changes no tenant-B row (list pages, forms) |
| `'agent'` / `'anon'` (instead of a list) | The route is exercised elsewhere in the suite (agent API, logout) |

For every case the suite also checksums all of tenant B's rows before and after, for every role, with a session and with an API key.

### 6. Run the checks

```bash
php tests/tenant-sql-lint.php
# 754 SQL statements checked in 119 files, 0 unanchored.
scripts/check-tenant-isolation.sh
# 5271 checks, 0 failed.
```

Had we forgotten the tenant filter in `index()` and the `tenant_id` column in `store()`, the lint would have said:

```text
src/Controllers/ContactController.php:19 unscoped ip_contacts: SELECT c.id, c.name, c.email, c.created_at FROM ip_contacts c WHERE c.ip_id = ? ORDER BY c.name
src/Controllers/ContactController.php:34 unscoped ip_contacts (INSERT without tenant_id): INSERT INTO ip_contacts (ip_id, name, email) VALUES (?, ?, ?)
754 SQL statements checked in 119 files, 2 unanchored.
```

## How the SQL lint reads your code

`tests/tenant-sql-lint.php` applies the guard's rule to the source code, without a database, so it also covers code paths the tests never reach. Things to know:

- It rebuilds each statement from PHP string literals joined with `.`. Anything else in the expression (a variable, a function call) becomes an opaque placeholder. **The tenant anchor must be written literally in the SQL, next to the table.** A filter passed in through a variable (`"... WHERE {$where}"`) never counts, even if it contains `tenant_id = @tenant` at run time.
- Statements written lexically inside a `Tenant::system(...)` call are skipped, as the guard skips them at run time.
- Two whole files are skipped because everything in them runs in system context (`SYSTEM_FILES` at the top of the lint, each with its reason): `src/Support/TenancyMigration.php` and `src/Support/TenantMover.php`.

There is no "ignore this line" comment. To satisfy the lint:

1. Best: anchor the statement (`alias.tenant_id = @tenant`, or `x.tenant_id = y.tenant_id` on joins; `tenant_id` in the `INSERT` column list).
2. If you build the `WHERE` dynamically, keep the anchor in the literal part: `'SELECT ... FROM ip_addresses ia WHERE ia.tenant_id = @tenant' . $extraConditions`.
3. If the statement is genuinely cross-tenant, wrap it in `Tenant::system(static fn () => Database::...(...))` at the call site, so both the lint and the reader can see it.
4. Only for a new file whose every statement is system-level by design, add it to `SYSTEM_FILES` with a one-line reason, and say why in your pull request.

## Checklist

- [ ] New tenant table has `tenant_id INT NOT NULL`, composite `(tenant_id, parent_id)` foreign keys, `UNIQUE (tenant_id, id)` and per-tenant unique keys.
- [ ] Table added to `TenantGuard::TABLES`; `Migrator::VERSION` bumped ([Migrations](migrations.md)).
- [ ] Every query anchored; every `INSERT` writes `tenant_id` as `@tenant`.
- [ ] Every id from the URL or body checked with `Scoped::findOr404()` / `Scoped::exists()` before use.
- [ ] Client role narrowed with `Scope` where clients can reach the data.
- [ ] Cross-tenant code inside the smallest possible `Tenant::system()` block.
- [ ] Every new route has a case in `tests/tenant-isolation.php`, seeded with marked rows for both tenants.
- [ ] `php tests/tenant-sql-lint.php` and `scripts/check-tenant-isolation.sh` pass.
