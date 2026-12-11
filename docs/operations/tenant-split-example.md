# Moving data between tenants (`bin/tenant.php`)

`bin/tenant.php` is the super-admin's command line for tenants. Every command that changes data:

- runs in **one transaction**;
- takes `--dry-run`, which does all the work, prints the per-table counts and rolls back;
- writes a **platform audit entry** (`audit_log.tenant_id IS NULL`, username `cli`) and one in each tenant it touches;
- **changes nothing when run again** ("already in 'acme'", "no changes (already applied)").

```
php bin/tenant.php list [--json]
php bin/tenant.php create <slug> <name> [--domain <host> [--adopt-branding]] [--scan-any-target]
php bin/tenant.php map <domain> --to <slug> [--primary]
php bin/tenant.php unmap <domain> --to <slug> [--return-branding]
php bin/tenant.php rename <slug> <name>
php bin/tenant.php suspend|resume <slug>
php bin/tenant.php super-admin add|remove|list [<username>]
php bin/tenant.php node share|unshare <name> [--tenant <slug>]
php bin/tenant.php node list [--json]
php bin/tenant.php copy-settings --from <slug> --to <slug> <key>...
php bin/tenant.php move-user <username> --to <slug>
php bin/tenant.php move-node <name> --to <slug> [--from <slug>]
php bin/tenant.php move-virtualizor <server name> --to <slug> [--from <slug>]
php bin/tenant.php move-group <name> --to <slug> [--from <slug>]
php bin/tenant.php move-subnet <name|id> --to <slug> [--from <slug>]
php bin/tenant.php apply-plan <plan.json> [--reverse] [--dry-run]
```

## From the web (super-admins)

The Platform section of the sidebar runs the same operations through the same code, audited under the super-admin's username instead of `cli`:

- **Tenants**: list with users, subnets, IPs and nodes; create (seeded like `create`), rename, suspend and resume, and the scan target policy (`scan_any_target`). The **Move data** tab moves subnets, and optionally users, nodes, Virtualizor servers and IP groups, as one batch: a preview runs the move as a dry run with exact counts; conflicts are listed with the three resolutions below as tick boxes; the move itself needs the subnet name typed (the destination slug when several subnets move). **Platform audit** lists the `tenant_id IS NULL` entries.
- **Domains**: map a domain to any tenant, point a mapped domain at another tenant, set the primary, unmap (the host then lands in the default tenant), provision and renew TLS, and the nginx config for every domain.
- **Super-admins**: promote and demote across tenants; the last one cannot be demoted.
- **System**: `max_concurrent_scans`, `scan_timeout` and `ping_monitor_interval`, which no longer appear on a tenant's Settings page.


A plan is a JSON file: `from` and `to` (tenant slugs), optional `options` (conflict resolutions, below) and a list of `steps`. The steps run in order inside one transaction, except that **all `move-*` steps run together, as one batch**, at the position of the first one. The batch therefore sees the final picture: a group moving together with the subnet that holds its member IPs is not a conflict.

| Step | Fields |
|------|--------|
| `create` | `slug`, `name`, optional `domain`, `adopt_branding`, `scan_any_target` |
| `map` / `unmap` | `domain`, `to`, optional `primary` / `return_branding` |
| `rename` | `slug`, `name` |
| `suspend` / `resume` | `slug` |
| `super-admin-add` / `super-admin-remove` | `username` |
| `node-share` / `node-unshare` | `name`, optional `tenant` (the owner's slug, needed when two tenants have a node of that name) |
| `copy-settings` | `keys` (from `from` to `to`; never `branding_*`) |
| `copy-custom-ports` | (from `from` to `to`, ports the destination lacks) |
| `move-user` | `username`, optional `expect: {"role": ...}` |
| `move-node` | `name` |
| `move-virtualizor` | `name`, optional `expect: {"vps": n}` |
| `move-group` | `name`, optional `expect: {"members": n}` |
| `move-subnet` | `subnet` (name or id), optional `id` (must match), `expect: {"ips": n}` |

`expect` guards a plan written against one database from running against a different one: a mismatch stops the run before anything changes.

`apply-plan plan.json --reverse` builds the inverse plan: every move goes back to `from`, each `create … --domain` becomes `unmap <domain> --to <from> --return-branding`, and super-admin and node-share steps flip. Copied settings and ports stay in the emptied tenant; the tenant itself is not deleted.

[`docs/examples/tenant-split.plan.json`](../examples/tenant-split.plan.json) is a worked example: the hosting brand Acme Hosting (`acme`, served at `ipam.acme.example`) leaves the default tenant Example Org (`example-org`) with its users, scanner nodes, Virtualizor servers, IP groups and pools. It is written against the synthetic fixture `tests/fixtures/v1-sample.sql`, so it runs as is in the test below; copy it and change the names, ids and `expect` counts for your own split.

## Shared scanner nodes

`node share <name>` lets every tenant scan with a node (`scanner_nodes.is_shared`); a super-admin can also do it with `PUT /api/scanners/<id>/sharing {"shared": true}` while acting in the owner's tenant. Other tenants see the node in their scanner pickers and on the Scanners page as "shared by <owner>", with its name, online status, fallback kind and whether it is privileged, never its host, network, addresses, allowlist, deploys or credentials. They pick it for multi-node and consensus scans, auto-scans and perspective overrides; a tenant without a local node of its own runs classic scans on a shared `local`. Everything the node produces for a tenant (assignments, observations, exposure, IP updates, notifications) is written in that tenant; the owner sees none of it. The owner's allowlist applies to everyone, the requesting tenant's scan target policy applies to its own jobs, and the system setting `max_foreign_running` (default 2, a row in `settings`) caps how many other tenants' assignments one node runs at once.

`node unshare <name>` fails other tenants' pending and running work on the node with "Node no longer shared" (their multi-node jobs reconcile with the nodes left; their queued classic scans fail when they have no local node of their own) and removes their perspective overrides and auto-scan picks of it. Their history stays.

## What moves with what

Rows keep their ids; only `tenant_id` changes, so totals stay the same.

| Item | Moves with it |
|------|---------------|
| user | its API keys and the audit entries it made. `is_super_admin` is cleared (refused for the last super-admin). If its role is custom, the role is copied to the destination; if the destination has no permission rows for its role, the source's rows are copied. |
| scanner node | its deploy history. Subnet and IP perspective overrides that would point at a node in the other tenant are deleted. `subnets.auto_scan_nodes` lists drop node ids of the other tenant. Refused while one of its assignments is unfinished. |
| Virtualizor server | its VPS rows. A server from an `.env` slot needs `VIRTUALIZOR_<n>_TENANT=<destination slug>` in `.env` first (or no value when the destination is the default tenant); otherwise the run stops, because the next sync would recreate the server in the tenant `.env` names and drop its VPS. |
| IP group | its memberships. |
| subnet | its IPs, `ip_history`, tags (each `ip_tags` row points at the destination's tag of the same name; a missing tag moves when only moving IPs use it, else a copy is created), group memberships, ping targets and history, perspectives, subnet- and IP-scoped exposure rules, exposure findings (by subnet, or by address when the finding has no subnet), exposure ports and hosts, per-IP perspectives, and the scan jobs whose target resolves only to moving subnets, with their assignments and observations. |
| any of the above | notifications about a moving IP (by `target_url` or subject), a moving finding or a moving Virtualizor server, each with its whole occurrence and its `notification_groups` summary row. |

Scan jobs whose target spans moving and staying subnets stay in the source and are listed as a note. Jobs with no subnet (ad-hoc targets) stay. A moving IP address that also exists in a staying subnet keeps its exposure ports, hosts and per-IP perspectives in the source (a note says so).

## Cross-tenant references

Before changing anything the batch checks every reference that would cross tenants and stops with a list. Three can be resolved explicitly with a plan option or a CLI flag:

| Conflict | Resolution |
|----------|------------|
| a moving group has a member IP that stays, or a moving IP sits in a staying group | `drop_cross_group_members` / `--drop-cross-group-members` deletes those memberships |
| a moving user's group stays, or a moving group's user stays | `clear_user_groups` / `--clear-user-groups` clears `users.group_id` |
| a moving IP is linked to a staying Virtualizor server, or the reverse | `unlink_vps` / `--unlink-vps` clears the IP's Virtualizor link |

Always refused: a name or CIDR that already exists in the destination, running scans on moving subnets or nodes, an `.env` Virtualizor slot not pointed at the destination, the last super-admin, and a plan whose `expect` does not match.

The moves run with `FOREIGN_KEY_CHECKS` off, because the composite foreign keys cannot follow a group and its member IPs changing tenant in one step. Before commit, every foreign key in `information_schema` is re-checked for orphans, together with the references the app keeps in one tenant itself (`users.group_id`, `ip_addresses.virt_server_id`, perspective `node_id`s, `exposure_findings.subnet_id`, notification groups). Any new violation rolls the whole run back.

## Tests

`scripts/check-tenant-split.sh` (MariaDB in Docker, `MARIADB_IMAGE`, default 10.6) runs the example plan on the synthetic fixture `tests/fixtures/v1-sample.sql`: dry run, apply, re-run, the reverse (compared row by row with the state before the split), apply again, then logins per host and scans, the agent API, ping, notifications, exposure and a Virtualizor sync, all landing in acme.
