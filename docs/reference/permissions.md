# Permissions reference

This page lists every permission ROXIPAM checks, what each built-in role can do out of the box, and how the client role, super-admins and custom roles work.

ROXIPAM uses role-based access control (ACL): every user has one **role** in their tenant, and each role has a yes/no switch for three **actions** on each **resource**:

- **Read (R)**: see it.
- **Write (W)**: create, change, delete.
- **Execute (X)**: run something (a scan, a traceroute, a deploy, a Virtualizor sync).

An admin edits the switches on the **Permissions** page (Administration menu). Changes apply to the next request, no restart. Every API call checks them on the server, so hiding a menu item is not the security boundary; the API check is. The guide [Users, roles and ACL](../guides/users-roles-acl.md) walks through it with screenshots. Permissions are stored per tenant: each tenant has its own matrix.

## Built-in roles

| Role | Meant for |
|---|---|
| `admin` | Full control of the tenant. Always has every permission; it cannot be edited (the UI locks it and the API refuses). |
| `operator` | Day-to-day network staff: manage subnets and IPs, run scans, but no users, keys, branding, settings, Virtualizor or Proxmox VE. |
| `viewer` | Read-only staff. |
| `client` | A customer who should only see the IPs in one group (for example their own VPS addresses). |

## Default grants

`R`, `W`, `X` = read, write, execute allowed; `-` = not allowed. These are the defaults before anyone edits the matrix.

| Resource | Label in UI | admin | operator | viewer | client |
|---|---|---|---|---|---|
| `subnets` | Subnets | RWX | RWX | R-- | --- |
| `ips` | IP Addresses | RWX | RWX | R-- | R-- |
| `scans` | Scans | RWX | RWX | R-- | --- |
| `groups` | Groups | RWX | RWX | --- | --- |
| `tags` | Tags | RWX | RWX | --- | --- |
| `history` | History | RWX | RWX | R-- | --- |
| `audit` | Audit Log | RWX | RWX | --- | --- |
| `alerts` | Alerts | RWX | RWX | RW- | --- |
| `ping` | Ping Monitor | RWX | RWX | R-- | --- |
| `tools` | Network Tools | RWX | RWX | R-- | --- |
| `ports` | Custom Ports | RWX | RWX | --- | --- |
| `virtualizor` | Virtualizor | RWX | --- | --- | --- |
| `proxmox` | Proxmox VE | RWX | --- | --- | --- |
| `settings` | Settings | RWX | --- | --- | --- |
| `branding` | Branding | RWX | --- | --- | --- |
| `users` | Users | RWX | --- | --- | --- |
| `apikeys` | API Keys | RWX | --- | --- | --- |
| `scanners` | Scanner Nodes | RWX | R-X | R-- | --- |
| `exposure` | Exposure | RWX | RWX | R-- | --- |

A new tenant starts with these defaults too. Saved changes override them per role, resource and action.

## What each permission unlocks

Actions not listed for a resource are not checked anywhere, so switching them on or off has no effect (for example `scans` write, `tools` read).

| Resource | Read | Write | Execute |
|---|---|---|---|
| `subnets` | Subnets pages and list, a subnet's scanning setup | Create, edit, delete subnets and pools; choose the nodes automatic scans use, and (with `scans` execute) a subnet's own scan schedule; open a subnet for IP requests | - |
| `ips` | IP lists and IP detail; clients: their own IP requests; Inventory and Certificates with their exports (not for clients) | Add, edit, bulk-edit, import, delete IPs; approve and reject IP requests (never a client) | - |
| `scans` | Scan page, scan list and results | - | Start scans, live progress stream, see custom nmap parameters and raw nmap output |
| `groups` | Groups pages | Create, edit, delete groups and their members | - |
| `tags` | Tags page, tags on an IP | Create and delete tags, tag IPs | - |
| `history` | History page, IP history, scan diff, CSV/JSON exports | - | - |
| `audit` | Audit log, stats, export; audit rows in the dashboard's Recent Activity | - | - |
| `alerts` | Alerts page, the bell, notifications | Mark read, dismiss, delete, clear | - |
| `ping` | Ping targets and ping history | Add and remove ping targets | - |
| `tools` | - | - | Traceroute (`mtr`) |
| `ports` | Custom port labels | Add and delete custom port labels | - |
| `virtualizor` | Virtualizor page, servers, VPS list and detail panel, links | Add/edit/delete servers and their power and console switches, sync settings, VPS notes and tags, resolve orphans | Sync now, test a server, power actions, console, **Login** on a server's row, Admin SSO on an address |
| `proxmox` | Proxmox page, servers, nodes, guests and detail panel, links, an IP's guest panel | Add/edit/delete servers and their power and console switches, sync settings, guest notes, tags and IP overrides, resolve orphans | Sync now, test a server, power actions, console |
| `settings` | Settings page, the organisation's Mail settings (never the password), notification delivery and its log (addresses masked, never the webhook URL or secret), ignored address ranges, service change and certificate alerts | Change them: scan defaults, **Collect service metadata**, service change and certificate alerts, schedules, reservations, IP requests, ping interval, ping history retention, health stale thresholds, RIPE Atlas, notification grouping, ignored ranges; set up, test and remove the organisation's own SMTP; set up and test notification emails and the webhook; prune ping history (`POST /api/ping/history/prune`) | - |
| `branding` | Branding page, email preview, the tenant's domain list | Change branding, logos, colours | - |
| `users` | Users page, with each user's email and 2FA state | Create, edit, delete users and set their email address (a role other than admin: only roles and accounts that can do no more than its own, and never its own role) | - |
| `apikeys` | The API keys panel on Security, API key list | Create your own and revoke any API key of the tenant | - |
| `scanners` | Scanners page, deploy history, multi-node comparison (with `scans` read) | Add, edit, rotate, revoke, remove nodes; switch privileged scans; re-trust host keys; forget saved credentials | Scans on more than the `local` node, deploy over SSH, view deploy logs |
| `exposure` | Exposure page, IP badge, dashboard tile, the exposure column and filter in Inventory | Acknowledge/accept/reopen findings, edit policy, set perspective overrides | - |

Testing a hypervisor server **before saving it** (Test in the add/edit form) needs both write and execute. Power actions, consoles, Login and Admin SSO also need the server's own [power or console switch](../guides/virtualizor.md#power-and-console-switches), which is off until someone with write turns it on.

A few things are not on the matrix at all:

| Needs | What |
|---|---|
| Role `admin` | Permissions page and ACL API (`/api/acl*`), resetting another user's password or two-factor sign-in, seeing and ending another user's sessions, changing the [sign-in policy](../guides/account-security.md#require-two-factor-sign-in) (settings read shows it) |
| Super-admin | Tenants, domain mapping and provisioning, the nginx config generator, sharing scanner nodes, install-wide system settings, the Main SMTP, promoting super-admins |
| Any signed-in user, in the browser | Their own **Security** page: password, passkeys, authenticator app, email address and codes, sessions. An API key cannot use it, or open a console. |
| Any logged-in non-client | Dashboard: the address and subnet totals. Its panels follow the permissions: subnet utilisation needs `subnets` read, OS and services `ips` read, exposure `exposure` read, the last scan `scans` read, Recent Activity `history` or `audit` read |
| Role `admin` or `operator` (or super-admin acting as admin) | The read-only **Health** page (`/health`) and `GET /api/health`. There is no ACL switch for it: viewers and clients are refused, and nothing on it can be changed. Settings write is still needed to prune ping history. |

**Single sign-on** settings are not on the grid: only the `admin` role can see or change them, with its password (see [Single sign-on](../guides/single-sign-on.md)).

Full per-endpoint detail is in the [API reference](api.md).

## The client role

A client user is linked to one IP **group** (set on the Users page). On top of the tenant boundary every query already has, a client only ever sees the IPs that are members of that group:

- It gets its own client dashboard (`/api/dashboard/client`) instead of the normal one; the normal dashboard, alerts and notifications are refused (403).
- It can see its IPs and edit their **hostname and notes**, even without `ips` write. Other IP fields stay read-only.
- When [IP requests](../guides/subnets-and-pools.md#ip-requests-from-clients) are on, it can ask for an address in the subnets opened for that, and see and cancel its own requests. It can never approve one, whatever the matrix says.
- A client without a group sees nothing, and cannot send requests.

Because the group narrowing only exists for IP addresses, the client role can be granted **`ips` permissions only**. Saving any other grant for `client` is refused with an error, and a stored one is ignored. (The code also lists `dashboard` and `notifications` as client-narrowed areas, but those are not ACL resources and cannot be switched on the matrix.)

## Super-admin

Super-admin is a flag on a user, not a role. A super-admin:

- acts as `admin` (every permission) in whichever tenant they are working in: the one they switched to in the UI (or with `X-Tenant` on an API key), else the tenant of the domain they are on, else their own;
- can log in on any tenant's domain (normal users only on their own tenant's domains);
- can use the platform pages: Tenants, Domains, Super-admins, System settings.

The first admin created at `/setup`, by the installer or by `bin/create-admin.php` is a super-admin. Promote or demote others on the **Super-admins** page or with `php bin/tenant.php super-admin add|remove <username>`. The last super-admin cannot be removed, and only a super-admin can edit, reset or delete a super-admin's account. See [Tenants](../guides/tenants.md).

## Custom roles

On the Permissions page, **New Role** creates a custom role in the tenant. Its name is derived from the label (lower-case, non-alphanumerics become `_`, max 64 characters). It starts with **every permission off**; tick what it needs and save. Then choose it as the role of a user on the **Users** page (or `role` in the [users API](api.md#settings-users-roles-and-api-keys)). A custom role cannot be deleted while users have it, and belongs to one tenant.

A custom role is never an admin, whatever it is granted: what needs the role `admin` in the table above stays out of its reach, and the sign-in policy's **Admins only** does not cover it. It is not narrowed to an IP group either; only `client` is.

## Advanced

- The defaults live in `src/Support/Acl.php` (`defaults()`); saved changes are rows in `role_permissions` (`tenant_id, role, resource, action, allowed`), custom roles in `roles`.
- API keys carry the permissions of the user who created them, evaluated on every request.
- Adding a new resource: see [Tenant guard and adding routes](../developers/tenant-guard.md).
