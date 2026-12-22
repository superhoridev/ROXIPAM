# Users, roles and permissions

Invite your team, give each person the right amount of access, and give customers a view of just their own addresses.

## Users

Administration → **Users** (needs `users` read to see, write to change; admins by default).

![The Users page](../assets/users.png)

- **Add User:** a username, a password (at least 6 characters), a **role**, and optionally a **group** (used for client accounts, below).
- **Edit:** change the role, group or email address, or set a **New Password** for someone who forgot theirs.
- **Reset 2FA** (admins only): for someone who lost their phone. See [Account security](account-security.md#for-administrators).
- **Delete:** removes the account. The last admin of a tenant and the last super-admin on the install cannot be deleted.
- Users belong to the tenant you are in. To add someone to another tenant, a super-admin switches to it first (see [Tenants](tenants.md)).

Passkeys, two-factor codes and password managers are covered in [Account security](account-security.md).

**Granting Users write to another role.** An admin can tick Users write for the operator role (or the viewer or client role) on the Permissions page. Such a user can add, edit and delete accounts, but only non-admin ones: they cannot give anyone the admin role, cannot change, reset or delete an admin's account, and cannot change their own role. Otherwise the grant would be a way to become admin. Only an admin can do those things.

**Setting someone's password signs them out.** When a password changes (on the Security page, by an admin on Users, or with Reset password), every session of that account that was signed in with the old password ends at its next request. The person who changed their own password stays signed in in that browser.

## Roles

Every user has one role. The four built-in roles:

| Role | Meant for | In short |
|---|---|---|
| **admin** | owners of the tenant | Everything, including users, permissions, branding and settings. Cannot be restricted. |
| **operator** | the people doing the network work | Manage subnets, IPs, scans, groups, tags, exposure; scan on several nodes. No users, API keys, branding, settings, Virtualizor or Proxmox VE. |
| **viewer** | read-only colleagues, auditors | Look at subnets, IPs, scans, history, scanners and exposure. Change nothing. |
| **client** | your customers | See **only the addresses of their group**, and edit hostnames and notes on them. Can ask for an address when you allow it. |

The full default matrix is in the [permissions reference](../reference/permissions.md).

### The client role

A client user is tied to one **group** (Groups page). They get a reduced dashboard and IP pages that only show the addresses in that group (no alerts or notifications), and they can edit only the hostname and notes of those addresses. The rest of the sidebar is hidden. Because that narrowing exists only for IP addresses, a client can only be given IP permissions: saving any other permission for the client role is refused.

When [IP requests](subnets-and-pools.md#ip-requests-from-clients) are on, clients also get an **IP Requests** page where they ask for an address in the subnets you opened, and see their own requests.

## Permissions

Administration → **Permissions** (admins only) shows a grid of resources × roles with three levels each:

- **Read:** view it.
- **Write:** create, edit, delete.
- **Execute:** run actions: scans, traceroutes, node deploys, and for Virtualizor and Proxmox VE sync, power actions and consoles. Virtualizor execute also covers **Login** on a server's row and Admin SSO, which open the panel as the API key's owner: grant it only to people you would give that account.

Resources: subnets, IP addresses, scans, groups, tags, history, audit log, ping monitor, network tools, custom ports, Virtualizor, Proxmox VE, settings, branding, users, API keys, scanner nodes, exposure.

![The Permissions page](../assets/permissions.png)

- The **admin** role always has full access; it is locked in the page and refused by the server.
- **Settings write** includes the organisation's own [mail relay](../operations/mail.md#an-organisations-own-smtp) and the switch for [service metadata scripts](../reference/scan-types.md#service-metadata-scripts-nse).
- Change any tick for **operator**, **viewer** and **client** and press **Save**. Changes apply immediately, no restart.
- **New Role** creates a custom role with everything off; set its permissions and save. A custom role cannot be deleted while users have it.
- Permissions are per tenant: each organisation can tune its own.
- What each tick unlocks, and what is not on the grid, is in the [permissions reference](../reference/permissions.md#what-each-permission-unlocks).

> **Known gap:** the Users page and the users API currently only offer the four built-in roles, so a custom role cannot be given to anyone yet. Until that is fixed, adjust the built-in operator, viewer and client roles instead.

Enforcement happens on the server for every API call. Hiding a menu item is cosmetic; the API check is the real boundary.

## API keys

An API key lets a script act as you without your password. Send it in the `X-Api-Key` header. Keys are personal, belong to your own tenant, have your permissions, and are shown **once** when created (only a SHA-256 hash is stored). There is no page for keys yet; create, list and delete them through the API (`POST /api/apikeys` with `{"name": "..."}` while signed in, `GET /api/apikeys`, `DELETE /api/apikeys/{id}`). See [API reference → Authentication](../reference/api.md).

## Super-admins

A super-admin is a user with platform rights across every tenant. See [Tenants and super-admins](tenants.md#super-admins).

## For developers

Roles and grants live in the `roles` and `role_permissions` tables, per tenant. Until a tenant has rows there, the built-in defaults in `src/Support/Acl.php` apply, so nothing breaks on an upgrade. Use `Acl::require('<resource>', '<action>')` at the top of every controller action; see [Tenant guard](../developers/tenant-guard.md) for the rest of the checklist.
