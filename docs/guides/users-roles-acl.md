# Users, roles and permissions

Invite your team, give each person the right amount of access, and give customers a view of just their own addresses.

## Users

Administration → **Users** (needs `users` read to see, write to change; admins by default).

![The Users page](../assets/users.png)

- **Add User:** a username, a password (at least 6 characters), a **role** (built in or [custom](#permissions); the form says in words what it may do), and optionally a **group** (used for client accounts, below).
- **Sessions** (the laptop icon, admins only): see where someone is signed in and sign them out of one browser or everywhere. See [Signed-in sessions](account-security.md#signed-in-sessions).
- **Edit:** change the role, group or email address, or set a **New Password** for someone who forgot theirs.
- **Reset 2FA** (admins only): for someone who lost their phone. See [Account security](account-security.md#for-administrators).
- **Delete:** removes the account. The last admin of a tenant and the last super-admin on the install cannot be deleted, and the only admin of a tenant cannot be given another role.
- Users belong to the tenant you are in. To add someone to another tenant, a super-admin switches to it first (see [Tenants](tenants.md)).

Passkeys, two-factor codes and password managers are covered in [Account security](account-security.md), signing in with Google, Microsoft, GitHub or an OpenID Connect provider in [Single sign-on](single-sign-on.md).

**Granting Users write to another role.** An admin can tick Users write for another role on the Permissions page. Such a user can add, edit and delete accounts, but only ones whose role can do **no more than their own**: they cannot give out a role with a permission they lack (admin included), cannot change or delete an account that has one, and cannot change their own role. Otherwise the grant would be a way to gain permissions. Only an admin can do those things.

**Making a second step mandatory.** An admin can require two-factor sign-in for admins or for everyone. See [Require two-factor sign-in](account-security.md#require-two-factor-sign-in).

**Setting someone's password signs them out.** When a password changes (on the Security page, by an admin on Users, or with Reset password), every session of that account that was signed in with the old password ends at its next request. The person who changed their own password stays signed in in that browser.

## Roles

Every user has one role: one of the four built in, or a custom role your organisation made. The built-in roles:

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

Resources: subnets, IP addresses, scans, groups, tags, history, audit log, ping monitor, network tools, custom ports, Virtualizor, Proxmox VE, settings, branding, users, API keys, scanner nodes, exposure, alerts.

![The Permissions page](../assets/permissions.png)

- The **admin** role always has full access; it is locked in the page and refused by the server.
- **Settings write** includes the organisation's own [mail relay](../operations/mail.md#an-organisations-own-smtp) and the switch for [service metadata scripts](../reference/scan-types.md#service-metadata-scripts-nse).
- **Roles** at the top lists every role with how many people have it and what it grants (R, W, X per resource). Press one to edit it.
- Change any tick for **operator**, **viewer** and **client** and press **Save**. Changes apply immediately, no restart.
- **New Role** creates a custom role with everything off; set its permissions, save, then pick it as the **Role** of a user on **Users**. A custom role cannot be deleted while users have it. Someone with a custom role sees only the menu items, dashboard panels and alerts it grants.
- Permissions are per tenant: each organisation can tune its own.
- What each tick unlocks, and what is not on the grid, is in the [permissions reference](../reference/permissions.md#what-each-permission-unlocks).

Enforcement happens on the server for every API call. Hiding a menu item is cosmetic; the API check is the real boundary.

## API keys

An API key lets a script act as you without your password. Send it in the `X-Api-Key` header. Keys are personal, belong to your own tenant, have your permissions, and are shown **once** when created (only a SHA-256 hash is stored). Make and revoke them on your **Security** page; see [Account security → API keys](account-security.md#api-keys). The API Keys permission decides who can.

## Super-admins

A super-admin is a user with platform rights across every tenant. See [Tenants and super-admins](tenants.md#super-admins).

## For developers

Roles and grants live in the `roles` and `role_permissions` tables, per tenant. Until a tenant has rows there, the built-in defaults in `src/Support/Acl.php` apply, so nothing breaks on an upgrade. Use `Acl::require('<resource>', '<action>')` at the top of every controller action; see [Tenant guard](../developers/tenant-guard.md) for the rest of the checklist.
