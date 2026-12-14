# Tenants and super-admins

Run several separate organisations (customers, brands, teams) on one ROXIPAM install, each with its own users, subnets, scanners, settings and look. Read this if you host ROXIPAM for others or keep work and homelab apart.

## The idea

A **tenant** is one organisation. Everything you create (subnets, IPs, scans, users, groups, tags, scanner nodes, Virtualizor servers, exposure rules, notifications, settings, branding) belongs to exactly one tenant, and nobody in one tenant can see another tenant's data. Two tenants may even hold the same CIDR and the same addresses without conflict.

- **Every install has at least one tenant.** The first one is created on the [setup page](../getting-started/first-login.md) ("Organisation name") and is the **default tenant**. If you never add another, you can ignore this page.
- **A domain points at a tenant.** Visitors on `ipam.acme.example` land in *Acme Hosting* and see its branding; hosts that match no domain (the bare IP, `localhost`) land in the default tenant. See [Branding and domains](branding-and-domains.md#domains-which-address-lands-where).
- **Users belong to one tenant** and log in only at that tenant's addresses. Anywhere else they get the same "Invalid credentials" as for a wrong password, so the login page gives nothing away.
- **Super-admins** run the platform: they log in at any address, act as admin in whichever tenant they are looking at, and alone manage tenants, domains, super-admins, system settings and moves. There is always at least one; the account created at setup is one.

```mermaid
flowchart LR
    A[ipam.acme.example] --> TA[Tenant: Acme Hosting]
    B[ipam.globex.example] --> TB[Tenant: Globex Labs]
    C[Server IP / localhost] --> TD[Default tenant]
    SA[Super-admin] -. switch .-> TA
    SA -. switch .-> TB
```

## Managing tenants

**Platform → Tenants** (super-admins only).

![The Tenants page](../assets/tenants.png)

- **New tenant:** a **Name**, a **Slug** (lowercase letters, digits and dashes, used by the command line and the API's `X-Tenant` header), an optional **First domain**, and **May scan any target**. It starts with the default settings, tags and exposure rules, and **no users**: open it and create its first admin on its Users page.
- **Open:** act in that tenant (same as the switcher, below).
- **Rename:** the slug stays, so scripts and plans keep working.
- **May scan any target:** off means the tenant can only scan inside its own subnets and pools. Turn it on for tenants you trust to scan anything (the first tenant has it on).
- **Suspend / Resume:** a suspended tenant's users and API keys get "This organisation is suspended" until you resume it. Its data stays, and super-admins can still open it.
- **Platform audit:** tenant-level events (created, renamed, suspended, moves, super-admin changes).

## Switching tenants

Super-admins get a **tenant switcher** in the top bar showing the tenant they are acting in. Pick another tenant to act there; a strip at the top reminds you and offers **Return to** your own tenant.

![Switching tenants](../assets/gif-tenant-switch.gif)

While acting in a tenant, everything you see and do (subnets, scans, settings, branding) is that tenant's. API keys are personal and are created in your own tenant only.

## Super-admins

**Platform → Super-admins** lists them and lets you **Promote a user** or **Demote** one (never the last). On the Users page, a super-admin also sees a *Super-admin* column. Only a super-admin can change, reset or delete a super-admin's account.

## System settings

**Platform → System** holds the limits of the server itself, shared by every tenant: how many scans run at once, and similar. Each tenant's own scanning, alerts and integrations stay on its Settings page. See the [settings reference](../reference/settings.md).

## Moving data between tenants

**Tenants → Move data** moves subnets (with their IPs, history, ping data and exposure findings), users, scanner nodes, Virtualizor servers and IP groups from one tenant to another.

![Move data](../assets/tenants-move.png)

1. Pick **From** and **To**, then tick what to move.
2. **Preview move** runs the whole move and rolls it back, so the counts it shows are exact.
3. If something would end up pointing across tenants (a group with members in both, a client user tied to a group that stays behind, IPs linked to a Virtualizor server that stays behind), the preview lists the conflicts. Either pick the related items too, or tick a rule under **Conflict handling** (drop split group memberships, clear the client's group, clear the Virtualizor link), then preview again.
4. Run the move. It happens in one transaction and is written to the audit log of both tenants and the platform.

The same moves are available on the command line, one at a time or as a reviewed plan file with `apply-plan` (which can also be reversed). See [`bin/tenant.php`](../reference/cli.md) and the worked example in the [tenant split example](../operations/tenant-split-example.md).

## Shared scanner nodes

A node can be **shared** with every tenant: each can scan with it, only its owner manages it, and results land in the tenant that ran the scan. See [Shared nodes](scanner-nodes.md#shared-nodes-several-tenants).

## Command line

Everything above, and a few extras, is also in `php bin/tenant.php`:

```bash
php bin/tenant.php list
php bin/tenant.php create acme "Acme Hosting" --domain ipam.acme.example
php bin/tenant.php map ipam.globex.example --to globex --primary
php bin/tenant.php super-admin add alice
php bin/tenant.php node share edge-ams-1
php bin/tenant.php move-subnet "Customer VPS" --to globex --dry-run
```

Every changing command takes `--dry-run`, runs in one transaction, is audited, and does nothing when run again. Full list: [CLI reference](../reference/cli.md).

## For developers

- **How a request finds its tenant:** the `Host` header is looked up in `domains`; unmapped hosts get the default tenant. A logged-in user acts in their own tenant (a super-admin in the one they switched to). An `X-Api-Key` request acts in the key's tenant and is refused (403) at another tenant's host; a super-admin's key can name a tenant with `X-Tenant: <slug>`. The worker and ping monitor pick up work across tenants and then run each job inside its own tenant; an agent runs in its node's tenant.
- **How isolation is enforced:** every database connection carries the tenant in the `@tenant` session variable, every query filters on it, and `TenantGuard` refuses any statement not tied to a tenant. See [Tenant guard](../developers/tenant-guard.md) and the emergency switch in [Troubleshooting](../operations/troubleshooting.md#tenant-guard-errors).
- **Rolling back tenancy:** after reversing version 5 (Proxmox VE) with `--down 4` and version 4 (sign-in factors) with `--down 3`, schema version 3 (shared nodes) can be reversed with `php database/migrate.php --down 2`, and version 2 (tenants) with `--down 1` while no other tenant owns rows. See [Migrations](../developers/migrations.md).
