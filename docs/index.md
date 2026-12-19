# ROXIPAM documentation

Everything about installing, using and running ROXIPAM, the self-hosted IP address manager and network scanner. New here? Start with **Getting started**, top to bottom.

## Getting started

1. [Requirements](getting-started/requirements.md): what you need before you install.
2. [Install](getting-started/install.md): the one-command installer.
3. [First login and the setup page](getting-started/first-login.md): create your admin and find your way around.
4. [Your first scan](getting-started/first-scan.md): add a subnet, scan it, read the results.

## Guides

How to use each part of the app.

- [Subnets and pools](guides/subnets-and-pools.md): ranges, hand-made address lists, utilisation.
- [IP addresses, groups, tags, history and search](guides/ip-addresses.md)
- [Scans and consensus](guides/scans-and-consensus.md): scan types, how "in use" is decided, scans from several nodes.
- [Scanner nodes and agents](guides/scanner-nodes.md): extra vantage points, deploying from the browser, privileged scans, tailnet, self-update.
- [Exposure analysis](guides/exposure.md): what answers from outside that should not.
- [Notifications and alerts](guides/notifications.md)
- [Ping monitor and network tools](guides/monitoring-and-tools.md)
- [Virtualizor integration](guides/virtualizor.md)
- [Proxmox VE integration](guides/proxmox.md): VMs and containers from any Proxmox VE node or cluster, with their addresses, power actions and console.
- [Branding and domains](guides/branding-and-domains.md): white-label, several domains, one-click HTTPS.
- [Tenants and super-admins](guides/tenants.md): several organisations on one install.
- [Users, roles and permissions](guides/users-roles-acl.md)
- [Account security](guides/account-security.md): passkeys, two-factor codes, password managers.

## Operations

Running the server day to day.

- [Manual install](operations/manual-install.md): nginx, PHP-FPM and systemd by hand.
- [Docker Compose](operations/docker-compose.md)
- [Upgrading](operations/upgrading.md) and [upgrading with the installer](operations/upgrading-with-installer.md)
- [Backups and restore](operations/backups.md)
- [Mail](operations/mail.md): the SMTP relay for sign-in codes and address checks, what is sent and what a failure means.
- [Moving to a new server](operations/moving-servers.md)
- [Splitting a tenant](operations/tenant-split-example.md): moving users, nodes and pools to a new tenant with `bin/tenant.php`, with a worked example plan.
- [Troubleshooting](operations/troubleshooting.md): common errors, logs, the tenant-guard emergency switch.
- [Uninstalling](operations/uninstalling.md)

## Reference

Exact details, for when you need them.

- [Configuration (`.env`)](reference/configuration.md)
- [Command line (`bin/`)](reference/cli.md)
- [REST API](reference/api.md)
- [Permissions](reference/permissions.md)
- [Scan types](reference/scan-types.md)
- [Settings](reference/settings.md): per-tenant and system-wide.
- [Installer options](reference/installer.md)

## For developers

- [Architecture](developers/architecture.md)
- [Local development](developers/local-dev.md)
- [Tests and checks](developers/testing.md)
- [Tenant guard: adding routes and tables safely](developers/tenant-guard.md)
- [Hypervisor security: threat model and checks](developers/hypervisor-security.md)
- [Browser and identity security: threats, invariants and checks](developers/security.md)
- [Migrations](developers/migrations.md)
- [Project structure](developers/project-structure.md)
- [Contributing](developers/contributing.md)

## Glossary

| Word | Meaning |
|---|---|
| **CIDR** | A way to write a block of addresses: `192.0.2.0/24` is the 256 addresses `192.0.2.0` to `192.0.2.255`. |
| **Subnet** | A CIDR block you manage in ROXIPAM. |
| **Pool** | A hand-made list of addresses that is not one block (`custom:name`). |
| **Scanner node** | A machine that runs scans for ROXIPAM. `local` is the main server; others run the agent. |
| **Agent** | The small program on a scanner node (`bin/agent.php`). |
| **Perspective** | Whether a node sees a target from inside its network or from outside. |
| **Finding** | Something exposure analysis flagged, such as a database port open to the internet. |
| **Tenant** | One organisation on the install, with its own data, users and branding. |
| **Super-admin** | A user who manages every tenant on the install. |
| **Tailnet** | A private network made with Tailscale. |
