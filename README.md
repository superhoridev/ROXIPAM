# ROXIPAM

**Know every IP address you own, and what answers on it.** ROXIPAM is a self-hosted IP address manager with a built-in network scanner: it keeps track of your subnets and addresses, scans them to see what is really in use, and warns you when something that should be private answers from the internet.

![ROXIPAM dashboard](docs/assets/dashboard.png)

It runs on one small Linux server, installs with one command, and is free to self-host. It is made for hosting providers, homelabs and small networks: people who can SSH into a server but do not want to become IPAM experts.

---

## What it does

| | |
|---|---|
| ![Subnets](docs/assets/subnets.png) | **Subnets and addresses in one place.** Add your ranges (`192.0.2.0/24`) or loose lists of addresses, see how full each one is, reserve addresses, add hostnames and notes, and keep a history of every change. |
| ![Scan results](docs/assets/scan-details.png) | **Scans that do not lie.** nmap plus ROXIPAM's own TCP and ping checks are combined into a confidence score, so a host that ignores ping still counts. Optional RIPE Atlas probes give a third opinion. Standard and Deep scans also read what each service says about itself: page titles, TLS certificates, SSH host keys, versions. |
| ![Scanner nodes](docs/assets/scanners.png) | **Scan from several places.** Add scanner nodes (another VPS, a Raspberry Pi in a customer's rack) from the browser over SSH. They phone home, need no open ports, and update themselves. Compare what each one sees side by side. |
| ![Exposure findings](docs/assets/exposure.png) | **Exposure alerts.** Nodes outside your network tell you which databases, admin panels or remote desktops answer from the internet, and which ports have *newly* opened, with the evidence. Accept what is meant to be public. |
| ![Tenants](docs/assets/tenants.png) | **Many organisations, one install.** Separate tenants with their own users, data, domains and branding (logo, colours, name). Super-admins switch between them. |
| ![Virtualizor](docs/assets/virtualizor.png) | **Virtualizor integration.** VPS addresses are filed automatically with their VPS, power state and bandwidth usage, and orphaned addresses are flagged. Start, stop and reboot a VPS, open its console, or press **Login** on a server to land in its admin panel already signed in. |
| ![Proxmox VE](docs/assets/proxmox/guests.png) | **Proxmox VE integration.** Add any Proxmox VE node or cluster with an API token: VMs and containers are synced with their addresses (guest agent, container config or cloud-init), linked to your subnets, and can be started, stopped and rebooted from ROXIPAM. VM consoles open in the browser without a Proxmox login. |

## Features

**Addresses**

- [Subnets and pools](docs/guides/subnets-and-pools.md) with utilisation, reserved addresses, hostnames, notes, groups, tags and bulk edits
- [Reservations with an end date](docs/guides/ip-addresses.md#reservations-and-end-dates): reminders, and optionally freed when they end, but never while a hypervisor guest uses the address
- [IP requests](docs/guides/subnets-and-pools.md#ip-requests-from-clients): clients ask for an address in the subnets you open, staff approve or reject
- [Change history](docs/guides/ip-addresses.md#history) for every address, global search (`Ctrl K`), and a [dashboard](docs/guides/ip-addresses.md#dashboard) with subnet use, operating systems and **Services Found**
- [Ping monitor](docs/guides/monitoring-and-tools.md) with an interval per organisation, traceroute, and [in-app alerts](docs/guides/notifications.md) that group repeats and spot flapping hosts
- [Notifications by email, webhook, Discord or Slack](docs/guides/notifications.md#sending-notifications-by-email-or-webhook), as they happen or as a daily digest, with a switch per event, quiet hours and a delivery log

**Scanning**

- [Quick, Standard, Deep and Custom scans](docs/reference/scan-types.md), on demand or on a schedule, with [its own schedule and scan type](docs/guides/scans-and-consensus.md#automatic-scans) per subnet where you want one
- Standard reads [service details](docs/reference/scan-types.md#service-metadata-scripts-nse) with a fixed list of safe nmap scripts: HTTP titles and headers, TLS certificates, SSH host keys, Windows, database and mail server details, plus the banner of every open port
- Deep covers nmap's top 1000 TCP ports; on a [privileged node](docs/reference/scan-types.md#deep-on-a-privileged-node) it adds OS fingerprinting, uptime and a UDP scan
- CPE names, OS matches, MAC address and vendor are kept per address; [40 operating system types](docs/guides/ip-addresses.md#operating-system) with icons, each marked as set by a scan, a hypervisor or a person
- [Scanner nodes](docs/guides/scanner-nodes.md) deployed over SSH or Tailscale SSH, with [automatic updates](docs/guides/scanner-nodes.md#agent-self-update) and [raw-socket scans without sudo](docs/guides/scanner-nodes.md#privileged-scans-on-a-node)
- [Consensus between nodes](docs/guides/scans-and-consensus.md#consensus-modes), side-by-side comparison, and optional [RIPE Atlas](docs/guides/scans-and-consensus.md#ripe-atlas-optional-third-opinion) checks
- [Inventory](docs/guides/inventory.md) of every service, product and version across all addresses, and of [TLS certificates](docs/guides/inventory.md#certificates) with expiry alerts
- [Alerts when a service changes](docs/guides/inventory.md#service-change-alerts): new ports, versions, certificates and operating systems, each with its own switch
- [Exposure analysis](docs/guides/exposure.md): what answers from outside, against a policy you set

**Hypervisors**

- [Virtualizor](docs/guides/virtualizor.md) and [Proxmox VE](docs/guides/proxmox.md) sync: guests, addresses, power state, usage charts, notes and tags
- Power buttons and [browser consoles](docs/guides/proxmox.md#console) (noVNC through ROXIPAM's own relay), each switched on per server and off by default
- [Signed-in Virtualizor admin panel](docs/guides/virtualizor.md#signing-in-to-the-panel) from a server's row or an address
- [Alerts that know a guest is stopped](docs/guides/notifications.md#stopped-guests-and-guest-power), and a [check with the hypervisor](docs/guides/ip-addresses.md#setting-an-address-free) before a linked address is set free
- Nothing destructive: ROXIPAM refuses to send a delete, rebuild, snapshot or storage call

**Accounts and security**

- [Passkeys, authenticator apps, emailed sign-in codes and recovery codes](docs/guides/account-security.md), with verified email addresses
- [Single sign-on](docs/guides/single-sign-on.md) with Google, Microsoft, GitHub or any OpenID Connect provider, set up per organisation
- [Permissions](docs/reference/permissions.md): read, write and execute per resource for the admin, operator, viewer and *client* roles and for custom roles you make, set per organisation; a client sees only its own group's addresses
- [Required two-factor sign-in](docs/guides/account-security.md#require-two-factor-sign-in) per organisation, for admins or everyone, with days of grace; a list of signed-in sessions you can end one by one; API keys on the Security page
- Password check before adding a passkey, authenticator app or API key, sign-in throttling, and an [audit log](docs/guides/ip-addresses.md#audit-log)
- SMTP, hypervisor and saved deploy credentials [encrypted at rest](docs/guides/virtualizor.md#how-the-credentials-are-stored); [browser and server hardening](docs/developers/security.md) with a strict Content-Security-Policy

**Running it**

- [Several organisations](docs/guides/tenants.md) on one install, each with its own [branding, domains and one-click HTTPS](docs/guides/branding-and-domains.md)
- [Mail](docs/operations/mail.md) through a main SMTP relay or an organisation's own, with branded templates and a preview
- [Installs as an app](docs/guides/branding-and-domains.md#installing-it-as-an-app) on phones and desktops, in your branding
- One-command [installer](docs/getting-started/install.md) or [Docker Compose](docs/operations/docker-compose.md), and a [JSON API](docs/reference/api.md) with API keys

---

## Quick start

**You need:** a fresh Ubuntu 22.04/24.04 or Debian 12 server (x86_64 or ARM), root access, and optionally a domain name pointing at it. Details: [Requirements](docs/getting-started/requirements.md).

**1. Install.** On the server:

```bash
curl -fsSL https://raw.githubusercontent.com/superhoridev/ROXIPAM/main/install.sh | sudo bash
```

The installer asks a few questions (domain, admin email, HTTPS) and sets up everything: nginx, PHP, MariaDB, the scanner tools, the background services and a Let's Encrypt certificate. At the end it prints your URL, username and password. Save the password: it is shown only once.

**2. Sign in** at the URL the installer printed.

**3. Add a subnet and scan it:** Subnets → **Add Subnet** → Scan. That's it.

Prefer containers? `cp .env.example .env && docker compose up -d --build`, then open `http://localhost:8080`. See [Docker Compose](docs/operations/docker-compose.md). Want full control? Follow the [manual install](docs/operations/manual-install.md).

---

## A guided first tour

Ten minutes from an empty install to your first exposure alert. Each step links to the full guide.

### 1. Add a pool of addresses

Open **Subnets → Add Subnet**, give it a name and a range such as `198.51.100.0/24`. ROXIPAM lists every usable address in it, all *Free* to begin with. Scattered addresses (floating IPs, single addresses from different blocks) go in a *pool*: type `custom:my-pool` as the range and add addresses one by one. → [Subnets and pools](docs/guides/subnets-and-pools.md)

![A subnet with its addresses](docs/assets/subnet-detail.png)

### 2. Run a scan

Press the terminal icon next to the subnet, or open **Scan** to pick the scan type. The scan runs in the background; the progress bar fills as it goes. → [Your first scan](docs/getting-started/first-scan.md)

![Running a scan](docs/assets/gif-run-scan.gif)

### 3. Read the results

Addresses that answered are now *In Use*, with hostname, operating-system guess, open ports and response time. Click one for its detail page: services, change history, traceroute, and a ping monitor switch. **Recent Scans → Info** shows what each scan found. → [Scans and consensus](docs/guides/scans-and-consensus.md)

![An IP address in detail](docs/assets/ip-detail.png)

### 4. Get exposure alerts

Add a scanner node that sits **outside** your network (a cheap VPS at another provider is perfect) and scan with it and `local` together. ROXIPAM compares the inside and outside views and opens findings like *"MySQL 3306 open from outside on 198.51.100.23"*. Fix it, or **Accept as intended** if it is meant to be public. → [Exposure analysis](docs/guides/exposure.md)

![Accepting an exposure finding](docs/assets/gif-exposure-accept.gif)

### 5. Add a scanner node

**Scanners → Add Node → Create & deploy**, then give it SSH access (a key, a password, or Tailscale SSH). ROXIPAM installs the agent, which connects home, shows up online, and keeps itself up to date from then on. → [Scanner nodes and agents](docs/guides/scanner-nodes.md)

![Adding a scanner node](docs/assets/gif-add-node.gif)

### 6. Tenants and branding

Running ROXIPAM for several customers or brands? **Platform → Tenants → New tenant** creates a separate organisation; map a domain to it on **Platform → Domains**, and give it its own name, logo and colours on **Branding**. Its users only ever see their own data. → [Tenants](docs/guides/tenants.md) · [Branding and domains](docs/guides/branding-and-domains.md)

![Switching between tenants](docs/assets/gif-tenant-switch.gif)

### On your phone

The whole interface works on a phone: the sidebar folds away, tables stack. [Install it as an app](docs/guides/branding-and-domains.md#installing-it-as-an-app) to open it from the home screen; it needs a connection to show data.

<p>
  <img src="docs/assets/phone-dashboard.png" alt="Dashboard on a phone" width="240">
  <img src="docs/assets/phone-exposure.png" alt="Exposure on a phone" width="240">
</p>

---

## Documentation

The full documentation lives in [`docs/`](docs/index.md), and the same pages are built into the app under **Help** in the sidebar, with search and diagrams.

![Help inside the app](docs/assets/help.png)

| Getting started | Guides | Operations | Reference |
|---|---|---|---|
| [Requirements](docs/getting-started/requirements.md) | [Subnets and pools](docs/guides/subnets-and-pools.md) | [Manual install](docs/operations/manual-install.md) | [Configuration (`.env`)](docs/reference/configuration.md) |
| [Install](docs/getting-started/install.md) | [Scans and consensus](docs/guides/scans-and-consensus.md) | [Docker Compose](docs/operations/docker-compose.md) | [Command line](docs/reference/cli.md) |
| [First login](docs/getting-started/first-login.md) | [Scanner nodes](docs/guides/scanner-nodes.md) | [Upgrading](docs/operations/upgrading.md) | [REST API](docs/reference/api.md) |
| [First scan](docs/getting-started/first-scan.md) | [Exposure analysis](docs/guides/exposure.md) | [Backups and restore](docs/operations/backups.md) | [Permissions](docs/reference/permissions.md) |
| | [Tenants](docs/guides/tenants.md) | [Moving servers](docs/operations/moving-servers.md) | [Scan types](docs/reference/scan-types.md) |
| | [Users and roles](docs/guides/users-roles-acl.md) · [Account security](docs/guides/account-security.md) | [Mail](docs/operations/mail.md) · [Troubleshooting](docs/operations/troubleshooting.md) | [Settings](docs/reference/settings.md) |
| | [Branding and domains](docs/guides/branding-and-domains.md) | [Uninstalling](docs/operations/uninstalling.md) | [Installer options](docs/reference/installer.md) |
| | [Virtualizor](docs/guides/virtualizor.md) · [Proxmox VE](docs/guides/proxmox.md) · [Alerts](docs/guides/notifications.md) | | |

## For developers

ROXIPAM is plain PHP 8.1+ with a small vanilla-JS front end: no Node build step. A front controller (`public/index.php`) routes to controllers in `src/`, a worker daemon runs the scans, and agents on other machines talk to a token-only API. Every row belongs to a tenant, and a guard refuses any SQL that is not tied to one.

- [Architecture](docs/developers/architecture.md), with diagrams of the request, scan and exposure pipelines
- [Local development](docs/developers/local-dev.md): MariaDB in Docker and `php -S`
- [Tests and checks](docs/developers/testing.md): fresh install, tenancy migration, tenant isolation, SQL lint, SQL injection lint and fuzz
- [SQL safety](docs/developers/architecture.md#sql-safety): values are always bound parameters; `php tests/sql-injection-lint.php` and `scripts/check-sql-injection.sh` keep it that way
- [Adding routes and tables safely](docs/developers/tenant-guard.md) and [migrations](docs/developers/migrations.md)
- Security: [browser, identity and server](docs/developers/security.md), and [hypervisors](docs/developers/hypervisor-security.md)
- [Project structure](docs/developers/project-structure.md) and [contributing](docs/developers/contributing.md)

## License and credits

ROXIPAM is released under the [MIT license](LICENSE). It started as a port of an earlier Node.js IPAM to PHP and grew from there.

Built on [nmap](https://nmap.org/), [mtr](https://github.com/traviscross/mtr), [bramus/router](https://github.com/bramus/router), [vlucas/phpdotenv](https://github.com/vlucas/phpdotenv), [phpseclib](https://phpseclib.com/), [league/commonmark](https://commonmark.thephpleague.com/), [Mermaid](https://mermaid.js.org/), [noVNC](https://novnc.com/) (MPL-2.0, vendored in `public/assets/vendor/novnc` with its licence texts), [Font Awesome Free](https://fontawesome.com/) (icons CC BY 4.0, fonts SIL OFL 1.1, code MIT, vendored in `public/assets/vendor/fontawesome`), the fonts [Michroma](https://fonts.google.com/specimen/Michroma), [Rajdhani](https://fonts.google.com/specimen/Rajdhani), [Share Tech Mono](https://fonts.google.com/specimen/Share+Tech+Mono) and [Titillium Web](https://fonts.google.com/specimen/Titillium+Web) (SIL OFL 1.1, vendored in `public/assets/vendor/fonts`) and [RIPE Atlas](https://atlas.ripe.net/).
