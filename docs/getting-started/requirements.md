# Requirements

What you need before installing ROXIPAM: a server, a database, and a few network tools. Read this first if you are deciding where to run it.

## The short version

- **One Linux server** (a VPS, a VM or a box in your rack) running **Ubuntu 22.04, Ubuntu 24.04 or Debian 12**, x86_64 or ARM64 (aarch64), with systemd. This is what the [one-command installer](install.md) supports.
- As a rough guide, **1 CPU and 1 GB of RAM** is enough for a homelab or a few thousand addresses. Give it 2 GB or more if you scan large ranges often or run several scans at once.
- **A domain name** pointing at the server (for example `ipam.example.com`) if you want HTTPS. You can start without one and use the server's IP address over plain HTTP.
- **Root or sudo access** over SSH.

The installer takes care of everything else. The rest of this page lists what it installs, for people who want to install by hand or run on another system.

## Software

| Piece | Version | Why |
|---|---|---|
| PHP | 8.1 or newer | Runs the web app, the scan worker and the ping monitor. |
| PHP extensions | `pdo_mysql`, `curl`, `mbstring`, `xml`, `sockets`, `sodium`, `pcntl`, `posix`, `fileinfo` | Database access, RIPE Atlas and Virtualizor calls, the UDP game-server probe, encrypted deploy credentials, the worker's parallel scans, logo upload checks. On Debian and Ubuntu most of these come with `phpX.Y-common` and `phpX.Y-cli`; you add `phpX.Y-mysql`, `phpX.Y-curl`, `phpX.Y-mbstring` and `phpX.Y-xml`. |
| Database | MariaDB 10.5+ or MySQL 8+ | Stores everything. MariaDB 10.6 and 11 are what the project tests on. |
| Composer | 2.x | Installs the PHP libraries in `vendor/`. |
| Web server | nginx (recommended) or Apache, with PHP-FPM | Serves the app. The [Docker image](../operations/docker-compose.md) uses Apache. |
| Scan tools | `nmap`, `mtr` (`mtr-tiny`), `ping` (`iputils-ping`) | Needed on the machine that runs the scan worker. |
| certbot | any | Optional, for free Let's Encrypt HTTPS certificates. |

PHP versions by distribution, as the installer picks them: 8.1 on Ubuntu 22.04, 8.2 on Debian 12, 8.3 on Ubuntu 24.04. A newer `phpX.Y-fpm` you already installed (for example from the ondrej PPA) is used instead.

The app switches the JIT of PHP's opcache off for itself, because one of its modes crashes PHP 8.1 to 8.3 on this code. You do not have to configure anything.

## Network

- **Inbound:** ports 80 and 443 for the web interface (80 is also needed for Let's Encrypt).
- **Outbound:** whatever you want to scan. Scans start from the server itself, so it must be able to reach the ranges you add.
- **Scanner nodes** (optional, see [Scanner nodes and agents](../guides/scanner-nodes.md)) connect *to* the main server over HTTPS or your tailnet. Nothing inbound is opened on the nodes.

## Scanner node machines (optional)

A scanner node is any extra Linux box with systemd, PHP 8.0 or newer (`php-cli` and `php-xml`) and `nmap`. A deploy from the web interface also installs `php-mbstring` and `php-curl`; the agent works without them, `sockets` (part of `php-cli` on Debian and Ubuntu) adds the extra UDP probes, and `curl` is only used for RIPE Atlas. It does not need a database, Composer or a web server. Debian, Ubuntu, RHEL, Rocky, Alma and Fedora all work; Alpine does not (it has no systemd).

## Other ways to run it

- **Docker Compose:** everything in containers, including the database. See [Docker Compose](../operations/docker-compose.md).
- **Any other Linux** (Rocky, Alma, Arch, ...): follow the [manual install](../operations/manual-install.md) and adapt the package names.

## Advanced

- IPv4 only: subnets, scans and exposure analysis work on IPv4. IPv6 addresses from Virtualizor are stored on the VPS record but not managed as IPs.
- The scan worker needs raw-socket rights only for some custom scan types (SYN scans, OS detection, ICMP discovery). See [Privileged scans](../operations/manual-install.md#privileged-scans-syn-os-detection-icmp-ping).
