# Install ROXIPAM

This page walks you through installing ROXIPAM on your own server with the
interactive installer. You need SSH access and `sudo`; you do not need to know
PHP, nginx or MariaDB. The installer sets all of that up, checks the server
first, and shows you every choice before it changes anything.

![The Quick install, start to finish](../assets/installer/quick-install.gif)

- [Before you start](#before-you-start)
- [Run the installer](#run-the-installer)
- [Quick or Custom?](#quick-or-custom)
- [The screens, one by one](#the-screens-one-by-one)
- [After the install](#after-the-install)
- [Unattended installs (scripts, cloud-init)](#unattended-installs)
- [Installing from a private fork (optional)](#installing-from-a-private-fork-optional)
- [Troubleshooting](#troubleshooting)

Developers and automation: every flag, file and exit code is in the
[installer reference](../reference/installer.md). Upgrades, repairs and
uninstalling are in [Upgrade, repair and uninstall](../operations/upgrading-with-installer.md).

## Before you start

**A server** running Ubuntu 22.04, Ubuntu 24.04 or Debian 12 (x86_64 or
ARM64, e.g. an Oracle Ampere VM or a Raspberry Pi 4/5 with a 64-bit OS), with:

- 1 GB of RAM or more (512 MB works with swap)
- 3 GB of free disk space or more
- ports 80 and 443 not used by another web server (Apache, Caddy). An existing nginx is fine: ROXIPAM adds its own site next to yours

Other systems (Rocky, Alma, Arch, Docker-only hosts): see
[manual install](../operations/manual-install.md) or
[Docker Compose](../operations/docker-compose.md). The full list is in
[requirements](requirements.md).

**A domain name (recommended).** Create a DNS `A` record (and `AAAA` if the
server has IPv6), for example `ipam.example.com`, pointing at the server's
public IP. With a domain, the installer gets a free HTTPS certificate from
Let's Encrypt. Without one, you can use the server's IP address and plain
HTTP, which is fine on a home LAN or over a VPN.

> **Behind NAT?** On Oracle Cloud, AWS and similar providers, or a home server
> behind a router, the address on the network card is not the public one.
> That's fine: the installer compares your DNS record with the server's
> public address too. Make sure ports 80 and 443 are forwarded or open in the
> provider's firewall (on Oracle, the VCN security list).

## Run the installer

Log in to the server over SSH and run:

```bash
curl -fsSL https://raw.githubusercontent.com/superhoridev/ROXIPAM/main/install.sh | sudo bash
```

Or download first and read it before running (always a good habit):

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/superhoridev/ROXIPAM/main/install.sh
less install.sh
sudo bash install.sh
```

The installer uses full-screen menus (whiptail). Use **arrow keys** to move,
**Space** to tick a checkbox, **Tab** to jump to the buttons, and **Enter** to
confirm. If whiptail is not installed (Debian 12 minimal: `sudo apt install
whiptail`), or the terminal is smaller than 70×20, you get simple text
prompts instead. You can also choose them with `--plain`. The default answer
is shown in `[brackets]`. Press Enter to keep it, or type `-` to clear it.

![Plain prompts](../assets/installer/plain-prompts.png)

Nothing changes on the server until you confirm the summary screen. You can
quit any time before that.

## Quick or Custom?

| | Quick | Custom |
|---|---|---|
| Asks | domain, email, admin username and password | everything |
| Database | MariaDB on this server, random password | local or an existing MySQL/MariaDB server |
| HTTPS | on when the domain's DNS points here | your choice |
| Privileged scans | `caps` | `caps` or off |
| Extras | off | domain provisioning, Tailscale agent listener |
| Code | official repository, `main` | git repo/branch, a release tarball, or a local checkout |

Pick Quick unless you already know you want something different. Every Quick
default is still shown on the summary screen, and you can change any of them
there.

## The screens, one by one

### 1. Pre-flight checks

![Pre-flight checks](../assets/installer/01-preflight.png)

Before touching anything, the installer checks the operating system, memory,
disk space, whether ports 80/443 are free, the DNS of your domain, and
whether ROXIPAM is already installed.

- **[ OK ]** is good to go.
- **[WARN]** is worth reading, but you can continue. For example, low memory
  with no swap, or DNS that does not point here yet.
- **[FAIL]** has to be fixed first. An unsupported OS always stops the
  installer. Too little memory/disk or a port taken by Apache can be
  overridden, but the install will probably not work.

### 2. What would you like to do?

![Mode menu on a new server](../assets/installer/02-mode-fresh.png)

On a new server, the only choice is **Install**. On a server that already
runs ROXIPAM, you get Upgrade, Repair and Uninstall instead. See
[Upgrade, repair and uninstall](../operations/upgrading-with-installer.md).

### 3. Install type

![Quick or Custom](../assets/installer/03-install-type.png)

### 4. Domain

![Domain](../assets/installer/04-domain.png)

The address you will type into the browser: `ipam.example.com`, or the server's
IP address. The installer checks the DNS right away. On a Quick install, HTTPS
is switched on when the domain points at this server. If it does not (yet),
you see a short note, and HTTPS stays off until you turn it on in the summary.

### 5. Admin email and username

![Admin email](../assets/installer/05-email.png)

The email is optional. Let's Encrypt uses it to warn you before a certificate
expires. The username defaults to `admin`. This first account is a
**super-admin**: it manages every organisation on this install.

### 6. Admin password

![Admin password](../assets/installer/06-password.png)

Type a password (8+ characters, asked twice), or **leave it empty** and the
installer generates a strong one and shows it **once** at the end. It is not
stored anywhere, and it never goes into the install log.

### Custom-only questions

| Question | What it means | If unsure |
|----------|---------------|-----------|
| HTTPS | Ask Let's Encrypt for a certificate. Port 80 must be reachable from the internet. If it fails, the install finishes on HTTP and a later re-run retries. | Yes, if you have a domain |
| Organisation name | ROXIPAM can host several organisations (tenants). This names the first. See [tenants](../guides/tenants.md). | `Default`; rename later |
| Database | MariaDB on this server, or an existing MySQL 8+/MariaDB 10.5+ server. An external database and user must exist; the installer creates the tables. | This server |
| Privileged scans | SYN scans and OS detection need raw sockets. `caps` gives nmap file capabilities. `off` allows preset scans only. (There is no sudo mode: a sudoers rule for nmap would be root for the web server user.) | `caps` |
| Optional parts | **Domain provisioning**: add domains from the panel, and ROXIPAM sets up nginx and certificates for them through a small root helper. **Tailnet listener**: if Tailscale is installed, scanner nodes on your tailnet reach ROXIPAM through an agent-only listener on the Tailscale IP. See [scanner nodes](../guides/scanner-nodes.md). | both off |
| Install directory | Where the code lives. | `/var/www/ipam` |
| PHP version | The distro's PHP (8.1 on Ubuntu 22.04, 8.2 on Debian 12, 8.3 on Ubuntu 24.04), or a newer one you already installed. | leave empty |
| Code source | The official git repository, a release tarball, or the checkout you are running from. | git |

![Custom: database](../assets/installer/c03-database.png)
![Custom: privileged scans](../assets/installer/c04-privileged.png)
![Custom: optional parts](../assets/installer/c05-extras.png)

### 7. Review your choices

![Review](../assets/installer/07-review.png)

Everything the installer is about to do, on one screen. Move to any line and
press Enter to change it. You come straight back here afterwards. When it
looks right, choose **Install** at the top. **Quit** leaves without changing
anything.

### 8. Installing

![Progress](../assets/installer/08-progress.png)

Numbered steps with a progress bar. A first install takes 3-10 minutes,
mostly downloading packages. Every detail goes to a log file, shown on the
screen: `/var/log/roxipam-install-<time>.log`.

### 9. Done

![Finish screen](../assets/installer/09-finish.png)

The finish screen shows the URL, the admin username, the generated password
(copy it now: it is shown only this once), and the next steps. The same text
is printed in your terminal after you press Enter, so you can copy it from
there too.

## After the install

1. Open the URL and log in as the admin. See [first login](first-login.md).
2. Add your first subnet (Subnets → Add Subnet) and scan it.
3. Optional: add scanner nodes on other servers (Scanners → Add Node). See [scanner nodes](../guides/scanner-nodes.md).
4. Protect the admin account with a passkey or two-factor sign-in. See [account security](../guides/account-security.md).

The panel's built-in **Help** (`/help`) has the same documentation as the
[docs folder](../index.md) on GitHub.

Things worth knowing:

- **Secrets** live in `/var/www/ipam/.env` (mode 640, readable by root and
  the web server only). Keep a copy somewhere safe: `DEPLOY_SECRET_KEY` opens
  saved deploy credentials and `APP_KEY` opens two-factor secrets, so a
  database backup alone is not enough to restore everything.
- **Your answers** (no passwords) are saved in `/etc/roxipam/install.conf`, so
  upgrades do not ask again.
- **Upgrading** is running the installer again:
  `sudo bash /var/www/ipam/install.sh`. See
  [Upgrade, repair and uninstall](../operations/upgrading-with-installer.md).

## Unattended installs

Add `--yes` and give the answers as flags or environment variables. Nothing is
asked:

```bash
curl -fsSL https://raw.githubusercontent.com/superhoridev/ROXIPAM/main/install.sh \
  | sudo ROXIPAM_ADMIN_PASSWORD='choose-a-good-one' bash -s -- --yes \
      --domain ipam.example.com --admin-email you@example.com
```

Prefer the `ROXIPAM_ADMIN_PASSWORD` environment variable over
`--admin-password`: command-line arguments are visible to other users in
`ps`. Leave both out to get a generated password in the output.

To install several servers the same way, save the answers once and replay
them:

```bash
sudo bash install.sh --save-answers /root/roxipam.answers   # asks, saves, changes nothing
sudo bash install.sh --answers /root/roxipam.answers --yes  # on the next server
```

`--dry-run` shows the checks, the settings and every step it would run, without
changing anything. All options are in the [installer reference](../reference/installer.md).

## Installing from a private fork (optional)

The main path above needs no account, token or key: the repository is public.
Only if you install from a **private fork** of your own do you need to
authenticate, and then you can pass credentials to the installer:

- `--git-token TOKEN` (or `ROXIPAM_GIT_TOKEN`): an HTTPS token with read access
  to the fork. Used for that run only, never written to disk.
- `--deploy-key PATH`: an SSH private key for a `git@` URL, for example
  `--repo git@github.com:your-org/ROXIPAM.git`. It is remembered for upgrades.
- `--ref REF`: the branch, tag or commit to install from the fork (default
  `main`). Upgrades follow a branch.

```bash
curl -fsSL https://raw.githubusercontent.com/superhoridev/ROXIPAM/main/install.sh \
  | sudo ROXIPAM_GIT_TOKEN='github_pat_...' bash -s -- \
      --repo https://github.com/your-org/ROXIPAM.git --ref main
```

Details of every flag: [installer reference](../reference/installer.md#source-of-the-code).

## Troubleshooting

When a step fails, the installer stops and shows which step failed, why, the
command that failed, and the log file. Services it had stopped are started
again. **Running the installer again is always safe**: it picks up where it
stopped.

| Symptom | Cause | Fix |
|---------|-------|-----|
| `[FAIL] Operating system` | Not Ubuntu 22.04/24.04 or Debian 12 | Use a supported OS, or follow the [manual install](../operations/manual-install.md) |
| `[FAIL] Port 80 ... in use by apache2` | Another web server owns port 80 | `sudo systemctl disable --now apache2` (or reconfigure it), then run again |
| `[WARN] Domain DNS ... does not resolve yet` | The DNS record is missing or has not propagated | Add the `A`/`AAAA` record, wait a few minutes, run again. Without it, the install works over HTTP |
| `[WARN] Domain DNS ... -> 1.2.3.4, but this server is ...` | DNS points elsewhere, or a NAT/proxy the installer cannot see | Fine if ports 80/443 reach this server; otherwise fix the record |
| "certbot could not get a certificate" (notice at the end) | Port 80 not reachable from the internet, DNS wrong, or Let's Encrypt rate limits | Open port 80 in the firewall (`ufw allow 80,443/tcp`, provider security list), then run `sudo bash /var/www/ipam/install.sh --yes --tls` |
| The menus look garbled or show letters instead of lines | Terminal without UTF-8 line drawing (some serial consoles) | `sudo bash install.sh --plain` |
| No menus, plain questions instead | whiptail missing or the window is too small | `sudo apt install whiptail`, or make the window at least 70×20. Plain prompts work just as well |
| "Installing system packages" fails | apt cannot download: no network, DNS, or a broken third-party repository | Run `sudo apt-get update` and fix what it complains about, then run the installer again |
| "Installing PHP dependencies" fails | Composer cannot reach getcomposer.org / packagist.org / github.com | Check outbound HTTPS from the server, then run again |
| "the database user ... exists with a different password" | A previous attempt or another app created the `roxy_ipam` user | Drop it (`DROP USER 'roxy_ipam'@'localhost', 'roxy_ipam'@'127.0.0.1'`) or use `--db-user`, then run again |
| "cannot connect to user@host/db" (external DB) | Wrong host/port/credentials, or the DB does not exist or blocks remote logins | Test with `mysql -h HOST -u USER -p DB`. Fix the `DB_*` values in `/var/www/ipam/.env`, then run again |
| Log in fails right after install | Wrong password, or the generated one was not copied | Reset it: `sudo ROXIPAM_ADMIN_PASSWORD='new-one' bash /var/www/ipam/install.sh --yes --admin-user admin` |
| Page shows 503 | The install stopped before the admin account was created (the site is locked until then) | Run the installer again |
| Scans with SYN / OS detection say "not root" | Privileged scans are `off` | `sudo bash /var/www/ipam/install.sh --yes --privileged-scans caps` |
| Something else is broken (nginx, services) | A config file was changed or removed | Run the installer and choose **Repair** (`--repair --yes`) |

Still stuck? Look in the log the installer printed
(`/var/log/roxipam-install-<time>.log`), and in
`journalctl -u ipam-worker -n 50` and `/var/log/nginx/ipam.app-error.log`.
