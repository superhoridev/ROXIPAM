# Installer reference

Everything `install.sh` accepts, writes and changes. For a guided first
install, read [Install ROXIPAM](../getting-started/install.md); for upgrades,
repairs and removal, read [Upgrade, repair and uninstall with the installer](../operations/upgrading-with-installer.md).

- [How a run works](#how-a-run-works)
- [Interfaces: whiptail, plain prompts, unattended](#interfaces)
- [Modes](#modes)
- [Pre-flight checks](#pre-flight-checks)
- [Options](#options)
- [Environment variables](#environment-variables)
- [Answers file](#answers-file)
- [Exit codes](#exit-codes)
- [Logs and output](#logs-and-output)
- [What the installer changes on the system](#what-the-installer-changes-on-the-system)
- [Why one file](#why-one-file)

## How a run works

1. **Pre-flight checks.** Nothing changes yet. The installer reads the system
   and the existing install, if there is one, and shows a pass/warn/fail list.
2. **Mode.** It installs on a new server. On a server that already runs
   ROXIPAM it offers Upgrade, Repair or Uninstall. Unattended runs pick
   install or upgrade on their own.
3. **Questions.** Only for interactive runs. Quick asks for the domain, an
   email and the admin account. Custom asks about every option.
4. **Summary.** Every setting is shown, and any line can be changed, before
   anything runs. `--dry-run` stops here and prints the steps it would run.
5. **Run.** Numbered steps (`[3/15] Installing PHP dependencies`) with a
   progress gauge. Everything is logged.
6. **Finish.** URL, admin username, the generated password (shown once),
   next steps and where the docs are.

Settings are resolved in this order, first match wins:

1. command-line flags
2. `ROXIPAM_*` environment variables
3. `--answers FILE`
4. the answers saved by the last run (`/etc/roxipam/install.conf`)
5. for an existing install, the values in its `.env` (database, `APP_URL`; an old `NMAP_SUDO=true` means the removed sudo mode and becomes `caps`)
6. defaults

## Interfaces

| Situation | Interface |
|-----------|-----------|
| A terminal, `whiptail` installed, window at least 70×20 | whiptail menus, input boxes, a password box, a checklist, a progress gauge |
| A terminal but no `whiptail`, `TERM=dumb`, a smaller window, or `--plain` | plain prompts: the default is in `[brackets]`, Enter keeps it, `-` clears it, and the input is validated |
| `--yes`, or no terminal (cron, cloud-init, CI) | no questions: defaults plus flags/env/answers, text output |

The installer reads answers from `/dev/tty`, so
`curl -fsSL …/install.sh | sudo bash` is interactive too: the script comes
from the pipe and your keystrokes come from the terminal. `whiptail` comes
preinstalled on Ubuntu Server. On Debian 12, install it with
`apt install whiptail` if you want the menus. The installer never installs it
for you, because that would change the system before you have confirmed anything.

## Modes

| Mode | Offered when | Unattended form | What it does |
|------|--------------|-----------------|--------------|
| Install: Quick or Custom | no `.env` in the install dir | default on a new server; `--quick`/`--custom` skip the question | packages, code, `.env` with generated secrets, database, schema, first admin, nginx, units, scan privileges, optional TLS/provisioning/tailnet listener, health check |
| Upgrade | an install exists | default on an installed server; `--upgrade` | DB backup, stop workers, update code, Composer, migrate, restart, health check. `.env`, secrets and data are kept |
| Repair | an install exists | `--repair` | packages present, Composer from the lock file, permissions, scan privileges, sudoers, systemd units, nginx (and a missing certificate), restart, health check. No code change, no migration, no data change |
| Uninstall, keep data | the install was made by this installer | `--uninstall --yes` | DB + `.env` backup, then removes the units, nginx sites, sudoers rules and nmap capabilities. Keeps the code, `.env`, uploads and database. Repair brings it back |
| Uninstall, remove everything | same | `--uninstall --purge --yes` | the same, then drops the local database and its user and deletes the install dir, `/etc/roxipam`, the certificate and the nginx logs. With a local database, if the final dump cannot be taken it stops before removing anything (unless `--no-backup`). An external database is never dropped, so a failed dump there only warns |

An install "made by hand" (not by this installer; `ORIGIN=adopted` in
`install.conf`) can be upgraded and repaired. The installer only updates its
code, dependencies and schema. It never rewrites that install's `.env`, nginx
site or units, and does not offer to uninstall it.

Interactive uninstall asks for confirmation. Remove-everything asks you to
type the domain.

## Pre-flight checks

| Check | Pass | Warn | Fail |
|-------|------|------|------|
| Operating system | Ubuntu 22.04/24.04, Debian 12 | | anything else (hard) |
| CPU architecture | x86_64, aarch64 | | anything else (hard) |
| systemd | running | | not running (hard) |
| Memory | ≥ 900 MB RAM | < 900 MB | < 512 MB RAM+swap (soft, fresh installs only) |
| Disk space (install dir's filesystem) | ≥ 3 GB free | < 3 GB | < 1 GB (soft, fresh installs only) |
| Port 80 | free, or nginx | `ss` missing | another program (soft, fresh installs only) |
| Port 443 | free, or nginx | another program | |
| PHP | info: the version this run uses and where it came from (see [Which PHP](#which-php)) | a saved answer that disagrees with the PHP serving the app, or `--php-version` switching an existing install | |
| dpkg/apt | no half-configured packages, dpkg lock free | half-configured packages when no package is missing (apt is not called), or the dpkg lock is held | half-configured packages or an interrupted dpkg run when packages are missing (soft on fresh installs; on existing installs it warns and the run stops before apt) |
| Domain DNS | A/AAAA points at a local address, or at this server's public address (NAT) | does not resolve, or points elsewhere | never |
| Existing install | info: commit, schema version, how it was set up | schema in the DB differs from the code's | |

A hard fail always stops the run (exit 2). A soft fail stops unattended runs
unless you pass `--ignore-preflight`. Interactive runs ask whether to continue.
On upgrades, repairs and uninstalls the resource checks only warn.

The **DNS check** resolves the domain with the system resolver. If no local
interface carries the address, it asks `api.ipify.org` / `api64.ipify.org`
for this server's public address, which covers 1:1 NAT (Oracle Cloud, AWS
Elastic IPs) and home routers. Set `ROXIPAM_PUBLIC_IP=203.0.113.10` to skip
that lookup. A mismatch is only a warning. On a Quick install it leaves HTTPS
off, and you can turn it on from the summary screen.

The **dpkg/apt check** looks for packages an interrupted `apt` or `dpkg` run
left unpacked, half-configured or with triggers pending (`iU`, `iF`, `it` …
in `dpkg -l`), for an interrupted dpkg journal, and for another program
holding the dpkg lock. apt cannot install anything until the first two are
finished, so the installer never starts apt then: the packages step stops
before it, with nothing changed, and tells you to run

```bash
sudo DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confold
```

That finishes the interrupted setup, keeps your config files and restarts
the PHP-FPM services it configures (a short pause for the sites they serve).
The installer never runs it for you. A held lock only warns: apt waits up
to 5 minutes for it. On an upgrade or repair where every package ROXIPAM
needs is already installed and configured, apt is not called at all.

### Which PHP

| Order | Source | Used for |
|-------|--------|----------|
| 1 | `--php-version`, or a version picked on the summary screen | any run |
| 2 | the saved answer (`PHP_VERSION` in `install.conf` or `--answers`) | any run; on an existing install only when it matches the PHP serving the app |
| 3 | the `fastcgi_pass` socket in the nginx site(s) whose `root` is the install dir (`unix:/run/php/phpX.Y-fpm.sock`, or a custom socket matched to its pool in `/etc/php/X.Y/fpm/pool.d/`) | existing installs |
| 4 | the running `phpX.Y-fpm` whose pool mentions the install dir, else the newest running one with a `www-data` pool | existing installs |
| 5 | the newest `phpX.Y-fpm` package dpkg has unpacked (`ii`, `iU`, `it`, `iF`, `hi` …) whose `/usr/sbin/php-fpmX.Y` exists | any run |
| 6 | the distribution's PHP: 8.1 (Ubuntu 22.04), 8.3 (Ubuntu 24.04), 8.2 (Debian 12) | fresh installs (an existing install falls back to it only when nothing above finds one) |

An upgrade or repair never switches PHP on its own: other PHP versions on the
box (say one serving another site) are left alone. Switching needs
`--php-version` or the PHP line of the summary screen, which warns first.
The pre-flight list, the summary screen and `--dry-run` show the version and
its source, e.g. `8.3 (source: nginx /etc/nginx/sites-enabled/ipam)`.

## Options

Run `bash install.sh --help` for the same list.

### Modes and interface

| Option | Meaning |
|--------|---------|
| `-y`, `--yes`, `--non-interactive` | Never prompt. A new server is installed, an installed one is upgraded, unless a mode flag says otherwise. |
| `--plain` | Plain prompts instead of whiptail. |
| `--upgrade`, `--repair`, `--uninstall`, `--mode MODE` | Choose the mode (`install`, `upgrade`, `repair`, `uninstall`). |
| `--purge` | With `--uninstall`: remove everything, including the local database. |
| `--quick`, `--custom` | Skip the install-type question. |
| `--force-config` | Upgrade/repair: replace installer-written config files that were edited by hand. The edited copy is saved under `/etc/roxipam/replaced/<time>/`. |
| `--ignore-preflight` | Continue past soft pre-flight failures. |

### Answers and planning

| Option | Meaning |
|--------|---------|
| `--answers FILE` | Read settings from FILE (see [Answers file](#answers-file)). |
| `--save-answers FILE` | Resolve everything (asking if interactive), write the answers to FILE (mode 600), print the plan, change nothing. |
| `--dry-run` | Print the checks, the settings and the numbered steps that would run, then exit 0. Changes nothing. It does not even create a log. |

### General

| Option | Default | Meaning |
|--------|---------|---------|
| `--install-dir DIR` | `/var/www/ipam` | Where the app lives. |
| `--php-version X.Y` | the PHP serving an existing install, else an installed `phpX.Y-fpm`, else 8.1 (22.04), 8.3 (24.04), 8.2 (Debian 12); see [Which PHP](#which-php) | PHP to use; must be ≥ 8.1 and available from apt. On an existing install it switches the app to that version. |
| `--no-backup` | off | Skip the database dump before an upgrade or uninstall. |
| `--backup-dir DIR` | `/root` | Parent of `ipam-backup-<UTC time>/`. |

### Site and admin (first install)

| Option | Default | Meaning |
|--------|---------|---------|
| `--domain NAME` | hostname (interactive) | Hostname, or an IPv4 address / `localhost` with `--no-tls`. Required unattended. |
| `--admin-user NAME` | `admin` | First admin, a super-admin of the first organisation. 1-64 of `A-Z a-z 0-9 _ . @ -`. |
| `--admin-email EMAIL` | none | Admin email; also the Let's Encrypt account and `PROVISION_LE_EMAIL`. |
| `--admin-password PASS` | generated | ≥ 8 characters. Prefer `ROXIPAM_ADMIN_PASSWORD` (flags show up in `ps`). On an existing install, (re)sets that account's password, which is the way back in after losing it. |
| `--org-name NAME` | `Default` | Name of the first organisation (tenant). |
| `--tls` / `--no-tls` | `--tls` | Let's Encrypt certificate via certbot (webroot). If it fails, the install finishes on HTTP; run the installer again to retry. |
| `--tls-email EMAIL` | the admin email | Let's Encrypt account email. |

### Database (first install)

| Option | Default | Meaning |
|--------|---------|---------|
| `--db local\|external` | `local` | `local` installs MariaDB and creates the database and user with a random 48-hex-character password. `external` uses an existing MySQL 8+ / MariaDB 10.5+ database, which must exist. |
| `--db-host HOST`, `--db-port N` | `127.0.0.1`, `3306` | External server. |
| `--db-name NAME`, `--db-user NAME` | `roxy_ipam` | Letters, digits, underscore; ≤ 32. |
| `--db-password PASS` | none | External only; prefer `ROXIPAM_DB_PASSWORD`. |

### Optional parts

| Option | Default | Meaning |
|--------|---------|---------|
| `--privileged-scans caps\|off` | `caps` | How the local worker gets raw sockets for SYN/OS-detection scans: file capabilities on nmap, or none. There is no `sudo` mode any more (a sudoers rule for nmap is root for the web user: nmap runs any NSE script); `--privileged-scans sudo` is refused, and an install that used it moves to `caps` on its next run, which removes the rule. |
| `--with-provisioning` / `--without-provisioning` | off | One-click domain provisioning from the panel: a sudoers rule letting www-data run `bin/provision-domain.sh` as root, only with its `add`, `renew` and `remove` actions. The installer refuses unless the helper and every directory above it are root-owned and not group- or world-writable. |
| `--with-tailnet-listener` / `--without-tailnet-listener` | off | An nginx listener on this host's Tailscale IPv4 that serves only `/api/agent/*`, for scanner nodes on your tailnet. |

### Source of the code

| Option | Default | Meaning |
|--------|---------|---------|
| `--source git\|local\|tarball` | the last run's; else git if the install dir is a checkout; else local when run from a checkout; else git | Where the code comes from. |
| `--repo URL` | `https://github.com/superhoridev/ROXIPAM.git` | Git URL (HTTPS or `git@`). |
| `--ref REF` | `main` | Branch, tag or commit. Upgrades follow a branch. |
| `--git-token TOKEN` | none | Only needed if you install from a private fork: an HTTPS token with read access to it (or `ROXIPAM_GIT_TOKEN`). Used for this run only, never written to disk. |
| `--deploy-key PATH` | none | Only needed for a `git@` URL, such as a private fork: an SSH key for it; remembered for upgrades. |
| `--tarball-url URL` | none | A `.tar.gz` release; if a `--git-token` is also given, it is sent as a bearer token. |

## Environment variables

| Variable | Same as |
|----------|---------|
| `ROXIPAM_DOMAIN` | `--domain` |
| `ROXIPAM_ADMIN_USER` | `--admin-user` |
| `ROXIPAM_ADMIN_EMAIL` | `--admin-email` |
| `ROXIPAM_ADMIN_PASSWORD` | `--admin-password` (preferred) |
| `ROXIPAM_ORG_NAME` | `--org-name` |
| `ROXIPAM_DB_PASSWORD` | `--db-password` (preferred) |
| `ROXIPAM_GIT_TOKEN` | `--git-token` (preferred) |
| `ROXIPAM_REPO`, `ROXIPAM_REF` | `--repo`, `--ref` |
| `ROXIPAM_INSTALL_DIR` | `--install-dir` |
| `ROXIPAM_PUBLIC_IP` | skips the public-address lookup of the DNS check |

The secret variables are removed from the environment as soon as they are
read, so no child process (apt, Composer, PHP) sees them. The git token is
passed back to git only for the fetch, through a temporary askpass helper.

## Answers file

`/etc/roxipam/install.conf` (root, mode 600) holds the answers of the last
run, plus a few bookkeeping lines. Upgrades and repairs reuse it without
asking. Copy it, or write one with `--save-answers`, and replay it on a new
server:

```bash
sudo bash install.sh --save-answers /root/roxipam.answers      # ask, save, change nothing
scp /root/roxipam.answers newbox:/root/
ssh newbox 'sudo ROXIPAM_ADMIN_PASSWORD=… bash install.sh --answers /root/roxipam.answers --yes'
```

Without `--yes`, the answers prefill the wizard and you still see the summary.

Format: one `S_NAME=value` per line, `#` comments, and the value shell-quoted
the way `printf %q` writes it (plain, `'single quoted'`, or backslash-escaped).
The installer parses it and never executes it, so an answers file from
elsewhere cannot run code. The `S_` prefix is optional when you write one by
hand. Unknown names are ignored.

| Name | Example | Notes |
|------|---------|-------|
| `INSTALL_DIR` | `/var/www/ipam` | |
| `DOMAIN` | `ipam.example.com` | |
| `TLS` | `yes` / `no` | |
| `TLS_EMAIL` | `ops@example.com` | empty = `ADMIN_EMAIL` |
| `ADMIN_USER`, `ADMIN_EMAIL` | `admin`, `ops@example.com` | |
| `ORG_NAME` | `Homelab` | empty = `Default` |
| `DB_MODE` | `local` / `external` | |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` | `db.lan`, `3306`, `roxy_ipam`, `roxy_ipam` | the password is never stored |
| `PRIV_MODE` | `caps` / `off` | an old `sudo` is read as `caps` |
| `PROVISIONING`, `TAILNET` | `yes` / `no` | |
| `PHP_VERSION` | `8.3` | empty = automatic |
| `SOURCE` | `git` / `local` / `tarball` | |
| `REPO`, `REF`, `TARBALL_URL`, `DEPLOY_KEY` | | |

Bookkeeping, written to `install.conf` only and ignored by `--answers`:
`LOCAL_DIR`, `ORIGIN` (`installed` or `adopted`), `DB_READY`,
`ADMIN_READY`, `INSTALLED_AT`, `UPDATED_AT`, `UNINSTALLED_AT`.

Passwords and tokens never go into either file. Supply them through the
environment, or let the installer generate them (admin and local DB) or ask
for them.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Done (or a dry run / `--save-answers` / `--help` finished). |
| 1 | Failed: a bad option, a failed step. The message names the step, the command and the log. |
| 2 | A pre-flight check failed; nothing was changed. |
| 3 | Cancelled in the wizard; nothing was changed. |

Other non-zero codes are the exit status of a command that failed unexpectedly.

## Logs and output

- **Full log:** `/var/log/roxipam-install-<UTC time>.log` (mode 600), one per
  run. It holds the redacted command line, the checks, every step's output
  (apt, Composer, migrations) and the outcome. In whiptail mode, the log is
  where the details go while the gauge is on screen.
- **Never logged:** a generated admin password. It goes only to your
  terminal, right after it is created and on the finish screen. Values of
  `--admin-password`, `--db-password` and `--git-token` are logged as `***`.
- **On failure:** the step number and name, a plain-language explanation, the
  failing command, the log path and what to do next. If the admin was
  already created, its password is shown too. Services the run had stopped
  are started again, and the path of the backup it took is printed.
  Running the installer again resumes safely.
- **Other logs:** `/var/log/nginx/ipam.app-*.log`, `journalctl -u ipam-worker`, `journalctl -u ipam-ping-monitor`, `journalctl -u ipam-console-relay`.

## What the installer changes on the system

### Packages (apt, `--no-upgrade`: installed packages are never upgraded; only missing ones are installed, and apt is skipped when none is)

`nginx`, `phpX.Y-fpm`, `phpX.Y-cli`, `phpX.Y-mysql`, `phpX.Y-curl`,
`phpX.Y-mbstring`, `phpX.Y-xml`, `nmap`, `mtr-tiny`, `iputils-ping`, `git`,
`unzip`, `curl`, `ca-certificates`, `rsync`, `openssl`, `libcap2-bin`, `sudo`,
`certbot`. Also `mariadb-server` and `mariadb-client` with a local database,
and `openssh-client` for a `git@` repository. Composer goes to
`/usr/local/bin/composer` (checksum-verified) if it is missing.

### Users and database

No system users are created: PHP-FPM and the workers run as the existing
`www-data`. With a local database, MariaDB gets a database `roxy_ipam` and a
user `roxy_ipam@localhost` / `roxy_ipam@127.0.0.1` with all privileges on
that database only. The app gets its first admin, a super-admin of the
first organisation.

### Files

| Path | Mode / owner | What |
|------|--------------|------|
| `/var/www/ipam/` | root; `storage/` (with `storage/branding/`, the uploaded logos), `public/uploads/` www-data | the code (a git checkout with the git source) |
| `/var/www/ipam/.env` | 640 root:www-data | secrets: `SESSION_SECRET`, `DEPLOY_SECRET_KEY`, `APP_KEY`, DB password. Written once. Upgrades never change a value in it; they only add a missing `APP_KEY` (after ending an unterminated last line). Every install, upgrade and repair sets it to mode 640 with group www-data (a non-root owner of a hand-made install is kept), removing extra permission bits and never adding any beyond that |
| `/etc/roxipam/install.conf` | 600 root | answers and bookkeeping, no secrets |
| `/etc/roxipam/managed.sha256` | 600 root | checksums of the config files the installer wrote, to spot hand edits |
| `/etc/roxipam/files.manifest` | 600 root | files copied from a local/tarball source (so removed files can be cleaned up) |
| `/etc/roxipam/proposed/` | 700 root | the installer's version of a config file you edited by hand |
| `/etc/roxipam/replaced/<time>/` | 700 root | your edited copy, when `--force-config` replaced it |
| `/etc/nginx/sites-available/ipam` (+ link in `sites-enabled`) | 644 | the vhost |
| `/etc/nginx/sites-available/ipam-agent-tailnet` (+ link) | 644 | tailnet listener (optional) |
| `/etc/systemd/system/nginx.service.d/roxipam-tailnet.conf` | 644 | orders nginx after tailscaled (optional) |
| `/etc/systemd/system/ipam-worker.service`, `ipam-ping-monitor.service` | 644 | the daemons, enabled |
| `/etc/sudoers.d/ipam-provision` | 440 | provisioning only: www-data may run `bin/provision-domain.sh add\|renew\|remove ...` as root |
| `/etc/apt/apt.conf.d/99roxipam-nmap-caps` | 644 | `caps` mode: re-applies nmap's capabilities after apt upgrades it |
| `/var/www/certbot/` | | ACME webroot |
| `/etc/letsencrypt/live/<domain>/` | | certificate (certbot renews it with its own timer) |
| `/root/ipam-backup-<time>/` | 700 | `db.sql` (600) and `code-commit.txt` before each upgrade; `env` too before an uninstall |
| `/var/log/roxipam-install-<time>.log` | 600 | log of each run |
| `/run/roxipam-install.lock` | | prevents two runs at once |

Other changes: the stock nginx `default` site is unlinked from
`sites-enabled` on a fresh install (the file in `sites-available` stays). In
`caps` mode, nmap gets
`cap_net_raw,cap_net_admin,cap_net_bind_service+eip` (`setcap`). Switching
modes removes the other mode's rule or capabilities.

**Hand edits are kept.** On later runs, a config file the installer wrote is
replaced only if nobody changed it since. An edited file stays as it is. The
installer prints a diff, saves its own version under `/etc/roxipam/proposed/`
and moves on, unless you pass `--force-config`. If `nginx -t` fails with a new
config, the installer's changes are rolled back.

## Why one file

`install.sh` is a single self-contained script (about 3,400 lines), not a set
of sourced files. The one-liner `curl … | sudo bash` fetches exactly one file.
Sourced helpers would need a second download step, and a partially updated
mix of files would be a new way to fail. Sections in the file are marked with
`# ---- name` comments for reading.
