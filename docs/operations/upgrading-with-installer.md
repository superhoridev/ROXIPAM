# Upgrade, repair and uninstall with the installer

The same `install.sh` that installed ROXIPAM also upgrades it, repairs it and
removes it. Run it again on the server:

```bash
sudo bash /var/www/ipam/install.sh
```

It finds the existing install, runs the [pre-flight checks](../reference/installer.md#pre-flight-checks)
and offers what makes sense:

![Menu on an installed server](../assets/installer/u02-mode.png)

![Upgrade walkthrough](../assets/installer/upgrade.gif)

Your answers from the first install (domain, database, scan mode, code source)
are saved in `/etc/roxipam/install.conf` and reused, so you are not asked
again. Passwords are never stored there.

Upgrading by hand instead (`git pull`, `composer install`, migrate, restart)?
See [upgrading](upgrading.md). Every flag is in the
[installer reference](../reference/installer.md).

- [Upgrade](#upgrade)
- [Backups and rollback](#backups-and-rollback)
- [Repair](#repair)
- [Uninstall](#uninstall)
- [Installs made by hand](#installs-made-by-hand)

## Upgrade

![Upgrade summary](../assets/installer/u04-review.png)

The summary shows what is installed now and what it upgrades to. Change the
branch or tag on the **Upgrade to** line. Then the installer:

1. Installs any missing packages. Packages already installed are not upgraded:
   upgrading nginx, PHP or MariaDB stays your call (`apt upgrade`).
2. Dumps the database to `/root/ipam-backup-<UTC time>/db.sql`, and records the
   commit it is upgrading from in `code-commit.txt` next to it.
3. Stops `ipam-worker` and `ipam-ping-monitor`. A scan in progress gets 30
   seconds to finish.
4. Updates the code. Git: a fast-forward to the branch, or a checkout of the
   tag or commit. It refuses to run if tracked files were edited (`git stash`
   them first). Tarball or local checkout: a file sync that removes files the
   new version no longer ships.
5. Runs Composer, then the **database migrations**, then restarts PHP-FPM,
   starts the workers and reloads nginx.
6. Checks that `/login` answers and every service is running.

What an upgrade **never** touches: your data, the existing values in `.env`
(secrets included), and any config file you edited by hand. The only change
it makes to `.env` is to add `APP_KEY` when it is missing (it encrypts
two-factor secrets; see [account security](../guides/account-security.md)).
It also makes sure `.env` is mode 640, owner root, group www-data, tightening
a looser mode but never loosening one. If a config file the installer wrote was
edited, the installer keeps your version, prints a diff and saves its own
next to it in `/etc/roxipam/proposed/`. Add `--force-config` (or set **Edited
config files: replace** on the summary) to take the installer's version
instead. Your copy is saved in `/etc/roxipam/replaced/<time>/` first.

`.env` files without a trailing newline (common after editing in some web
panels) are fine: before adding `APP_KEY`, the installer ends the last line
first, so it never glues onto your last value.

Unattended, from cron or a deploy script:

```bash
sudo bash /var/www/ipam/install.sh --yes                # same source and branch as last time
sudo bash /var/www/ipam/install.sh --yes --ref v1.4     # another branch, tag or commit
sudo bash /var/www/ipam/install.sh --dry-run --yes      # show the plan, change nothing
```

If an upgrade fails, the installer starts the workers it stopped again,
prints the backup path, the failing step and command, and the log file. Fix
the cause and run it again: it resumes safely.

## Backups and rollback

| What | Where | Made by |
|------|-------|---------|
| Database dump | `/root/ipam-backup-<time>/db.sql` (mode 600) | every upgrade and uninstall, unless `--no-backup` |
| Previous commit | `/root/ipam-backup-<time>/code-commit.txt` | git installs |
| `.env` | `/root/ipam-backup-<time>/env` | uninstall |
| Your edited config files | `/etc/roxipam/replaced/<time>/` | `--force-config` |

Change the parent folder with `--backup-dir /srv/backups`. Old backups are
never deleted automatically, so prune them now and then:
`ls -d /root/ipam-backup-*`.

**Back up `.env` yourself, too.** Its `DEPLOY_SECRET_KEY` decrypts the deploy
credentials stored in the database, and its `APP_KEY` the users' two-factor
secrets. A dump restored without the matching `.env` loads fine, but those
credentials cannot be read and TOTP codes stop working (recovery codes and
passkeys still do). See [backups](backups.md).

### Rolling back an upgrade

Roll back when an upgrade went wrong and you want the previous version back
exactly (code and data as they were before the upgrade). Anything written
after the backup is lost.

```bash
B=/root/ipam-backup-20261210-095952            # the backup the failed upgrade printed
cd /var/www/ipam
sudo systemctl stop ipam-worker ipam-ping-monitor
sudo git checkout "$(cat $B/code-commit.txt)"  # the previous code
sudo COMPOSER_ALLOW_SUPERUSER=1 composer install --no-dev --optimize-autoloader
DB=$(sudo sed -n 's/^DB_DATABASE=//p' .env)
sudo mysql "$DB" < $B/db.sql                   # the previous data (local MariaDB, as root)
sudo systemctl restart 'php*-fpm' ipam-worker ipam-ping-monitor
```

Then pin the installer to that commit until the problem is fixed: the
checkout is now detached, and a later `install.sh --yes --ref main` returns to
the branch. With an external database, restore the dump with your usual
credentials (`mysql -h … -u … -p DB < db.sql`).

## Repair

Repair re-applies everything the installer manages, **without touching the
code, `.env` or your data**:

- system packages present, PHP extensions loaded, PHP-FPM/nginx/MariaDB running
- PHP dependencies reinstalled from `composer.lock`
- file permissions: `storage/` (including `storage/branding/`, the uploaded logos) and `public/uploads/` writable by www-data, `.env` 640 root:www-data (only ever tightened)
- privileged scans: nmap capabilities (and removing the root-equivalent nmap sudoers rule an older version wrote for the removed `sudo` mode)
- the provisioning sudoers rule and the tailnet listener, if enabled
- systemd units rewritten if missing, then enabled and started
- the nginx site rewritten and re-enabled if missing, and the certificate requested if HTTPS is on but none exists
- health check

Use it after a manual change went wrong, after removing a file by mistake,
after an uninstall that kept the data, or to switch the scan mode
(`--privileged-scans caps` or `off`) or the extras. Edited config files are kept
unless you choose to replace them (see [Upgrade](#upgrade)).

```bash
sudo bash /var/www/ipam/install.sh --repair --yes
sudo bash /var/www/ipam/install.sh --repair --yes --force-config   # also undo hand edits
```

Repair does not run migrations. If the pre-flight checks show the database
schema behind the code, run **Upgrade**.

## Uninstall

![Uninstall choices](../assets/installer/x02-uninstall-keep.png)

| | Keep data | Remove everything |
|---|---|---|
| Final backup (DB dump + `.env`) to `/root/ipam-backup-<time>/` | yes | yes |
| Services stopped, disabled and their unit files removed | yes | yes |
| nginx sites (`ipam`, `ipam-agent-tailnet`) removed, nginx reloaded | yes | yes |
| sudoers rules, apt hook and nmap capabilities removed | yes | yes |
| Code, `.env`, uploads in `/var/www/ipam` | kept | deleted |
| Database and its user | kept | dropped (local MariaDB only; an external database is left alone) |
| Let's Encrypt certificate | kept | deleted |
| `/etc/roxipam` | kept | deleted |
| Packages (nginx, PHP, MariaDB, nmap, certbot) | kept | kept |
| Earlier backups in `/root/ipam-backup-*`, installer logs | kept | kept |

After **keep data**, the panel is offline, but nothing is lost. Run the
installer again and choose **Repair** (or Upgrade) to bring it back exactly
as it was.

**Remove everything** asks you to type the domain to confirm. With a local database, if the final dump fails (for example because the password in `.env` is wrong), it stops before removing anything. Fix the cause, or pass `--no-backup` if you really want no dump. An external database is never dropped, so a failed dump there is only a warning.

![Typed confirmation](../assets/installer/x04-confirm-purge.png)

Unattended:

```bash
sudo bash /var/www/ipam/install.sh --uninstall --yes            # keep data
sudo bash /var/www/ipam/install.sh --uninstall --purge --yes    # remove everything
```

Packages stay installed because other things on the server may use them.
If nothing else needs them:

```bash
sudo apt purge nginx 'php*-fpm' mariadb-server nmap certbot && sudo apt autoremove
```

Removing a hand-made install, or one made with Docker, is covered in
[uninstalling](uninstalling.md).

## Installs made by hand

If ROXIPAM was set up by hand (from the README's bare-metal steps) before the
installer existed, the installer **adopts** it. Upgrade updates the code,
dependencies and schema and restarts the services, but leaves that install's
`.env`, nginx site, systemd units, database users and admin alone. Repair
fixes permissions and scan privileges and restarts the services. It also
writes the systemd units or nginx site only where the expected files are
missing. Uninstall is not offered, because the installer cannot know what is
safe to remove.
