<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Setup;

if (in_array('--help', $argv, true) || in_array('-h', $argv, true)) {
    fwrite(STDOUT, <<<TXT
    Usage: php database/migrate.php [--schema-only | --down 17 | --down 16 | --down 15 | --down 14 | --down 13 | --down 12 | --down 11 | --down 10 | --down 9 | --down 8 | --down 7 | --down 6 | --down 5 | --down 4 | --down 3 | --down 2 | --down 1]

    Creates the database when it is missing (if the DB user may), applies
    database/schema.sql and every column/index change, then seeds the default
    settings, tags and sensitive-port rules. Idempotent: safe to re-run.
    When .env has no APP_KEY (the key that encrypts TOTP secrets), it appends a
    new one to .env.

    The app runs the same steps by itself on the first request (or worker /
    ping-monitor start) after a deploy, so this is an optional pre-step that
    shows the output and fails early. It never creates a user: the first admin
    comes from the /setup page or install.sh.

      --schema-only   apply the schema without seeding; the version is not
                      recorded, so the app still completes the seeding itself.
      --down 17       reverse schema version 18 (UUIDs of tenants and users) back to
                      version 17: drops both uuid columns. Migrating up again
                      gives every tenant and user a new UUID.
      --down 16       reverse schema version 17 (single sign-on) back to
                      version 16: drops every organisation's providers, the
                      account links and the password sign-in setting.
                      Accounts without a password cannot sign in until an
                      admin sets one.
      --down 15       reverse schema version 16 (daemon heartbeats, ping
                      history retention index and settings) back to version 15
      --down 14       reverse schema version 15 (notification delivery) back
                      to version 14: drops what still waits to go out, the
                      delivery log and the tenants' delivery settings.
      --down 13       reverse schema version 14 (reservation expiry, address
                      requests, per-subnet scan schedules) back to version 13:
                      reservations lose their end date, every address request
                      is deleted and every subnet follows the organisation's
                      scan schedule again.
      --down 12       reverse schema version 13 (account and access) back to
                      version 12: drops the list of sessions and the sign-in
                      policy and deletes revoked API keys (live keys stay)
      --down 11       reverse schema version 12 (services inventory) back to
                      version 11: drops the Inventory and Certificates data
                      and the change and certificate alert settings. Each
                      address keeps its open ports.
      --down 7        reverse schema version 8 (guest-aware alerting) back to
                      version 7: drops each IP's last guest alert condition,
                      the guest and power state stored on notifications, and
                      the tenants' stopped-guest alert setting.
      --down 6        reverse schema version 7 (hypervisor guest features) back
                      to version 6: drops the per-server power and console
                      switches, the guest notes (Virtualizor notes are kept
                      only in ROXIPAM and are lost) and the stats cache.
      --down 5        reverse schema version 6 (Virtualizor servers from the
                      database only) back to version 5: brings back
                      virtualizor_servers.env_slot and puts the servers that
                      came from .env slots back on their slot.
      --down 4        reverse schema version 5 (Proxmox VE) back to version 4.
                      Refuses while a Proxmox server exists: remove them on
                      the Proxmox VE page first. Virtualizor is untouched.
      --down 3        reverse schema version 4 (sign-in factors) back to version
                      3: drops every TOTP enrolment, recovery code and passkey,
                      and the sign-in throttle. Users sign in with a password only.
      --down 2        reverse schema version 3 (shared scanner nodes) back to
                      version 2: every shared node is unshared first, which
                      fails other tenants' queued and running work on it.
      --down 1        reverse to version 1 (also undoes version 2, tenants). It
                      refuses while a tenant other than the default owns rows.
                      Stop the web server and daemons first, and check out the
                      previous release right after: the next request or daemon
                      start on this code would migrate up again.

    TXT);
    exit(0);
}

$down = array_search('--down', $argv, true);
if ($down !== false) {
    $target = $argv[$down + 1] ?? '';
    if (!ctype_digit($target)) {
        fwrite(STDERR, "--down needs the target schema version, e.g. --down 4\n");
        exit(2);
    }
    exit(Setup::migrateDownCli((int) $target));
}

exit(Setup::migrateCli(!in_array('--schema-only', $argv, true)));
