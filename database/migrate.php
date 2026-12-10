<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Setup;

if (in_array('--help', $argv, true) || in_array('-h', $argv, true)) {
    fwrite(STDOUT, <<<TXT
    Usage: php database/migrate.php [--schema-only]

    Creates the database when it is missing (if the DB user may), applies
    database/schema.sql and every column/index change, then seeds the default
    settings, tags and sensitive-port rules. Idempotent: safe to re-run.

    The app runs the same steps by itself on the first request (or worker /
    ping-monitor start) after a deploy, so this is an optional pre-step that
    shows the output and fails early. It never creates a user: the first admin
    comes from the /setup page or install.sh.

      --schema-only   apply the schema without seeding; the version is not
                      recorded, so the app still completes the seeding itself.

    TXT);
    exit(0);
}

exit(Setup::migrateCli(!in_array('--schema-only', $argv, true)));
