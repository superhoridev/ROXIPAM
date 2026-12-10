<?php

declare(strict_types=1);

/*
 * Tenant administration from the command line.
 *
 *   php bin/tenant.php list [--json]
 *   php bin/tenant.php create <slug> <name> [--scan-any-target]
 *
 * create inserts a non-default tenant and seeds it like /setup seeds the first one (default
 * tenant settings, tags and sensitive-port rules) in one transaction. It gets no scanner node,
 * RIPE Atlas stays off, and unless --scan-any-target it may only scan inside its own subnets.
 * The tenant has no users and no domain yet. Running it again for an existing slug changes
 * nothing and exits 1.
 */

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Audit;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Setup;
use App\Support\Tenant;
use App\Support\Tenants;

$usage = <<<TXT
Usage:
  php bin/tenant.php list [--json]
  php bin/tenant.php create <slug> <name> [--scan-any-target]

TXT;

$args = array_values(array_filter(array_slice($argv, 1), static fn (string $a) => !str_starts_with($a, '--')));
$flags = array_values(array_filter(array_slice($argv, 1), static fn (string $a) => str_starts_with($a, '--')));
$command = $args[0] ?? '';

if ($command === '' || in_array('--help', $flags, true)) {
    fwrite($command === '' ? STDERR : STDOUT, $usage);
    exit($command === '' ? 2 : 0);
}

Setup::cli('tenant');
if (Migrator::storedVersion() < 2) {
    fwrite(STDERR, "the database schema is older than this release; run php database/migrate.php first\n");
    exit(1);
}

switch ($command) {
    case 'list':
        $rows = Tenant::system(static fn () => Database::all(
            "SELECT t.id, t.slug, t.name, t.is_default, t.status, t.scan_any_target, t.created_at,
                    (SELECT COUNT(*) FROM users u WHERE u.tenant_id = t.id) AS users,
                    (SELECT COUNT(*) FROM subnets s WHERE s.tenant_id = t.id) AS subnets,
                    (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.tenant_id = t.id) AS ips,
                    (SELECT COUNT(*) FROM scanner_nodes n WHERE n.tenant_id = t.id AND n.deleted_at IS NULL) AS nodes,
                    (SELECT GROUP_CONCAT(d.domain ORDER BY d.is_primary DESC, d.domain SEPARATOR ',') FROM domains d WHERE d.tenant_id = t.id) AS domains
             FROM tenants t ORDER BY t.id"
        ));
        if (in_array('--json', $flags, true)) {
            echo json_encode($rows, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n";
            exit(0);
        }
        printf("%-4s %-16s %-24s %-8s %-9s %-8s %5s %7s %6s %5s  %s\n", 'id', 'slug', 'name', 'default', 'status', 'scan-any', 'users', 'subnets', 'ips', 'nodes', 'domains');
        foreach ($rows as $r) {
            printf(
                "%-4d %-16s %-24s %-8s %-9s %-8s %5d %7d %6d %5d  %s\n",
                $r['id'], $r['slug'], mb_strimwidth((string) $r['name'], 0, 24), $r['is_default'] ? 'yes' : '', $r['status'],
                $r['scan_any_target'] ? 'yes' : '', $r['users'], $r['subnets'], $r['ips'], $r['nodes'], (string) ($r['domains'] ?? '')
            );
        }
        exit(0);

    case 'create':
        $slug = (string) ($args[1] ?? '');
        $name = trim((string) ($args[2] ?? ''));
        if ($slug === '' || $name === '') {
            fwrite(STDERR, $usage);
            exit(2);
        }
        if (!Tenants::validSlug($slug)) {
            fwrite(STDERR, "invalid slug '{$slug}': use lowercase letters, digits and dashes (up to 64)\n");
            exit(2);
        }
        if (mb_strlen($name) > 191) {
            fwrite(STDERR, "name too long (191 characters at most)\n");
            exit(2);
        }
        if (Tenant::defaultIdOrNull() === null) {
            fwrite(STDERR, "no default tenant yet: create the first admin with /setup or bin/create-admin.php first\n");
            exit(1);
        }
        $existing = Tenant::system(static fn () => Database::get('SELECT id, name FROM tenants WHERE slug = ?', [$slug]));
        if ($existing) {
            fwrite(STDERR, "tenant '{$slug}' already exists (id {$existing['id']}, {$existing['name']}); nothing changed\n");
            exit(1);
        }
        $scanAny = in_array('--scan-any-target', $flags, true);
        $id = Database::transaction(static function () use ($slug, $name, $scanAny): int {
            $id = Tenants::create($name, false, $scanAny, null, $slug);
            Tenants::bootstrap($id, false);
            return $id;
        });
        Tenant::system(static fn () => Audit::log(null, 'cli', 'tenant.create', $slug, ['id' => $id, 'name' => $name, 'scan_any_target' => $scanAny]));
        echo "created tenant '{$slug}' (id {$id}, {$name})" . ($scanAny ? ', may scan any target' : '') . "\n";
        exit(0);

    default:
        fwrite(STDERR, "unknown command '{$command}'\n" . $usage);
        exit(2);
}
