<?php

declare(strict_types=1);

/*
 * Tenant administration from the command line (super-admin operations).
 *
 *   php bin/tenant.php list [--json]
 *   php bin/tenant.php create <slug> <name> [--domain <host> [--adopt-branding]] [--scan-any-target]
 *   php bin/tenant.php map <domain> --to <slug> [--primary]
 *   php bin/tenant.php unmap <domain> --to <slug> [--return-branding]
 *   php bin/tenant.php rename <slug> <name>
 *   php bin/tenant.php suspend|resume <slug>
 *   php bin/tenant.php super-admin add|remove <username>
 *   php bin/tenant.php super-admin list
 *   php bin/tenant.php node share|unshare <name> [--tenant <slug>]
 *   php bin/tenant.php node list [--json]
 *   php bin/tenant.php copy-settings --from <slug> --to <slug> <key>...
 *   php bin/tenant.php move-user <username> --to <slug>
 *   php bin/tenant.php move-node <name> --to <slug> [--from <slug>]
 *   php bin/tenant.php move-virtualizor <server name> --to <slug> [--from <slug>]
 *   php bin/tenant.php move-group <name> --to <slug> [--from <slug>]
 *   php bin/tenant.php move-subnet <name|id> --to <slug> [--from <slug>]
 *   php bin/tenant.php apply-plan <plan.json> [--reverse]
 *   php bin/tenant.php user reset-2fa <username>
 *
 * Every command that changes data runs in one transaction, takes --dry-run (do everything, print
 * the per-table counts, roll back), writes a platform audit entry (and one in each tenant it
 * touches), and changes nothing when run again. API keys and audit entries move with their
 * user. Moves stop with a list of cross-tenant conflicts before changing anything; three can be
 * resolved explicitly: --drop-cross-group-members, --clear-user-groups, --unlink-vps (or the
 * plan's "options"). Plans and the rules for what moves are described in docs/operations/tenant-split-example.md.
 */

require dirname(__DIR__) . '/bootstrap.php';

use App\Support\Audit;
use App\Support\Database;
use App\Support\Migrator;
use App\Support\Setup;
use App\Support\Tenant;
use App\Support\TenantMover;
use App\Support\TwoFactor;

$usage = <<<TXT
Usage:
  php bin/tenant.php list [--json]
  php bin/tenant.php create <slug> <name> [--domain <host> [--adopt-branding]] [--scan-any-target]
  php bin/tenant.php map <domain> --to <slug> [--primary]
  php bin/tenant.php unmap <domain> --to <slug> [--return-branding]
  php bin/tenant.php rename <slug> <name>
  php bin/tenant.php suspend|resume <slug>
  php bin/tenant.php super-admin add|remove|list [<username>]
  php bin/tenant.php node share|unshare <name> [--tenant <slug>]
  php bin/tenant.php node list [--json]
  php bin/tenant.php copy-settings --from <slug> --to <slug> <key>...
  php bin/tenant.php move-user|move-node|move-virtualizor|move-group|move-subnet <item> --to <slug> [--from <slug>]
  php bin/tenant.php apply-plan <plan.json> [--reverse]
  php bin/tenant.php user reset-2fa <username>     (removes TOTP, recovery codes and passkeys)
Options for every change: --dry-run
Conflict resolutions for moves: --drop-cross-group-members --clear-user-groups --unlink-vps

TXT;

const VALUED = ['domain', 'to', 'from', 'tenant'];

$args = [];
$opts = [];
$argvRest = array_slice($argv, 1);
for ($i = 0; $i < count($argvRest); $i++) {
    $a = $argvRest[$i];
    if (!str_starts_with($a, '--')) {
        $args[] = $a;
        continue;
    }
    $name = substr($a, 2);
    $value = true;
    if (str_contains($name, '=')) {
        [$name, $value] = explode('=', $name, 2);
    } elseif (in_array($name, VALUED, true)) {
        $value = $argvRest[++$i] ?? '';
    }
    $opts[$name] = $value;
}
$command = $args[0] ?? '';

if ($command === '' || isset($opts['help'])) {
    fwrite($command === '' ? STDERR : STDOUT, $usage);
    exit($command === '' ? 2 : 0);
}

Setup::cli('tenant');
if (Migrator::storedVersion() < 2) {
    fwrite(STDERR, "the database schema is older than this release; run php database/migrate.php first\n");
    exit(1);
}

$opt = static fn (string $k): ?string => isset($opts[$k]) && is_string($opts[$k]) && $opts[$k] !== '' ? $opts[$k] : null;
$need = static function (?string $v, string $what) use ($usage): string {
    if ($v === null || $v === '') {
        fwrite(STDERR, "missing {$what}\n" . $usage);
        exit(2);
    }
    return $v;
};

if ($command === 'node' && Migrator::storedVersion() < 3) {
    fwrite(STDERR, "shared scanner nodes need schema version 3; run php database/migrate.php first\n");
    exit(1);
}
if ($command === 'node' && ($args[1] ?? '') === 'list') {
    $rows = Tenant::system(static fn () => Database::all(
        'SELECT n.id, n.name, t.slug AS tenant, n.is_local, n.is_shared, n.enabled, n.last_heartbeat_at
         FROM scanner_nodes n JOIN tenants t ON t.id = n.tenant_id WHERE n.deleted_at IS NULL ORDER BY t.id, n.is_local DESC, n.name'
    ));
    if (isset($opts['json'])) {
        echo json_encode($rows, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n";
        exit(0);
    }
    printf("%-5s %-24s %-16s %-6s %-7s %-8s %s\n", 'id', 'name', 'tenant', 'local', 'shared', 'enabled', 'last heartbeat (UTC)');
    foreach ($rows as $r) {
        printf(
            "%-5d %-24s %-16s %-6s %-7s %-8s %s\n",
            $r['id'], $r['name'], $r['tenant'], $r['is_local'] ? 'yes' : '', $r['is_shared'] ? 'yes' : '', $r['enabled'] ? 'yes' : '', (string) ($r['last_heartbeat_at'] ?? 'never')
        );
    }
    exit(0);
}

if ($command === 'list' || ($command === 'super-admin' && ($args[1] ?? '') === 'list')) {
    if ($command === 'super-admin') {
        $rows = Tenant::system(static fn () => Database::all(
            'SELECT u.username, u.role, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.is_super_admin = 1 ORDER BY u.username'
        ));
        foreach ($rows as $r) {
            echo "{$r['username']}  ({$r['role']} in {$r['slug']})\n";
        }
        exit(0);
    }
    $rows = Tenant::system(static fn () => Database::all(
        "SELECT t.id, t.uuid, t.slug, t.name, t.is_default, t.status, t.scan_any_target, t.created_at,
                (SELECT COUNT(*) FROM users u WHERE u.tenant_id = t.id) AS users,
                (SELECT COUNT(*) FROM subnets s WHERE s.tenant_id = t.id) AS subnets,
                (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.tenant_id = t.id) AS ips,
                (SELECT COUNT(*) FROM scanner_nodes n WHERE n.tenant_id = t.id AND n.deleted_at IS NULL) AS nodes,
                (SELECT GROUP_CONCAT(d.domain ORDER BY d.is_primary DESC, d.domain SEPARATOR ',') FROM domains d WHERE d.tenant_id = t.id) AS domains
         FROM tenants t ORDER BY t.id"
    ));
    if (isset($opts['json'])) {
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
}

if ($command === 'user') {
    if (($args[1] ?? '') !== 'reset-2fa') {
        $need(null, 'reset-2fa');
    }
    if (Migrator::storedVersion() < 4) {
        fwrite(STDERR, "sign-in factors need schema version 4; run php database/migrate.php first\n");
        exit(1);
    }
    $username = $need($args[2] ?? null, 'username');
    $user = Tenant::system(static fn () => Database::get('SELECT id, tenant_id, username, is_super_admin FROM users WHERE username = ?', [$username]));
    if ($user === null) {
        fwrite(STDERR, "no user named '{$username}'\n");
        exit(1);
    }
    $dryRun = isset($opts['dry-run']);
    if ($dryRun) {
        $removed = Tenant::run((int) $user['tenant_id'], static fn (): array => [
            'totp' => (int) Database::scalar('SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND tenant_id = @tenant', [$user['id']]),
            'recovery_codes' => (int) Database::scalar('SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND tenant_id = @tenant', [$user['id']]),
            'passkeys' => (int) Database::scalar('SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ? AND tenant_id = @tenant', [$user['id']]),
        ]);
    } else {
        $removed = Database::transaction(static fn (): array => Tenant::run((int) $user['tenant_id'], static function () use ($user): array {
            $removed = TwoFactor::reset((int) $user['id']);
            if (array_sum($removed) > 0) {
                $details = $removed + ['via' => 'bin/tenant.php'];
                Audit::log(null, 'cli', 'auth.2fa_reset', $user['username'], $details);
                Tenant::system(static fn () => Audit::log(null, 'cli', 'auth.2fa_reset', $user['username'], $details + ['tenant_id' => (int) $user['tenant_id']]));
            }
            return $removed;
        }));
    }
    printf("%s%s: removed TOTP %d, recovery codes %d, passkeys %d%s\n", $dryRun ? 'DRY RUN ' : '', $user['username'], $removed['totp'], $removed['recovery_codes'], $removed['passkeys'], (int) $user['is_super_admin'] === 1 ? ' (super-admin)' : '');
    echo array_sum($removed) === 0 ? "no changes (no second factor set up)\n" : ($dryRun ? "dry run: rolled back, nothing changed\n" : "done: they sign in with their password and can set up 2FA again\n");
    exit(0);
}

$item = static fn (string $what) => $need($args[1] ?? null, $what);
$moveStep = static fn (string $op, string $key) => [['op' => $op, $key => $item($key === 'username' ? 'username' : 'name')]];

$plan = match ($command) {
    'create' => ['steps' => [[
        'op' => 'create', 'slug' => $item('slug'), 'name' => $need($args[2] ?? null, 'name'), 'domain' => $opt('domain'),
        'adopt_branding' => isset($opts['adopt-branding']), 'scan_any_target' => isset($opts['scan-any-target']),
    ]]],
    'map' => ['steps' => [['op' => 'map', 'domain' => $item('domain'), 'to' => $need($opt('to'), '--to'), 'primary' => isset($opts['primary'])]]],
    'unmap' => ['steps' => [['op' => 'unmap', 'domain' => $item('domain'), 'to' => $need($opt('to'), '--to'), 'return_branding' => isset($opts['return-branding'])]]],
    'rename' => ['steps' => [['op' => 'rename', 'slug' => $item('slug'), 'name' => $need($args[2] ?? null, 'name')]]],
    'suspend', 'resume' => ['steps' => [['op' => $command, 'slug' => $item('slug')]]],
    'super-admin' => ['steps' => [[
        'op' => match ($args[1] ?? '') { 'add' => 'super-admin-add', 'remove' => 'super-admin-remove', default => $need(null, 'add|remove|list') },
        'username' => $need($args[2] ?? null, 'username'),
    ]]],
    'node' => ['steps' => [array_filter([
        'op' => match ($args[1] ?? '') { 'share' => 'node-share', 'unshare' => 'node-unshare', default => $need(null, 'share|unshare|list') },
        'name' => $need($args[2] ?? null, 'node name'),
        'tenant' => $opt('tenant'),
    ], static fn ($v) => $v !== null)]],
    'copy-settings' => ['steps' => [['op' => 'copy-settings', 'from' => $need($opt('from'), '--from'), 'to' => $need($opt('to'), '--to'), 'keys' => array_slice($args, 1)]]],
    'move-user' => ['to' => $need($opt('to'), '--to'), 'steps' => $moveStep('move-user', 'username')],
    'move-node' => ['from' => $opt('from'), 'to' => $need($opt('to'), '--to'), 'steps' => $moveStep('move-node', 'name')],
    'move-virtualizor' => ['from' => $opt('from'), 'to' => $need($opt('to'), '--to'), 'steps' => $moveStep('move-virtualizor', 'name')],
    'move-group' => ['from' => $opt('from'), 'to' => $need($opt('to'), '--to'), 'steps' => $moveStep('move-group', 'name')],
    'move-subnet' => ['from' => $opt('from'), 'to' => $need($opt('to'), '--to'), 'steps' => [['op' => 'move-subnet', 'subnet' => $item('subnet')]]],
    'apply-plan' => null,
    default => null,
};

try {
    if ($command === 'apply-plan') {
        $plan = TenantMover::loadPlan($item('plan file'));
        if (isset($opts['reverse'])) {
            $plan = TenantMover::reversePlan($plan);
        }
    } elseif ($plan === null) {
        fwrite(STDERR, "unknown command '{$command}'\n" . $usage);
        exit(2);
    }
    $plan['description'] ??= 'bin/tenant.php ' . implode(' ', array_slice($argv, 1));
    $resolutions = [];
    foreach (array_keys(TenantMover::RESOLUTIONS) as $k) {
        if (isset($opts[str_replace('_', '-', $k)])) {
            $resolutions[$k] = true;
        }
    }
    $dryRun = isset($opts['dry-run']);
    if ($dryRun) {
        echo "DRY RUN: every change below is rolled back\n";
    }
    $out = static function (string $line): void {
        echo $line, "\n";
    };
    $result = Tenant::system(static fn () => (new TenantMover($out))->apply($plan, $dryRun, $resolutions));
} catch (Throwable $e) {
    fwrite(STDERR, $e->getMessage() . "\n");
    exit(1);
}

foreach ($result['notes'] as $note) {
    echo "note: {$note}\n";
}
if (!$result['changed']) {
    echo "no changes (already applied)\n";
    exit(0);
}
printf("%-8s %-26s %8s\n", 'change', 'table', 'rows');
foreach ($result['counts'] as $kind => $tables) {
    ksort($tables);
    foreach ($tables as $table => $n) {
        if ($n > 0) {
            printf("%-8s %-26s %8d\n", $kind, $table, $n);
        }
    }
}
echo $dryRun ? "dry run: rolled back, nothing changed\n" : "done\n";
exit(0);
