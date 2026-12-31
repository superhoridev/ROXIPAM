<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Sql;
use App\Support\Tenant;
use App\Support\TenantMover;
use App\Support\Tenants;
use RuntimeException;

/**
 * Super-admin: the tenants, switching the tenant the session acts in, and the platform operations
 * of bin/tenant.php (create, rename, suspend, resume, the scan target policy, moving data between
 * tenants) run through the same TenantMover, audited under the super-admin's name.
 */
final class TenantController
{
    /** Item kinds a move can carry: request key => [step op, table, name column]. */
    private const MOVABLE = [
        'subnets' => ['move-subnet', 'subnets', 'name'],
        'users' => ['move-user', 'users', 'username'],
        'nodes' => ['move-node', 'scanner_nodes', 'name'],
        'virtualizor' => ['move-virtualizor', 'virtualizor_servers', 'name'],
        'groups' => ['move-group', 'ip_groups', 'name'],
    ];

    public function index(): void
    {
        Auth::requireSuperAdmin();
        Http::json(['tenants' => self::listTenants(), 'acting_tenant_id' => Tenant::id(), 'home_tenant_id' => Auth::homeTenantId(), 'host_tenant_id' => Tenant::hostId()]);
    }

    public function switch(): void
    {
        Auth::requireSuperAdmin();
        if (Auth::viaApiKey()) {
            Http::error('API keys choose their tenant with the X-Tenant header', 400);
        }
        $ref = Http::input('tenant_id') ?? Http::input('slug');
        $target = is_numeric($ref) ? Tenant::find((int) $ref) : (is_string($ref) && $ref !== '' ? Tenant::findBySlug($ref) : null);
        if ($target === null) {
            Http::error('Tenant not found', 404);
        }
        $from = Tenant::id();
        $details = ['from' => $from, 'to' => $target['id'], 'slug' => $target['slug'], 'super_admin' => true];
        Tenant::system(static fn () => Audit::log(Auth::id(), Auth::username(), 'tenant.switch', $target['slug'], $details));
        Auth::switchTenant($target['id']);
        Audit::log(Auth::id(), Auth::username(), 'tenant.switch', $target['slug'], $details);
        Http::json(['ok' => true, 'tenant' => ['id' => $target['id'], 'slug' => $target['slug'], 'name' => $target['name'], 'status' => $target['status']]]);
    }

    /** POST /api/tenants {name, slug?, domain?, scan_any_target?}: a new, seeded tenant. */
    public function store(): void
    {
        Auth::requireSuperAdmin();
        $name = trim((string) (Http::input('name') ?? ''));
        $slug = strtolower(trim((string) (Http::input('slug') ?? '')));
        $slug = $slug === '' ? Tenants::slugFor($name) : $slug;
        $domain = trim((string) (Http::input('domain') ?? ''));
        if ($name === '' || mb_strlen($name) > 191) {
            Http::error('A tenant name has 1 to 191 characters', 400);
        }
        if (!Tenants::validSlug($slug)) {
            Http::error('The slug takes lowercase letters, digits and dashes (up to 64)', 400);
        }
        if (Tenant::findBySlug($slug) !== null) {
            Http::error("A tenant with the slug '{$slug}' already exists", 409);
        }
        if ($domain !== '' && Tenant::system(static fn () => Database::scalar('SELECT 1 FROM domains WHERE domain = ?', [\App\Support\Branding::normalizeDomain($domain)])) !== null) {
            Http::error('That domain is already mapped; move it on the Domains page', 409);
        }
        self::plan(['steps' => [[
            'op' => 'create', 'slug' => $slug, 'name' => $name, 'domain' => $domain !== '' ? $domain : null,
            'scan_any_target' => (bool) Http::input('scan_any_target', false),
        ]]], false, 400);
        Http::json(['ok' => true, 'tenant' => self::one((int) Tenant::findBySlug($slug)['id'])], 201);
    }

    /** PUT /api/tenants/{id} {name?, scan_any_target?} */
    public function update(string $id): void
    {
        Auth::requireSuperAdmin();
        $t = self::findOr404($id);
        $name = Http::input('name');
        if ($name !== null) {
            $name = trim((string) $name);
            if ($name === '' || mb_strlen($name) > 191) {
                Http::error('A tenant name has 1 to 191 characters', 400);
            }
            self::plan(['steps' => [['op' => 'rename', 'slug' => $t['slug'], 'name' => $name]]], false, 400);
        }
        $scanAny = Http::input('scan_any_target');
        if ($scanAny !== null) {
            $on = filter_var($scanAny, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
            if ($on === null) {
                Http::error('scan_any_target is true or false', 400);
            }
            $was = (int) Tenant::system(static fn () => Database::scalar('SELECT scan_any_target FROM tenants WHERE id = ?', [$t['id']])) === 1;
            if ($was !== $on) {
                $details = ['slug' => $t['slug'], 'from' => $was, 'to' => $on];
                Tenant::system(static function () use ($t, $on, $details): void {
                    Database::run('UPDATE tenants SET scan_any_target = ? WHERE id = ?', [$on ? 1 : 0, $t['id']]);
                    Audit::log(Auth::id(), Auth::username(), 'tenant.scan_policy', $t['slug'], $details);
                });
                Tenant::run($t['id'], static fn () => Audit::log(Auth::id(), Auth::username(), 'tenant.scan_policy', $t['slug'], $details));
            }
        }
        Http::json(['ok' => true, 'tenant' => self::one($t['id'])]);
    }

    public function suspend(string $id): void
    {
        $this->status($id, 'suspend');
    }

    public function resume(string $id): void
    {
        $this->status($id, 'resume');
    }

    /** GET /api/tenants/{id}/movable: what a move out of this tenant can pick. */
    public function movable(string $id): void
    {
        Auth::requireSuperAdmin();
        $t = self::findOr404($id);
        Http::json(Tenant::system(static fn () => [
            'tenant' => ['id' => $t['id'], 'slug' => $t['slug'], 'name' => $t['name']],
            'subnets' => Database::all(
                'SELECT s.id, s.name, s.cidr, (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.tenant_id = s.tenant_id AND ia.subnet_id = s.id) AS ips
                 FROM subnets s WHERE s.tenant_id = ? ORDER BY s.name',
                [$t['id']]
            ),
            'users' => Database::all('SELECT id, username AS name, role, is_super_admin FROM users WHERE tenant_id = ? ORDER BY username', [$t['id']]),
            'nodes' => Database::all('SELECT id, name, is_local FROM scanner_nodes WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY name', [$t['id']]),
            'virtualizor' => Database::all('SELECT id, name, host FROM virtualizor_servers WHERE tenant_id = ? ORDER BY name', [$t['id']]),
            'groups' => Database::all(
                'SELECT g.id, g.name, (SELECT COUNT(*) FROM ip_group_members m WHERE m.tenant_id = g.tenant_id AND m.group_id = g.id) AS members
                 FROM ip_groups g WHERE g.tenant_id = ? ORDER BY g.name',
                [$t['id']]
            ),
        ]));
    }

    /**
     * POST /api/tenants/move {from, to, subnets[], users[], nodes[], virtualizor[], groups[], options{}, dry_run}
     * Moves the picked items (ids in `from`) and everything hanging off them into `to`, in one
     * transaction. dry_run does the whole move and rolls it back, so its counts are exact.
     * Conflicts answer 409 with the list, and nothing changes.
     */
    public function move(): void
    {
        Auth::requireSuperAdmin();
        $from = self::findOr404((string) Http::input('from', ''), 'Source tenant');
        $to = self::findOr404((string) Http::input('to', ''), 'Destination tenant');
        if ($from['id'] === $to['id']) {
            Http::error('Pick two different tenants', 400);
        }
        $steps = [];
        foreach (self::MOVABLE as $key => [$op, $table, $col]) {
            $ids = Http::input($key, []);
            if (!is_array($ids)) {
                Http::error("{$key} is a list of ids", 400);
            }
            foreach (array_unique(array_map('intval', $ids)) as $itemId) {
                $row = Tenant::system(static fn () => Database::get("SELECT id, `{$col}` AS name FROM `{$table}` WHERE id = ? AND tenant_id = ?", [$itemId, $from['id']]));
                if ($row === null) {
                    Http::error("No such item in {$key} of '{$from['slug']}': {$itemId}", 404);
                }
                $steps[] = match ($op) {
                    'move-subnet' => ['op' => $op, 'subnet' => (string) $row['id']],
                    'move-user' => ['op' => $op, 'username' => (string) $row['name']],
                    default => ['op' => $op, 'name' => (string) $row['name']],
                };
            }
        }
        if (!$steps) {
            Http::error('Pick at least one item to move', 400);
        }
        $options = [];
        foreach ((array) Http::input('options', []) as $k => $v) {
            if (!isset(TenantMover::RESOLUTIONS[$k])) {
                Http::error("Unknown option '{$k}'", 400);
            }
            if (filter_var($v, FILTER_VALIDATE_BOOL)) {
                $options[$k] = true;
            }
        }
        $dryRun = filter_var(Http::input('dry_run', true), FILTER_VALIDATE_BOOL);
        $plan = [
            'description' => 'Web move by ' . Auth::username() . ' from ' . $from['slug'] . ' to ' . $to['slug'],
            'from' => $from['slug'], 'to' => $to['slug'], 'options' => $options, 'steps' => $steps,
        ];
        [$result, $log] = self::plan($plan, $dryRun, 409);
        Http::json([
            'ok' => true, 'dry_run' => $dryRun, 'changed' => $result['changed'], 'counts' => $result['counts'],
            'notes' => $result['notes'], 'log' => $log,
            'from' => ['id' => $from['id'], 'slug' => $from['slug'], 'name' => $from['name']],
            'to' => ['id' => $to['id'], 'slug' => $to['slug'], 'name' => $to['name']],
            'resolutions' => TenantMover::RESOLUTIONS,
        ]);
    }

    /** GET /api/platform/audit: platform events (audit_log.tenant_id IS NULL), newest first. */
    public function audit(): void
    {
        Auth::requireSuperAdmin();
        $limit = Sql::limit(Http::query('limit'), 50, 200);
        $offset = Sql::offset(Http::query('offset'));
        Http::json(Tenant::system(static fn () => [
            'total' => (int) Database::scalar('SELECT COUNT(*) FROM audit_log WHERE tenant_id IS NULL'),
            'logs' => Database::all('SELECT id, user_id, username, action, target, details, created_at FROM audit_log WHERE tenant_id IS NULL ORDER BY id DESC LIMIT ? OFFSET ?', [$limit, $offset]),
        ]));
    }

    private function status(string $id, string $op): void
    {
        Auth::requireSuperAdmin();
        $t = self::findOr404($id);
        self::plan(['steps' => [['op' => $op, 'slug' => $t['slug']]]], false, 400);
        Http::json(['ok' => true, 'tenant' => self::one($t['id'])]);
    }

    /**
     * Runs a TenantMover plan as the signed-in super-admin. A refusal answers $status with the
     * mover's message and, for conflicts, the list of them.
     *
     * @param array<string, mixed> $plan
     * @return array{0: array{counts: array<string, array<string, int>>, notes: list<string>, changed: bool}, 1: list<string>}
     */
    public static function plan(array $plan, bool $dryRun, int $status): array
    {
        $log = [];
        $actor = ['id' => (int) Auth::id(), 'username' => (string) Auth::username()];
        try {
            $result = Tenant::system(static fn () => (new TenantMover(static function (string $line) use (&$log): void {
                $log[] = $line;
            }, $actor))->apply($plan, $dryRun));
        } catch (\PDOException $e) {
            throw $e;
        } catch (RuntimeException $e) {
            $lines = array_values(array_filter(array_map('trim', explode("\n", $e->getMessage()))));
            $head = array_shift($lines) ?? 'The operation was refused';
            $items = array_map(static fn (string $l) => ltrim($l, '- '), $lines);
            Http::json(['error' => $head . ($items ? ' ' . implode('; ', $items) : ''), 'reason' => $head, 'conflicts' => $items, 'log' => $log, 'resolutions' => TenantMover::RESOLUTIONS], $status);
        }
        return [$result, $log];
    }

    /** @return array{id: int, slug: string, name: string, status: string, is_default: int} */
    private static function findOr404(string $id, string $what = 'Tenant'): array
    {
        $t = ctype_digit($id) ? Tenant::find((int) $id) : null;
        if ($t === null) {
            Http::error("{$what} not found", 404);
        }
        return $t;
    }

    private static function one(int $id): ?array
    {
        foreach (self::listTenants() as $t) {
            if ($t['id'] === $id) {
                return $t;
            }
        }
        return null;
    }

    /** @return list<array<string, mixed>> */
    private static function listTenants(): array
    {
        $rows = Tenant::system(static fn () => Database::all(
            "SELECT t.id, t.uuid, t.slug, t.name, t.is_default, t.status, t.scan_any_target, t.created_at,
                    (SELECT COUNT(*) FROM users u WHERE u.tenant_id = t.id) AS users,
                    (SELECT COUNT(*) FROM subnets s WHERE s.tenant_id = t.id) AS subnets,
                    (SELECT COUNT(*) FROM ip_addresses ia WHERE ia.tenant_id = t.id) AS ips,
                    (SELECT COUNT(*) FROM scanner_nodes n WHERE n.tenant_id = t.id AND n.deleted_at IS NULL) AS nodes,
                    (SELECT GROUP_CONCAT(d.domain ORDER BY d.is_primary DESC, d.domain SEPARATOR ',') FROM domains d WHERE d.tenant_id = t.id) AS domains
             FROM tenants t ORDER BY t.is_default DESC, t.name"
        ));
        return array_map(static fn (array $r): array => [
            'id' => (int) $r['id'], 'uuid' => $r['uuid'], 'slug' => $r['slug'], 'name' => $r['name'], 'is_default' => (int) $r['is_default'] === 1,
            'status' => $r['status'], 'scan_any_target' => (int) $r['scan_any_target'] === 1, 'created_at' => $r['created_at'],
            'users' => (int) $r['users'], 'subnets' => (int) $r['subnets'], 'ips' => (int) $r['ips'],
            'nodes' => (int) $r['nodes'], 'domains' => $r['domains'] !== null ? explode(',', (string) $r['domains']) : [],
        ], $rows);
    }
}
