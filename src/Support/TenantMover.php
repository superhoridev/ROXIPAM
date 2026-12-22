<?php

declare(strict_types=1);

namespace App\Support;

use App\Scanner\Nodes;
use RuntimeException;
use Throwable;

/**
 * Platform operations on tenants for bin/tenant.php: create, map and unmap domains, adopt or
 * return a domain's branding, rename, suspend, promote super-admins, copy settings, share or
 * unshare scanner nodes, and move
 * users, nodes, Virtualizor servers, IP groups and subnets (with everything hanging off them)
 * from one tenant to another.
 *
 * A plan is a list of steps (see docs/operations/tenant-split-example.md). apply() runs a whole plan in one transaction:
 * the steps run in order, except that every move-* step runs together, as one batch, at the
 * position of the first one. The batch first resolves the items, then works out everything that
 * moves with them, then checks for cross-tenant references and stops with a list of conflicts
 * before it changes anything. A dry run does all the work and rolls it back, so its counts are
 * exact. Items already in the destination are skipped, so a second run changes nothing.
 *
 * Every statement here is cross-tenant by nature; apply() requires Tenant::system(). Moves run
 * with FOREIGN_KEY_CHECKS off (the composite FKs cannot follow a group and its member IPs moving
 * at once), and before commit every foreign key and every app-level same-tenant reference is
 * re-checked; any new orphan or cross-tenant reference rolls the whole plan back.
 */
final class TenantMover
{
    /** Conflict resolutions a plan (options) or the CLI (--flag) can opt into. */
    public const RESOLUTIONS = [
        'drop_cross_group_members' => 'remove group memberships whose group and IP end up in different tenants',
        'clear_user_groups'        => 'clear users.group_id where the user and the group end up in different tenants',
        'unlink_vps'               => 'clear the Virtualizor link on IPs whose server ends up in another tenant',
    ];

    private const MOVE_OPS = ['move-user', 'move-node', 'move-virtualizor', 'move-group', 'move-subnet'];
    private const ACTIVE_JOB = ['pending', 'running', 'reconciling'];
    private const DONE_ASSIGNMENT = ['completed', 'failed', 'cancelled', 'timeout'];
    private const SYSTEM_ROLES = ['admin', 'operator', 'viewer', 'client'];

    /** @var array<string, array<string, int>> kind => table => rows */
    private array $counts = [];
    /** @var list<string> */
    private array $notes = [];
    /** @var list<array{0: string, 1: string}> files to copy after the statements succeed: [from, to] */
    private array $files = [];
    private bool $dryRun = false;

    /**
     * @param callable(string): void $out
     * @param array{id: int, username: string}|null $actor who the audit entries name (the CLI when null)
     */
    public function __construct(private $out, private ?array $actor = null)
    {
    }

    // ---- plans --------------------------------------------------------------------------------

    /** @return array<string, mixed> */
    public static function loadPlan(string $file): array
    {
        $raw = @file_get_contents($file);
        if ($raw === false) {
            throw new RuntimeException("cannot read plan file {$file}");
        }
        $plan = json_decode($raw, true);
        if (!is_array($plan) || !isset($plan['steps']) || !is_array($plan['steps'])) {
            throw new RuntimeException("{$file}: a plan is a JSON object with a \"steps\" list");
        }
        foreach ($plan['steps'] as $i => $step) {
            if (!is_array($step) || !is_string($step['op'] ?? null)) {
                throw new RuntimeException("{$file}: step " . ($i + 1) . ' has no "op"');
            }
        }
        return $plan;
    }

    /**
     * The plan that undoes $plan: every move goes back to the plan's source tenant, each create
     * becomes an unmap of its domain back to the source with the branding returned, settings and
     * ports copies are left alone (the emptied tenant keeps them), and promotions flip.
     *
     * @param array<string, mixed> $plan
     * @return array<string, mixed>
     */
    public static function reversePlan(array $plan): array
    {
        $from = $plan['from'] ?? null;
        $to = $plan['to'] ?? null;
        if (!is_string($from) || !is_string($to)) {
            throw new RuntimeException('only a plan with top-level "from" and "to" can be reversed');
        }
        $moves = [];
        $after = [];
        foreach ($plan['steps'] as $step) {
            $op = $step['op'];
            if (in_array($op, self::MOVE_OPS, true)) {
                unset($step['expect']);
                $step['to'] = $from;
                $moves[] = $step;
            } elseif ($op === 'create' && !empty($step['domain'])) {
                $after[] = ['op' => 'unmap', 'domain' => $step['domain'], 'to' => $from, 'return_branding' => !empty($step['adopt_branding'])];
            } elseif ($op === 'super-admin-add') {
                $after[] = ['op' => 'super-admin-remove'] + $step;
            } elseif ($op === 'super-admin-remove') {
                $after[] = ['op' => 'super-admin-add'] + $step;
            } elseif ($op === 'node-share' || $op === 'node-unshare') {
                $after[] = ['op' => $op === 'node-share' ? 'node-unshare' : 'node-share'] + $step;
            }
        }
        return [
            'description' => 'Reverse of: ' . ($plan['description'] ?? 'plan'),
            'from' => $to,
            'to' => $from,
            'options' => $plan['options'] ?? [],
            'steps' => array_merge($moves, $after),
        ];
    }

    /**
     * Runs $plan in one transaction (rolled back when $dryRun) and returns the counts.
     *
     * @param array<string, mixed> $plan
     * @param array<string, bool> $resolutions extra conflict resolutions from the command line
     * @return array{counts: array<string, array<string, int>>, notes: list<string>, changed: bool}
     */
    public function apply(array $plan, bool $dryRun, array $resolutions = []): array
    {
        if (!Tenant::isSystem()) {
            throw new RuntimeException('TenantMover runs inside Tenant::system()');
        }
        $this->dryRun = $dryRun;
        $this->counts = [];
        $this->notes = [];
        $this->files = [];
        $options = array_merge(array_map('boolval', (array) ($plan['options'] ?? [])), $resolutions);
        foreach (array_keys($options) as $k) {
            if (!isset(self::RESOLUTIONS[$k])) {
                throw new RuntimeException("unknown option '{$k}' (known: " . implode(', ', array_keys(self::RESOLUTIONS)) . ')');
            }
        }

        $pdo = Database::connection();
        $pdo->beginTransaction();
        Database::exec('SET FOREIGN_KEY_CHECKS = 0');
        try {
            $before = $this->integrity();
            $movesDone = false;
            foreach ($plan['steps'] as $step) {
                if (in_array($step['op'], self::MOVE_OPS, true)) {
                    if (!$movesDone) {
                        $movesDone = true;
                        $this->moveBatch(
                            array_values(array_filter($plan['steps'], static fn ($s) => in_array($s['op'], self::MOVE_OPS, true))),
                            $plan['from'] ?? null,
                            $plan['to'] ?? null,
                            $options,
                            (string) ($plan['description'] ?? '')
                        );
                    }
                    continue;
                }
                $this->platformStep($step, $plan);
            }
            $after = $this->integrity();
            $broken = [];
            foreach ($after as $check => $n) {
                if ($n > ($before[$check] ?? 0)) {
                    $broken[] = "{$check}: {$n} (was " . ($before[$check] ?? 0) . ')';
                }
            }
            if ($broken) {
                throw new RuntimeException("integrity check failed, nothing was changed:\n  " . implode("\n  ", $broken));
            }
            foreach ($this->files as [$from, $to]) {
                if (!$dryRun && !is_file($to) && !@copy($from, $to)) {
                    throw new RuntimeException("could not copy {$from} to {$to}");
                }
            }
            if ($dryRun) {
                $pdo->rollBack();
            } else {
                $pdo->commit();
            }
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        } finally {
            Database::exec('SET FOREIGN_KEY_CHECKS = 1');
        }
        $changed = false;
        foreach ($this->counts as $tables) {
            if (array_sum($tables) > 0) {
                $changed = true;
            }
        }
        return ['counts' => $this->counts, 'notes' => $this->notes, 'changed' => $changed];
    }

    // ---- platform steps -----------------------------------------------------------------------

    /** @param array<string, mixed> $step @param array<string, mixed> $plan */
    private function platformStep(array $step, array $plan): void
    {
        $op = $step['op'];
        switch ($op) {
            case 'create':
                $this->create(
                    self::str($step, 'slug'),
                    self::str($step, 'name'),
                    isset($step['domain']) ? (string) $step['domain'] : null,
                    !empty($step['adopt_branding']),
                    !empty($step['scan_any_target'])
                );
                return;
            case 'map':
                $this->map(self::str($step, 'domain'), $this->tenant(self::str($step, 'to', $plan['to'] ?? null)), !empty($step['primary']));
                return;
            case 'unmap':
                $this->unmap(self::str($step, 'domain'), $this->tenant(self::str($step, 'to', $plan['from'] ?? null)), !empty($step['return_branding']));
                return;
            case 'rename':
                $t = $this->tenant(self::str($step, 'slug'));
                $name = self::str($step, 'name');
                if ($t['name'] !== $name) {
                    $this->count('updated', 'tenants', Database::run('UPDATE tenants SET name = ? WHERE id = ?', [$name, $t['id']])->changes);
                    $this->audit(null, 'tenant.rename', $t['slug'], ['from' => $t['name'], 'to' => $name]);
                }
                return;
            case 'suspend':
            case 'resume':
                $t = $this->tenant(self::str($step, 'slug'));
                $status = $op === 'suspend' ? 'suspended' : 'active';
                if ($op === 'suspend' && $t['is_default']) {
                    throw new RuntimeException("'{$t['slug']}' is the default tenant and cannot be suspended");
                }
                if ($t['status'] !== $status) {
                    $this->count('updated', 'tenants', Database::run('UPDATE tenants SET status = ? WHERE id = ?', [$status, $t['id']])->changes);
                    $this->audit(null, 'tenant.' . $op, $t['slug'], []);
                }
                return;
            case 'super-admin-add':
            case 'super-admin-remove':
                $this->superAdmin(self::str($step, 'username'), $op === 'super-admin-add');
                return;
            case 'node-share':
            case 'node-unshare':
                $this->shareNode(self::str($step, 'name'), isset($step['tenant']) ? $this->tenant(self::str($step, 'tenant')) : null, $op === 'node-share');
                return;
            case 'copy-settings':
                $this->copySettings(
                    $this->tenant(self::str($step, 'from', $plan['from'] ?? null)),
                    $this->tenant(self::str($step, 'to', $plan['to'] ?? null)),
                    array_map('strval', (array) ($step['keys'] ?? []))
                );
                return;
            case 'copy-custom-ports':
                $from = $this->tenant(self::str($step, 'from', $plan['from'] ?? null));
                $to = $this->tenant(self::str($step, 'to', $plan['to'] ?? null));
                $n = Database::run(
                    'INSERT IGNORE INTO custom_ports (tenant_id, port, service, product, created_at)
                     SELECT ?, port, service, product, created_at FROM custom_ports WHERE tenant_id = ?',
                    [$to['id'], $from['id']]
                )->changes;
                $this->count('created', 'custom_ports', $n);
                return;
            default:
                throw new RuntimeException("unknown step '{$op}'");
        }
    }

    public function create(string $slug, string $name, ?string $domain, bool $adoptBranding, bool $scanAny): void
    {
        if (!Tenants::validSlug($slug)) {
            throw new RuntimeException("invalid slug '{$slug}': use lowercase letters, digits and dashes (up to 64)");
        }
        if ($name === '' || mb_strlen($name) > 191) {
            throw new RuntimeException('a tenant name has 1-191 characters');
        }
        if (Tenant::defaultIdOrNull() === null) {
            throw new RuntimeException('no default tenant yet: create the first admin with /setup or bin/create-admin.php first');
        }
        $existing = Tenant::findBySlug($slug);
        if ($existing !== null) {
            if ($existing['name'] !== $name) {
                throw new RuntimeException("tenant '{$slug}' already exists (id {$existing['id']}, {$existing['name']}); nothing changed");
            }
            ($this->out)("tenant '{$slug}' already exists (id {$existing['id']}, {$existing['name']})");
            $id = $existing['id'];
        } else {
            $id = Tenants::create($name, false, $scanAny, null, $slug);
            $this->count('created', 'tenants', 1);
            $seed = [
                'tenant_settings' => 'SELECT COUNT(*) FROM tenant_settings WHERE tenant_id = ?',
                'tags' => 'SELECT COUNT(*) FROM tags WHERE tenant_id = ?',
                'exposure_rules' => 'SELECT COUNT(*) FROM exposure_rules WHERE tenant_id = ?',
            ];
            Tenants::bootstrap($id, false);
            foreach ($seed as $table => $sql) {
                $this->count('created', $table, (int) Database::scalar($sql, [$id]));
            }
            $this->audit(null, 'tenant.create', $slug, ['id' => $id, 'name' => $name, 'scan_any_target' => $scanAny]);
            ($this->out)("created tenant '{$slug}' (id {$id}, {$name})" . ($scanAny ? ', may scan any target' : ''));
        }
        $tenant = Tenant::find($id) ?? throw new RuntimeException("tenant '{$slug}' vanished");
        if ($domain !== null && $domain !== '') {
            $this->map($domain, $tenant, true);
            if ($adoptBranding) {
                $this->adoptBranding(Branding::normalizeDomain($domain), $tenant);
            }
        } elseif ($adoptBranding) {
            throw new RuntimeException('--adopt-branding needs --domain');
        }
    }

    /** @param array{id: int, slug: string} $to */
    public function map(string $domain, array $to, bool $primary): void
    {
        $domain = Branding::normalizeDomain($domain);
        if ($domain === '' || !preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', $domain)) {
            throw new RuntimeException("invalid domain '{$domain}'");
        }
        $row = Database::get('SELECT id, tenant_id, is_primary FROM domains WHERE domain = ?', [$domain]);
        $hasPrimary = (bool) Database::scalar('SELECT EXISTS(SELECT 1 FROM domains WHERE tenant_id = ? AND is_primary = 1 AND domain <> ?)', [$to['id'], $domain]);
        $makePrimary = $primary || !$hasPrimary;
        if ($row === null) {
            if ($makePrimary) {
                Database::run('UPDATE domains SET is_primary = 0 WHERE tenant_id = ?', [$to['id']]);
            }
            Database::run('INSERT INTO domains (tenant_id, domain, is_primary) VALUES (?, ?, ?)', [$to['id'], $domain, $makePrimary ? 1 : 0]);
            $this->count('created', 'domains', 1);
            $this->audit(null, 'domain.map', $domain, ['to' => $to['slug']]);
            return;
        }
        $from = (int) $row['tenant_id'];
        if ($from === $to['id']) {
            if ($primary && (int) $row['is_primary'] !== 1) {
                Database::run('UPDATE domains SET is_primary = 0 WHERE tenant_id = ?', [$to['id']]);
                $this->count('updated', 'domains', Database::run('UPDATE domains SET is_primary = 1 WHERE id = ?', [$row['id']])->changes);
            }
            return;
        }
        if ($makePrimary) {
            Database::run('UPDATE domains SET is_primary = 0 WHERE tenant_id = ?', [$to['id']]);
        }
        $this->count('updated', 'domains', Database::run('UPDATE domains SET tenant_id = ?, is_primary = ? WHERE id = ?', [$to['id'], $makePrimary ? 1 : 0, $row['id']])->changes);
        if ((int) $row['is_primary'] === 1) {
            $next = Database::scalar('SELECT id FROM domains WHERE tenant_id = ? ORDER BY id LIMIT 1', [$from]);
            if ($next !== null) {
                Database::run('UPDATE domains SET is_primary = 1 WHERE id = ?', [$next]);
            }
        }
        $fromSlug = Tenant::find($from)['slug'] ?? (string) $from;
        $this->audit(null, 'domain.map', $domain, ['from' => $fromSlug, 'to' => $to['slug']]);
        $this->auditIn($from, 'domain.unmapped', $domain, ['to' => $to['slug']]);
        $this->auditIn($to['id'], 'domain.mapped', $domain, ['from' => $fromSlug]);
        ($this->out)("mapped {$domain} to '{$to['slug']}' (was '{$fromSlug}')");
    }

    /**
     * Points $domain at $to. With $returnBranding, the domain's tenant hands its own branding back
     * to $to as that domain's override (the inverse of create --adopt-branding); it must be empty.
     *
     * @param array{id: int, slug: string} $to
     */
    public function unmap(string $domain, array $to, bool $returnBranding): void
    {
        $domain = Branding::normalizeDomain($domain);
        $owner = Database::scalar('SELECT tenant_id FROM domains WHERE domain = ?', [$domain]);
        if ($owner === null) {
            throw new RuntimeException("domain '{$domain}' is not mapped");
        }
        $owner = (int) $owner;
        if ($owner === $to['id']) {
            ($this->out)("{$domain} already points at '{$to['slug']}'");
            return;
        }
        if ($returnBranding) {
            $left = $this->ownedRows($owner);
            if ($left) {
                throw new RuntimeException("'" . (Tenant::find($owner)['slug'] ?? $owner) . "' still owns " . self::list($left) . '; move them out before returning its branding');
            }
            $prefix = 't' . $owner . '_';
            foreach (Database::all("SELECT `key`, value FROM tenant_settings WHERE tenant_id = ? AND `key` LIKE 'branding\\_%' AND `key` NOT LIKE 'branding\\_d\\_%'", [$owner]) as $row) {
                $key = substr((string) $row['key'], strlen('branding_'));
                $value = (string) $row['value'];
                if (in_array($key, ['logo_file', 'favicon_file'], true) && str_starts_with($value, $prefix)) {
                    $original = substr($value, strlen($prefix));
                    $this->files[] = [base_path(Branding::UPLOAD_DIR . '/' . $value), base_path(Branding::UPLOAD_DIR . '/' . $original)];
                    $value = $original;
                }
                Database::run(
                    'INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)',
                    [$to['id'], 'branding_d_' . $domain . '_' . $key, $value]
                );
                Database::run('DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` = ?', [$owner, $row['key']]);
                $this->count('moved', 'tenant_settings', 1);
            }
        }
        $this->map($domain, $to, false);
    }

    /** Moves branding_d_<domain>_* from whichever tenant holds them into $to as its own branding_*. */
    private function adoptBranding(string $domain, array $to): void
    {
        $like = 'branding!_d!_' . Sql::likeLiteral($domain) . '!_%';
        $rows = Database::all("SELECT tenant_id, `key`, value FROM tenant_settings WHERE `key` LIKE ? ESCAPE '!' AND tenant_id <> ?", [$like, $to['id']]);
        $prefix = 'branding_d_' . $domain . '_';
        $dir = base_path(Branding::UPLOAD_DIR);
        foreach ($rows as $row) {
            $key = substr((string) $row['key'], strlen($prefix));
            if (!array_key_exists($key, Branding::DEFAULTS)) {
                continue;
            }
            $value = (string) $row['value'];
            if (in_array($key, ['logo_file', 'favicon_file'], true) && $value !== '') {
                $name = basename($value);
                $own = 't' . $to['id'] . '_' . preg_replace('/^t\d+_/', '', $name);
                $this->files[] = [$dir . '/' . $name, $dir . '/' . $own];
                $value = is_file($dir . '/' . $name) ? $own : $value;
            }
            Database::run(
                'INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)',
                [$to['id'], 'branding_' . $key, $value]
            );
            Database::run('DELETE FROM tenant_settings WHERE tenant_id = ? AND `key` = ?', [$row['tenant_id'], $row['key']]);
            $this->count('moved', 'tenant_settings', 1);
        }
        $this->files = array_values(array_filter($this->files, static fn ($f) => is_file($f[0])));
        if ($rows) {
            $this->audit(null, 'branding.adopt', $domain, ['to' => $to['slug'], 'keys' => count($rows)]);
            ($this->out)("adopted " . count($rows) . " branding key(s) of {$domain} into '{$to['slug']}'");
        }
    }

    private function superAdmin(string $username, bool $on): void
    {
        $user = Database::get('SELECT id, tenant_id, username, is_super_admin FROM users WHERE username = ?', [$username]);
        if ($user === null) {
            throw new RuntimeException("no user '{$username}'");
        }
        if ((int) $user['is_super_admin'] === ($on ? 1 : 0)) {
            ($this->out)("'{$username}' " . ($on ? 'is already' : 'is not') . ' a super-admin');
            return;
        }
        if (!$on && (int) Database::scalar('SELECT COUNT(*) FROM users WHERE is_super_admin = 1') <= 1) {
            throw new RuntimeException("'{$username}' is the last super-admin; promote another user first");
        }
        $this->count('updated', 'users', Database::run('UPDATE users SET is_super_admin = ? WHERE id = ?', [$on ? 1 : 0, $user['id']])->changes);
        if ($on) {
            $this->count('deleted', 'user_identities', Database::run('DELETE FROM user_identities WHERE user_id = ?', [$user['id']])->changes);
        }
        $this->audit(null, $on ? 'super_admin.add' : 'super_admin.remove', $username, ['tenant_id' => (int) $user['tenant_id']]);
        $this->auditIn((int) $user['tenant_id'], $on ? 'super_admin.add' : 'super_admin.remove', $username, []);
        ($this->out)(($on ? 'promoted' : 'demoted') . " '{$username}'");
    }

    /**
     * Shares a scanner node with every tenant, or stops sharing it (Nodes::setShared: other
     * tenants' queued work on it fails, their overrides and auto-scan picks of it go).
     *
     * @param array{id: int, slug: string}|null $owner needed only when several tenants have a node of that name
     */
    private function shareNode(string $name, ?array $owner, bool $on): void
    {
        $rows = $owner === null
            ? Database::all('SELECT id, tenant_id FROM scanner_nodes WHERE name = ? AND deleted_at IS NULL', [$name])
            : Database::all('SELECT id, tenant_id FROM scanner_nodes WHERE name = ? AND tenant_id = ? AND deleted_at IS NULL', [$name, $owner['id']]);
        if ($rows === []) {
            throw new RuntimeException("no scanner node '{$name}'" . ($owner ? " in '{$owner['slug']}'" : ''));
        }
        if (count($rows) > 1) {
            throw new RuntimeException("several tenants have a scanner node '{$name}'; name the owner with --tenant <slug>");
        }
        $result = Nodes::setShared((int) $rows[0]['id'], $on);
        foreach ($result['counts'] as $kind => $tables) {
            foreach ($tables as $table => $n) {
                $this->count($kind, $table, $n);
            }
        }
        $ownerSlug = Tenant::find((int) $rows[0]['tenant_id'])['slug'] ?? '?';
        if (!$result['changed']) {
            ($this->out)("node '{$name}' of '{$ownerSlug}' is " . ($on ? 'already shared' : 'not shared'));
            return;
        }
        $action = $on ? 'scanner.share' : 'scanner.unshare';
        $this->audit(null, $action, $name, ['owner' => $ownerSlug, 'counts' => $result['counts']]);
        $this->auditIn((int) $rows[0]['tenant_id'], $action, $name, []);
        ($this->out)(($on ? 'shared' : 'unshared') . " node '{$name}' of '{$ownerSlug}'" . ($on ? ' with every tenant' : ''));
    }

    /** @param array{id: int, slug: string} $from @param array{id: int, slug: string} $to @param list<string> $keys */
    private function copySettings(array $from, array $to, array $keys): void
    {
        if (!$keys) {
            throw new RuntimeException('copy-settings needs the keys to copy');
        }
        foreach ($keys as $key) {
            if (str_starts_with($key, 'branding_')) {
                throw new RuntimeException("copy-settings does not copy branding ('{$key}')");
            }
            if (str_starts_with($key, \App\Mail\SmtpConfig::TENANT_PREFIX . 'smtp_')) {
                throw new RuntimeException("copy-settings does not copy a tenant's SMTP ('{$key}'): its password is sealed to that tenant; enter it under Settings > Mail");
            }
            if (str_starts_with($key, \App\Notify\DeliveryConfig::KEY)) {
                throw new RuntimeException("copy-settings does not copy notification delivery ('{$key}'): its recipients are that tenant's users and its webhook is sealed to it; enter it under Settings > Notification delivery");
            }
            $value = Database::scalar('SELECT value FROM tenant_settings WHERE tenant_id = ? AND `key` = ?', [$from['id'], $key]);
            if ($value === null) {
                $this->notes[] = "copy-settings: '{$from['slug']}' has no '{$key}', left as is";
                continue;
            }
            $n = Database::run(
                'INSERT INTO tenant_settings (tenant_id, `key`, value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)',
                [$to['id'], $key, $value]
            )->changes;
            $this->count('updated', 'tenant_settings', $n > 0 ? 1 : 0);
        }
    }

    // ---- moves --------------------------------------------------------------------------------

    /**
     * @param list<array<string, mixed>> $steps
     * @param array<string, bool> $options
     */
    private function moveBatch(array $steps, ?string $fromSlug, ?string $toSlug, array $options, string $description): void
    {
        $dstSlugs = array_unique(array_map(static fn ($s) => (string) ($s['to'] ?? $toSlug), $steps));
        if (count($dstSlugs) !== 1 || $dstSlugs[0] === '') {
            throw new RuntimeException('every move in one run must go to the same tenant (set "to")');
        }
        $dst = $this->tenant($dstSlugs[0]);
        $src = $fromSlug !== null ? $this->tenant($fromSlug) : null;
        if ($src !== null && $src['id'] === $dst['id']) {
            throw new RuntimeException('"from" and "to" are the same tenant');
        }

        // 1. Resolve the named items. Already in the destination: skip.
        $sel = ['users' => [], 'scanner_nodes' => [], 'virtualizor_servers' => [], 'ip_groups' => [], 'subnets' => []];
        $srcId = $src['id'] ?? null;
        $skipped = 0;
        foreach ($steps as $step) {
            [$table, $row, $label] = $this->resolve($step, $dst['id'], $srcId);
            if ((int) $row['tenant_id'] === $dst['id']) {
                $skipped++;
                ($this->out)("  {$label}: already in '{$dst['slug']}'");
                continue;
            }
            if ($srcId === null) {
                $srcId = (int) $row['tenant_id'];
            } elseif ((int) $row['tenant_id'] !== $srcId) {
                throw new RuntimeException("{$label} is in tenant " . (int) $row['tenant_id'] . ', not the source of the other moves; move one source per run');
            }
            $this->checkExpect($step, $table, $row, $label);
            $sel[$table][(int) $row['id']] = $row;
        }
        if (array_sum(array_map('count', $sel)) === 0) {
            ($this->out)("nothing to move: all {$skipped} item(s) already in '{$dst['slug']}'");
            return;
        }
        $S = (int) $srcId;
        $D = $dst['id'];
        $srcT = Tenant::find($S) ?? throw new RuntimeException("source tenant {$S} not found");

        $U = array_keys($sel['users']);
        $N = array_keys($sel['scanner_nodes']);
        $V = array_keys($sel['virtualizor_servers']);
        $G = array_keys($sel['ip_groups']);
        $SB = array_keys($sel['subnets']);

        // 2. What moves with them.
        $ipRows = $SB ? $this->rows('SELECT id, ip, subnet_id, virt_server_id FROM ip_addresses WHERE tenant_id = ? AND subnet_id IN (%s)', [$S], $SB) : [];
        $I = array_map('intval', array_column($ipRows, 'id'));
        $movingIps = array_values(array_unique(array_column($ipRows, 'ip')));
        $stayingIps = $movingIps ? array_column($this->rows('SELECT DISTINCT ip FROM ip_addresses WHERE tenant_id = ? AND subnet_id NOT IN (%s) AND ip IN (%s)', [$S], $SB, $movingIps), 'ip') : [];
        $ips = array_values(array_diff($movingIps, $stayingIps));
        if ($stayingIps) {
            $this->notes[] = count($stayingIps) . ' moving IP address(es) also exist in a subnet that stays (' . implode(', ', array_slice($stayingIps, 0, 5)) . '); their exposure ports, hosts and per-IP perspectives stay in the source';
        }
        $dstNodes = array_map('intval', array_column(Database::all('SELECT id FROM scanner_nodes WHERE tenant_id = ? OR is_shared = 1', [$D]), 'id'));
        $nodesAfter = array_merge($N, $dstNodes);

        $conflicts = [];
        $fix = ['drop_members' => [], 'clear_user_groups' => [], 'unlink_ips' => [], 'delete_perspectives' => [], 'delete_ip_perspectives' => []];

        // Destination name clashes.
        foreach ([
            ['ip_groups', 'name', $sel['ip_groups'], 'IP group'],
            ['scanner_nodes', 'name', $sel['scanner_nodes'], 'scanner node'],
            ['virtualizor_servers', 'name', $sel['virtualizor_servers'], 'Virtualizor server'],
            ['subnets', 'cidr', $sel['subnets'], 'subnet CIDR'],
        ] as [$table, $col, $rows, $what]) {
            foreach ($rows as $row) {
                if (Database::scalar("SELECT id FROM `{$table}` WHERE tenant_id = ? AND `{$col}` = ?", [$D, $row[$col]]) !== null) {
                    $conflicts[] = "{$what} '{$row[$col]}' already exists in '{$dst['slug']}'";
                }
            }
        }

        // Users.
        foreach ($sel['users'] as $u) {
            if ((int) $u['is_super_admin'] === 1 && (int) Database::scalar('SELECT COUNT(*) FROM users WHERE is_super_admin = 1 AND id NOT IN (' . implode(',', array_fill(0, count($U), '?')) . ')', $U) === 0) {
                $conflicts[] = "'{$u['username']}' is the last super-admin; moving clears the flag, so promote another user first";
            }
            if ($u['group_id'] !== null && !in_array((int) $u['group_id'], $G, true)) {
                $g = Database::get('SELECT name, tenant_id FROM ip_groups WHERE id = ?', [$u['group_id']]);
                if ($g !== null && (int) $g['tenant_id'] !== $D) {
                    $msg = "user '{$u['username']}' moves but its group '{$g['name']}' stays in '{$srcT['slug']}'";
                    if ($options['clear_user_groups'] ?? false) {
                        $fix['clear_user_groups'][] = (int) $u['id'];
                    } else {
                        $conflicts[] = $msg . ' (move-group it, or clear_user_groups)';
                    }
                }
            }
        }
        if ($G) {
            foreach ($this->rows('SELECT id, username, group_id FROM users WHERE tenant_id = ? AND group_id IN (%s)', [$S], $G) as $u) {
                if (!in_array((int) $u['id'], $U, true)) {
                    $msg = "group '{$sel['ip_groups'][(int) $u['group_id']]['name']}' moves but its user '{$u['username']}' stays in '{$srcT['slug']}'";
                    if ($options['clear_user_groups'] ?? false) {
                        $fix['clear_user_groups'][] = (int) $u['id'];
                    } else {
                        $conflicts[] = $msg . ' (move-user it, or clear_user_groups)';
                    }
                }
            }
        }

        // Group members: a moving group's member IP staying behind, or a moving IP in a staying group.
        $members = [];
        $memberRows = [];
        if ($G) {
            $memberRows = $this->rows('SELECT m.id, m.group_id, m.ip_id, ia.ip FROM ip_group_members m JOIN ip_addresses ia ON ia.id = m.ip_id WHERE m.tenant_id = ? AND m.group_id IN (%s)', [$S], $G);
        }
        if ($I) {
            $memberRows = array_merge($memberRows, $this->rows('SELECT m.id, m.group_id, m.ip_id, ia.ip FROM ip_group_members m JOIN ip_addresses ia ON ia.id = m.ip_id WHERE m.tenant_id = ? AND m.ip_id IN (%s)', [$S], $I));
        }
        foreach ($memberRows as $m) {
            $gMoves = in_array((int) $m['group_id'], $G, true);
            $ipMoves = in_array((int) $m['ip_id'], $I, true);
            if ($gMoves && $ipMoves) {
                $members[(int) $m['id']] = true;
                continue;
            }
            $gName = (string) Database::scalar('SELECT name FROM ip_groups WHERE id = ?', [$m['group_id']]);
            $msg = $gMoves
                ? "group '{$gName}' moves but its member {$m['ip']} stays in '{$srcT['slug']}'"
                : "{$m['ip']} moves but its group '{$gName}' stays in '{$srcT['slug']}'";
            if ($options['drop_cross_group_members'] ?? false) {
                $fix['drop_members'][(int) $m['id']] = true;
            } else {
                $conflicts[] = $msg . ' (move both, or drop_cross_group_members)';
            }
        }
        $members = array_keys($members);
        $fix['drop_members'] = array_keys($fix['drop_members']);

        // Virtualizor links.
        $servers = array_column($sel['virtualizor_servers'], null, 'id');
        foreach ($ipRows as $r) {
            if ($r['virt_server_id'] !== null && !in_array((int) $r['virt_server_id'], $V, true)) {
                $owner = (int) Database::scalar('SELECT tenant_id FROM virtualizor_servers WHERE id = ?', [$r['virt_server_id']], 0);
                if ($owner !== $D) {
                    $msg = "{$r['ip']} moves but its Virtualizor server (id {$r['virt_server_id']}) stays in '{$srcT['slug']}'";
                    if ($options['unlink_vps'] ?? false) {
                        $fix['unlink_ips'][] = (int) $r['id'];
                    } else {
                        $conflicts[] = $msg . ' (move-virtualizor it, or unlink_vps)';
                    }
                }
            }
        }
        if ($V) {
            $where = $I ? ' AND id NOT IN (%s)' : '';
            foreach ($this->rows('SELECT id, ip, virt_server_id FROM ip_addresses WHERE tenant_id = ? AND virt_server_id IN (%s)' . $where, [$S], $V, ...($I ? [$I] : [])) as $r) {
                $msg = "Virtualizor server '{$servers[(int) $r['virt_server_id']]['name']}' moves but its linked IP {$r['ip']} stays in '{$srcT['slug']}'";
                if ($options['unlink_vps'] ?? false) {
                        $fix['unlink_ips'][] = (int) $r['id'];
                    } else {
                        $conflicts[] = $msg . ' (move-subnet it, or unlink_vps)';
                    }
            }
        }

        // Perspectives: a node override must sit in the node's tenant.
        if ($SB) {
            foreach ($this->rows('SELECT node_id, subnet_id FROM scanner_perspectives WHERE tenant_id = ? AND subnet_id IN (%s)', [$S], $SB) as $p) {
                if (!in_array((int) $p['node_id'], $nodesAfter, true)) {
                    $fix['delete_perspectives'][] = [(int) $p['node_id'], (int) $p['subnet_id']];
                }
            }
        }
        if ($N) {
            $where = $SB ? ' AND subnet_id NOT IN (%s)' : '';
            foreach ($this->rows('SELECT node_id, subnet_id FROM scanner_perspectives WHERE tenant_id = ? AND node_id IN (%s)' . $where, [$S], $N, ...($SB ? [$SB] : [])) as $p) {
                $fix['delete_perspectives'][] = [(int) $p['node_id'], (int) $p['subnet_id']];
            }
        }
        $ipPerspectivesMove = [];
        foreach (Database::all('SELECT node_id, ip FROM scanner_ip_perspectives WHERE tenant_id = ?', [$S]) as $p) {
            $ipMoves = in_array($p['ip'], $ips, true);
            $nodeMoves = in_array((int) $p['node_id'], $N, true);
            if ($ipMoves && in_array((int) $p['node_id'], $nodesAfter, true)) {
                $ipPerspectivesMove[] = [(int) $p['node_id'], (string) $p['ip']];
            } elseif ($ipMoves || $nodeMoves) {
                $fix['delete_ip_perspectives'][] = [(int) $p['node_id'], (string) $p['ip']];
            }
        }

        // Scan jobs: those whose target resolves only to moving subnets.
        [$J, $spanning, $active] = $this->jobsFor($S, $SB);
        if ($active) {
            $conflicts[] = count($active) . ' scan job(s) touching the moving subnets are still running (' . implode(', ', array_slice($active, 0, 5)) . '); wait for them or cancel them';
        }
        if ($spanning) {
            $this->notes[] = count($spanning) . " scan job(s) target both moving and staying subnets; they stay in '{$srcT['slug']}' (ids " . implode(', ', array_slice($spanning, 0, 10)) . (count($spanning) > 10 ? ', ...' : '') . ')';
        }
        if ($N) {
            $busy = $this->rows(
                'SELECT a.id FROM scan_assignments a WHERE a.tenant_id = ? AND a.node_id IN (%s) AND a.status NOT IN (%s)',
                [$S],
                $N,
                self::DONE_ASSIGNMENT
            );
            if ($busy) {
                $conflicts[] = count($busy) . ' scan assignment(s) on the moving nodes are not finished; wait for them or cancel them';
            }
        }

        // Exposure findings move by subnet, or by address when they carry no subnet.
        $findings = [];
        if ($SB) {
            $findings = array_map('intval', array_column($this->rows('SELECT id FROM exposure_findings WHERE tenant_id = ? AND subnet_id IN (%s)', [$S], $SB), 'id'));
        }
        if ($ips) {
            $findings = array_values(array_unique(array_merge($findings, array_map('intval', array_column(
                $this->rows('SELECT id FROM exposure_findings WHERE tenant_id = ? AND subnet_id IS NULL AND ip IN (%s)', [$S], $ips),
                'id'
            )))));
        }

        // Notifications: about a moving IP, finding or Virtualizor server, with their whole occurrence.
        $notifications = $this->notificationsFor($S, $I, $ips, $findings, array_column($sel['virtualizor_servers'], 'name'));

        if ($conflicts) {
            throw new RuntimeException("cross-tenant conflicts, nothing was changed:\n  - " . implode("\n  - ", array_unique($conflicts)));
        }

        // 3. Move. Child rows are moved explicitly (FOREIGN_KEY_CHECKS is off, so nothing cascades).
        $this->copyRoles($S, $D, array_values(array_unique(array_column($sel['users'], 'role'))));
        $tagMap = $I ? $this->remapTags($S, $D, $I) : [];

        $this->move('users', $S, $D, 'id', $U, ', is_super_admin = 0');
        $this->move('api_keys', $S, $D, 'user_id', $U);
        foreach (['user_totp', 'user_recovery_codes', 'webauthn_credentials', 'email_verifications', 'email_login_codes', 'user_sessions'] as $table) {
            $this->move($table, $S, $D, 'user_id', $U);
        }
        foreach (array_chunk($U, 500) as $chunk) {
            $this->count('deleted', 'user_identities', Database::run('DELETE FROM user_identities WHERE tenant_id = ? AND user_id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', [$S, ...$chunk])->changes);
        }
        $this->move('audit_log', $S, $D, 'user_id', $U);
        $this->move('ip_groups', $S, $D, 'id', $G);
        $this->move('ip_group_members', $S, $D, 'id', $members);
        $this->move('subnets', $S, $D, 'id', $SB);
        $this->move('ip_addresses', $S, $D, 'id', $I);
        if ($U || $SB) {
            $requests = Database::all('SELECT id, user_id, subnet_id FROM ip_requests WHERE tenant_id = ?', [$S]);
            $together = $split = [];
            foreach ($requests as $r) {
                $userMoves = in_array((int) $r['user_id'], $U, true);
                if ($userMoves && in_array((int) $r['subnet_id'], $SB, true)) {
                    $together[] = (int) $r['id'];
                } elseif ($userMoves || in_array((int) $r['subnet_id'], $SB, true)) {
                    $split[] = (int) $r['id'];
                }
            }
            $this->move('ip_requests', $S, $D, 'id', $together);
            foreach (array_chunk($split, 500) as $chunk) {
                $this->count('deleted', 'ip_requests', Database::run('DELETE FROM ip_requests WHERE id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', $chunk)->changes);
            }
            if ($split) {
                $this->notes[] = count($split) . " address request(s) deleted: their user and subnet end up in different tenants";
            }
        }
        foreach (['ip_history', 'ping_targets', 'ping_history', 'ip_services', 'ip_service_hosts'] as $table) {
            $this->move($table, $S, $D, 'ip_id', $I);
        }
        foreach ($tagMap as $ipTagId => $tagId) {
            $this->count('moved', 'ip_tags', Database::run('UPDATE ip_tags SET tenant_id = ?, tag_id = ? WHERE id = ? AND tenant_id = ?', [$D, $tagId, $ipTagId, $S])->changes);
        }
        foreach ($fix['delete_perspectives'] as [$node, $subnet]) {
            $this->count('deleted', 'scanner_perspectives', Database::run('DELETE FROM scanner_perspectives WHERE node_id = ? AND subnet_id = ? AND tenant_id = ?', [$node, $subnet, $S])->changes);
        }
        $this->move('scanner_perspectives', $S, $D, 'subnet_id', $SB);
        foreach ($fix['delete_ip_perspectives'] as [$node, $ip]) {
            $this->count('deleted', 'scanner_ip_perspectives', Database::run('DELETE FROM scanner_ip_perspectives WHERE tenant_id = ? AND node_id = ? AND ip = ?', [$S, $node, $ip])->changes);
        }
        foreach ($ipPerspectivesMove as [$node, $ip]) {
            $this->count('moved', 'scanner_ip_perspectives', Database::run('UPDATE scanner_ip_perspectives SET tenant_id = ? WHERE tenant_id = ? AND node_id = ? AND ip = ?', [$D, $S, $node, $ip])->changes);
        }
        $this->move('exposure_rules', $S, $D, 'subnet_id', $SB);
        if ($ips) {
            $this->moveWhere('exposure_rules', $S, $D, "subnet_id IS NULL AND scope = 'ip' AND ip IN (%s)", $ips);
            $this->moveWhere('exposure_ports', $S, $D, 'ip IN (%s)', $ips);
            $this->moveWhere('exposure_hosts', $S, $D, 'ip IN (%s)', $ips);
        }
        $this->move('exposure_findings', $S, $D, 'id', $findings);
        $this->move('scan_jobs', $S, $D, 'id', $J);
        $this->move('scan_assignments', $S, $D, 'job_id', $J);
        $this->move('scan_observations', $S, $D, 'job_id', $J);
        $this->move('scanner_nodes', $S, $D, 'id', $N);
        $this->move('scanner_deploys', $S, $D, 'node_id', $N);
        $this->move('virtualizor_servers', $S, $D, 'id', $V);
        $this->move('virtualizor_vps', $S, $D, 'server_id', $V);
        $this->move('notifications', $S, $D, 'id', $notifications['ids']);
        $this->move('notification_groups', $S, $D, 'occurrence_id', $notifications['occurrences']);

        // Conflict resolutions the plan opted into.
        foreach (array_chunk($fix['drop_members'], 500) as $chunk) {
            $this->count('deleted', 'ip_group_members', Database::run('DELETE FROM ip_group_members WHERE id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', $chunk)->changes);
        }
        foreach (array_chunk(array_unique($fix['clear_user_groups']), 500) as $chunk) {
            $this->count('updated', 'users', Database::run('UPDATE users SET group_id = NULL WHERE id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')', $chunk)->changes);
        }
        foreach (array_chunk(array_unique($fix['unlink_ips']), 500) as $chunk) {
            $this->count('updated', 'ip_addresses', Database::run(
                'UPDATE ip_addresses SET virt_server_id = NULL, vmid = NULL, vname = NULL, vserver = NULL, virtualizor_link = NULL, virt_orphaned_at = NULL WHERE id IN (' . implode(',', array_fill(0, count($chunk), '?')) . ')',
                $chunk
            )->changes);
        }
        $this->fixAutoScanNodes($S, $N, $D, $nodesAfter, $SB);

        $summary = [
            'from' => $srcT['slug'], 'to' => $dst['slug'], 'plan' => $description,
            'users' => array_column($sel['users'], 'username'), 'nodes' => array_column($sel['scanner_nodes'], 'name'),
            'virtualizor' => array_column($sel['virtualizor_servers'], 'name'), 'groups' => array_column($sel['ip_groups'], 'name'),
            'subnets' => array_column($sel['subnets'], 'name'), 'rows' => array_sum($this->counts['moved'] ?? []),
        ];
        $this->audit(null, 'tenant.move', $srcT['slug'] . ' -> ' . $dst['slug'], $summary);
        $this->auditIn($S, 'tenant.move_out', $dst['slug'], $summary);
        $this->auditIn($D, 'tenant.move_in', $srcT['slug'], $summary);
    }

    /**
     * @param array<string, mixed> $step
     * @return array{0: string, 1: array<string, mixed>, 2: string}
     */
    private function resolve(array $step, int $dst, ?int $src): array
    {
        $op = $step['op'];
        $find = function (string $table, string $col, string $value, string $what) use ($dst, $src): array {
            // The source item wins; a destination row with the same name only means "already
            // moved" when the source no longer has one (a real clash is reported later).
            $rows = Database::all("SELECT * FROM `{$table}` WHERE `{$col}` = ?", [$value]);
            $cand = array_values(array_filter($rows, static fn ($r) => (int) $r['tenant_id'] !== $dst && ($src === null || (int) $r['tenant_id'] === $src)));
            if (count($cand) === 1) {
                return $cand[0];
            }
            if (count($cand) > 1) {
                throw new RuntimeException("{$what} '{$value}' exists in several tenants; set \"from\"");
            }
            $inDst = array_values(array_filter($rows, static fn ($r) => (int) $r['tenant_id'] === $dst));
            if ($inDst) {
                return $inDst[0];
            }
            throw new RuntimeException("no {$what} '{$value}'" . ($src !== null ? ' in the source tenant' : ''));
        };
        switch ($op) {
            case 'move-user':
                $name = self::str($step, 'username');
                return ['users', $find('users', 'username', $name, 'user'), "user '{$name}'"];
            case 'move-node':
                $name = self::str($step, 'name');
                return ['scanner_nodes', $find('scanner_nodes', 'name', $name, 'scanner node'), "node '{$name}'"];
            case 'move-virtualizor':
                $name = self::str($step, 'name');
                return ['virtualizor_servers', $find('virtualizor_servers', 'name', $name, 'Virtualizor server'), "Virtualizor server '{$name}'"];
            case 'move-group':
                $name = self::str($step, 'name');
                return ['ip_groups', $find('ip_groups', 'name', $name, 'IP group'), "group '{$name}'"];
            case 'move-subnet':
                $ref = (string) ($step['subnet'] ?? $step['name'] ?? $step['id'] ?? '');
                if ($ref === '') {
                    throw new RuntimeException('move-subnet needs "subnet" (a name or an id)');
                }
                $row = ctype_digit($ref) && !isset($step['id'])
                    ? (Database::get('SELECT * FROM subnets WHERE id = ?', [(int) $ref]) ?? throw new RuntimeException("no subnet with id {$ref}"))
                    : $find('subnets', 'name', $ref, 'subnet');
                if (isset($step['id']) && (int) $step['id'] !== (int) $row['id']) {
                    throw new RuntimeException("subnet '{$ref}' has id {$row['id']}, the plan expects {$step['id']}");
                }
                return ['subnets', $row, "subnet '{$row['name']}' (id {$row['id']})"];
        }
        throw new RuntimeException("unknown move '{$op}'");
    }

    /** @param array<string, mixed> $step @param array<string, mixed> $row */
    private function checkExpect(array $step, string $table, array $row, string $label): void
    {
        foreach ((array) ($step['expect'] ?? []) as $what => $want) {
            $have = match ("{$table}.{$what}") {
                'subnets.ips' => (int) Database::scalar('SELECT COUNT(*) FROM ip_addresses WHERE subnet_id = ? AND tenant_id = ?', [$row['id'], $row['tenant_id']]),
                'ip_groups.members' => (int) Database::scalar('SELECT COUNT(*) FROM ip_group_members WHERE group_id = ? AND tenant_id = ?', [$row['id'], $row['tenant_id']]),
                'virtualizor_servers.vps' => (int) Database::scalar('SELECT COUNT(*) FROM virtualizor_vps WHERE server_id = ? AND tenant_id = ?', [$row['id'], $row['tenant_id']]),
                'users.role' => (string) $row['role'],
                default => throw new RuntimeException("{$label}: unknown expectation '{$what}'"),
            };
            if ((string) $have !== (string) $want) {
                throw new RuntimeException("{$label}: expected {$what} = {$want}, found {$have}; check the plan against this database");
            }
        }
    }

    /**
     * Jobs of $S whose target resolves to moving subnets only, those that span moving and staying
     * subnets, and the moving ones still active.
     *
     * @param list<int> $SB
     * @return array{0: list<int>, 1: list<int>, 2: list<int>}
     */
    private function jobsFor(int $S, array $SB): array
    {
        if (!$SB) {
            return [[], [], []];
        }
        $subnets = Database::all('SELECT id, cidr FROM subnets WHERE tenant_id = ?', [$S]);
        $byCidr = array_column($subnets, 'id', 'cidr');
        $real = array_values(array_filter($subnets, static fn ($s) => IpUtils::isValidCidr((string) $s['cidr'])));
        $byIp = [];
        foreach (Database::all('SELECT ip, subnet_id FROM ip_addresses WHERE tenant_id = ?', [$S]) as $r) {
            $byIp[(string) $r['ip']][(int) $r['subnet_id']] = true;
        }
        $range = static function (string $cidr): array {
            $p = IpUtils::parseCidr($cidr);
            return [$p['network'], $p['network'] + 2 ** (32 - $p['prefix']) - 1];
        };
        $realRanges = array_map(static fn ($s) => [(int) $s['id'], $range((string) $s['cidr'])], $real);

        $move = $spanning = $active = [];
        foreach (Database::all('SELECT id, target, status FROM scan_jobs WHERE tenant_id = ?', [$S]) as $job) {
            $hit = [];
            foreach (preg_split('/[\s,]+/', trim((string) $job['target'])) ?: [] as $t) {
                if ($t === '') {
                    continue;
                }
                if (isset($byCidr[$t])) {
                    $hit[(int) $byCidr[$t]] = true;
                    continue;
                }
                if (IpUtils::isValidIPv4($t)) {
                    $lo = $hi = ip2long($t) & 0xFFFFFFFF;
                    $hit += $byIp[$t] ?? [];
                } elseif (IpUtils::isValidCidr($t)) {
                    [$lo, $hi] = $range($t);
                    foreach ($byIp as $ip => $sids) {
                        $n = ip2long((string) $ip);
                        if ($n !== false && ($n & 0xFFFFFFFF) >= $lo && ($n & 0xFFFFFFFF) <= $hi) {
                            $hit += $sids;
                        }
                    }
                } else {
                    continue;
                }
                foreach ($realRanges as [$sid, [$a, $b]]) {
                    if ($a <= $hi && $lo <= $b) {
                        $hit[$sid] = true;
                    }
                }
            }
            $ids = array_keys($hit);
            if (!$ids || !array_intersect($ids, $SB)) {
                continue;
            }
            if (in_array($job['status'], self::ACTIVE_JOB, true)) {
                $active[] = (int) $job['id'];
            }
            if (array_diff($ids, $SB)) {
                $spanning[] = (int) $job['id'];
                continue;
            }
            $move[] = (int) $job['id'];
        }
        return [$move, $spanning, $active];
    }

    /**
     * @param list<int> $I @param list<string> $ips @param list<int> $findings @param list<string> $serverNames
     * @return array{ids: list<int>, occurrences: list<int>}
     */
    private function notificationsFor(int $S, array $I, array $ips, array $findings, array $serverNames): array
    {
        $ipIds = array_flip($I);
        $ipSet = array_flip($ips);
        $findingSet = array_flip($findings);
        $keys = array_flip(array_map(static fn ($n) => 'virtualizor:' . $n, $serverNames));
        $rows = Database::all('SELECT id, title, target_url, group_key, subject, occurrence_id FROM notifications WHERE tenant_id = ?', [$S]);
        $hit = [];
        $occ = [];
        foreach ($rows as $r) {
            $url = (string) $r['target_url'];
            $subject = $r['subject'] !== null && $r['subject'] !== '' ? (string) $r['subject']
                : (preg_match('/\b(\d{1,3}(?:\.\d{1,3}){3})\b/', (string) $r['title'], $m) ? $m[1] : '');
            $match = (preg_match('#^/ip/detail\?id=(\d+)#', $url, $m) && isset($ipIds[(int) $m[1]]))
                || (preg_match('#^/exposure\?finding=(\d+)#', $url, $m) && isset($findingSet[(int) $m[1]]))
                || ($subject !== '' && isset($ipSet[$subject]))
                || ($r['group_key'] !== null && isset($keys[(string) $r['group_key']]));
            if ($match) {
                $hit[(int) $r['id']] = true;
                if ($r['occurrence_id'] !== null) {
                    $occ[(int) $r['occurrence_id']] = true;
                }
            }
        }
        foreach ($rows as $r) {
            if ($r['occurrence_id'] !== null && isset($occ[(int) $r['occurrence_id']])) {
                $hit[(int) $r['id']] = true;
            }
        }
        return ['ids' => array_keys($hit), 'occurrences' => array_keys($occ)];
    }

    /** Custom roles of moving users, and the source's permission rows for their roles, when the destination has none. @param list<string> $roles */
    private function copyRoles(int $S, int $D, array $roles): void
    {
        foreach ($roles as $role) {
            if (!in_array($role, self::SYSTEM_ROLES, true) && Database::scalar('SELECT id FROM roles WHERE tenant_id = ? AND name = ?', [$D, $role]) === null) {
                $this->count('created', 'roles', Database::run(
                    'INSERT INTO roles (tenant_id, name, label, is_system, created_at) SELECT ?, name, label, is_system, created_at FROM roles WHERE tenant_id = ? AND name = ?',
                    [$D, $S, $role]
                )->changes);
            }
            if ($role !== 'admin' && (int) Database::scalar('SELECT COUNT(*) FROM role_permissions WHERE tenant_id = ? AND role = ?', [$D, $role]) === 0) {
                $this->count('created', 'role_permissions', Database::run(
                    'INSERT INTO role_permissions (tenant_id, role, resource, action, allowed) SELECT ?, role, resource, action, allowed FROM role_permissions WHERE tenant_id = ? AND role = ?',
                    [$D, $S, $role]
                )->changes);
            }
        }
    }

    /**
     * Each ip_tags row of a moving IP points at the destination's tag of the same name. A missing
     * tag moves when only moving IPs use it, else a copy is created in the destination.
     *
     * @param list<int> $I
     * @return array<int, int> ip_tags.id => destination tag id
     */
    private function remapTags(int $S, int $D, array $I): array
    {
        $rows = $this->rows('SELECT it.id, it.tag_id, t.name, t.color FROM ip_tags it JOIN tags t ON t.id = it.tag_id WHERE it.tenant_id = ? AND it.ip_id IN (%s)', [$S], $I);
        $target = [];
        $map = [];
        foreach ($rows as $r) {
            $tagId = (int) $r['tag_id'];
            if (!isset($target[$tagId])) {
                $existing = Database::scalar('SELECT id FROM tags WHERE tenant_id = ? AND name = ?', [$D, $r['name']]);
                if ($existing !== null) {
                    $target[$tagId] = (int) $existing;
                } else {
                    $elsewhere = (int) Database::scalar(
                        'SELECT COUNT(*) FROM ip_tags WHERE tag_id = ? AND tenant_id = ? AND ip_id NOT IN (' . implode(',', array_fill(0, count($I), '?')) . ')',
                        [$tagId, $S, ...$I]
                    );
                    if ($elsewhere === 0) {
                        $this->count('moved', 'tags', Database::run('UPDATE tags SET tenant_id = ? WHERE id = ? AND tenant_id = ?', [$D, $tagId, $S])->changes);
                        $target[$tagId] = $tagId;
                    } else {
                        $target[$tagId] = Database::run('INSERT INTO tags (tenant_id, name, color) VALUES (?, ?, ?)', [$D, $r['name'], $r['color']])->lastInsertRowid;
                        $this->count('created', 'tags', 1);
                    }
                }
            }
            $map[(int) $r['id']] = $target[$tagId];
        }
        return $map;
    }

    /** subnets.auto_scan_nodes lists node ids: a subnet keeps only nodes of its own tenant. @param list<int> $N @param list<int> $nodesAfter @param list<int> $SB */
    private function fixAutoScanNodes(int $S, array $N, int $D, array $nodesAfter, array $SB): void
    {
        $edit = function (array $rows, callable $keep): void {
            foreach ($rows as $s) {
                $ids = json_decode((string) $s['auto_scan_nodes'], true);
                if (!is_array($ids)) {
                    continue;
                }
                $kept = array_values(array_filter($ids, static fn ($id) => $keep((int) $id)));
                if (count($kept) !== count($ids)) {
                    $this->count('updated', 'subnets', Database::run('UPDATE subnets SET auto_scan_nodes = ? WHERE id = ?', [$kept ? json_encode($kept) : null, $s['id']])->changes);
                    $this->notes[] = "subnet '{$s['name']}': auto-scan node list " . json_encode($ids) . ' became ' . json_encode($kept) . ' (nodes of the other tenant removed)';
                }
            }
        };
        if ($N) {
            $edit(Database::all('SELECT id, name, auto_scan_nodes FROM subnets WHERE tenant_id = ? AND auto_scan_nodes IS NOT NULL', [$S]), static fn (int $id) => !in_array($id, $N, true));
        }
        if ($SB) {
            $edit(
                $this->rows('SELECT id, name, auto_scan_nodes FROM subnets WHERE tenant_id = ? AND auto_scan_nodes IS NOT NULL AND id IN (%s)', [$D], $SB),
                static fn (int $id) => in_array($id, $nodesAfter, true)
            );
        }
    }

    // ---- helpers ------------------------------------------------------------------------------

    /** @param list<int> $ids */
    private function move(string $table, int $S, int $D, string $col, array $ids, string $extraSet = ''): void
    {
        foreach (array_chunk(array_values(array_unique($ids)), 500) as $chunk) {
            $marks = implode(',', array_fill(0, count($chunk), '?'));
            $this->count('moved', $table, Database::run(
                "UPDATE `{$table}` SET tenant_id = ?{$extraSet} WHERE tenant_id = ? AND `{$col}` IN ({$marks})",
                array_merge([$D, $S], $chunk)
            )->changes);
        }
    }

    /** @param list<string> $values */
    private function moveWhere(string $table, int $S, int $D, string $where, array $values): void
    {
        foreach (array_chunk($values, 500) as $chunk) {
            $marks = implode(',', array_fill(0, count($chunk), '?'));
            $this->count('moved', $table, Database::run(
                "UPDATE `{$table}` SET tenant_id = ? WHERE tenant_id = ? AND " . sprintf($where, $marks),
                array_merge([$D, $S], $chunk)
            )->changes);
        }
    }

    /**
     * Runs $sql with each %s replaced by placeholders for the matching list.
     *
     * @param list<mixed> $params leading parameters
     * @param list<mixed> ...$lists
     * @return list<array<string, mixed>>
     */
    private function rows(string $sql, array $params, array ...$lists): array
    {
        $marks = [];
        foreach ($lists as $list) {
            if (!$list) {
                return [];
            }
            $marks[] = implode(',', array_fill(0, count($list), '?'));
            $params = array_merge($params, array_values($list));
        }
        return Database::all(vsprintf($sql, $marks), $params);
    }

    /** Rows the tenant owns in the tables that make it non-empty. @return array<string, int> */
    private function ownedRows(int $tenant): array
    {
        $out = [];
        foreach (['users', 'subnets', 'ip_groups', 'scanner_nodes', 'virtualizor_servers', 'api_keys'] as $table) {
            $n = (int) Database::scalar("SELECT COUNT(*) FROM `{$table}` WHERE tenant_id = ?", [$tenant]);
            if ($n > 0) {
                $out[$table] = $n;
            }
        }
        return $out;
    }

    /**
     * Orphans and cross-tenant references: one count per foreign key (from information_schema, so
     * every composite FK is covered), plus the references the app keeps in the same tenant itself.
     *
     * @return array<string, int>
     */
    public function integrity(): array
    {
        $fks = Database::all(
            'SELECT k.TABLE_NAME AS t, k.CONSTRAINT_NAME AS c, k.COLUMN_NAME AS col, k.REFERENCED_TABLE_NAME AS rt, k.REFERENCED_COLUMN_NAME AS rcol
             FROM information_schema.KEY_COLUMN_USAGE k
             WHERE k.TABLE_SCHEMA = DATABASE() AND k.REFERENCED_TABLE_NAME IS NOT NULL
             ORDER BY k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION'
        );
        $byFk = [];
        foreach ($fks as $fk) {
            $byFk[$fk['t'] . '.' . $fk['c']]['t'] = $fk['t'];
            $byFk[$fk['t'] . '.' . $fk['c']]['rt'] = $fk['rt'];
            $byFk[$fk['t'] . '.' . $fk['c']]['cols'][] = [$fk['col'], $fk['rcol']];
        }
        $out = [];
        foreach ($byFk as $name => $fk) {
            $on = implode(' AND ', array_map(static fn ($p) => "p.`{$p[1]}` = c.`{$p[0]}`", $fk['cols']));
            $notNull = implode(' AND ', array_map(static fn ($p) => "c.`{$p[0]}` IS NOT NULL", $fk['cols']));
            $out['fk ' . $name] = (int) Database::scalar(
                "SELECT COUNT(*) FROM `{$fk['t']}` c WHERE {$notNull} AND NOT EXISTS (SELECT 1 FROM `{$fk['rt']}` p WHERE {$on})"
            );
        }
        foreach ([
            'users.group_id in another tenant' => 'SELECT COUNT(*) FROM users u JOIN ip_groups g ON g.id = u.group_id WHERE g.tenant_id <> u.tenant_id',
            'ip_addresses.virt_server_id in another tenant' => 'SELECT COUNT(*) FROM ip_addresses ia JOIN virtualizor_servers v ON v.id = ia.virt_server_id WHERE v.tenant_id <> ia.tenant_id',
            'scanner_perspectives.node_id in another tenant, not shared' => 'SELECT COUNT(*) FROM scanner_perspectives p JOIN scanner_nodes n ON n.id = p.node_id WHERE n.tenant_id <> p.tenant_id AND n.is_shared = 0',
            'scanner_ip_perspectives.node_id in another tenant, not shared' => 'SELECT COUNT(*) FROM scanner_ip_perspectives p JOIN scanner_nodes n ON n.id = p.node_id WHERE n.tenant_id <> p.tenant_id AND n.is_shared = 0',
            'exposure_findings.subnet_id in another tenant' => 'SELECT COUNT(*) FROM exposure_findings f JOIN subnets s ON s.id = f.subnet_id WHERE s.tenant_id <> f.tenant_id',
            'notification_groups without their items' => 'SELECT COUNT(*) FROM notification_groups g WHERE NOT EXISTS (SELECT 1 FROM notifications n WHERE n.occurrence_id = g.occurrence_id AND n.tenant_id = g.tenant_id)',
            'notifications split from their group' => 'SELECT COUNT(*) FROM notifications n JOIN notification_groups g ON g.occurrence_id = n.occurrence_id WHERE g.tenant_id <> n.tenant_id',
        ] as $check => $sql) {
            $out[$check] = (int) Database::scalar($sql);
        }
        return $out;
    }

    /** @return array{id: int, slug: string, name: string, status: string, is_default: int} */
    private function tenant(string $slug): array
    {
        return Tenant::findBySlug($slug) ?? throw new RuntimeException("no tenant '{$slug}'");
    }

    private function count(string $kind, string $table, int $n): void
    {
        $this->counts[$kind][$table] = ($this->counts[$kind][$table] ?? 0) + $n;
    }

    /** A platform audit entry (tenant_id NULL). */
    private function audit(?int $userId, string $action, string $target, array $details): void
    {
        Database::run(
            'INSERT INTO audit_log (tenant_id, user_id, username, action, target, details) VALUES (NULL, ?, ?, ?, ?, ?)',
            [$userId ?? $this->actor['id'] ?? null, $this->actor['username'] ?? 'cli', $action, $target, json_encode($details, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]
        );
    }

    private function auditIn(int $tenant, string $action, string $target, array $details): void
    {
        Database::run(
            'INSERT INTO audit_log (tenant_id, user_id, username, action, target, details) VALUES (?, ?, ?, ?, ?, ?)',
            [$tenant, $this->actor['id'] ?? null, $this->actor['username'] ?? 'cli', $action, $target, json_encode($details, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]
        );
    }

    /** @param array<string, mixed> $a */
    private static function str(array $a, string $key, mixed $fallback = null): string
    {
        $v = $a[$key] ?? $fallback;
        if (!is_string($v) || trim($v) === '') {
            throw new RuntimeException("step '" . ($a['op'] ?? '?') . "' needs \"{$key}\"");
        }
        return trim($v);
    }

    /** @param array<string, int> $counts */
    private static function list(array $counts): string
    {
        return implode(', ', array_map(static fn ($k, $v) => "{$v} {$k}", array_keys($counts), $counts));
    }
}
