<?php

namespace App\Controllers;

use App\Deploy\Credentials;
use App\Deploy\ServerUrl;
use App\Scanner\FanOut;
use App\Scanner\NodeInfo;
use App\Scanner\Nodes;
use App\Scanner\Perspective;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;
use App\Support\Tenant;

final class ScannerController
{

    public static function onlineWindow(): int
    {
        return max(30, (int) env('AGENT_ONLINE_SECONDS', 90));
    }

    /** Whether a redeploy can reuse the saved credentials, and for which target. Never returns secrets. */
    private static function savedCredentials(array $n): array
    {
        if (empty($n['deploy_credentials'])) {
            return ['saved_credentials_usable' => false, 'saved_credentials_for' => null, 'saved_credentials_problem' => null];
        }
        $saved = Credentials::open((int) $n['id'], $n['deploy_credentials']);
        if ($saved === null) {
            return ['saved_credentials_usable' => false, 'saved_credentials_for' => null,
                'saved_credentials_problem' => Credentials::problem((int) $n['id'], $n['deploy_credentials'])];
        }
        $b = $saved['binding'];
        $pinned = ($n['host_key_target'] ?? null) === "{$b['host']}:{$b['port']}" && !empty($n['host_key_fingerprint'])
            && hash_equals((string) $b['host_key'], (string) $n['host_key_fingerprint']);
        return [
            'saved_credentials_usable' => $pinned,
            'saved_credentials_for' => ['method' => $b['method'], 'host' => $b['host'], 'port' => (int) $b['port'], 'username' => $b['username'], 'label' => Credentials::describe($b)],
            'saved_credentials_problem' => $pinned ? null : 'bound to host key ' . $b['host_key'] . ', which is no longer trusted for this node',
        ];
    }

    /**
     * A node another tenant shares with the current one: what scanning with it needs (name,
     * online, privileged, fallback kind) and who owns it. Never its host, network, addresses,
     * allowlist, token, deploys or credentials.
     */
    private function presentShared(array $n, array $owners): array
    {
        $last = $n['last_heartbeat_at'] ? strtotime($n['last_heartbeat_at'] . ' UTC') : null;
        $caps = json_decode((string) ($n['capabilities'] ?? ''), true);
        return [
            'id' => (int) $n['id'],
            'name' => $n['name'],
            'is_local' => (bool) $n['is_local'],
            'enabled' => (bool) $n['enabled'],
            'has_token' => (bool) $n['is_local'] || !empty($n['token_hash']),
            'kind' => $n['kind'],
            'online' => $last !== null && (time() - $last) <= self::onlineWindow(),
            'last_heartbeat_at' => $n['last_heartbeat_at'],
            'capabilities' => is_array($caps) && array_key_exists('privileged', $caps) ? ['privileged' => (bool) $caps['privileged']] : null,
            'public_addresses' => [],
            'learned_addresses' => [],
            'allowed_subnets' => [],
            'active_assignments' => (int) ($n['active_assignments'] ?? 0),
            'total_assignments' => (int) ($n['total_assignments'] ?? 0),
            'is_shared' => true,
            'owned' => false,
            'owner' => $owners[(int) $n['tenant_id']] ?? null,
        ];
    }

    private function present(array $n, ?array $owners = null): array
    {
        $last = $n['last_heartbeat_at'] ? strtotime($n['last_heartbeat_at'] . ' UTC') : null;
        $owners ??= Nodes::tenantNames();
        return [
            'is_shared' => (bool) (int) ($n['is_shared'] ?? 0),
            'owned' => true,
            'owner' => $owners[(int) $n['tenant_id']] ?? null,
            'id' => (int) $n['id'],
            'name' => $n['name'],
            'is_local' => (bool) $n['is_local'],
            'enabled' => (bool) $n['enabled'],
            'has_token' => (bool) $n['is_local'] || !empty($n['token_hash']),
            'kind' => $n['kind'],
            'public_addresses' => Perspective::publicAddresses($n),
            'learned_addresses' => Perspective::learnedAddresses($n),
            'reports_network' => !empty($n['network']),
            'allowed_subnets' => FanOut::allowedSubnets($n),
            'capabilities' => json_decode((string) ($n['capabilities'] ?? ''), true) ?: null,
            'version' => $n['version'],
            'last_heartbeat_at' => $n['last_heartbeat_at'],
            'last_ip' => $n['last_ip'],
            'online' => $last !== null && (time() - $last) <= self::onlineWindow(),
            'created_at' => $n['created_at'],
            'active_assignments' => (int) ($n['active_assignments'] ?? 0),
            'total_assignments' => (int) ($n['total_assignments'] ?? 0),
            'transport' => (int) $n['is_local'] ? 'local' : ($n['transport'] ?: 'public'),
            'server_url' => (int) $n['is_local'] ? null : ServerUrl::for($n),
            'custom_server_url' => $n['server_url'] ?? null,
            'reported_url' => $n['reported_url'] ?? null,
            'url_error' => $n['url_error'] ?? null,
            'update_error' => $n['update_error'] ?? null,
            'server_version' => NodeInfo::VERSION,
            'privileged_desired' => (bool) (int) ($n['privileged_desired'] ?? 0),
            'host_key' => !empty($n['host_key_fingerprint']) ? [
                'target' => $n['host_key_target'], 'type' => $n['host_key_type'], 'fingerprint' => $n['host_key_fingerprint'],
            ] : null,
            'deploy_defaults' => !empty($n['deploy_method']) ? [
                'method' => $n['deploy_method'], 'host' => $n['deploy_host'], 'port' => (int) $n['deploy_port'], 'username' => $n['deploy_user'],
            ] : null,
            'has_saved_credentials' => !empty($n['deploy_credentials']),
            ...self::savedCredentials($n),
            'last_deploy' => !empty($n['last_deploy_id']) ? [
                'id' => (int) $n['last_deploy_id'], 'status' => $n['last_deploy_status'], 'step' => $n['last_deploy_step'],
                'progress' => (int) $n['last_deploy_progress'], 'error' => $n['last_deploy_error'], 'at' => $n['last_deploy_at'],
            ] : null,
        ];
    }

    /** Validates transport + server_url from a request body into column values. */
    private function transportFields(array $body, array $current = []): array
    {
        $transport = (string) ($body['transport'] ?? ($current['transport'] ?? 'public'));
        if (!in_array($transport, ServerUrl::TRANSPORTS, true)) {
            Http::error('transport must be public, tailnet or custom', 400);
        }
        $url = array_key_exists('server_url', $body) ? trim((string) $body['server_url']) : (string) ($current['server_url'] ?? '');
        if ($transport === 'public') {
            return ['public', $url !== '' ? ServerUrl::validate($url) : null];
        }
        if ($url === '') {
            Http::error($transport === 'tailnet' ? 'Enter the tailnet Server URL (use Detect to fill it in)' : 'Enter the Server URL', 400);
        }
        return [$transport, ServerUrl::validate($url)];
    }

    private function find(string $id): array
    {
        $n = Database::get('SELECT * FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant AND deleted_at IS NULL', [(int) $id]);
        if (!$n) {
            Http::error('Scanner node not found', 404);
        }
        return $n;
    }

    public function index(): void
    {
        Acl::require('scanners', 'read');
        $rows = Database::all(
            "SELECT n.*,
                (SELECT COUNT(*) FROM scan_assignments a WHERE a.tenant_id = @tenant AND a.node_id = n.id AND a.status IN ('pending','running')) AS active_assignments,
                (SELECT COUNT(*) FROM scan_assignments t WHERE t.tenant_id = @tenant AND t.node_id = n.id) AS total_assignments,
                d.id AS last_deploy_id, d.status AS last_deploy_status, d.step AS last_deploy_step, d.progress AS last_deploy_progress,
                d.error AS last_deploy_error, COALESCE(d.finished_at, d.created_at) AS last_deploy_at
             FROM scanner_nodes n
             LEFT JOIN scanner_deploys d ON d.id = (SELECT MAX(m.id) FROM scanner_deploys m WHERE m.tenant_id = @tenant AND m.node_id = n.id) AND d.tenant_id = @tenant
             WHERE (n.tenant_id = @tenant OR n.is_shared = 1) AND n.deleted_at IS NULL
             ORDER BY n.is_local DESC, n.tenant_id = @tenant DESC, n.name"
        );
        $owners = Nodes::tenantNames();
        Http::json(array_map(fn ($n) => Nodes::isForeign($n) ? $this->presentShared($n, $owners) : $this->present($n, $owners), $rows));
    }

    private function parseAllowlist(mixed $raw): array
    {
        if (is_string($raw)) {
            $raw = preg_split('/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY);
        }
        if (!is_array($raw)) {
            Http::error('allowed_subnets must be a list of CIDRs', 400);
        }
        $out = [];
        foreach ($raw as $entry) {
            $entry = trim((string) $entry);
            if ($entry === '') {
                continue;
            }
            if (!IpUtils::isValidIPv4($entry) && !IpUtils::isValidCidr($entry)) {
                Http::error("Invalid allowlist entry: {$entry}", 400);
            }
            $out[] = $entry;
        }
        return array_values(array_unique(array_slice($out, 0, 256)));
    }

    private function validName(string $name): string
    {
        $name = trim($name);
        if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $name)) {
            Http::error('Name must be 1-64 characters: letters, digits, dot, dash, underscore', 400);
        }
        if (strtolower($name) === 'local') {
            Http::error('"local" is reserved for the built-in node', 400);
        }
        return $name;
    }

    private function issueToken(int $nodeId): string
    {
        $token = 'rxa_' . bin2hex(random_bytes(24));
        Database::run('UPDATE scanner_nodes SET token_hash = ? WHERE id = ? AND tenant_id = @tenant', [hash('sha256', $token), $nodeId]);
        return $token;
    }

    private function install(array $node, string $token): array
    {
        $url = ServerUrl::for($node);
        $poll = 10;
        $env = "AGENT_URL={$url}\nAGENT_TOKEN={$token}\nAGENT_POLL_SECONDS={$poll}\n";
        $unit = (string) @file_get_contents(base_path('deploy/roxipam-agent.service'));
        // Every value spliced into the copy-paste commands is shell-quoted: an admin runs them as
        // root, and the URL is admin-entered (or APP_URL). The env file is a quoted heredoc, so
        // nothing in it is expanded; a URL with a line break could end it early, so none is allowed.
        if (preg_match('/[\r\n]/', $url . $token)) {
            Http::error('The server URL contains a line break', 400);
        }
        $rel = escapeshellarg('/opt/roxipam-agent/releases/' . preg_replace('/[^0-9A-Za-z.+-]/', '', NodeInfo::VERSION) . '-manual');
        $auth = escapeshellarg('Authorization: Bearer ' . $token);
        $bundle = escapeshellarg($url . '/api/agent/bundle');
        $commands = implode("\n", [
            'sudo apt-get install -y php-cli php-xml php-mbstring php-curl nmap iputils-ping curl',
            'sudo useradd --system --home-dir /opt/roxipam-agent --shell /usr/sbin/nologin roxipam-agent 2>/dev/null || true',
            "sudo mkdir -p {$rel}",
            "curl -fsSL -H {$auth} {$bundle} | sudo tar -xz -C {$rel}",
            "sudo ln -sfn {$rel} /opt/roxipam-agent/current",
            'sudo chown -R roxipam-agent:roxipam-agent /opt/roxipam-agent',
            "sudo tee /etc/roxipam-agent.env >/dev/null <<'ENV'",
            rtrim($env),
            'ENV',
            'sudo chmod 600 /etc/roxipam-agent.env',
            'sudo cp /opt/roxipam-agent/current/deploy/roxipam-agent.service /etc/systemd/system/roxipam-agent.service',
            'sudo systemctl daemon-reload && sudo systemctl enable --now roxipam-agent',
            'journalctl -u roxipam-agent -f',
        ]);
        return ['env' => $env, 'unit' => $unit, 'commands' => $commands, 'app_url' => $url];
    }

    public function store(): void
    {
        Acl::require('scanners', 'write');
        $name = $this->validName((string) Http::input('name', ''));
        $kind = (string) Http::input('kind', 'auto');
        if (!in_array($kind, Perspective::KINDS, true)) {
            Http::error('kind must be auto, internal or external', 400);
        }
        $public = Perspective::parsePublicAddresses(Http::input('public_addresses', []));
        if ($public === null) {
            Http::error('public_addresses must be up to ' . Perspective::MAX_PUBLIC_ADDRESSES . ' IPv4 addresses', 400);
        }
        $allow = $this->parseAllowlist(Http::input('allowed_subnets', []));
        [$transport, $serverUrl] = $this->transportFields(Http::body());
        $privileged = filter_var(Http::input('privileged', false), FILTER_VALIDATE_BOOLEAN) ? 1 : 0;
        $existing = Database::get('SELECT id, deleted_at FROM scanner_nodes WHERE tenant_id = @tenant AND name = ?', [$name]);
        if ($existing && $existing['deleted_at'] === null) {
            Http::error('A scanner node with that name already exists', 409);
        }
        if ($existing) {
            $id = (int) $existing['id'];
            Database::run(
                'UPDATE scanner_nodes SET kind = ?, public_addresses = ?, allowed_subnets = ?, transport = ?, server_url = ?, privileged_desired = ?, enabled = 1, deleted_at = NULL, capabilities = NULL, version = NULL, last_heartbeat_at = NULL, last_ip = NULL, reported_url = NULL, url_error = NULL, update_error = NULL WHERE id = ? AND tenant_id = @tenant',
                [$kind, $public ? json_encode($public) : null, json_encode($allow), $transport, $serverUrl, $privileged, $id]
            );
        } else {
            $id = Database::run(
                'INSERT INTO scanner_nodes (tenant_id, name, kind, public_addresses, allowed_subnets, transport, server_url, privileged_desired, enabled) VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, 1)',
                [$name, $kind, $public ? json_encode($public) : null, json_encode($allow), $transport, $serverUrl, $privileged]
            )->lastInsertRowid;
        }
        $token = $this->issueToken($id);
        $node = Database::get('SELECT * FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant', [$id]);
        Audit::log(Auth::id(), Auth::username(), 'scanner.create', $name, ['kind' => $kind, 'public_addresses' => $public, 'allowed_subnets' => $allow, 'transport' => $transport, 'server_url' => $serverUrl, 'privileged' => (bool) $privileged]);
        Http::json(['node' => $this->present($node), 'token' => $token, 'install' => $this->install($node, $token)], 201);
    }

    public function update(string $id): void
    {
        Acl::require('scanners', 'write');
        $node = $this->find($id);
        $body = Http::body();
        if ((int) $node['is_local'] && array_diff(array_keys($body), ['kind', 'public_addresses']) !== []) {
            Http::error('The built-in local node only takes its fallback kind and public addresses', 400);
        }
        $sets = [];
        $vals = [];
        if (array_key_exists('name', $body)) {
            $name = $this->validName((string) $body['name']);
            if (Database::get('SELECT id FROM scanner_nodes WHERE tenant_id = @tenant AND name = ? AND id != ?', [$name, $node['id']])) {
                Http::error('That name is used by another scanner node, or by a removed one (add it again to restore it)', 409);
            }
            $sets[] = 'name = ?';
            $vals[] = $name;
        }
        if (array_key_exists('kind', $body)) {
            if (!in_array($body['kind'], Perspective::KINDS, true)) {
                Http::error('kind must be auto, internal or external', 400);
            }
            $sets[] = 'kind = ?';
            $vals[] = $body['kind'];
        }
        if (array_key_exists('public_addresses', $body)) {
            $public = Perspective::parsePublicAddresses($body['public_addresses']);
            if ($public === null) {
                Http::error('public_addresses must be up to ' . Perspective::MAX_PUBLIC_ADDRESSES . ' IPv4 addresses', 400);
            }
            $sets[] = 'public_addresses = ?';
            $vals[] = $public ? json_encode($public) : null;
        }
        if (array_key_exists('allowed_subnets', $body)) {
            $sets[] = 'allowed_subnets = ?';
            $vals[] = json_encode($this->parseAllowlist($body['allowed_subnets']));
        }
        if (array_key_exists('transport', $body) || array_key_exists('server_url', $body)) {
            [$transport, $serverUrl] = $this->transportFields($body, $node);
            $sets[] = 'transport = ?';
            $vals[] = $transport;
            $sets[] = 'server_url = ?';
            $vals[] = $serverUrl;
        }
        if (array_key_exists('privileged', $body)) {
            $sets[] = 'privileged_desired = ?';
            $vals[] = filter_var($body['privileged'], FILTER_VALIDATE_BOOLEAN) ? 1 : 0;
        }
        $disabling = false;
        if (array_key_exists('enabled', $body)) {
            $enabled = filter_var($body['enabled'], FILTER_VALIDATE_BOOLEAN);
            $disabling = !$enabled && (int) $node['enabled'];
            $sets[] = 'enabled = ?';
            $vals[] = $enabled ? 1 : 0;
        }
        if ($sets) {
            $vals[] = $node['id'];
            Database::run('UPDATE scanner_nodes SET ' . implode(', ', $sets) . ' WHERE id = ? AND tenant_id = @tenant', $vals);
        }
        if ($disabling) {
            FanOut::cancelForNode((int) $node['id'], 'Node disabled');
        }
        Audit::log(Auth::id(), Auth::username(), 'scanner.update', $node['name'], array_intersect_key($body, array_flip(['name', 'kind', 'public_addresses', 'allowed_subnets', 'enabled', 'transport', 'server_url', 'privileged'])));
        Http::json($this->present($this->find($id)));
    }

    public function rotate(string $id): void
    {
        Acl::require('scanners', 'write');
        $node = $this->find($id);
        if ((int) $node['is_local']) {
            Http::error('The built-in local node has no token', 400);
        }
        $token = $this->issueToken((int) $node['id']);
        Database::run('UPDATE scanner_nodes SET enabled = 1 WHERE id = ? AND tenant_id = @tenant', [$node['id']]);
        Audit::log(Auth::id(), Auth::username(), 'scanner.rotate_token', $node['name']);
        $node = $this->find($id);
        Http::json(['node' => $this->present($node), 'token' => $token, 'install' => $this->install($node, $token)]);
    }

    public function revoke(string $id): void
    {
        Acl::require('scanners', 'write');
        $node = $this->find($id);
        if ((int) $node['is_local']) {
            Http::error('The built-in local node has no token', 400);
        }
        Database::run('UPDATE scanner_nodes SET token_hash = NULL, pending_token_hash = NULL, enabled = 0 WHERE id = ? AND tenant_id = @tenant', [$node['id']]);
        FanOut::cancelForNode((int) $node['id'], 'Token revoked');
        Audit::log(Auth::id(), Auth::username(), 'scanner.revoke', $node['name']);
        Http::json($this->present($this->find($id)));
    }

    public function destroy(string $id): void
    {
        Acl::require('scanners', 'write');
        $node = $this->find($id);
        if ((int) $node['is_local']) {
            Http::error('The built-in local node cannot be deleted', 400);
        }
        // Another tenant's scans on a shared node count too: a hard delete would cascade into them.
        $hasHistory = (int) Tenant::system(static fn () => Database::scalar('SELECT COUNT(*) FROM scan_assignments WHERE node_id = ?', [$node['id']], 0)) > 0;
        if ((int) $node['is_shared']) {
            Database::transaction(static fn () => Nodes::setShared((int) $node['id'], false, 'Node removed'));
        }
        if ($hasHistory) {
            FanOut::cancelForNode((int) $node['id'], 'Node removed');
            Database::run('UPDATE scanner_nodes SET token_hash = NULL, pending_token_hash = NULL, deploy_credentials = NULL, enabled = 0, deleted_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$node['id']]);
        } else {
            Database::run('DELETE FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant', [$node['id']]);
        }
        Audit::log(Auth::id(), Auth::username(), 'scanner.delete', $node['name'], ['kept_history' => $hasHistory]);
        Http::json(['ok' => true, 'kept_history' => $hasHistory]);
    }

    /** Super-admin only: share the node with every tenant, or stop sharing it (other tenants' queued work on it fails). */
    public function share(string $id): void
    {
        Auth::requireSuperAdmin();
        $node = $this->find($id);
        $raw = Http::input('shared');
        if (!is_bool($raw) && !in_array($raw, [0, 1, '0', '1', 'true', 'false'], true)) {
            Http::error('shared must be true or false', 400);
        }
        $shared = filter_var($raw, FILTER_VALIDATE_BOOLEAN);
        $result = Database::transaction(static fn (): array => Nodes::setShared((int) $node['id'], $shared));
        if ($result['changed']) {
            Audit::log(Auth::id(), Auth::username(), $shared ? 'scanner.share' : 'scanner.unshare', $node['name'], ['counts' => $result['counts']]);
        }
        Http::json($this->present($this->find($id)) + ['changes' => $result['counts']]);
    }
}
