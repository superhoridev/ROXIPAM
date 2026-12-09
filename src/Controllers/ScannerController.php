<?php

namespace App\Controllers;

use App\Scanner\FanOut;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;

final class ScannerController
{
    private const KINDS = ['internal', 'external'];

    public static function onlineWindow(): int
    {
        return max(30, (int) env('AGENT_ONLINE_SECONDS', 90));
    }

    private function present(array $n): array
    {
        $last = $n['last_heartbeat_at'] ? strtotime($n['last_heartbeat_at'] . ' UTC') : null;
        return [
            'id' => (int) $n['id'],
            'name' => $n['name'],
            'is_local' => (bool) $n['is_local'],
            'enabled' => (bool) $n['enabled'],
            'has_token' => (bool) $n['is_local'] || !empty($n['token_hash']),
            'kind' => $n['kind'],
            'allowed_subnets' => FanOut::allowedSubnets($n),
            'capabilities' => json_decode((string) ($n['capabilities'] ?? ''), true) ?: null,
            'version' => $n['version'],
            'last_heartbeat_at' => $n['last_heartbeat_at'],
            'last_ip' => $n['last_ip'],
            'online' => $last !== null && (time() - $last) <= self::onlineWindow(),
            'created_at' => $n['created_at'],
            'active_assignments' => (int) ($n['active_assignments'] ?? 0),
            'total_assignments' => (int) ($n['total_assignments'] ?? 0),
        ];
    }

    private function find(string $id): array
    {
        $n = Database::get('SELECT * FROM scanner_nodes WHERE id = ? AND deleted_at IS NULL', [(int) $id]);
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
                (SELECT COUNT(*) FROM scan_assignments a WHERE a.node_id = n.id AND a.status IN ('pending','running')) AS active_assignments,
                (SELECT COUNT(*) FROM scan_assignments a WHERE a.node_id = n.id) AS total_assignments
             FROM scanner_nodes n WHERE n.deleted_at IS NULL ORDER BY n.is_local DESC, n.name"
        );
        Http::json(array_map(fn ($n) => $this->present($n), $rows));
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
        Database::run('UPDATE scanner_nodes SET token_hash = ? WHERE id = ?', [hash('sha256', $token), $nodeId]);
        return $token;
    }

    private function install(array $node, string $token): array
    {
        $url = rtrim((string) env('APP_URL', ''), '/');
        $poll = 10;
        $env = "AGENT_URL={$url}\nAGENT_TOKEN={$token}\nAGENT_POLL_SECONDS={$poll}\n";
        $unit = (string) @file_get_contents(base_path('deploy/roxipam-agent.service'));
        $commands = implode("\n", [
            'sudo apt-get install -y php-cli php-xml nmap iputils-ping curl',
            'sudo useradd --system --home-dir /opt/roxipam-agent --shell /usr/sbin/nologin roxipam-agent 2>/dev/null || true',
            'sudo mkdir -p /opt/roxipam-agent',
            "curl -fsSL -H 'Authorization: Bearer {$token}' {$url}/api/agent/bundle | sudo tar -xz -C /opt/roxipam-agent",
            "sudo tee /etc/roxipam-agent.env >/dev/null <<'ENV'",
            rtrim($env),
            'ENV',
            'sudo chmod 600 /etc/roxipam-agent.env',
            'sudo cp /opt/roxipam-agent/deploy/roxipam-agent.service /etc/systemd/system/roxipam-agent.service',
            'sudo systemctl daemon-reload && sudo systemctl enable --now roxipam-agent',
            'journalctl -u roxipam-agent -f',
        ]);
        return ['env' => $env, 'unit' => $unit, 'commands' => $commands, 'app_url' => $url];
    }

    public function store(): void
    {
        Acl::require('scanners', 'write');
        $name = $this->validName((string) Http::input('name', ''));
        $kind = (string) Http::input('kind', 'internal');
        if (!in_array($kind, self::KINDS, true)) {
            Http::error('kind must be internal or external', 400);
        }
        $allow = $this->parseAllowlist(Http::input('allowed_subnets', []));
        $existing = Database::get('SELECT id, deleted_at FROM scanner_nodes WHERE name = ?', [$name]);
        if ($existing && $existing['deleted_at'] === null) {
            Http::error('A scanner node with that name already exists', 409);
        }
        if ($existing) {
            $id = (int) $existing['id'];
            Database::run(
                'UPDATE scanner_nodes SET kind = ?, allowed_subnets = ?, enabled = 1, deleted_at = NULL, capabilities = NULL, version = NULL, last_heartbeat_at = NULL, last_ip = NULL WHERE id = ?',
                [$kind, json_encode($allow), $id]
            );
        } else {
            $id = Database::run(
                'INSERT INTO scanner_nodes (name, kind, allowed_subnets, enabled) VALUES (?, ?, ?, 1)',
                [$name, $kind, json_encode($allow)]
            )->lastInsertRowid;
        }
        $token = $this->issueToken($id);
        $node = Database::get('SELECT * FROM scanner_nodes WHERE id = ?', [$id]);
        Audit::log(Auth::id(), $_SESSION['username'] ?? null, 'scanner.create', $name, ['kind' => $kind, 'allowed_subnets' => $allow]);
        Http::json(['node' => $this->present($node), 'token' => $token, 'install' => $this->install($node, $token)], 201);
    }

    public function update(string $id): void
    {
        Acl::require('scanners', 'write');
        $node = $this->find($id);
        if ((int) $node['is_local']) {
            Http::error('The built-in local node cannot be modified', 400);
        }
        $body = Http::body();
        $sets = [];
        $vals = [];
        if (array_key_exists('name', $body)) {
            $name = $this->validName((string) $body['name']);
            if (Database::get('SELECT id FROM scanner_nodes WHERE name = ? AND id != ?', [$name, $node['id']])) {
                Http::error('That name is used by another scanner node, or by a removed one (add it again to restore it)', 409);
            }
            $sets[] = 'name = ?';
            $vals[] = $name;
        }
        if (array_key_exists('kind', $body)) {
            if (!in_array($body['kind'], self::KINDS, true)) {
                Http::error('kind must be internal or external', 400);
            }
            $sets[] = 'kind = ?';
            $vals[] = $body['kind'];
        }
        if (array_key_exists('allowed_subnets', $body)) {
            $sets[] = 'allowed_subnets = ?';
            $vals[] = json_encode($this->parseAllowlist($body['allowed_subnets']));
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
            Database::run('UPDATE scanner_nodes SET ' . implode(', ', $sets) . ' WHERE id = ?', $vals);
        }
        if ($disabling) {
            FanOut::cancelForNode((int) $node['id'], 'Node disabled');
        }
        Audit::log(Auth::id(), $_SESSION['username'] ?? null, 'scanner.update', $node['name'], array_intersect_key($body, array_flip(['name', 'kind', 'allowed_subnets', 'enabled'])));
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
        Database::run('UPDATE scanner_nodes SET enabled = 1 WHERE id = ?', [$node['id']]);
        Audit::log(Auth::id(), $_SESSION['username'] ?? null, 'scanner.rotate_token', $node['name']);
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
        Database::run('UPDATE scanner_nodes SET token_hash = NULL, enabled = 0 WHERE id = ?', [$node['id']]);
        FanOut::cancelForNode((int) $node['id'], 'Token revoked');
        Audit::log(Auth::id(), $_SESSION['username'] ?? null, 'scanner.revoke', $node['name']);
        Http::json($this->present($this->find($id)));
    }

    public function destroy(string $id): void
    {
        Acl::require('scanners', 'write');
        $node = $this->find($id);
        if ((int) $node['is_local']) {
            Http::error('The built-in local node cannot be deleted', 400);
        }
        $hasHistory = (int) Database::scalar('SELECT COUNT(*) FROM scan_assignments WHERE node_id = ?', [$node['id']], 0) > 0;
        if ($hasHistory) {
            FanOut::cancelForNode((int) $node['id'], 'Node removed');
            Database::run('UPDATE scanner_nodes SET token_hash = NULL, enabled = 0, deleted_at = UTC_TIMESTAMP() WHERE id = ?', [$node['id']]);
        } else {
            Database::run('DELETE FROM scanner_nodes WHERE id = ?', [$node['id']]);
        }
        Audit::log(Auth::id(), $_SESSION['username'] ?? null, 'scanner.delete', $node['name'], ['kept_history' => $hasHistory]);
        Http::json(['ok' => true, 'kept_history' => $hasHistory]);
    }
}
