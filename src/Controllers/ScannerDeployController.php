<?php

namespace App\Controllers;

use App\Deploy\Credentials;
use App\Deploy\Launcher;
use App\Deploy\ServerUrl;
use App\Deploy\SshSession;
use App\Deploy\Tailnet;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;

final class ScannerDeployController
{
    private const ACTIVE = ['pending', 'running'];

    private function node(string $id): array
    {
        $n = Database::get('SELECT * FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant AND deleted_at IS NULL', [(int) $id]);
        if (!$n) {
            Http::error('Scanner node not found', 404);
        }
        if ((int) $n['is_local']) {
            Http::error('The built-in local node runs inside the main server and cannot be deployed', 400);
        }
        return $n;
    }

    public static function present(array $d, bool $withLog = false): array
    {
        $out = [
            'id' => (int) $d['id'],
            'node_id' => (int) $d['node_id'],
            'method' => $d['method'],
            'host' => $d['host'],
            'port' => (int) $d['port'],
            'username' => $d['username'],
            'server_url' => $d['server_url'],
            'status' => $d['status'],
            'step' => $d['step'],
            'progress' => (int) $d['progress'],
            'host_key_type' => $d['host_key_type'],
            'host_key_fingerprint' => $d['host_key_fingerprint'],
            'error' => $d['error'],
            'error_code' => $d['error_code'],
            'remember' => (bool) (int) $d['remember'],
            'privileged' => $d['privileged'] === null ? null : (bool) (int) $d['privileged'],
            'created_by' => $d['created_by_name'],
            'created_at' => $d['created_at'],
            'started_at' => $d['started_at'],
            'finished_at' => $d['finished_at'],
            'updated_at' => $d['updated_at'],
        ];
        if ($withLog) {
            $out['log'] = (string) ($d['log'] ?? '');
        }
        return $out;
    }

    public function deploy(string $id): void
    {
        Acl::require('scanners', 'execute');
        $node = $this->node($id);
        $body = Http::body();

        $method = (string) ($body['method'] ?? '');
        if (!in_array($method, SshSession::METHODS, true)) {
            Http::error('method must be key, password or tailscale', 400);
        }
        $host = trim((string) ($body['host'] ?? ''));
        $host = str_starts_with($host, '[') && str_ends_with($host, ']') ? substr($host, 1, -1) : $host;
        if (!filter_var($host, FILTER_VALIDATE_IP)
            && !preg_match('/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.?$/', $host)) {
            Http::error('Host must be a hostname, a tailnet name or an IP address', 400);
        }
        $port = (int) ($body['port'] ?? 22);
        if ($port < 1 || $port > 65535) {
            Http::error('Port must be 1-65535', 400);
        }
        $user = trim((string) ($body['username'] ?? ''));
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/', $user)) {
            Http::error('User must be a valid Unix user name', 400);
        }

        $secrets = [];
        foreach (Credentials::FIELDS as $f) {
            $v = $body[$f] ?? '';
            if (!is_string($v) || strlen($v) > 16384) {
                Http::error("{$f} is invalid", 400);
            }
            if ($v !== '') {
                $secrets[$f] = $f === 'private_key' ? str_replace("\r\n", "\n", trim($v)) . "\n" : $v;
            }
        }
        $useSaved = filter_var($body['use_saved'] ?? false, FILTER_VALIDATE_BOOLEAN);
        $requireHostKey = null;
        if ($useSaved) {
            if (!$node['deploy_credentials']) {
                Http::error('This node has no saved credentials', 400);
            }
            $saved = Credentials::open((int) $node['id'], $node['deploy_credentials']);
            if ($saved === null) {
                Http::error('The saved credentials ' . Credentials::problem((int) $node['id'], $node['deploy_credentials']) . '.', 400);
            }
            $bound = $saved['binding'];
            if ([$method, $host, $port, $user] !== [(string) $bound['method'], (string) $bound['host'], (int) $bound['port'], (string) $bound['username']]) {
                Http::error('The saved credentials can only be used for ' . Credentials::describe($bound) . '. Deploy to that target, or enter the credentials for this one.', 400);
            }
            if ($node['host_key_target'] !== "{$host}:{$port}" || !$node['host_key_fingerprint']
                || !hash_equals((string) $bound['host_key'], (string) $node['host_key_fingerprint'])) {
                Http::error('The saved credentials are bound to host key ' . $bound['host_key'] . ', which is no longer the trusted key for this node. Enter the credentials again.', 400);
            }
            $requireHostKey = (string) $bound['host_key'];
            $secrets += array_filter($saved['secrets'], static fn ($v) => is_string($v) && $v !== '');
        }
        if ($method === 'key' && empty($secrets['private_key'])) {
            Http::error('Paste the private key', 400);
        }
        if ($method === 'password' && empty($secrets['password'])) {
            Http::error('Enter the SSH password', 400);
        }
        if ($method === 'tailscale') {
            unset($secrets['private_key'], $secrets['passphrase'], $secrets['password']);
        } elseif ($method === 'password') {
            unset($secrets['private_key'], $secrets['passphrase']);
        } else {
            unset($secrets['password']);
        }
        $remember = filter_var($body['remember'] ?? false, FILTER_VALIDATE_BOOLEAN);
        if ($remember && !Credentials::available()) {
            Http::error('Remembering credentials needs DEPLOY_SECRET_KEY in .env', 400);
        }

        $serverUrl = ServerUrl::for($node);
        if ($serverUrl === '') {
            Http::error('This node has no Server URL: set APP_URL in .env or give the node a Server URL', 400);
        }

        $deployId = Database::transaction(function () use ($node, $method, $host, $port, $user, $serverUrl, $remember): int {
            Database::get('SELECT id FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant FOR UPDATE', [$node['id']]);
            $active = Database::get(
                "SELECT id FROM scanner_deploys WHERE tenant_id = @tenant AND node_id = ? AND status IN ('pending','running') LIMIT 1",
                [$node['id']]
            );
            if ($active) {
                Http::error('A deploy is already running for this node', 409);
            }
            return (int) Database::run(
                'INSERT INTO scanner_deploys (tenant_id, node_id, method, host, port, username, server_url, remember, privileged, created_by, created_by_name) VALUES (@tenant, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$node['id'], $method, $host, $port, $user, $serverUrl, $remember ? 1 : 0, (int) $node['privileged_desired'], Auth::id(), Auth::username()]
            )->lastInsertRowid;
        });

        Audit::log(Auth::id(), Auth::username(), 'scanner.deploy_start', $node['name'], [
            'deploy_id' => $deployId, 'method' => $method, 'target' => "{$host}:{$port}", 'user' => $user,
            'server_url' => $serverUrl, 'remember' => $remember, 'used_saved_credentials' => $useSaved,
            'privileged' => (bool) (int) $node['privileged_desired'],
        ]);
        if (!Launcher::start($deployId, $secrets, $requireHostKey)) {
            Database::run(
                "UPDATE scanner_deploys SET status = 'failed', error_code = 'spawn_failed', error = ?, finished_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant",
                ['Could not start bin/deploy.php (check PHP_CLI_PATH)', $deployId]
            );
        }
        unset($secrets, $body);
        Http::json(['deploy' => self::present(Database::get('SELECT * FROM scanner_deploys WHERE id = ? AND tenant_id = @tenant', [$deployId]))], 202);
    }

    public function history(string $id): void
    {
        Acl::require('scanners', 'read');
        $node = $this->node($id);
        $rows = Database::all('SELECT * FROM scanner_deploys WHERE tenant_id = @tenant AND node_id = ? ORDER BY id DESC LIMIT 20', [$node['id']]);
        Http::json(array_map(static fn ($d) => self::present($d), $rows));
    }

    private function find(string $id): array
    {
        $d = Database::get('SELECT * FROM scanner_deploys WHERE id = ? AND tenant_id = @tenant', [(int) $id]);
        if (!$d) {
            Http::error('Deploy not found', 404);
        }
        return $d;
    }

    public function show(string $id): void
    {
        Acl::require('scanners', 'execute');
        Http::json(self::present($this->find($id), true));
    }

    /** Server-sent events: the deploy row as it changes, with the log sent incrementally. */
    public function stream(string $id): void
    {
        Acl::require('scanners', 'execute');
        $this->find($id);
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        @ini_set('zlib.output_compression', '0');
        while (ob_get_level() > 0) {
            ob_end_flush();
        }
        header('Content-Type: text/event-stream');
        header('Cache-Control: no-cache');
        header('Connection: keep-alive');
        header('X-Accel-Buffering: no');

        $sentLog = 0;
        $lastKey = '';
        $start = time();
        $lastBeat = time();
        while (!connection_aborted() && (time() - $start) < 1800) {
            $d = Database::get('SELECT * FROM scanner_deploys WHERE id = ? AND tenant_id = @tenant', [(int) $id]);
            if (!$d || !Auth::stillValid()) {
                break;
            }
            $log = (string) ($d['log'] ?? '');
            $key = $d['status'] . '|' . $d['progress'] . '|' . $d['step'] . '|' . strlen($log);
            if ($key !== $lastKey) {
                $lastKey = $key;
                $event = self::present($d);
                if (strlen($log) < $sentLog) {
                    $event['log_reset'] = true;
                    $sentLog = 0;
                }
                $event['log_append'] = substr($log, $sentLog);
                $sentLog = strlen($log);
                echo 'data: ' . json_encode($event, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE) . "\n\n";
                @ob_flush();
                flush();
                $lastBeat = time();
            } elseif (time() - $lastBeat >= 15) {
                echo ": keepalive\n\n";
                @ob_flush();
                flush();
                $lastBeat = time();
            }
            if (!in_array($d['status'], self::ACTIVE, true)) {
                break;
            }
            usleep(700_000);
        }
        exit;
    }

    public function retrust(string $id): void
    {
        Acl::require('scanners', 'write');
        $node = $this->node($id);
        Database::run(
            'UPDATE scanner_nodes SET host_key_target = NULL, host_key_type = NULL, host_key_fingerprint = NULL, deploy_credentials = NULL WHERE id = ? AND tenant_id = @tenant',
            [$node['id']]
        );
        Audit::log(Auth::id(), Auth::username(), 'scanner.host_key_retrust', $node['name'], [
            'target' => $node['host_key_target'], 'old_fingerprint' => $node['host_key_fingerprint'],
            'forgot_saved_credentials' => !empty($node['deploy_credentials']),
        ]);
        Http::json(['ok' => true]);
    }

    public function forget(string $id): void
    {
        Acl::require('scanners', 'write');
        $node = $this->node($id);
        Database::run('UPDATE scanner_nodes SET deploy_credentials = NULL WHERE id = ? AND tenant_id = @tenant', [$node['id']]);
        Audit::log(Auth::id(), Auth::username(), 'scanner.forget_credentials', $node['name']);
        Http::json(['ok' => true]);
    }

    public function tailnet(): void
    {
        Acl::require('scanners', 'read');
        Http::json(Tailnet::detect());
    }
}
