<?php

namespace App\Deploy;

use App\Scanner\NodeInfo;
use App\Support\Audit;
use App\Support\Database;
use App\Support\Tenant;

/**
 * Runs one scanner_deploys row to completion. Lives in bin/deploy.php, never in a web request.
 * Credentials arrive in memory only; everything written to the deploy log passes through scrub().
 */
final class Deployer
{
    private const LOG_LIMIT = 200_000;

    private array $deploy;
    private array $node;
    private string $log = '';
    private string $partial = '';
    private array $redact = [];
    private float $lastFlush = 0.0;
    private ?string $failReason = null;
    private ?string $failMessage = null;

    public function __construct(private int $deployId, private array $secrets, private ?string $requireHostKey = null)
    {
        foreach (Credentials::FIELDS as $f) {
            $v = (string) ($secrets[$f] ?? '');
            if ($f === 'private_key') {
                foreach (preg_split('/\R/', $v) ?: [] as $line) {
                    $line = trim($line);
                    if (strlen($line) >= 12 && !str_starts_with($line, '-----')) {
                        $this->redact[] = $line;
                    }
                }
            } elseif (strlen($v) >= 1) {
                $this->redact[] = $v;
            }
        }
    }

    public static function heartbeatTimeout(): int
    {
        return max(30, (int) env('DEPLOY_HEARTBEAT_TIMEOUT', 120));
    }

    /** Fails deploys whose runner never started or died, so a node is never stuck "deploying". Called by the worker. */
    public static function sweepStale(): int
    {
        $rows = Tenant::system(static fn () => Database::all(
            "SELECT id, tenant_id, node_id, status, pid, TIMESTAMPDIFF(SECOND, updated_at, UTC_TIMESTAMP()) AS idle
             FROM scanner_deploys WHERE status IN ('pending','running')"
        ));
        $failed = 0;
        foreach ($rows as $d) {
            $idle = (int) $d['idle'];
            $alive = $d['pid'] && function_exists('posix_kill') ? @posix_kill((int) $d['pid'], 0) || posix_get_last_error() === 1 : null;
            $reason = null;
            if ($d['status'] === 'pending' && $idle > 120) {
                $reason = 'The deploy runner never started (check PHP_CLI_PATH and storage/logs/deploy-runner.log)';
            } elseif ($d['status'] === 'running' && $alive === false && $idle > 30) {
                $reason = 'The deploy runner exited unexpectedly (see storage/logs/deploy-runner.log)';
            } elseif ($d['status'] === 'running' && $idle > 1200) {
                $reason = 'The deploy made no progress for 20 minutes and was abandoned';
                if ($alive && function_exists('posix_kill')) {
                    @posix_kill((int) $d['pid'], 15);
                }
            }
            if ($reason === null) {
                continue;
            }
            $failed += Tenant::run((int) $d['tenant_id'], static function () use ($d, $reason): int {
                $n = Database::run(
                    "UPDATE scanner_deploys SET status = 'failed', error_code = 'abandoned', error = ?, step = 'Failed', finished_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant AND status IN ('pending','running')",
                    [$reason, $d['id']]
                )->changes;
                if ($n) {
                    Database::run('UPDATE scanner_nodes SET pending_token_hash = NULL WHERE id = ? AND tenant_id = @tenant', [$d['node_id']]);
                }
                return $n ? 1 : 0;
            });
        }
        return $failed;
    }

    public function run(): bool
    {
        $deploy = Database::get('SELECT * FROM scanner_deploys WHERE id = ? AND tenant_id = @tenant', [$this->deployId]);
        if (!$deploy || $deploy['status'] !== 'pending') {
            return false;
        }
        $this->deploy = $deploy;
        $node = Database::get('SELECT * FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant AND deleted_at IS NULL', [$deploy['node_id']]);
        if (!$node) {
            $this->finish('failed', 'node_missing', 'The scanner node was removed');
            return false;
        }
        $this->node = $node;
        Database::run(
            "UPDATE scanner_deploys SET status = 'running', pid = ?, started_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant",
            [getmypid(), $this->deployId]
        );

        $method = $deploy['method'];
        $host = $deploy['host'];
        $port = (int) $deploy['port'];
        $user = $deploy['username'];
        $target = "{$host}:{$port}";
        $token = 'rxa_' . bin2hex(random_bytes(24));
        $this->redact[] = $token;
        $tokenHash = hash('sha256', $token);
        $session = null;

        try {
            $this->progress(2, 'Connecting to ' . $target . ($method === 'tailscale' ? ' through tailscale nc' : ''));
            $session = SshSession::connect($method, $host, $port);
            $key = $session->hostKey();
            Database::run('UPDATE scanner_deploys SET host_key_type = ?, host_key_fingerprint = ? WHERE id = ? AND tenant_id = @tenant', [$key['type'], $key['fingerprint'], $this->deployId]);
            $this->line("Host key: {$key['type']} {$key['fingerprint']}");
            if ($this->requireHostKey !== null && !hash_equals($this->requireHostKey, $key['fingerprint'])) {
                throw new DeployError(
                    'host_key_changed',
                    "The saved credentials are bound to host key {$this->requireHostKey}, but {$target} presented {$key['type']} {$key['fingerprint']}. "
                    . 'Nothing was sent to the host. Enter the credentials again if this host is the right one.'
                );
            }
            if ($node['host_key_fingerprint'] && $node['host_key_target'] === $target) {
                if (!hash_equals($node['host_key_fingerprint'], $key['fingerprint'])) {
                    throw new DeployError(
                        'host_key_changed',
                        "The host key of {$target} changed: trusted {$node['host_key_type']} {$node['host_key_fingerprint']}, now {$key['type']} {$key['fingerprint']}. "
                        . 'Nothing was sent to the host. If you reinstalled the node or rotated its keys on purpose, use Re-trust host key and deploy again.'
                    );
                }
                $this->line('Host key matches the trusted fingerprint');
            } else {
                $this->line($node['host_key_target'] && $node['host_key_target'] !== $target
                    ? "New target (was {$node['host_key_target']}): trusting this host key on first use"
                    : 'First connection: trusting this host key on first use');
            }

            $this->progress(4, "Logging in as {$user}" . ['key' => ' with a key', 'password' => ' with a password', 'tailscale' => ' with Tailscale SSH'][$method]);
            $session->login($user, $this->secrets);
            if ($node['host_key_target'] !== $target || !$node['host_key_fingerprint']) {
                Database::run(
                    'UPDATE scanner_nodes SET host_key_target = ?, host_key_type = ?, host_key_fingerprint = ? WHERE id = ? AND tenant_id = @tenant',
                    [$target, $key['type'], $key['fingerprint'], $node['id']]
                );
                $this->line("Pinned host key {$key['fingerprint']} for {$target}");
            }
            $privilege = $session->resolvePrivilege($user);
            $this->line('Logged in; running as root via ' . ['root' => 'the root account', 'sudo-nopasswd' => 'passwordless sudo', 'sudo-password' => 'sudo with the password'][$privilege]);

            Database::run('UPDATE scanner_nodes SET pending_token_hash = ? WHERE id = ? AND tenant_id = @tenant', [$tokenHash, $node['id']]);
            $privileged = (bool) (int) ($deploy['privileged'] ?? $node['privileged_desired'] ?? 0);
            $this->line('Privileged scans: ' . ($privileged
                ? 'on (raw-socket nmap through file capabilities, for roxipam-agent only)'
                : 'off'));
            $script = RemoteScript::build($deploy['server_url'], $token, NodeInfo::VERSION, $privileged);
            $code = $session->runScript($script, fn (string $d) => $this->consume($d), max(120, (int) env('DEPLOY_SCRIPT_TIMEOUT', 900)), fn () => $this->touch());
            $this->consume("\n");
            if ($this->failReason !== null) {
                throw new DeployError($this->failReason, $this->failMessage);
            }
            if ($code !== 0) {
                throw new DeployError('script_failed', "The install script exited with status {$code}; see the log above");
            }

            $this->progress(92, 'Waiting for the first heartbeat from the agent');
            $deadline = time() + self::heartbeatTimeout();
            $connected = false;
            while (time() < $deadline) {
                $row = Database::get('SELECT token_hash FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant', [$node['id']]);
                if ($row && $row['token_hash'] === $tokenHash) {
                    $connected = true;
                    break;
                }
                $this->touch();
                sleep(2);
            }
            if (!$connected) {
                $this->line('--- journalctl -u roxipam-agent (last 20 lines) ---');
                try {
                    $session->runScript("journalctl -u roxipam-agent -n 20 --no-pager -o cat 2>&1 || true\n", fn (string $d) => $this->consume($d), 30);
                    $this->consume("\n");
                } catch (\Throwable) {
                }
                throw new DeployError(
                    'no_heartbeat',
                    'The agent is installed and running but did not reach ' . $deploy['server_url'] . ' within ' . self::heartbeatTimeout()
                    . 's. Check that the node can reach that Server URL (firewall, DNS, tailnet listener), then deploy again.'
                );
            }
            $last = Database::get('SELECT last_ip, version, capabilities FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant', [$node['id']]);
            $this->line(sprintf('First heartbeat received from %s, agent %s', $last['last_ip'] ?? '?', $last['version'] ?? '?'));
            $caps = json_decode((string) ($last['capabilities'] ?? ''), true);
            $reported = is_array($caps) && !empty($caps['privileged']);
            $via = is_array($caps) && is_string($caps['privilege'] ?? null) ? $caps['privilege'] : null;
            $this->line('The agent reports ' . ($reported ? 'privileged nmap' . ($via ? " (via {$via})" : '') : 'unprivileged nmap'));
            if ($privileged && !$reported) {
                throw new DeployError('privileged_mismatch', 'The agent connected but reports unprivileged nmap, so Privileged scans did not take effect. See the log above.');
            }
            if (!$privileged && $reported) {
                $this->line('Note: Privileged scans are off and ROXIPAM\'s nmap copy is removed, but the node is privileged through a setup made by hand'
                    . ($via ? " ({$via})" : '') . ' in /etc/roxipam-agent.env or sudoers. The switch does not touch that.');
            }

            $sets = 'host_key_target = ?, host_key_type = ?, host_key_fingerprint = ?, deploy_method = ?, deploy_host = ?, deploy_port = ?, deploy_user = ?';
            $vals = [$target, $key['type'], $key['fingerprint'], $method, $host, $port, $user];
            if ((int) $deploy['remember'] && array_filter(array_intersect_key($this->secrets, array_flip(Credentials::FIELDS)))) {
                try {
                    $sealed = Credentials::seal((int) $node['id'], $this->secrets, [
                        'method' => $method, 'host' => $host, 'port' => $port, 'username' => $user, 'host_key' => $key['fingerprint'],
                    ]);
                    $sets .= ', deploy_credentials = ?';
                    $vals[] = $sealed;
                    $this->line('Credentials remembered for redeploys (encrypted with DEPLOY_SECRET_KEY)');
                } catch (\Throwable $e) {
                    $this->line('Could not remember the credentials: ' . $e->getMessage());
                }
            }
            $vals[] = $node['id'];
            Database::run("UPDATE scanner_nodes SET {$sets} WHERE id = ? AND tenant_id = @tenant", $vals);
            $this->finish('succeeded', null, null, 100, 'Deployed: agent connected');
            Audit::log($deploy['created_by'] ? (int) $deploy['created_by'] : null, $deploy['created_by_name'], 'scanner.deploy', $node['name'], [
                'deploy_id' => $this->deployId, 'method' => $method, 'target' => $target, 'user' => $user,
                'host_key' => $key['fingerprint'], 'server_url' => $deploy['server_url'], 'remembered' => (bool) (int) $deploy['remember'],
                'privileged' => $privileged,
            ]);
            return true;
        } catch (\Throwable $e) {
            $reason = $e instanceof DeployError ? $e->reason : 'internal';
            Database::run('UPDATE scanner_nodes SET pending_token_hash = NULL WHERE id = ? AND tenant_id = @tenant AND pending_token_hash = ?', [$node['id'], $tokenHash]);
            $this->finish('failed', $reason, $this->scrub($e->getMessage()));
            Audit::log($deploy['created_by'] ? (int) $deploy['created_by'] : null, $deploy['created_by_name'], 'scanner.deploy_failed', $node['name'], [
                'deploy_id' => $this->deployId, 'method' => $method, 'target' => $target, 'user' => $user, 'reason' => $reason,
            ]);
            return false;
        } finally {
            $session?->close();
            $this->secrets = [];
        }
    }

    public function scrub(string $text): string
    {
        foreach ($this->redact as $secret) {
            if ($secret !== '') {
                $text = str_replace($secret, '[redacted]', $text);
            }
        }
        $text = (string) preg_replace('/rxa_[0-9a-f]{16,}/i', 'rxa_[redacted]', $text);
        return (string) preg_replace('/-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)/s', '[redacted private key]', $text);
    }

    private function consume(string $data): void
    {
        $this->partial .= $data;
        while (($pos = strpos($this->partial, "\n")) !== false) {
            $line = rtrim(substr($this->partial, 0, $pos), "\r");
            $this->partial = substr($this->partial, $pos + 1);
            if (preg_match('/^##STEP (\d+) (.*)$/', $line, $m)) {
                $this->progress(min(91, 5 + (int) ((int) $m[1] * 0.86)), $m[2]);
            } elseif (preg_match('/^##FAIL (\S+) (.*)$/', $line, $m)) {
                $this->failReason = $m[1];
                $this->failMessage = $this->scrub($m[2]);
                $this->line('ERROR: ' . $m[2]);
            } elseif ($line !== '') {
                $this->line($line);
            }
        }
        if (strlen($this->partial) > 4096) {
            $this->line($this->partial);
            $this->partial = '';
        }
    }

    private function line(string $text): void
    {
        $this->log .= '[' . gmdate('H:i:s') . '] ' . $this->scrub($text) . "\n";
        if (strlen($this->log) > self::LOG_LIMIT) {
            $this->log = "[log truncated]\n" . substr($this->log, -intdiv(self::LOG_LIMIT, 2));
        }
        if (microtime(true) - $this->lastFlush > 0.5) {
            $this->flush();
        }
    }

    private function progress(int $percent, string $step): void
    {
        $this->line('== ' . $step);
        Database::run('UPDATE scanner_deploys SET progress = ?, step = ?, updated_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$percent, mb_substr($this->scrub($step), 0, 191), $this->deployId]);
        $this->flush();
    }

    private function touch(): void
    {
        $this->flush();
    }

    private function flush(): void
    {
        $this->lastFlush = microtime(true);
        Database::run('UPDATE scanner_deploys SET log = ?, updated_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$this->log, $this->deployId]);
    }

    private function finish(string $status, ?string $reason, ?string $error, ?int $progress = null, ?string $step = null): void
    {
        if ($error !== null) {
            $this->line(($status === 'failed' ? 'FAILED: ' : '') . $error);
        } elseif ($step !== null) {
            $this->line('== ' . $step);
        }
        Database::run(
            'UPDATE scanner_deploys SET status = ?, error_code = ?, error = ?, progress = COALESCE(?, progress), step = COALESCE(?, step), log = ?, finished_at = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant',
            [$status, $reason, $error, $progress, $step !== null ? mb_substr($step, 0, 191) : ($status === 'failed' ? 'Failed' : null), $this->log, $this->deployId]
        );
    }
}
