<?php

namespace App\Controllers;

use App\Deploy\ServerUrl;
use App\Scanner\FanOut;
use App\Scanner\NodeInfo;
use App\Scanner\Scanner;
use App\Scanner\ServiceDetails;
use App\Support\Settings;
use App\Support\Audit;
use App\Support\Database;
use App\Support\Http;
use App\Support\IpUtils;
use App\Support\RateLimiter;
use App\Support\Tenant;

final class AgentController
{
    private const MAX_BODY_BYTES = 4_000_000;
    private const MAX_OBSERVATIONS = 1024;
    private const MAX_PORTS = 512;
    private const RATE_WINDOW = 60;
    private const RATE_MAX = 120;

    /**
     * Returns ['version' => ?string, 'capabilities' => ?string] for the request being handled. Called
     * only after authentication and the size check, so the promoting UPDATE can store the new agent's
     * capabilities atomically with its token.
     */
    private ?\Closure $promoteWith = null;

    private function node(bool $promote = true): array
    {
        $ip = Http::ip();
        $lockKey = 'agent-auth:' . \App\Support\Throttle::address($ip);
        if (!RateLimiter::check($lockKey)['allowed']) {
            Http::error('Too many failed agent authentications', 429);
        }

        $token = null;
        $auth = Http::header('Authorization') ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? null);
        if ($auth && preg_match('/^Bearer\s+(\S+)$/i', $auth, $m)) {
            $token = $m[1];
        }
        $token ??= Http::header('X-Agent-Token');
        $node = null;
        $pending = false;
        if ($token !== null && strlen($token) >= 20 && strlen($token) <= 200) {
            $hash = hash('sha256', $token);
            $node = Tenant::system(static fn () => Database::get(
                'SELECT * FROM scanner_nodes WHERE (token_hash = ? OR pending_token_hash = ?) AND is_local = 0 AND deleted_at IS NULL',
                [$hash, $hash]
            ));
            $pending = $node !== null && hash_equals((string) $node['pending_token_hash'], $hash);
        }
        if (!$node || (!(int) $node['enabled'] && !$pending)) {
            RateLimiter::recordFailure($lockKey);
            Http::error($node ? 'Scanner node is disabled' : 'Invalid scanner token', $node ? 403 : 401);
        }
        RateLimiter::clear($lockKey);
        Tenant::set((int) $node['tenant_id']);

        $this->throttle((int) $node['id']);
        if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > self::MAX_BODY_BYTES) {
            Http::error('Payload too large', 413);
        }
        if ($pending && $promote) {
            // First request from a freshly deployed agent: its token replaces the old one.
            $with = $this->promoteWith ? ($this->promoteWith)() : [];
            Database::run(
                'UPDATE scanner_nodes SET token_hash = pending_token_hash, pending_token_hash = NULL, enabled = 1,'
                . ' version = COALESCE(?, version), capabilities = COALESCE(?, capabilities) WHERE id = ? AND tenant_id = @tenant AND pending_token_hash = ?',
                [$with['version'] ?? null, $with['capabilities'] ?? null, $node['id'], $hash]
            );
            $node = Database::get('SELECT * FROM scanner_nodes WHERE id = ? AND tenant_id = @tenant', [$node['id']]);
            $pending = false;
        }
        if (!$pending) {
            Database::run(
                'UPDATE scanner_nodes SET last_heartbeat_at = UTC_TIMESTAMP(), last_ip = ? WHERE id = ? AND tenant_id = @tenant',
                [substr($ip, 0, 45), $node['id']]
            );
        }
        return $node;
    }

    private function throttle(int $nodeId): void
    {
        $dir = base_path('storage/cache/agent-rate');
        if (!is_dir($dir)) {
            @mkdir($dir, 0770, true);
        }
        $fh = @fopen("{$dir}/{$nodeId}.json", 'c+');
        if (!$fh) {
            return;
        }
        flock($fh, LOCK_EX);
        $data = json_decode((string) stream_get_contents($fh), true);
        $now = time();
        if (!is_array($data) || ($now - (int) ($data['start'] ?? 0)) >= self::RATE_WINDOW) {
            $data = ['start' => $now, 'count' => 0];
        }
        $data['count']++;
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($data));
        flock($fh, LOCK_UN);
        fclose($fh);
        if ($data['count'] > self::RATE_MAX) {
            header('Retry-After: ' . max(1, self::RATE_WINDOW - ($now - $data['start'])));
            Http::error('Rate limit exceeded', 429);
        }
    }

    /** @return array{version: ?string, capabilities: ?string} */
    private static function heartbeatFields(): array
    {
        $caps = Http::input('capabilities', []);
        $clean = [];
        if (is_array($caps)) {
            foreach (array_slice($caps, 0, 20, true) as $k => $v) {
                if (is_string($k) && preg_match('/^[a-z0-9_]{1,32}$/', $k) && (is_scalar($v) || $v === null)) {
                    $clean[$k] = is_string($v) ? substr($v, 0, 120) : $v;
                }
            }
        }
        $version = substr(preg_replace('/[^0-9A-Za-z.\-+]/', '', (string) Http::input('version', '')), 0, 32);
        return ['version' => $version ?: null, 'capabilities' => $clean ? json_encode($clean, JSON_UNESCAPED_SLASHES) : null];
    }

    /** The agent's interface addresses and routes (agent 1.3.0+), as JSON of IPv4 CIDRs, or null when absent or malformed. */
    private static function networkField(): ?string
    {
        $net = Http::input('network');
        if (!is_array($net)) {
            return null;
        }
        $out = [];
        foreach (['addresses', 'routes'] as $key) {
            $out[$key] = [];
            foreach (array_slice(is_array($net[$key] ?? null) ? $net[$key] : [], 0, 1024) as $cidr) {
                if (is_string($cidr) && preg_match('/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/', $cidr, $m)
                    && filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && (int) $m[2] <= 32) {
                    $out[$key][] = $cidr;
                }
            }
        }
        return json_encode($out, JSON_UNESCAPED_SLASHES);
    }

    public function heartbeat(): void
    {
        $this->promoteWith = static fn (): array => self::heartbeatFields();
        $node = $this->node();
        ['version' => $version, 'capabilities' => $capsJson] = self::heartbeatFields();
        $agent = Http::input('agent');
        $sets = 'version = COALESCE(?, version), capabilities = COALESCE(?, capabilities)';
        $vals = [$version, $capsJson];
        $network = self::networkField();
        if ($network !== null) {
            $sets .= ', network = ?, network_at = UTC_TIMESTAMP()';
            $vals[] = $network;
        }
        if (is_array($agent)) {
            $text = static fn ($v, int $max) => is_string($v) && trim($v) !== '' ? mb_substr(trim($v), 0, $max) : null;
            $sets .= ', reported_url = ?, url_error = ?, update_error = ?';
            array_push($vals, $text($agent['url'] ?? null, 255), $text($agent['url_error'] ?? null, 255), $text($agent['update_error'] ?? null, 255));
        }
        $vals[] = $node['id'];
        Database::run("UPDATE scanner_nodes SET {$sets} WHERE id = ? AND tenant_id = @tenant", $vals);
        Http::json([
            'ok' => true,
            'node' => ['id' => (int) $node['id'], 'name' => $node['name'], 'kind' => $node['kind']],
            'server' => ['version' => NodeInfo::VERSION, 'url' => ServerUrl::for($node)],
        ]);
    }

    public function claim(): void
    {
        $node = $this->node();
        $claimed = FanOut::claimFor($node);
        if ($claimed === null) {
            Http::json(['assignment' => null]);
        }
        ['assignment' => $a, 'job' => $job, 'ips' => $ips, 'tenant_id' => $tenant] = $claimed;
        Tenant::set($tenant);
        Http::json(['assignment' => [
            'id' => (int) $a['id'],
            'job_id' => (int) $job['id'],
            'target' => $job['target'],
            'ips' => array_values($ips),
            'scan_type' => $job['scan_type'],
            'scan_params' => Scanner::customParams($job),
            'chunk_size' => max(1, (int) env('SCAN_CHUNK_SIZE', 16)),
            'context' => [
                'customPorts' => Database::all('SELECT port, service, product FROM custom_ports WHERE tenant_id = @tenant'),
                'nse' => Settings::bool(Scanner::NSE_SETTING, true),
            ],
        ]]);
    }

    /**
     * The running assignment this node posts about. It may belong to another tenant while the node
     * is shared; the rest of the request then runs in that tenant, so its results land there.
     */
    private function assignment(array $node): array
    {
        $id = (int) Http::input('assignment_id', 0);
        $a = $id > 0 ? Tenant::system(static fn () => Database::get('SELECT * FROM scan_assignments WHERE id = ? AND node_id = ?', [$id, $node['id']])) : null;
        if (!$a) {
            Http::error('Assignment not found for this node', 404);
        }
        if ((int) $a['tenant_id'] !== (int) $node['tenant_id'] && !(int) ($node['is_shared'] ?? 0)) {
            Http::error('Scanner node is no longer shared', 409);
        }
        Tenant::set((int) $a['tenant_id']);
        $a = Database::get('SELECT * FROM scan_assignments WHERE id = ? AND tenant_id = @tenant', [$id]);
        if ($a['status'] !== 'running') {
            Http::error("Assignment is {$a['status']}", 409);
        }
        return $a;
    }

    public function progress(): void
    {
        $node = $this->node();
        $a = $this->assignment($node);
        $done = (int) Http::input('ips_done', 0);
        $total = (int) $a['ips_total'];
        FanOut::recordProgress($a, min($done, $total), $total, (string) Http::input('text', ''));
        Http::json(['ok' => true]);
    }

    public function results(): void
    {
        $node = $this->node();
        $a = $this->assignment($node);
        $job = Database::get('SELECT * FROM scan_jobs WHERE id = ? AND tenant_id = @tenant', [$a['job_id']]);
        $targetIps = array_flip(Scanner::resolveTarget($job['target'])['ips']);
        $allowed = FanOut::allowedSubnets($node);

        $raw = Http::input('observations', []);
        if (!is_array($raw) || count($raw) > self::MAX_OBSERVATIONS) {
            Http::error('observations must be an array of at most ' . self::MAX_OBSERVATIONS . ' items', 422);
        }
        $clean = [];
        foreach (array_values($raw) as $i => $o) {
            $err = null;
            $obs = is_array($o) ? $this->validateObservation($o, $err) : null;
            if ($obs === null) {
                Http::error("observations[{$i}]: " . ($err ?? 'must be an object'), 422);
            }
            if (!isset($targetIps[$obs['ip']])) {
                $this->rejectOutOfScope($node, $a, $obs['ip'], 'not part of the assignment target');
            }
            if (!FanOut::allowsIp($allowed, $obs['ip'])) {
                $this->rejectOutOfScope($node, $a, $obs['ip'], 'outside the node allowlist');
            }
            $clean[$obs['ip']] = $obs;
        }

        FanOut::storeObservations($a, array_values($clean));
        $done = Http::input('ips_done');
        if ($done !== null) {
            FanOut::recordProgress($a, min((int) $done, (int) $a['ips_total']), (int) $a['ips_total'], (string) Http::input('text', ''));
        }

        $error = Http::input('error');
        if (Http::input('done') === true || $error !== null) {
            $output = Http::input('nmap_output');
            $status = $error !== null ? 'failed' : 'completed';
            FanOut::finishAssignment((int) $a['id'], $status, $error !== null ? substr((string) $error, 0, 2000) : null, is_string($output) ? $output : null);
            Http::json(['ok' => true, 'accepted' => count($clean), 'status' => $status]);
        }
        Http::json(['ok' => true, 'accepted' => count($clean)]);
    }

    private function rejectOutOfScope(array $node, array $a, string $ip, string $why): never
    {
        Audit::log(null, 'agent:' . $node['name'], 'scanner.results_rejected', $ip, ['assignment' => (int) $a['id'], 'reason' => $why]);
        Http::error("IP {$ip} is {$why}", 422);
    }

    private function validateObservation(array $o, ?string &$err): ?array
    {
        $ip = (string) ($o['ip'] ?? '');
        if (!IpUtils::isValidIPv4($ip)) {
            $err = 'invalid ip';
            return null;
        }
        $status = $o['status'] ?? null;
        if (!in_array($status, ['up', 'down'], true)) {
            $err = 'status must be up or down';
            return null;
        }
        $latency = $o['latency'] ?? null;
        if ($latency !== null && (!is_int($latency) || $latency < 0 || $latency > 600000)) {
            $err = 'latency must be null or an integer of milliseconds';
            return null;
        }
        $ports = $o['ports'] ?? [];
        if (!is_array($ports) || count($ports) > self::MAX_PORTS) {
            $err = 'ports must be an array of at most ' . self::MAX_PORTS . ' items';
            return null;
        }
        $cleanPorts = [];
        foreach ($ports as $p) {
            $num = is_array($p) ? ($p['port'] ?? null) : null;
            $proto = is_array($p) ? ($p['proto'] ?? 'tcp') : null;
            if (!is_int($num) || $num < 1 || $num > 65535 || !in_array($proto, ['tcp', 'udp'], true)) {
                $err = 'each port needs an integer port 1-65535 and proto tcp|udp';
                return null;
            }
            $cp = ['port' => $num, 'proto' => $proto];
            foreach (['service', 'product', 'version', 'extrainfo', 'banner'] as $f) {
                if (isset($p[$f])) {
                    if (!is_scalar($p[$f])) {
                        $err = "port.{$f} must be a string";
                        return null;
                    }
                    $cp[$f] = $f === 'banner' ? mb_substr((string) $p[$f], 0, 255) : ServiceDetails::clean($p[$f], 255);
                } elseif ($f !== 'banner') {
                    $cp[$f] = '';
                }
            }
            if (isset($p['method']) && in_array($p['method'], ['probed', 'table', ''], true)) {
                $cp['method'] = $p['method'];
            }
            if (!empty($p['wrapped']) && $proto === 'tcp') {
                $cp['wrapped'] = true;
            }
            $cleanPorts[] = $cp + ServiceDetails::normalizePort($p);
        }
        $os = (string) ($o['os'] ?? 'unknown');
        if (!preg_match('/^[a-z0-9_.\- ]{1,64}$/i', $os)) {
            $os = 'unknown';
        }
        $confidence = [];
        if (isset($o['confidence']) && is_array($o['confidence'])) {
            foreach (array_slice($o['confidence'], 0, 16, true) as $k => $v) {
                if (is_string($k) && (is_int($v) || is_bool($v))) {
                    $confidence[substr($k, 0, 32)] = $v;
                }
            }
        }
        $fitted = ServiceDetails::fitPorts($cleanPorts);
        if (count($fitted) < count($cleanPorts)) {
            $confidence['ports_complete'] = false;
        }
        return [
            'ip' => $ip,
            'status' => $status,
            'hostname' => mb_substr((string) (is_scalar($o['hostname'] ?? '') ? ($o['hostname'] ?? '') : ''), 0, 255),
            'ports' => $fitted,
            'latency' => $latency,
            'os' => strtolower($os),
            'reason' => mb_substr((string) (is_scalar($o['reason'] ?? '') ? ($o['reason'] ?? '') : ''), 0, 191),
            'confidence' => $confidence,
            'host' => ServiceDetails::normalizeHost($o['host'] ?? []),
        ];
    }

    public function bundle(): void
    {
        $node = $this->node(false);
        $files = [
            'bin/agent.php', 'deploy/roxipam-agent.service', 'src/Support/helpers.php', 'src/Support/IpUtils.php', 'src/Support/Utf8.php',
            'src/Scanner/Scanner.php', 'src/Scanner/ScanProfile.php', 'src/Scanner/UdpScanner.php',
            'src/Scanner/RipeAtlas.php', 'src/Scanner/NodeInfo.php', 'src/Scanner/ServiceDetails.php', 'src/Scanner/OsCatalog.php',
        ];
        $dir = Scanner::privateTempDir('roxipam-bundle-');
        try {
            $tar = new \PharData($dir . '/agent.tar');
            foreach ($files as $f) {
                $tar->addFile(base_path($f), $f);
            }
            $gz = $tar->compress(\Phar::GZ);
            $gzPath = $gz->getPath();
            unset($tar, $gz);
            $body = (string) file_get_contents($gzPath);
        } finally {
            Scanner::removeTree($dir);
        }
        Http::send($body, 'application/gzip', [
            'Content-Disposition' => 'attachment; filename="roxipam-agent.tar.gz"',
            'Content-Length' => (string) strlen($body),
        ]);
    }
}
