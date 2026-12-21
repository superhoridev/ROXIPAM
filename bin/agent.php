<?php

declare(strict_types=1);

use App\Scanner\NodeInfo;
use App\Scanner\ScanProfile;
use App\Scanner\Scanner;
use App\Scanner\ServiceDetails;
use App\Support\IpUtils;
use App\Support\Utf8;

$root = dirname(__DIR__);
require $root . '/src/Support/helpers.php';
spl_autoload_register(static function (string $class) use ($root): void {
    if (str_starts_with($class, 'App\\')) {
        $file = $root . '/src/' . str_replace('\\', '/', substr($class, 4)) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});

foreach ([getenv('AGENT_ENV_FILE') ?: null, $root . '/.env'] as $envFile) {
    if ($envFile && is_readable($envFile)) {
        foreach (file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            if (!preg_match('/^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*)$/', $line, $m) || str_starts_with(trim($line), '#')) {
                continue;
            }
            $value = trim($m[2]);
            if (strlen($value) >= 2 && ($value[0] === '"' || $value[0] === "'") && $value[-1] === $value[0]) {
                $value = substr($value, 1, -1);
            }
            if (getenv($m[1]) === false && !isset($_ENV[$m[1]])) {
                $_ENV[$m[1]] = $value;
                putenv("{$m[1]}={$value}");
            }
        }
    }
}

date_default_timezone_set('UTC');

function agent_log(string $msg): void
{
    fwrite(STDOUT, '[' . gmdate('Y-m-d H:i:s') . "] [agent] {$msg}\n");
}

final class AgentTransportError extends RuntimeException
{
}

final class AgentClient
{
    public function __construct(private string $baseUrl, private string $token)
    {
    }

    public function url(): string
    {
        return $this->baseUrl;
    }

    /** @return array{0:int,1:mixed} */
    public function call(string $method, string $path, ?array $body = null, int $timeout = 60): array
    {
        [$status, $raw] = $this->request($method, $path, $body, $timeout);
        return [$status, json_decode($raw, true)];
    }

    /** @return array{0:int,1:string} */
    public function request(string $method, string $path, ?array $body = null, int $timeout = 60): array
    {
        $headers = [
            'Authorization: Bearer ' . $this->token,
            'X-Agent-Token: ' . $this->token,
            'Accept: application/json',
            'User-Agent: roxipam-agent/' . NodeInfo::VERSION,
        ];
        $opts = ['method' => $method, 'timeout' => $timeout, 'ignore_errors' => true, 'follow_location' => 0];
        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
            $opts['content'] = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        }
        $opts['header'] = implode("\r\n", $headers) . "\r\n";
        $resp = @file_get_contents($this->baseUrl . $path, false, stream_context_create(['http' => $opts]));
        $respHeaders = function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : ($http_response_header ?? []);
        if ($resp === false && $respHeaders === []) {
            $err = (string) (error_get_last()['message'] ?? 'connection failed');
            throw new AgentTransportError((string) preg_replace('/^file_get_contents\([^)]*\):\s*/', '', $err));
        }
        $status = 0;
        foreach ($respHeaders as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
                $status = (int) $m[1];
            }
        }
        return [$status, (string) $resp];
    }
}

/**
 * Node-side state that outlives one request: which server URL is in use (and the previous one to
 * fall back to), and self-update. State lives in /opt/roxipam-agent/state.json for release-layout
 * installs; manual flat installs keep it in memory and cannot self-update.
 */
final class AgentRuntime
{
    private const URL_RETRY_SECONDS = 600;
    private const UPDATE_RETRY_SECONDS = 3600;
    private const ROLLBACK_AFTER_STARTS = 3;

    private string $layout = 'flat';
    private ?string $base = null;
    private ?string $stateFile = null;
    private array $state = [];
    private bool $autoUpdate;

    public function __construct(private string $root, private string $envUrl)
    {
        $this->autoUpdate = filter_var(env('AGENT_AUTO_UPDATE', true), FILTER_VALIDATE_BOOLEAN);
        $releases = dirname($root);
        if (basename($releases) === 'releases' && is_link(dirname($releases) . '/current')) {
            $this->layout = 'release';
            $this->base = dirname($releases);
            $this->stateFile = $this->base . '/state.json';
            $loaded = is_readable($this->stateFile) ? json_decode((string) file_get_contents($this->stateFile), true) : null;
            $this->state = is_array($loaded) ? $loaded : [];
        }
        if (($this->state['env_url'] ?? null) !== $envUrl) {
            $this->state = ['env_url' => $envUrl] + array_intersect_key($this->state, array_flip(['update', 'bad_versions', 'update_error']));
            $this->save();
        }
    }

    public function url(): string
    {
        return (string) ($this->state['url'] ?? $this->envUrl);
    }

    public function describeLayout(): string
    {
        if ($this->layout !== 'release') {
            return 'manual install (self-update unavailable)';
        }
        return 'release ' . basename((string) realpath($this->base . '/current')) . ($this->autoUpdate ? ', self-update on' : ', self-update off');
    }

    public function heartbeat(array $capabilities, ?string $url = null): array
    {
        return [
            'version' => NodeInfo::VERSION,
            'capabilities' => $capabilities,
            'network' => NodeInfo::network(),
            'agent' => [
                'url' => $url ?? $this->url(),
                'url_error' => $this->state['url_error'] ?? null,
                'update_error' => $this->state['update_error'] ?? null,
                'layout' => $this->layout,
                'auto_update' => $this->autoUpdate,
            ],
        ];
    }

    /** Moves to the Server URL the server pushed, but only after a heartbeat through it succeeds. */
    public function followServerUrl(string $desired, AgentClient $client, string $token, array $caps): ?AgentClient
    {
        $desired = rtrim(trim($desired), '/');
        $current = $this->url();
        if ($desired === '' || $desired === $current || !preg_match('#^https?://[^\s/]+#i', $desired)) {
            if ($desired === $current && isset($this->state['url_error'])) {
                unset($this->state['url_error']);
                $this->save();
            }
            return null;
        }
        if ((int) ($this->state['url_retry'][$desired] ?? 0) > time()) {
            return null;
        }
        $candidate = new AgentClient($desired, $token);
        $err = $this->probe($candidate, $caps);
        if ($err === null) {
            $this->state['previous_url'] = $current;
            $this->state['url'] = $desired;
            unset($this->state['url_retry'][$desired], $this->state['url_error']);
            $this->save();
            agent_log("Server URL changed to {$desired} (keeping {$current} as fallback)");
            return $candidate;
        }
        $this->state['url_retry'][$desired] = time() + self::URL_RETRY_SECONDS;
        $this->state['url_error'] = substr("Cannot reach {$desired} ({$err}); still using {$current}", 0, 250);
        $this->save();
        agent_log($this->state['url_error'] . '; next try in ' . intdiv(self::URL_RETRY_SECONDS, 60) . ' min');
        return null;
    }

    /** After repeated failures on the current URL, goes back to the previous working one (or AGENT_URL). */
    public function fallback(AgentClient $client, string $token, array $caps, string $why): ?AgentClient
    {
        $current = $this->url();
        foreach (array_unique(array_filter([$this->state['previous_url'] ?? null, $this->envUrl])) as $candidateUrl) {
            if ($candidateUrl === $current || (int) ($this->state['url_retry'][$candidateUrl] ?? 0) > time()) {
                continue;
            }
            $candidate = new AgentClient($candidateUrl, $token);
            if ($this->probe($candidate, $caps) !== null) {
                continue;
            }
            $this->state['url_retry'][$current] = time() + self::URL_RETRY_SECONDS;
            $this->state['previous_url'] = $current;
            $this->state['url'] = $candidateUrl;
            $this->state['url_error'] = substr("{$current} became unreachable ({$why}); fell back to {$candidateUrl}", 0, 250);
            $this->save();
            agent_log($this->state['url_error']);
            return $candidate;
        }
        return null;
    }

    private function probe(AgentClient $candidate, array $caps): ?string
    {
        try {
            [$status, $data] = $candidate->call('POST', '/api/agent/heartbeat', $this->heartbeat($caps, $candidate->url()), 15);
        } catch (AgentTransportError $e) {
            return $e->getMessage();
        }
        if ($status === 200 && is_array($data) && !empty($data['ok'])) {
            return null;
        }
        return "HTTP {$status}" . (is_array($data) && isset($data['error']) ? ': ' . $data['error'] : '');
    }

    /** Called after every good heartbeat: a just-installed release has proven it can connect. */
    public function confirmUpdate(): void
    {
        if (isset($this->state['update'])) {
            agent_log('Agent ' . NodeInfo::VERSION . ' connected after the update');
            unset($this->state['update']);
            $this->save();
        }
    }

    /** A release that keeps restarting without ever connecting is rolled back to the one before it. */
    public function checkRollback(): void
    {
        $u = $this->state['update'] ?? null;
        if (!is_array($u) || $this->layout !== 'release') {
            return;
        }
        if (realpath($this->base . '/current') !== ($u['to'] ?? null)) {
            unset($this->state['update']);
            $this->save();
            return;
        }
        $u['starts'] = (int) ($u['starts'] ?? 0) + 1;
        if ($u['starts'] > self::ROLLBACK_AFTER_STARTS && !empty($u['from']) && is_dir($u['from'])) {
            $this->activate($u['from']);
            $this->state['bad_versions'][(string) $u['version']] = time() + 86400;
            $this->state['update_error'] = substr("Agent {$u['version']} did not connect after " . self::ROLLBACK_AFTER_STARTS . ' starts; rolled back to ' . basename($u['from']), 0, 250);
            unset($this->state['update']);
            $this->save();
            agent_log($this->state['update_error']);
            $this->restart();
        }
        $this->state['update'] = $u;
        $this->save();
    }

    /** Returns true when a new release was installed and the agent should restart into it. */
    public function maybeUpdate(string $serverVersion, AgentClient $client): bool
    {
        if ($serverVersion === '' || $serverVersion === NodeInfo::VERSION) {
            if (isset($this->state['update_error'])) {
                unset($this->state['update_error']);
                $this->save();
            }
            return false;
        }
        if (!preg_match('/^[0-9A-Za-z.\-+]{1,32}$/', $serverVersion)) {
            return false;
        }
        if (!$this->autoUpdate || $this->layout !== 'release') {
            $error = !$this->autoUpdate
                ? "Server runs agent {$serverVersion}; self-update is off (AGENT_AUTO_UPDATE=false)"
                : "Server runs agent {$serverVersion}; this manual install cannot self-update (redeploy it from the Scanners page)";
            if (($this->state['update_error'] ?? null) !== $error) {
                $this->state['update_error'] = $error;
                agent_log($error);
            }
            return false;
        }
        if ((int) ($this->state['bad_versions'][$serverVersion] ?? 0) > time()) {
            return false;
        }
        agent_log('Server runs agent ' . $serverVersion . '; updating from ' . NodeInfo::VERSION);
        try {
            $this->install($serverVersion, $client);
            return true;
        } catch (Throwable $e) {
            $this->state['bad_versions'][$serverVersion] = time() + self::UPDATE_RETRY_SECONDS;
            $this->state['update_error'] = substr("Update to {$serverVersion} failed: {$e->getMessage()}; still running " . NodeInfo::VERSION, 0, 250);
            $this->save();
            agent_log($this->state['update_error'] . '; next try in ' . intdiv(self::UPDATE_RETRY_SECONDS, 60) . ' min');
            return false;
        }
    }

    private function install(string $version, AgentClient $client): void
    {
        $releases = $this->base . '/releases';
        $stage = $releases . '/.staging-' . getmypid();
        $archive = $stage . '.tar.gz';
        $this->remove($stage);
        try {
            if (!@mkdir($stage, 0755, true)) {
                throw new RuntimeException("cannot create {$stage} (is {$releases} owned by the agent user?)");
            }
            [$status, $body] = $client->request('GET', '/api/agent/bundle', null, 120);
            if ($status !== 200 || $body === '') {
                throw new RuntimeException("bundle download returned HTTP {$status}");
            }
            file_put_contents($archive, $body);
            $this->exec(['tar', '-xzf', $archive, '-C', $stage], 'unpacking the bundle failed');
            $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($stage, FilesystemIterator::SKIP_DOTS));
            foreach ($files as $file) {
                if (str_ends_with((string) $file, '.php')) {
                    $this->exec([PHP_BINARY, '-l', (string) $file], substr((string) $file, strlen($stage) + 1) . ' does not parse');
                }
            }
            $out = $this->exec([PHP_BINARY, $stage . '/bin/agent.php', '--self-test'], 'the new agent failed its self-test');
            if (!str_starts_with($out, "roxipam-agent {$version} ")) {
                throw new RuntimeException("the bundle reports '" . trim($out) . "', expected {$version}");
            }
            $target = $releases . '/' . $version . '-' . gmdate('YmdHis');
            if (!rename($stage, $target)) {
                throw new RuntimeException("cannot move the release into {$target}");
            }
            $from = (string) realpath($this->base . '/current');
            $this->activate($target);
            $this->state['update'] = ['from' => $from, 'to' => $target, 'version' => $version, 'starts' => 0];
            unset($this->state['update_error']);
            $this->save();
            $this->prune([$target, $from]);
            agent_log("Installed agent {$version} in {$target}");
        } finally {
            @unlink($archive);
            $this->remove($stage);
        }
    }

    private function activate(string $release): void
    {
        $link = $this->base . '/current.new';
        @unlink($link);
        if (!symlink($release, $link) || !rename($link, $this->base . '/current')) {
            throw new RuntimeException('cannot switch the current symlink');
        }
    }

    private function prune(array $keep): void
    {
        $dirs = glob($this->base . '/releases/*', GLOB_ONLYDIR) ?: [];
        usort($dirs, static fn ($a, $b) => filemtime($b) <=> filemtime($a));
        $kept = 0;
        foreach ($dirs as $dir) {
            if (in_array($dir, $keep, true) || ++$kept <= 1) {
                continue;
            }
            $this->remove($dir);
        }
    }

    private function remove(string $path): void
    {
        if (is_dir($path) && !is_link($path)) {
            $this->exec(['rm', '-rf', $path], "cannot remove {$path}");
        }
    }

    private function exec(array $cmd, string $error): string
    {
        exec(implode(' ', array_map('escapeshellarg', $cmd)) . ' 2>&1', $lines, $code);
        $out = implode("\n", $lines);
        if ($code !== 0) {
            $first = trim((string) strtok(trim($out), "\n"));
            throw new RuntimeException($error . ($first !== '' ? ': ' . substr($first, 0, 160) : ''));
        }
        return $out;
    }

    public function restart(): void
    {
        $entry = $this->base . '/current/bin/agent.php';
        agent_log('Restarting into ' . basename((string) realpath($this->base . '/current')));
        if (function_exists('pcntl_exec')) {
            @pcntl_exec(PHP_BINARY, [$entry]);
        }
        exit(0);
    }

    private function save(): void
    {
        if ($this->stateFile === null) {
            return;
        }
        $tmp = $this->stateFile . '.tmp';
        if (@file_put_contents($tmp, json_encode($this->state, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT)) !== false) {
            @rename($tmp, $this->stateFile);
        }
    }
}

/**
 * Runs the code every scan result goes through on hostile bytes, so a bundle that needs something this
 * PHP lacks fails its self-test (and is never installed) instead of failing every scan.
 */
function agent_self_test_sanitising(): void
{
    $check = static function (bool $ok, string $what): void {
        if (!$ok) {
            throw new RuntimeException($what);
        }
    };
    $hostile = "caf\xC3\xA9 \xFF\xFE\xC0\xAF\xED\xA0\x80\xF0\x9F\x98 \x00\x1B[31m\u{202E}evil\r\n\t" . str_repeat("\xE2\x82\xAC", 400);
    $clean = ServiceDetails::clean($hostile, 64);
    $check(Utf8::isValid($clean) && Utf8::length($clean) <= 64 && str_ends_with($clean, '…') && str_starts_with($clean, 'café ?'), 'ServiceDetails::clean');
    $multi = ServiceDetails::clean($hostile, 2000, true);
    $check(Utf8::isValid($multi) && !preg_match('/[\x00-\x09\x0B-\x1F\x7F]/', $multi), 'ServiceDetails::clean (multiline)');
    $banner = ServiceDetails::banner("SSH-2.0-OpenSSH_9.6\xFF\xFE\x00\r\n");
    $check($banner === 'SSH-2.0-OpenSSH_9.6....', 'ServiceDetails::banner');
    $port = ['port' => 443, 'proto' => 'tcp', 'service' => 'https', 'product' => "nginx\xFF", 'version' => '1.2'];
    $port += ServiceDetails::normalizePort(['cpe' => ['cpe:/a:nginx:nginx'], 'info' => ['title' => $hostile, 'server' => str_repeat("\xF0\x9F\x98\x80", 3000)], 'scripts' => ['http-title' => $hostile]]);
    $fit = ServiceDetails::fitPorts(array_fill(0, 200, $port));
    $json = json_encode($fit, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    $check(is_string($json) && strlen($json) <= ServiceDetails::PORTS_BUDGET, 'ServiceDetails::fitPorts');
    $changes = Scanner::portChanges([['port' => 22, 'product' => "Open\xFFSSH", 'version' => '8.9']], array_map(static fn (int $n): array => ['port' => $n, 'service' => 'x', 'product' => $hostile], range(1, 300)));
    $check(is_string($changes) && Utf8::isValid($changes) && Utf8::length($changes) <= 1500, 'Scanner::portChanges');
}

if (in_array('--self-test', $argv ?? [], true)) {
    foreach ([NodeInfo::class, Scanner::class, App\Scanner\ScanProfile::class, App\Scanner\UdpScanner::class, App\Scanner\RipeAtlas::class, App\Scanner\ServiceDetails::class, App\Scanner\OsCatalog::class, IpUtils::class, App\Support\Utf8::class] as $class) {
        if (!class_exists($class)) {
            fwrite(STDERR, "missing class {$class}\n");
            exit(1);
        }
    }
    if (!function_exists('simplexml_load_string')) {
        fwrite(STDERR, "php-xml (SimpleXML) is missing\n");
        exit(1);
    }
    try {
        agent_self_test_sanitising();
    } catch (Throwable $e) {
        fwrite(STDERR, 'sanitising hostile scan data failed: ' . get_class($e) . ': ' . $e->getMessage() . "\n");
        exit(1);
    }
    $optional = array_values(array_filter(['sockets', 'posix', 'pcntl', 'curl', 'mbstring'], static fn (string $ext): bool => !extension_loaded($ext)));
    echo 'roxipam-agent ' . NodeInfo::VERSION . ' on PHP ' . PHP_VERSION . ($optional === [] ? '' : ' (without ' . implode(', ', $optional) . ')') . "\n";
    exit(0);
}

$envUrl = rtrim((string) env('AGENT_URL', ''), '/');
$token = (string) env('AGENT_TOKEN', '');
$poll = max(2, (int) env('AGENT_POLL_SECONDS', 10));
if ($envUrl === '' || $token === '') {
    fwrite(STDERR, "AGENT_URL and AGENT_TOKEN must be set (environment or .env)\n");
    exit(2);
}
if (!function_exists('simplexml_load_string')) {
    fwrite(STDERR, "php-xml (SimpleXML) is required to parse nmap output\n");
    exit(2);
}

$agent = new AgentRuntime($root, $envUrl);
$agent->checkRollback();
$url = $agent->url();
$client = new AgentClient($url, $token);
$running = true;
if (function_exists('pcntl_signal')) {
    pcntl_async_signals(true);
    $stop = static function () use (&$running): void {
        agent_log('Shutdown signal received');
        $running = false;
    };
    pcntl_signal(SIGTERM, $stop);
    pcntl_signal(SIGINT, $stop);
}

$sleepFor = static function (int $seconds) use (&$running): void {
    for ($i = 0; $i < $seconds && $running; $i++) {
        sleep(1);
    }
};

/**
 * Posts until the server accepts it. Returns false when the assignment is gone (cancelled, timed out,
 * rejected) so the caller stops scanning.
 */
$post = static function (string $path, array $body) use (&$client, &$running, $sleepFor): bool {
    $backoff = 2;
    $deadline = time() + max(1, (int) env('AGENT_RESULT_RETRY_MINUTES', 30)) * 60;
    while (true) {
        try {
            [$status, $data] = $client->call('POST', $path, $body, 120);
            if ($status >= 200 && $status < 300) {
                return true;
            }
            $msg = is_array($data) ? (string) ($data['error'] ?? '') : '';
            if (in_array($status, [401, 403, 404, 409, 413, 422], true)) {
                agent_log("Server refused {$path} (HTTP {$status}): {$msg}");
                return false;
            }
            agent_log("{$path} returned HTTP {$status} {$msg}; retrying in {$backoff}s");
        } catch (AgentTransportError $e) {
            agent_log("{$path} failed ({$e->getMessage()}); retrying in {$backoff}s");
        }
        if (!$running || time() > $deadline) {
            return false;
        }
        $sleepFor($backoff);
        $backoff = min(300, $backoff * 2);
    }
};

$runAssignment = static function (array $a) use ($post, &$running): void {
    $id = (int) $a['id'];
    $jobId = (int) $a['job_id'];
    // The server's answer is untrusted input: only plain IPv4 addresses, a known scan type and a
    // re-normalised custom profile ever reach nmap's command line.
    $rawIps = (array) ($a['ips'] ?? []);
    $ips = array_values(array_filter($rawIps, static fn ($ip): bool => is_string($ip) && IpUtils::isValidIPv4($ip)));
    $scanType = is_string($a['scan_type'] ?? null) ? $a['scan_type'] : '';
    $target = is_scalar($a['target'] ?? null) ? preg_replace('/[^0-9A-Za-z.:\/_ -]/', '?', substr((string) $a['target'], 0, 100)) : '?';
    agent_log("Assignment #{$id} (scan #{$jobId}): {$target}, " . count($ips) . ' IPs, type ' . preg_replace('/[^a-z]/', '?', substr($scanType, 0, 20)));
    if (count($ips) !== count($rawIps)) {
        agent_log("Assignment #{$id}: ignored " . (count($rawIps) - count($ips)) . ' entries that are not IPv4 addresses');
    }
    // The server may only switch the fixed service-metadata script list off; which scripts run, and
    // whether OS detection and the UDP scan are used, is decided here (ServiceDetails, NodeInfo).
    $context = [
        'customPorts' => array_values(array_filter((array) ($a['context']['customPorts'] ?? []), 'is_array')),
        'atlas' => false,
        'nse' => ($a['context']['nse'] ?? true) !== false,
        'privileged' => (bool) (NodeInfo::capabilities()['privileged'] ?? false),
    ];
    $alive = true;
    try {
        if (!in_array($scanType, Scanner::SCAN_TYPES, true)) {
            throw new InvalidArgumentException('Unknown scan type from the server');
        }
        $params = $scanType === 'custom' && is_array($a['scan_params'] ?? null) ? ScanProfile::normalize($a['scan_params']) : null;
        Scanner::observeTargets($jobId, $ips, $scanType, $params, $context, max(1, min(256, (int) ($a['chunk_size'] ?? 16))),
            static function (array $chunk, array $observations, int $done, int $total) use ($post, $id, &$alive, &$running): bool {
                $alive = $post('/api/agent/results', [
                    'assignment_id' => $id,
                    'observations' => $observations,
                    'ips_done' => $done,
                    'text' => "Scanned {$done}/{$total} IPs (last: " . end($chunk) . ')',
                ]);
                return $alive && $running;
            }
        );
        if (!$alive || !$running) {
            agent_log("Assignment #{$id} abandoned");
            Scanner::takeNmapOutput($jobId);
            return;
        }
        $output = substr(Scanner::takeNmapOutput($jobId), 0, 1_000_000);
        $post('/api/agent/results', ['assignment_id' => $id, 'observations' => [], 'done' => true, 'nmap_output' => $output]);
        agent_log("Assignment #{$id} completed");
    } catch (Throwable $e) {
        agent_log("Assignment #{$id} failed: {$e->getMessage()}");
        $post('/api/agent/results', ['assignment_id' => $id, 'observations' => [], 'error' => $e->getMessage(), 'nmap_output' => substr(Scanner::takeNmapOutput($jobId), 0, 1_000_000)]);
    }
};

agent_log('ROXIPAM scanner agent ' . NodeInfo::VERSION . " starting: server {$url}, poll {$poll}s, " . $agent->describeLayout());
$capabilities = NodeInfo::capabilities();
$backoff = 0;
$failures = 0;
$announced = false;

while ($running) {
    try {
        $capabilities = NodeInfo::capabilities();
        [$status, $data] = $client->call('POST', '/api/agent/heartbeat', $agent->heartbeat($capabilities), 20);
        if ($status === 401 || $status === 403) {
            agent_log("Token rejected (HTTP {$status}: " . ($data['error'] ?? '') . '); retrying in 60s');
            $announced = false;
            $sleepFor(max(60, $poll));
            continue;
        }
        if ($status === 429) {
            agent_log('Rate limited by server; waiting 60s');
            $sleepFor(60);
            continue;
        }
        if ($status !== 200) {
            throw new AgentTransportError("heartbeat returned HTTP {$status}");
        }
        if (!$announced) {
            agent_log("Connected as node '" . ($data['node']['name'] ?? '?') . "' via {$client->url()}");
            $announced = true;
        }
        $backoff = 0;
        $failures = 0;
        $agent->confirmUpdate();

        $server = is_array($data['server'] ?? null) ? $data['server'] : [];
        $next = $agent->followServerUrl((string) ($server['url'] ?? ''), $client, $token, $capabilities);
        if ($next !== null) {
            $client = $next;
            continue;
        }
        if ($agent->maybeUpdate((string) ($server['version'] ?? ''), $client)) {
            $agent->restart();
        }

        [$status, $data] = $client->call('POST', '/api/agent/claim', [], 60);
        if ($status === 200 && is_array($data['assignment'] ?? null)) {
            $runAssignment($data['assignment']);
            continue;
        }
        if ($status !== 200) {
            throw new AgentTransportError("claim returned HTTP {$status}");
        }
        $sleepFor($poll);
    } catch (AgentTransportError $e) {
        $failures++;
        if ($failures >= 3) {
            $fallback = $agent->fallback($client, $token, $capabilities, $e->getMessage());
            if ($fallback !== null) {
                $client = $fallback;
                $failures = 0;
                $backoff = 0;
                continue;
            }
        }
        $backoff = $backoff === 0 ? 2 : min(300, $backoff * 2);
        $wait = $backoff + random_int(0, max(1, intdiv($backoff, 4)));
        agent_log("Server unreachable ({$e->getMessage()}); retrying in {$wait}s");
        $sleepFor($wait);
    } catch (Throwable $e) {
        agent_log('Loop error: ' . $e->getMessage());
        $sleepFor($poll);
    }
}
agent_log('Stopped');
exit(0);
