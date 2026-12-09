<?php

declare(strict_types=1);

use App\Scanner\NodeInfo;
use App\Scanner\Scanner;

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

    /** @return array{0:int,1:mixed} */
    public function call(string $method, string $path, ?array $body = null, int $timeout = 60): array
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
            $err = error_get_last()['message'] ?? 'connection failed';
            throw new AgentTransportError($err);
        }
        $status = 0;
        foreach ($respHeaders as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
                $status = (int) $m[1];
            }
        }
        $data = json_decode((string) $resp, true);
        return [$status, $data];
    }
}

$url = rtrim((string) env('AGENT_URL', ''), '/');
$token = (string) env('AGENT_TOKEN', '');
$poll = max(2, (int) env('AGENT_POLL_SECONDS', 10));
if ($url === '' || $token === '') {
    fwrite(STDERR, "AGENT_URL and AGENT_TOKEN must be set (environment or .env)\n");
    exit(2);
}
if (!function_exists('simplexml_load_string')) {
    fwrite(STDERR, "php-xml (SimpleXML) is required to parse nmap output\n");
    exit(2);
}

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
$post = static function (string $path, array $body) use ($client, &$running, $sleepFor): bool {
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
    $ips = array_values(array_filter((array) ($a['ips'] ?? []), 'is_string'));
    agent_log("Assignment #{$id} (scan #{$jobId}): {$a['target']}, " . count($ips) . " IPs, type {$a['scan_type']}");
    $context = ['customPorts' => (array) ($a['context']['customPorts'] ?? []), 'atlas' => false];
    $alive = true;
    try {
        Scanner::observeTargets($jobId, $ips, (string) $a['scan_type'], is_array($a['scan_params'] ?? null) ? $a['scan_params'] : null, $context, max(1, (int) ($a['chunk_size'] ?? 16)),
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

agent_log('ROXIPAM scanner agent ' . NodeInfo::VERSION . " starting: server {$url}, poll {$poll}s");
$capabilities = NodeInfo::capabilities();
$capsAt = time();
$backoff = 0;
$announced = false;

while ($running) {
    try {
        if (time() - $capsAt > 600) {
            $capabilities = NodeInfo::capabilities();
            $capsAt = time();
        }
        [$status, $data] = $client->call('POST', '/api/agent/heartbeat', ['version' => NodeInfo::VERSION, 'capabilities' => $capabilities], 30);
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
            agent_log("Connected as node '" . ($data['node']['name'] ?? '?') . "'");
            $announced = true;
        }
        $backoff = 0;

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
