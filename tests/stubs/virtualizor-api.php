<?php

declare(strict_types=1);

/*
 * Virtualizor Admin API stub for tests: answers the calls App\Virtualizor\Client makes
 * (act=vs paged with page/reslen, act=vs&vs_status=<ids>, act=sso) with canned JSON.
 *
 * The VPS lists come from STUB_VPS_FILE (a JSON file, re-read on every request so a test
 * can change it between syncs) or STUB_VPS (the same JSON inline). Shape: a map of
 * adminapikey => VPS list, so each server row (each tenant) gets its own list from one stub;
 * "*" answers any key, and a bare top-level list answers every key:
 *
 *   {"key-a": [{"vpsid": 101, "hostname": "web1.a.test", "ips": ["10.0.0.1", "10.0.0.2"]}],
 *    "key-b": [{"vpsid": 201, "hostname": "web1.b.test", "ips": ["10.0.0.1"], "state": "stopped"}]}
 *
 * A VPS takes vpsid, hostname and ips (IPv4/IPv6 strings) plus optional state (running, stopped,
 * suspended; default running) and any raw act=vs field (vps_name, os_name, os_distro, ram, ...),
 * passed through as is. A key with no entry gets an API error, which the sync reports as failed.
 *
 * Client only speaks HTTPS to port 4085 (Client::PORT), so run the stub as its own TLS server:
 *
 *   STUB_VPS_FILE=/tmp/vps.json php tests/stubs/virtualizor-api.php --tls [--listen=127.0.0.1:4085]
 *
 * (a self-signed certificate is generated on start), or as a `php -S` router behind any TLS
 * front on :4085, e.g. `php -S 127.0.0.1:14085 tests/stubs/virtualizor-api.php` plus
 * `socat openssl-listen:4085,reuseaddr,fork,cert=stub.pem,verify=0 tcp:127.0.0.1:14085`.
 *
 * A top-level "_fault" in the config turns every answer hostile, for
 * tests/hypervisor-security.php: "redirect:<url>" (a 302 to <url>), "giant" (a 40 MiB body),
 * "echo" (an API error that repeats the whole request line, credentials included).
 *
 * Guest features: act=vs&action=start|stop|restart|poweroff&vpsid=<id> answers {"done": ...} and
 * changes that VPS's state in STUB_VPS_FILE; act=vps_stats&svs=<id> answers a 60-point usage series.
 * "_faults" maps a call ("power", "status", "stats", "sso") to a hostile answer for that call
 * only: "error" (an API error), "nodone" (200 without "done"), "json:<raw>" (that body verbatim),
 * "redirect:<url>", "giant", or "echo". STUB_LOG, when set, gets one line per request: the act,
 * its non-credential parameter names and, for a power action, "action=<name>".
 *
 * Pointing a server at it: turn TLS verification off for the self-signed certificate (the system
 * setting virtualizor_verify_tls = 'false', a row in `settings`). A server's host is the stub's
 * address without scheme or port (127.0.0.1, or any name resolving to it: two servers in one
 * tenant need distinct hosts, e.g. 127.0.0.1 and localhost). Its credentials are the adminapikey
 * (which picks the VPS list) and any non-empty pass. Create it through POST
 * /api/virtualizor/servers, or insert the row and then UPDATE its `credentials` with
 * Servers::seal($id, $host, $key, $pass): sealed with DEPLOY_SECRET_KEY and bound to the row's id
 * and host, so it has to be computed for that id and host.
 */

function stub_config(): array
{
    $file = getenv('STUB_VPS_FILE');
    $raw = $file !== false && $file !== '' ? (string) @file_get_contents($file) : (string) getenv('STUB_VPS');
    $cfg = json_decode($raw, true);
    return is_array($cfg) ? $cfg : [];
}

function stub_vps_for(string $key): ?array
{
    $cfg = stub_config();
    if (array_is_list($cfg)) {
        return $cfg;
    }
    $list = $cfg[$key] ?? $cfg['*'] ?? null;
    return is_array($list) ? array_values($list) : null;
}

function stub_entry(array $v): array
{
    $ips = [];
    foreach ((array) ($v['ips'] ?? []) as $i => $ip) {
        $ips[(string) (1000 + $i)] = (string) $ip;
    }
    $out = array_diff_key($v, array_flip(['ips', 'state']));
    $out['vpsid'] = (string) $v['vpsid'];
    $out['vps_name'] ??= 'v' . $v['vpsid'];
    $out['hostname'] ??= 'vps' . $v['vpsid'] . '.stub.test';
    $out['ips'] = $ips;
    $out['virt'] ??= 'kvm';
    $out['os_name'] ??= 'ubuntu-22.04-x86_64';
    $out['suspended'] = ($v['state'] ?? '') === 'suspended' ? '1' : '0';
    return $out;
}

/** Which "_faults" entry a request falls under. */
function stub_call(array $q): string
{
    $act = (string) ($q['act'] ?? 'vs');
    return match (true) {
        $act === 'sso' => 'sso',
        $act === 'vps_stats' => 'stats',
        isset($q['action']) => 'power',
        isset($q['vs_status']) => 'status',
        default => 'list',
    };
}

function stub_set_state(string $key, string $vpsid, string $state): void
{
    $file = getenv('STUB_VPS_FILE');
    if ($file === false || $file === '') {
        return;
    }
    $cfg = stub_config();
    foreach ($cfg as $k => &$list) {
        if (!is_array($list) || ($k !== $key && $k !== '*' && !array_is_list($cfg))) {
            continue;
        }
        foreach ($list as &$v) {
            if (is_array($v) && (string) ($v['vpsid'] ?? '') === $vpsid) {
                $v['state'] = $state;
            }
        }
    }
    unset($list, $v);
    file_put_contents($file, json_encode($cfg, JSON_UNESCAPED_SLASHES), LOCK_EX);
}

/** @return array{0: int, 1: array} HTTP status and JSON body for one request's query parameters. */
function stub_handle(array $q): array
{
    $key = (string) ($q['adminapikey'] ?? $q['apikey'] ?? '');
    $pass = (string) ($q['adminapipass'] ?? $q['apipass'] ?? '');
    $list = $key === '' || $pass === '' ? null : stub_vps_for($key);
    if ($list === null) {
        return [200, ['error' => ['Invalid API key or password']]];
    }
    $act = (string) ($q['act'] ?? 'vs');
    $fault = (string) ((stub_config()['_faults'] ?? [])[stub_call($q)] ?? '');
    if ($fault === 'error') {
        return [200, ['error' => ['The fake panel refused this ' . stub_call($q) . ' call']]];
    }
    if ($act === 'sso') {
        return [200, ['token_key' => 'stubtoken', 'sid' => 'stubsid']];
    }
    if ($act === 'vps_stats') {
        $id = (string) ($q['svs'] ?? '');
        $rows = [];
        $end = intdiv(time(), 300) * 300;
        for ($i = 0; $i < 60; $i++) {
            $w = 1 + 0.5 * sin(((int) $id + $i) / 5);
            $rows[] = ['time' => $end - (59 - $i) * 300, 'cpu' => round(7 * $w, 2), 'ram' => (int) (600 * $w), 'disk' => 12800, 'net_in' => (int) (50000 * $w), 'net_out' => (int) (30000 * $w)];
        }
        return [200, ['title' => 'VPS Statistics', 'vps_data' => ['vpsid' => $id], 'vps_stats' => $rows]];
    }
    if ($act !== 'vs') {
        return [200, ['error' => ["Unsupported act {$act}"]]];
    }
    if (isset($q['action'])) {
        $id = (string) ($q['vpsid'] ?? '');
        $found = array_filter($list, static fn ($v) => (string) $v['vpsid'] === $id);
        if (!$found || !in_array($q['action'], ['start', 'stop', 'restart', 'poweroff'], true)) {
            return [200, ['error' => ['Invalid VPS or action']]];
        }
        if ($fault === 'nodone') {
            return [200, ['title' => 'VPS', 'timenow' => time()]];
        }
        stub_set_state($key, $id, in_array($q['action'], ['start', 'restart'], true) ? 'running' : 'stopped');
        return [200, ['done' => ['msg' => 'The VPS was ' . $q['action'] . 'ed'], 'timenow' => time()]];
    }
    if (isset($q['vs_status'])) {
        $byId = [];
        foreach ($list as $v) {
            $byId[(string) $v['vpsid']] = match ($v['state'] ?? 'running') {
                'stopped' => 0,
                'suspended' => 2,
                default => 1,
            };
        }
        $status = [];
        foreach (explode(',', (string) $q['vs_status']) as $id) {
            if (isset($byId[$id])) {
                $status[$id] = ['status' => $byId[$id], 'used_cpu' => $byId[$id] === 1 ? '12.5' : '0', 'used_ram' => $byId[$id] === 1 ? 768 : 0, 'ram' => 2048,
                    'used_disk' => '9.5', 'disk' => 40, 'net_in' => 123456, 'net_out' => 65432, 'used_bandwidth' => '12.25', 'bandwidth' => 1000];
            }
        }
        return [200, ['status' => $status]];
    }
    $page = max(1, (int) ($q['page'] ?? 1));
    $size = max(1, (int) ($q['reslen'] ?? 50));
    $vs = [];
    foreach (array_slice($list, ($page - 1) * $size, $size) as $v) {
        $vs[(string) $v['vpsid']] = stub_entry($v);
    }
    return [200, ['vs' => $vs, 'plans' => []]];
}

function stub_tls_server(string $listen): never
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $csr = openssl_csr_new(['commonName' => 'virtualizor-stub'], $key);
    $cert = openssl_csr_sign($csr, null, $key, 30);
    openssl_x509_export($cert, $certPem);
    openssl_pkey_export($key, $keyPem);
    $pem = tempnam(sys_get_temp_dir(), 'virt-stub');
    file_put_contents($pem, $certPem . $keyPem);
    $ctx = stream_context_create(['ssl' => ['local_cert' => $pem, 'verify_peer' => false, 'allow_self_signed' => true]]);
    $srv = stream_socket_server("tls://{$listen}", $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
    if ($srv === false) {
        fwrite(STDERR, "cannot listen on {$listen}: {$errstr}\n");
        exit(1);
    }
    fwrite(STDERR, "Virtualizor stub listening on https://{$listen}/\n");
    while (true) {
        $conn = @stream_socket_accept($srv, -1);
        if ($conn === false) {
            continue;
        }
        stream_set_timeout($conn, 10);
        $head = '';
        while (!str_contains($head, "\r\n\r\n") && ($chunk = fread($conn, 8192)) !== false && $chunk !== '') {
            $head .= $chunk;
        }
        $target = explode(' ', strtok($head, "\r\n") ?: '')[1] ?? '/';
        parse_str((string) parse_url($target, PHP_URL_QUERY), $q);
        $logFile = getenv('STUB_LOG');
        if ($logFile !== false && $logFile !== '') {
            $names = array_diff(array_keys($q), ['adminapikey', 'adminapipass', 'apikey', 'apipass', 'api']);
            file_put_contents($logFile, ($q['act'] ?? 'vs') . ' ' . implode(',', $names) . (isset($q['action']) ? ' action=' . $q['action'] : '') . "\n", FILE_APPEND | LOCK_EX);
        }
        $fault = (string) (stub_config()['_fault'] ?? '');
        $one = (string) ((stub_config()['_faults'] ?? [])[stub_call($q)] ?? '');
        if (str_starts_with($one, 'redirect:') || $one === 'giant' || $one === 'echo') {
            $fault = $one;
        }
        if (str_starts_with($one, 'json:')) {
            $raw = substr($one, 5);
            @fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " . strlen($raw) . "\r\nConnection: close\r\n\r\n" . $raw);
            @fclose($conn);
            continue;
        }
        if (str_starts_with($fault, 'redirect:')) {
            @fwrite($conn, "HTTP/1.1 302 Found\r\nLocation: " . substr($fault, 9) . "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            @fclose($conn);
            continue;
        }
        if ($fault === 'giant') {
            @fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"vs\":\"");
            for ($i = 0; $i < 40 && @fwrite($conn, str_repeat('A', 1048576)) !== false; $i++) {
            }
            @fclose($conn);
            continue;
        }
        [$status, $body] = $fault === 'echo' ? [200, ['error' => ['Invalid request ' . $target, 'from https://panel.example.com:4085/index.php?' . parse_url($target, PHP_URL_QUERY)]]] : stub_handle($q);
        $json = (string) json_encode($body, JSON_UNESCAPED_SLASHES);
        @fwrite($conn, "HTTP/1.1 {$status} OK\r\nContent-Type: application/json\r\nContent-Length: " . strlen($json) . "\r\nConnection: close\r\n\r\n" . $json);
        @fclose($conn);
    }
}

if (PHP_SAPI === 'cli') {
    if (!in_array('--tls', $argv, true)) {
        fwrite(STDERR, "usage: php {$argv[0]} --tls [--listen=127.0.0.1:4085]   (or use it as a php -S router)\n");
        exit(2);
    }
    $listen = '127.0.0.1:4085';
    foreach ($argv as $arg) {
        if (str_starts_with($arg, '--listen=')) {
            $listen = substr($arg, 9);
        }
    }
    stub_tls_server($listen);
}

[$status, $body] = stub_handle($_GET);
http_response_code($status);
header('Content-Type: application/json');
echo json_encode($body, JSON_UNESCAPED_SLASHES);
