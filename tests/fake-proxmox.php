<?php

declare(strict_types=1);

/*
 * A fake Proxmox VE API for tests and screenshots: a TLS server (self-signed certificate made on
 * start) answering the /api2/json calls App\Proxmox\Client makes, from a JSON state file it re-reads
 * on every request, so a test changes the cluster between syncs by rewriting the file. Power actions
 * write the new guest state back to it.
 *
 *   php tests/fake-proxmox.php --state=/tmp/pve.json [--listen=127.0.0.1:18006] [--log=/tmp/pve.log] [--init]
 *
 * --init writes the default fixture (fixture() below) to the state file first. --log appends one
 * line per request: "METHOD /api2/json/path STATUS".
 *
 * Fixture: a 2-node cluster (pve1, pve2) with 3 QEMU VMs, 2 LXC containers and a template:
 *   100 web-agent      QEMU, guest agent answering: lo, eth0 192.0.2.10 + 2001:db8::10 + fe80::/64
 *   101 db-noagent     QEMU, no agent, no cloud-init: no address can be discovered (tags db;prod, pool production)
 *   102 app-cloudinit  QEMU, stopped, cloud-init ipconfig0 ip=192.0.2.20/24
 *   200 dns-ct         LXC, net0 static 192.0.2.30/24 + 2001:db8::30, net1 with no bridge and no address
 *   201 edge-ct        LXC, net0 static 198.51.100.50/24 (inside no subnet of the test tenant: "not owned")
 *   9000 tmpl          QEMU template (skipped by the sync)
 * Tokens: roxipam@pve!sync (every privilege used), auditor@pve!ro (no VM.PowerMgmt, no VM.Console, no
 * VM.Config.Options, no Datastore.Audit), bare@pve!none (no privilege at all: an empty guest list
 * and nodes without figures, like a token nobody granted anything yet).
 *
 * Guest detail: status/current answers the guest's cpu/mem/disk/net/uptime fields, rrddata a
 * deterministic series (70 points), config a digest plus description and tags, and PUT config
 * (VM.Config.Options) takes description, tags, delete and digest only (anything else is a 400, a
 * stale digest a 500). /access/permissions answers the token's privileges on "/" with propagate.
 * The request log adds the parameter names of every PUT/POST body: "PUT /path 200 [description,digest]".
 *
 * State keys besides the fixture: "faults" maps a regex over "METHOD /path" to one of
 *   "500", "timeout:<seconds>", "truncate", "garbage", "401", "403" (Permission check failed (/vms, VM.Audit))
 * so a test can break one endpoint (e.g. {"GET /cluster/resources": "500"}), or to one of the
 * hostile answers tests/hypervisor-security.php uses:
 *   "redirect:<url>"  302 to <url> (e.g. a cloud metadata address)
 *   "giant", "giant500"  a 200 / 500 with a body of GIANT_MB MiB (default 40), streamed
 *   "deep"            JSON nested 100000 levels deep
 *   "echo-auth"       a 401 that echoes the Authorization header in its message and status line
 *   "echo-reason"     a 401 with no message, the token secret after 185 characters of status line
 *   "drip:<seconds>"  a valid answer sent one byte per second for <seconds> seconds
 *   "headers"         a 200 with 1 MiB of response headers
 *   "json:<raw>"      a 200 whose body is <raw> verbatim (wrong types, hostile descriptions)
 * Like Proxmox, the token's privileges filter rather than refuse the lists: without VM.Audit
 * /cluster/resources is an empty list (HTTP 200), without Sys.Audit /nodes lists the nodes with no
 * CPU, memory or uptime. GET /access/permissions answers {"<path>": {"<privilege>": <propagate>}}:
 * the token's "acl" when it has one (then /cluster/resources lists only the guests it reaches, see
 * fake_audits), else its privileges on "/" (the same everywhere).
 * A 403 carries the privilege in the status line and in "message", like Proxmox:
 *   HTTP/1.1 403 Permission check failed (/vms/100, VM.PowerMgmt)
 */

const ALL_PRIVS = ['VM.Audit', 'Sys.Audit', 'Datastore.Audit', 'VM.GuestAgent.Audit', 'VM.PowerMgmt', 'VM.Console', 'VM.Config.Options'];

function fixture(): array
{
    $gib = 1073741824;
    $mib = 1048576;
    return [
        'tokens' => [
            'roxipam@pve!sync' => ['secret' => '11111111-2222-4333-8444-555555555555', 'privs' => ALL_PRIVS],
            'auditor@pve!ro'   => ['secret' => 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', 'privs' => ['VM.Audit', 'Sys.Audit', 'VM.GuestAgent.Audit']],
            'bare@pve!none'    => ['secret' => 'cccccccc-dddd-4eee-8fff-000000000000', 'privs' => []],
        ],
        'version' => '8.3.2',
        'nodes' => [
            ['node' => 'pve1', 'status' => 'online', 'cpu' => 0.12, 'maxcpu' => 16, 'mem' => 24 * $gib, 'maxmem' => 64 * $gib, 'uptime' => 864000],
            ['node' => 'pve2', 'status' => 'online', 'cpu' => 0.05, 'maxcpu' => 8, 'mem' => 9 * $gib, 'maxmem' => 32 * $gib, 'uptime' => 432000],
        ],
        'guests' => [
            ['vmid' => 100, 'type' => 'qemu', 'node' => 'pve1', 'name' => 'web-agent', 'status' => 'running', 'maxcpu' => 4, 'cpu' => 0.031,
             'maxmem' => 4 * $gib, 'mem' => 1800 * $mib, 'maxdisk' => 40 * $gib, 'disk' => 0, 'netin' => 123456789, 'netout' => 98765432, 'tags' => 'web',
             'config' => ['name' => 'web-agent', 'ostype' => 'l26', 'agent' => '1,fstrim_cloned_disks=1', 'net0' => 'virtio=BC:24:11:00:01:00,bridge=vmbr0'],
             'agent' => [
                 ['name' => 'lo', 'ip-addresses' => [['ip-address' => '127.0.0.1', 'ip-address-type' => 'ipv4', 'prefix' => 8], ['ip-address' => '::1', 'ip-address-type' => 'ipv6', 'prefix' => 128]]],
                 ['name' => 'eth0', 'hardware-address' => 'bc:24:11:00:01:00', 'ip-addresses' => [
                     ['ip-address' => '192.0.2.10', 'ip-address-type' => 'ipv4', 'prefix' => 24],
                     ['ip-address' => '2001:db8::10', 'ip-address-type' => 'ipv6', 'prefix' => 64],
                     ['ip-address' => 'fe80::be24:11ff:fe00:100', 'ip-address-type' => 'ipv6', 'prefix' => 64],
                 ]],
             ]],
            ['vmid' => 101, 'type' => 'qemu', 'node' => 'pve1', 'name' => 'db-noagent', 'status' => 'running', 'maxcpu' => 8, 'cpu' => 0.4,
             'maxmem' => 16 * $gib, 'mem' => 12 * $gib, 'maxdisk' => 200 * $gib, 'disk' => 0, 'netin' => 5000, 'netout' => 7000, 'tags' => 'db;prod', 'pool' => 'production',
             'config' => ['name' => 'db-noagent', 'ostype' => 'l26', 'net0' => 'virtio=BC:24:11:00:01:01,bridge=vmbr0']],
            ['vmid' => 102, 'type' => 'qemu', 'node' => 'pve2', 'name' => 'app-cloudinit', 'status' => 'stopped', 'maxcpu' => 2,
             'maxmem' => 2 * $gib, 'mem' => 0, 'maxdisk' => 20 * $gib, 'disk' => 0,
             'config' => ['name' => 'app-cloudinit', 'ostype' => 'l26', 'agent' => 'enabled=1', 'ipconfig0' => 'ip=192.0.2.20/24,gw=192.0.2.1', 'net0' => 'virtio=BC:24:11:00:01:02,bridge=vmbr0']],
            ['vmid' => 200, 'type' => 'lxc', 'node' => 'pve2', 'name' => 'dns-ct', 'status' => 'running', 'maxcpu' => 1, 'cpu' => 0.002,
             'maxmem' => 512 * $mib, 'mem' => 64 * $mib, 'maxdisk' => 8 * $gib, 'disk' => 2 * $gib, 'netin' => 4000, 'netout' => 3000, 'tags' => 'dns',
             'config' => ['hostname' => 'dns-ct', 'ostype' => 'debian',
                 'net0' => 'name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:02:00,ip=192.0.2.30/24,gw=192.0.2.1,ip6=2001:db8::30/64,type=veth',
                 'net1' => 'name=eth1,hwaddr=BC:24:11:00:02:01,type=veth']],
            ['vmid' => 201, 'type' => 'lxc', 'node' => 'pve1', 'name' => 'edge-ct', 'status' => 'running', 'maxcpu' => 2, 'cpu' => 0.01,
             'maxmem' => 1024 * $mib, 'mem' => 200 * $mib, 'maxdisk' => 16 * $gib, 'disk' => 3 * $gib, 'netin' => 1000, 'netout' => 900,
             'config' => ['hostname' => 'edge-ct', 'ostype' => 'alpine', 'net0' => 'name=eth0,bridge=vmbr1,hwaddr=BC:24:11:00:02:02,ip=198.51.100.50/24,type=veth']],
            ['vmid' => 9000, 'type' => 'qemu', 'node' => 'pve1', 'name' => 'tmpl-debian', 'status' => 'stopped', 'template' => 1, 'maxcpu' => 1, 'maxmem' => $gib, 'maxdisk' => 10 * $gib,
             'config' => ['name' => 'tmpl-debian', 'template' => 1, 'ostype' => 'l26']],
        ],
        'faults' => [],
    ];
}

function fake_state(string $file): array
{
    $s = json_decode((string) @file_get_contents($file), true);
    return is_array($s) ? $s : fixture();
}

function fake_log(?string $log, string $line): void
{
    if ($log !== null) {
        file_put_contents($log, $line . "\n", FILE_APPEND | LOCK_EX);
    }
}

/** @return array{0: int, 1: string, 2: string} status, reason phrase, body */
function fake_json(int $status, mixed $data, string $reason = 'OK', ?string $message = null): array
{
    $body = ['data' => $data];
    if ($message !== null) {
        $body['message'] = $message . "\n";
    }
    return [$status, $reason, (string) json_encode($body, JSON_UNESCAPED_SLASHES)];
}

function fake_denied(string $path, string $priv): array
{
    $msg = "Permission check failed ({$path}, {$priv})";
    return fake_json(403, null, $msg, $msg);
}

/**
 * Whether the token may audit a guest. A token with "acl" ({"<path>": {"<privilege>": <propagate>}})
 * is scoped like Proxmox: VM.Audit on / or /vms counts only when it propagates, on the guest's
 * /vms/<vmid> or on its pool always. A token without "acl" has its privileges everywhere.
 */
function fake_audits(array $token, array $g): bool
{
    if (!isset($token['acl'])) {
        return in_array('VM.Audit', $token['privs'] ?? [], true);
    }
    foreach ($token['acl'] as $path => $privs) {
        if (!array_key_exists('VM.Audit', $privs)) {
            continue;
        }
        if ((in_array($path, ['/', '/vms'], true) && $privs['VM.Audit']) || $path === '/vms/' . $g['vmid'] || (isset($g['pool']) && $path === '/pool/' . $g['pool'])) {
            return true;
        }
    }
    return false;
}

/** @return array{0: int, 1: string, 2: string, 3?: string} status, reason, body, fault */
function fake_handle(string $file, string $method, string $path, string $auth, string $body = ''): array
{
    $state = fake_state($file);
    $line = "{$method} {$path}";
    foreach ($state['faults'] ?? [] as $re => $fault) {
        if (@preg_match('#' . $re . '#', $line)) {
            if ($fault === '401') {
                return fake_json(401, null, 'authentication failure');
            }
            if ($fault === '500') {
                return fake_json(500, null, 'Internal Server Error', 'internal error (fake fault)');
            }
            if ($fault === '403') {
                return fake_denied('/vms', 'VM.Audit');
            }
            if ($fault === 'echo-reason') {
                return [401, str_repeat('x', 185) . ' ' . (explode('=', $auth, 3)[2] ?? $auth), '{"data":null}'];
            }
            if (is_string($fault) && str_starts_with($fault, 'json:')) {
                return [200, 'OK', substr($fault, 5)];
            }
            if ($fault === 'echo-auth') {
                return fake_json(401, null, 'authentication failure for ' . $auth, 'invalid token: ' . $auth . ' <img src=x onerror=alert(1)>');
            }
            return [200, 'OK', '', (string) $fault];
        }
    }
    if (!preg_match('/^PVEAPIToken=([^=]+)=(.+)$/', $auth, $m)) {
        return fake_json(401, null, 'No ticket');
    }
    $token = $state['tokens'][$m[1]] ?? null;
    if ($token === null || !hash_equals((string) $token['secret'], $m[2])) {
        return fake_json(401, null, 'authentication failure');
    }
    $privs = array_flip($token['privs'] ?? []);
    $can = static fn (string $p) => isset($privs[$p]);
    $guests = [];
    foreach ($state['guests'] as $i => $g) {
        $guests[(string) $g['vmid']] = $i;
    }

    if ($method === 'GET' && $path === '/version') {
        return fake_json(200, ['version' => $state['version'] ?? '8.3.2', 'release' => '8.3', 'repoid' => 'fake']);
    }
    if ($method === 'GET' && $path === '/nodes') {
        return fake_json(200, array_map(
            static fn ($n) => ($can('Sys.Audit') ? $n : array_intersect_key($n, array_flip(['node', 'status']))) + ['type' => 'node', 'id' => 'node/' . $n['node']],
            $state['nodes']
        ));
    }
    if ($method === 'GET' && preg_match('#^/access/permissions(?:\?path=([^&]*))?$#', $path, $pm)) {
        $acl = $token['acl'] ?? ['/' => array_fill_keys($token['privs'] ?? [], 1)];
        if (isset($pm[1])) {
            $aclPath = rawurldecode($pm[1]);
            $acl = [$aclPath => $acl[$aclPath] ?? $acl['/'] ?? []];
        }
        return fake_json(200, array_map(static fn ($p) => (object) $p, $acl));
    }
    if ($method === 'GET' && preg_match('#^/cluster/resources(\?type=vm)?$#', $path)) {
        $out = [];
        foreach ($state['guests'] as $g) {
            if (!fake_audits($token, $g)) {
                continue;
            }
            $r = array_diff_key($g, array_flip(['config', 'agent', 'lxc_interfaces']));
            $r['id'] = $g['type'] . '/' . $g['vmid'];
            $r['template'] = (int) ($g['template'] ?? 0);
            $out[] = $r;
        }
        return fake_json(200, $out);
    }
    if (!preg_match('#^/nodes/([^/]+)/(qemu|lxc)/(\d+)(/.*)$#', $path, $m)) {
        return fake_json(501, null, "Method '{$method} /api2/json{$path}' not implemented");
    }
    [, $node, $type, $vmid, $rest] = $m;
    if (!isset($guests[$vmid]) || $state['guests'][$guests[$vmid]]['type'] !== $type || $state['guests'][$guests[$vmid]]['node'] !== $node) {
        return fake_json(500, null, "Configuration file 'nodes/{$node}/{$type}-server/{$vmid}.conf' does not exist");
    }
    $gi = $guests[$vmid];
    $g = $state['guests'][$gi];
    $vmPath = "/vms/{$vmid}";

    $config = ($g['config'] ?? []) + array_filter(['tags' => $g['tags'] ?? null], static fn ($v) => $v !== null && $v !== '');
    $digest = sha1((string) json_encode($config));
    if ($method === 'GET' && $rest === '/config') {
        return $can('VM.Audit') ? fake_json(200, $config + ['digest' => $digest]) : fake_denied($vmPath, 'VM.Audit');
    }
    if ($method === 'PUT' && $rest === '/config') {
        if (!$can('VM.Config.Options')) {
            return fake_denied($vmPath, 'VM.Config.Options');
        }
        parse_str($body, $form);
        if (array_diff(array_keys($form), ['description', 'tags', 'delete', 'digest']) !== []) {
            return fake_json(400, null, 'Parameter verification failed.', 'the fake refuses config keys other than description, tags, delete and digest');
        }
        if (isset($form['digest']) && $form['digest'] !== $digest) {
            return fake_json(500, null, 'Internal Server Error', 'detected modified configuration - file changed by other user? Try again.');
        }
        $cfg = $g['config'] ?? [];
        if (isset($form['description'])) {
            $cfg['description'] = (string) $form['description'];
        }
        if (isset($form['tags'])) {
            $state['guests'][$gi]['tags'] = (string) $form['tags'];
        }
        if (($form['delete'] ?? '') === 'description') {
            unset($cfg['description']);
        }
        if (($form['delete'] ?? '') === 'tags') {
            unset($state['guests'][$gi]['tags']);
        }
        $state['guests'][$gi]['config'] = $cfg;
        file_put_contents($file, json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        return fake_json(200, null);
    }
    if ($method === 'GET' && $rest === '/status/current') {
        if (!$can('VM.Audit')) {
            return fake_denied($vmPath, 'VM.Audit');
        }
        $running = $g['status'] === 'running';
        return fake_json(200, ['status' => $g['status'], 'qmpstatus' => $g['qmpstatus'] ?? $g['status'], 'vmid' => (int) $vmid, 'name' => $g['name'] ?? null,
            'cpu' => $running ? ($g['cpu'] ?? 0) : 0, 'cpus' => $g['maxcpu'] ?? 1, 'mem' => $running ? ($g['mem'] ?? 0) : 0, 'maxmem' => $g['maxmem'] ?? 0,
            'disk' => $g['disk'] ?? 0, 'maxdisk' => $g['maxdisk'] ?? 0, 'netin' => $g['netin'] ?? 0, 'netout' => $g['netout'] ?? 0,
            'uptime' => $running ? ($g['uptime'] ?? 3600 * 26 + 120) : 0]);
    }
    if ($method === 'GET' && str_starts_with($rest, '/rrddata')) {
        if (!$can('VM.Audit')) {
            return fake_denied($vmPath, 'VM.Audit');
        }
        $step = str_contains($rest, 'timeframe=week') ? 1800 : (str_contains($rest, 'timeframe=day') ? 300 : 60);
        $end = intdiv(time(), $step) * $step;
        $points = [];
        for ($i = 0; $i < 70; $i++) {
            $w = 1 + 0.5 * sin(((int) $vmid + $i) / 6);
            $points[] = ['time' => $end - (69 - $i) * $step, 'cpu' => round(($g['cpu'] ?? 0.01) * $w, 5), 'maxcpu' => $g['maxcpu'] ?? 1,
                'mem' => (int) (($g['mem'] ?? 0) * (0.8 + 0.2 * $w)), 'maxmem' => $g['maxmem'] ?? 0, 'disk' => $g['disk'] ?? 0, 'maxdisk' => $g['maxdisk'] ?? 0,
                'netin' => round(2000 * $w + $i * 15, 2), 'netout' => round(1200 * $w + $i * 9, 2)];
        }
        return fake_json(200, $points);
    }
    if ($method === 'GET' && $type === 'lxc' && $rest === '/interfaces') {
        if (!$can('VM.Audit')) {
            return fake_denied($vmPath, 'VM.Audit');
        }
        return fake_json(200, $g['lxc_interfaces'] ?? []);
    }
    if ($method === 'GET' && $type === 'qemu' && $rest === '/agent/network-get-interfaces') {
        if (!$can('VM.GuestAgent.Audit')) {
            return fake_denied($vmPath, 'VM.GuestAgent.Audit');
        }
        if (!isset($g['config']['agent'])) {
            return fake_json(500, null, 'No QEMU guest agent configured', 'No QEMU guest agent configured');
        }
        if ($g['status'] !== 'running' || !isset($g['agent'])) {
            return fake_json(500, null, 'QEMU guest agent is not running', 'QEMU guest agent is not running');
        }
        return fake_json(200, ['result' => $g['agent']]);
    }
    if ($method === 'POST' && preg_match('#^/status/(start|stop|shutdown|reboot)$#', $rest, $a)) {
        if (!$can('VM.PowerMgmt')) {
            return fake_denied($vmPath, 'VM.PowerMgmt');
        }
        $state['guests'][$gi]['status'] = in_array($a[1], ['start', 'reboot'], true) ? 'running' : 'stopped';
        file_put_contents($file, json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        $upid = sprintf('UPID:%s:%08X:%08X:%08X:%s:%s:%s:', $node, getmypid(), random_int(0, 0xFFFFFF), time(), $type === 'lxc' ? 'vz' . $a[1] : 'qm' . $a[1], $vmid, explode('!', array_search($token, $state['tokens'], true) ?: 'x!y')[0]);
        return fake_json(200, $upid);
    }
    if ($method === 'POST' && in_array($rest, ['/vncproxy', '/termproxy'], true)) {
        if (!$can('VM.Console')) {
            return fake_denied($vmPath, 'VM.Console');
        }
        return fake_json(200, ['ticket' => 'PVEVNC:FAKE::' . bin2hex(random_bytes(8)), 'port' => '5900', 'user' => 'fake', 'upid' => 'UPID:fake']);
    }
    return fake_json(501, null, "Method '{$method} /api2/json{$path}' not implemented");
}

function fake_serve(string $listen, string $file, ?string $log): never
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $csr = openssl_csr_new(['commonName' => 'pve1.example.com'], $key);
    $cert = openssl_csr_sign($csr, null, $key, 30);
    openssl_x509_export($cert, $certPem);
    openssl_pkey_export($key, $keyPem);
    $pem = tempnam(sys_get_temp_dir(), 'fake-pve');
    file_put_contents($pem, $certPem . $keyPem);
    $ctx = stream_context_create(['ssl' => ['local_cert' => $pem, 'verify_peer' => false, 'allow_self_signed' => true]]);
    $srv = stream_socket_server("tls://{$listen}", $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
    if ($srv === false) {
        fwrite(STDERR, "cannot listen on {$listen}: {$errstr}\n");
        exit(1);
    }
    fwrite(STDERR, "fake Proxmox VE API on https://{$listen}/api2/json (state {$file})\n");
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
        [$headers, $body] = array_pad(explode("\r\n\r\n", $head, 2), 2, '');
        $lines = explode("\r\n", $headers);
        [$method, $target] = array_pad(explode(' ', (string) array_shift($lines)), 2, '/');
        $auth = '';
        $length = 0;
        foreach ($lines as $l) {
            if (stripos($l, 'Authorization:') === 0) {
                $auth = trim(substr($l, 14));
            } elseif (stripos($l, 'Content-Length:') === 0) {
                $length = (int) trim(substr($l, 15));
            }
        }
        while (strlen($body) < $length && ($chunk = fread($conn, 8192)) !== false && $chunk !== '') {
            $body .= $chunk;
        }
        $path = (string) preg_replace('#^/api2/json#', '', (string) $target);
        $res = fake_handle($file, (string) $method, $path, $auth, $body);
        [$status, $reason, $json] = $res;
        $fault = $res[3] ?? null;
        if ($fault !== null && str_starts_with($fault, 'timeout')) {
            fake_log($log, "{$method} {$target} timeout");
            sleep(max(1, (int) (explode(':', $fault)[1] ?? 5)));
            @fclose($conn);
            continue;
        }
        if ($fault === 'truncate') {
            $full = (string) json_encode(['data' => array_fill(0, 50, ['vmid' => 1, 'type' => 'qemu', 'node' => 'pve1'])]);
            fake_log($log, "{$method} {$target} truncated");
            @fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " . strlen($full) . "\r\nConnection: close\r\n\r\n" . substr($full, 0, intdiv(strlen($full), 3)));
            @fclose($conn);
            continue;
        }
        if ($fault === 'garbage') {
            $json = '<html><body>502 Bad Gateway</body></html>';
        }
        if ($fault !== null && str_starts_with($fault, 'redirect:')) {
            fake_log($log, "{$method} {$target} 302");
            @fwrite($conn, "HTTP/1.1 302 Found\r\nLocation: " . substr($fault, 9) . "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            @fclose($conn);
            continue;
        }
        if ($fault === 'giant' || $fault === 'giant500') {
            $mb = (int) (getenv('GIANT_MB') ?: 40);
            fake_log($log, "{$method} {$target} {$fault}");
            @fwrite($conn, 'HTTP/1.1 ' . ($fault === 'giant' ? '200 OK' : '500 Internal Server Error') . "\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"data\":[\"");
            $chunk = str_repeat('A', 1048576);
            for ($i = 0; $i < $mb; $i++) {
                if (@fwrite($conn, $chunk) === false) {
                    break;
                }
            }
            @fwrite($conn, '"]}');
            @fclose($conn);
            continue;
        }
        if ($fault === 'deep') {
            $json = '{"data":' . str_repeat('[', 100000) . str_repeat(']', 100000) . '}';
        }
        if ($fault === 'headers') {
            fake_log($log, "{$method} {$target} headers");
            @fwrite($conn, "HTTP/1.1 200 OK\r\n");
            for ($i = 0; $i < 1024; $i++) {
                @fwrite($conn, 'X-Pad-' . $i . ': ' . str_repeat('h', 1000) . "\r\n");
            }
            @fwrite($conn, "Content-Length: " . strlen($json) . "\r\nConnection: close\r\n\r\n" . $json);
            @fclose($conn);
            continue;
        }
        if ($fault !== null && str_starts_with($fault, 'drip:')) {
            fake_log($log, "{$method} {$target} drip");
            $out = "HTTP/1.1 {$status} {$reason}\r\nContent-Type: application/json\r\nContent-Length: " . strlen($json) . "\r\nConnection: close\r\n\r\n" . $json;
            $end = time() + (int) substr($fault, 5);
            for ($i = 0; $i < strlen($out) && time() < $end; $i++) {
                if (@fwrite($conn, $out[$i]) === false) {
                    break;
                }
                sleep(1);
            }
            @fclose($conn);
            continue;
        }
        parse_str($body, $sent);
        fake_log($log, "{$method} {$target} {$status}" . ($method !== 'GET' && $sent ? ' [' . implode(',', array_keys($sent)) . ']' : ''));
        @fwrite($conn, "HTTP/1.1 {$status} {$reason}\r\nContent-Type: application/json;charset=UTF-8\r\nContent-Length: " . strlen($json) . "\r\nConnection: close\r\nServer: pve-api-daemon/3.0\r\n\r\n" . $json);
        @fclose($conn);
    }
}

$listen = '127.0.0.1:18006';
$file = null;
$log = null;
$init = false;
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--listen=')) {
        $listen = substr($arg, 9);
    } elseif (str_starts_with($arg, '--state=')) {
        $file = substr($arg, 8);
    } elseif (str_starts_with($arg, '--log=')) {
        $log = substr($arg, 6);
    } elseif ($arg === '--init') {
        $init = true;
    }
}
if ($file === null) {
    fwrite(STDERR, "usage: php {$argv[0]} --state=<file.json> [--listen=127.0.0.1:18006] [--log=<file>] [--init]\n");
    exit(2);
}
if ($init || !is_file($file)) {
    file_put_contents($file, json_encode(fixture(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
}
fake_serve($listen, $file, $log);
