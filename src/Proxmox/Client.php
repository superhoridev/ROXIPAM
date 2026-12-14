<?php

declare(strict_types=1);

namespace App\Proxmox;

use App\Hypervisor\Transport;

/**
 * Proxmox VE API transport (/api2/json) with API-token authentication only:
 * `Authorization: PVEAPIToken=<user@realm!tokenid>=<secret>`. The secret travels in that header
 * alone; it is never part of a URL, a log line or an error, and errors are scrubbed of it anyway.
 *
 * Requests go through App\Hypervisor\Transport (destination policy, no redirects, size caps).
 * Every call has a connect timeout and a total timeout (PROXMOX_TIMEOUT); a GET that fails on
 * the network, times out, comes back cut off or not JSON, or answers 5xx is retried once.
 * Errors are classified (auth, permission, tls, connect, timeout, http, garbage) and carry a
 * message that says what to do; a 403 names the missing privilege and where to grant it.
 */
final class Client
{
    public const DEFAULT_PORT = 8006;

    /** Role that contains each privilege ROXIPAM uses, for the 403 hint. */
    private const ROLE_HINT = [
        'VM.Audit'            => 'PVEAuditor',
        'Sys.Audit'           => 'PVEAuditor',
        'Pool.Audit'          => 'PVEAuditor',
        'VM.PowerMgmt'        => 'PVEVMUser',
        'VM.Console'          => 'PVEVMUser',
        'VM.Monitor'          => 'PVEVMUser',
        'VM.GuestAgent.Audit' => 'a custom role with VM.GuestAgent.Audit',
    ];

    public static function timeout(): int
    {
        return max(2, min(120, (int) env('PROXMOX_TIMEOUT', 15)));
    }

    /** Most guests read per server and sync; past it the sync is incomplete and nothing is reconciled. */
    public static function maxGuests(): int
    {
        return max(1, min(20000, (int) env('PROXMOX_MAX_GUESTS', 2000)));
    }

    public static function baseUrl(string $host, ?int $port): string
    {
        $h = str_contains($host, ':') ? '[' . $host . ']' : $host;
        return 'https://' . $h . ':' . ($port ?: self::DEFAULT_PORT) . '/';
    }

    /** The guest's page in the Proxmox web UI. */
    public static function guestUrl(string $host, ?int $port, string $type, string $vmid): string
    {
        return self::baseUrl($host, $port) . '#v1:0:=' . rawurlencode($type . '/' . $vmid) . ':4:::::::';
    }

    /** The noVNC (QEMU) or xterm.js (LXC) console page of the Proxmox web UI. */
    public static function consoleUrl(string $host, ?int $port, string $type, string $vmid, string $node, string $name): string
    {
        return self::baseUrl($host, $port) . '?' . http_build_query([
            'console' => $type === 'lxc' ? 'lxc' : 'kvm',
            ($type === 'lxc' ? 'xtermjs' : 'novnc') => 1,
            'vmid' => $vmid, 'vmname' => $name, 'node' => $node, 'resize' => 'off', 'cmd' => '',
        ], '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * The API path of one guest, or null when the node, type or vmid could steer the request
     * anywhere else (a node name with a slash, "..", a vmid that is not a number). Every guest
     * path is built here, from values the sync stored, so a hostile or corrupted value never
     * reaches the URL.
     */
    public static function guestPath(string $node, string $type, string $vmid): ?string
    {
        if (!self::validNode($node) || !in_array($type, ['qemu', 'lxc'], true) || !preg_match('/^[1-9][0-9]{0,9}$/', $vmid)) {
            return null;
        }
        return "/nodes/{$node}/{$type}/{$vmid}";
    }

    public static function validNode(string $node): bool
    {
        return (bool) preg_match('/^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$/', $node) && strlen($node) <= 64;
    }

    /** `user@realm!tokenid`, as Proxmox shows it under Datacenter -> Permissions -> API Tokens. */
    public static function validTokenId(string $id): bool
    {
        return (bool) preg_match('/^[A-Za-z0-9._\-]+@[A-Za-z0-9._\-]+![A-Za-z][A-Za-z0-9._\-]*$/', $id) && strlen($id) <= 191;
    }

    public static function validSecret(#[\SensitiveParameter] string $secret): bool
    {
        return (bool) preg_match('/^[A-Za-z0-9\-]{8,128}$/', $secret);
    }

    public static function scrub(string $text, #[\SensitiveParameter] array $server, int $max = 400): string
    {
        $secret = (string) ($server['secret'] ?? '');
        if ($secret !== '') {
            $text = str_replace([$secret, rawurlencode($secret)], '[redacted]', $text);
        }
        $text = (string) preg_replace('/PVEAPIToken=\S+/i', 'PVEAPIToken=[redacted]', $text);
        return mb_substr(trim($text), 0, $max);
    }

    private static function endpoint(#[\SensitiveParameter] array $server): string
    {
        return ($server['host'] ?? '?') . ':' . (($server['api_port'] ?? null) ?: self::DEFAULT_PORT);
    }

    /**
     * One API call. $path is relative to /api2/json (e.g. `/cluster/resources?type=vm`).
     *
     * @return array{ok: bool, status: int, data?: mixed, error?: string, kind?: string, privilege?: ?string, perm_path?: ?string, attempts: int}
     */
    public static function request(#[\SensitiveParameter] array $server, string $method, string $path, array $form = [], ?bool $retry = null, ?int $timeout = null): array
    {
        if (($server['token_id'] ?? '') === '' || ($server['secret'] ?? '') === '') {
            return ['ok' => false, 'status' => 0, 'kind' => 'auth', 'error' => $server['credential_problem'] ?? 'no API token configured', 'attempts' => 0];
        }
        $retry ??= $method === 'GET';
        $res = self::once($server, $method, $path, $form, $timeout ?? self::timeout());
        $res['attempts'] = 1;
        if (!$res['ok'] && $retry && in_array($res['kind'] ?? '', ['connect', 'timeout', 'garbage', 'http'], true) && ($res['kind'] !== 'http' || $res['status'] >= 500)) {
            usleep(250_000);
            $res = self::once($server, $method, $path, $form, $timeout ?? self::timeout());
            $res['attempts'] = 2;
        }
        return $res;
    }

    private static function once(#[\SensitiveParameter] array $server, string $method, string $path, array $form, int $timeout): array
    {
        $port = (int) (($server['api_port'] ?? null) ?: self::DEFAULT_PORT);
        $verify = !array_key_exists('verify_tls', $server) || $server['verify_tls'] === null || (bool) (int) $server['verify_tls'];
        $sent = Transport::send([
            'host' => (string) $server['host'], 'port' => $port, 'method' => $method, 'timeout' => $timeout, 'connect_timeout' => 10, 'verify' => $verify,
            'url' => rtrim(self::baseUrl((string) $server['host'], $port), '/') . '/api2/json' . $path,
            'headers' => ['Authorization: PVEAPIToken=' . $server['token_id'] . '=' . $server['secret'], 'Accept: application/json'],
            'body' => $method === 'GET' ? null : http_build_query($form, '', '&'),
            'ca' => trim((string) env('PROXMOX_CA_FILE', '')),
        ]);
        ['body' => $body, 'status' => $status, 'errno' => $errno, 'error' => $curlErr, 'reason' => $reason] = $sent;
        $where = self::endpoint($server);

        if ($sent['kind'] === 'blocked') {
            return ['ok' => false, 'status' => 0, 'kind' => 'blocked', 'error' => $sent['error']];
        }
        if ($sent['kind'] === 'budget') {
            return ['ok' => false, 'status' => 0, 'kind' => 'budget', 'error' => "Stopped talking to {$where}: {$sent['error']}."];
        }
        if ($sent['kind'] === 'too_large') {
            return ['ok' => false, 'status' => $status, 'kind' => 'too_large', 'error' => "The answer from {$where} was refused: {$sent['error']}."];
        }
        if ($body === false || $errno !== 0) {
            $msg = self::scrub($curlErr !== '' ? $curlErr : "curl error {$errno}", $server);
            if (in_array($errno, [51, 58, 60, 77], true) || stripos($msg, 'certificate') !== false) {
                return ['ok' => false, 'status' => 0, 'kind' => 'tls', 'error' => "TLS certificate check failed for {$where} ({$msg}). Proxmox VE ships a self-signed certificate: turn off \"Verify TLS certificate\" for this server, or give Proxmox a certificate this server trusts (Datacenter -> ACME, or a custom certificate) and keep verification on."];
            }
            if ($errno === 28) {
                return ['ok' => false, 'status' => 0, 'kind' => 'timeout', 'error' => "No answer from {$where} within {$timeout}s ({$msg}). The API is slow or unreachable; check that port " . (($server['api_port'] ?? null) ?: self::DEFAULT_PORT) . " is open from this ROXIPAM server and that pveproxy is running."];
            }
            if ($errno === 18 || $errno === 56) {
                return ['ok' => false, 'status' => $status, 'kind' => 'garbage', 'error' => "The answer from {$where} was cut off ({$msg})."];
            }
            return ['ok' => false, 'status' => 0, 'kind' => 'connect', 'error' => "Cannot connect to {$where} ({$msg}). Check the host and port, that port " . (($server['api_port'] ?? null) ?: self::DEFAULT_PORT) . " is reachable from this ROXIPAM server (firewall), and that pveproxy is running."];
        }

        $json = Transport::json((string) $body);
        $message = is_array($json) && is_string($json['message'] ?? null) ? trim($json['message']) : '';
        $detail = self::scrub($message !== '' ? $message : $reason, $server);
        if ($status === 401) {
            return ['ok' => false, 'status' => 401, 'kind' => 'auth', 'error' => "Proxmox rejected the API token (HTTP 401" . ($detail !== '' ? ": {$detail}" : '') . "). Check the token ID (user@realm!tokenid) and its secret, and that the token and its user still exist and have not expired (Datacenter -> Permissions -> API Tokens)."];
        }
        if ($status === 403) {
            return self::permissionError($server, $detail);
        }
        if ($status >= 300 || $status === 0) {
            return ['ok' => false, 'status' => $status, 'kind' => 'http', 'error' => "HTTP {$status} from {$where}" . ($detail !== '' ? ": {$detail}" : '')];
        }
        if (!is_array($json) || !array_key_exists('data', $json)) {
            return ['ok' => false, 'status' => $status, 'kind' => 'garbage', 'error' => "The answer from {$where} is not Proxmox API JSON (cut off, or not a Proxmox VE API on this port)."];
        }
        return ['ok' => true, 'status' => $status, 'data' => $json['data']];
    }

    /** A 403 with the missing privilege and where to grant it, parsed from "Permission check failed (/vms/101, VM.PowerMgmt)". */
    public static function permissionError(#[\SensitiveParameter] array $server, string $detail): array
    {
        $priv = null;
        $path = null;
        if (preg_match('/Permission check failed \(([^,()]+),\s*([A-Za-z.]+(?:\s*\|\s*[A-Za-z.]+)*)\)/', $detail, $m)) {
            $path = trim($m[1]);
            $priv = trim($m[2]);
        }
        $token = (string) ($server['token_id'] ?? 'the token');
        if ($priv === null) {
            return ['ok' => false, 'status' => 403, 'kind' => 'permission', 'privilege' => null, 'perm_path' => null,
                'error' => 'Proxmox denied the request (HTTP 403' . ($detail !== '' ? ": {$detail}" : '') . "). Check the permissions of {$token} under Datacenter -> Permissions."];
        }
        $grant = str_starts_with($path, '/vms') ? '/vms' : (str_starts_with($path, '/nodes') ? '/nodes' : $path);
        return ['ok' => false, 'status' => 403, 'kind' => 'permission', 'privilege' => $priv, 'perm_path' => $path,
            'error' => "The API token {$token} lacks the {$priv} privilege on {$path} (HTTP 403). " . self::grantHint($server, trim(explode('|', $priv)[0]), $grant)];
    }

    /**
     * Where and how to grant one privilege to the server's token: the web UI path and the pveum
     * commands, or (short) only the commands, for a line that has to stay under 400 characters.
     */
    public static function grantHint(#[\SensitiveParameter] array $server, string $privilege, string $path, bool $short = false): string
    {
        $token = (string) ($server['token_id'] ?? 'the token');
        $user = str_contains($token, '!') ? explode('!', $token, 2)[0] : null;
        $role = self::ROLE_HINT[$privilege] ?? "a role with {$privilege}";
        $cli = str_starts_with($role, 'PVE') ? $role : '<role>';
        if ($short) {
            return "Grant it: pveum acl modify {$path} --tokens '{$token}' --roles {$cli}"
                . ($user !== null ? " (with Privilege Separation on, also --users '{$user}')." : '.');
        }
        return "Grant it in Datacenter -> Permissions -> Add -> API Token Permission: path {$path} (or /), token {$token}, role {$role}, Propagate on"
            . " (on the Proxmox host: pveum acl modify {$path} --tokens '{$token}' --roles {$cli})."
            . ' With Privilege Separation on, the token\'s user needs the privilege too'
            . ($user !== null ? " (pveum acl modify {$path} --users '{$user}' --roles {$cli})." : '.');
    }

    /**
     * The token's effective permissions on every path Proxmox considers (GET /access/permissions,
     * which every token may ask about itself): {"<path>": {"<privilege>": <propagate 0|1>}}.
     *
     * @return array{ok: bool, acl?: array<string, array<string, bool>>, error?: string, attempts: int}
     */
    public static function permissions(#[\SensitiveParameter] array $server): array
    {
        $r = self::request($server, 'GET', '/access/permissions');
        if (!$r['ok']) {
            return ['ok' => false, 'error' => $r['error'], 'attempts' => $r['attempts']];
        }
        if (!is_array($r['data'])) {
            return ['ok' => false, 'error' => 'the permission list (/access/permissions) is not an object', 'attempts' => $r['attempts']];
        }
        $acl = [];
        foreach ($r['data'] as $path => $privs) {
            if (!is_string($path) || !is_array($privs)) {
                return ['ok' => false, 'error' => 'the permission list (/access/permissions) is malformed', 'attempts' => $r['attempts']];
            }
            foreach ($privs as $priv => $propagate) {
                if (is_string($priv) && preg_match('/^[A-Za-z.]{1,64}$/', $priv)) {
                    $acl[$path][$priv] = (bool) $propagate;
                }
            }
        }
        return ['ok' => true, 'acl' => $acl, 'attempts' => $r['attempts']];
    }

    /**
     * Whether the permissions let the token use $priv on anything under $roots: a grant on a
     * guest, node or pool counts whether or not it propagates, a grant on / or a root path only
     * when it propagates (a non-propagating /vms grant reaches no guest).
     */
    public static function reaches(array $acl, string $priv, array $roots): bool
    {
        foreach ($acl as $path => $privs) {
            if (!array_key_exists($priv, $privs)) {
                continue;
            }
            $path = (string) $path;
            if ($path === '/' || in_array($path, $roots, true)) {
                if ($privs[$priv]) {
                    return true;
                }
                continue;
            }
            foreach ($roots as $root) {
                if (str_starts_with($path, $root . '/')) {
                    return true;
                }
            }
        }
        return false;
    }

    /** VM.Audit somewhere it reaches guests: / or /vms (propagating), a pool or a single guest. */
    public static function seesGuests(array $acl): bool
    {
        return self::reaches($acl, 'VM.Audit', ['/vms', '/pool']);
    }

    /** Version and a guest count for the add/edit form's Test button and the server list's. */
    public static function test(#[\SensitiveParameter] array $server): array
    {
        $v = self::request($server, 'GET', '/version');
        if (!$v['ok']) {
            return ['ok' => false, 'error' => $v['error']];
        }
        $r = self::request($server, 'GET', '/cluster/resources?type=vm');
        if (!$r['ok']) {
            return ['ok' => false, 'error' => $r['error'], 'version' => is_array($v['data']) ? ($v['data']['version'] ?? null) : null];
        }
        $list = is_array($r['data']) ? $r['data'] : [];
        $guests = array_filter($list, static fn ($g) => is_array($g) && in_array($g['type'] ?? '', ['qemu', 'lxc'], true) && empty($g['template']));
        $nodes = self::request($server, 'GET', '/nodes');
        $warning = $nodes['ok'] ? null : $nodes['error'];
        if (!$list) {
            $p = self::permissions($server);
            if ($p['ok'] && !self::seesGuests($p['acl'])) {
                $warning = "No guests are visible because the API token {$server['token_id']} lacks VM.Audit on /vms (and on every pool and guest); Proxmox hides guests from it instead of refusing. " . self::grantHint($server, 'VM.Audit', '/vms');
            } elseif (!$p['ok']) {
                $warning = 'No guests are visible and the token\'s permissions could not be checked (' . $p['error'] . '); an empty cluster and a token without VM.Audit on /vms look the same.';
            }
        }
        return [
            'ok' => true,
            'version' => is_array($v['data']) ? (string) ($v['data']['version'] ?? '') : '',
            'guests' => count($guests),
            'nodes' => $nodes['ok'] && is_array($nodes['data']) ? count($nodes['data']) : null,
            'warning' => $warning,
        ];
    }
}
