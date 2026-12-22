<?php

declare(strict_types=1);

namespace App\Console;

use App\Hypervisor\ActionLimit;
use App\Hypervisor\Egress;
use App\Proxmox\Client;
use App\Virtualizor\Client as VirtualizorClient;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Tenant;

/**
 * One console connection, from the browser's websocket upgrade to its close. Runs in a child
 * process of bin/console-relay.php, behind nginx on a loopback port. Carries a Proxmox VM's
 * console (/console-relay/proxmox/<guest row id>, steps below) or a Virtualizor VPS's
 * (/console-relay/virtualizor/<VPS row id>: VirtualizorConsole::check() decides, and step 3 is
 * connectVirtualizor(); everything else is the same).
 *
 *  1. The upgrade must come for /console-relay/proxmox/<guest row id> with the panel's session
 *     cookie, and its Origin must be the panel's own origin (scheme from nginx, host from Host).
 *     Without a session it is answered 401, with a foreign Origin 403, before any upgrade.
 *  2. The websocket is accepted, then ProxmoxConsole::check() and the user's action rate limit
 *     decide; a refusal closes it with a 44xx code and a reason the page shows.
 *  3. A fresh vncproxy ticket is minted with the server's token (POST .../vncproxy, websocket=1),
 *     and Proxmox's vncwebsocket is opened over TLS to the address the egress policy checked,
 *     with the token in the Authorization header and the ticket in the query, as Proxmox wants.
 *  4. The relay does the RFB handshake with Proxmox itself (VNC Authentication with the one-time
 *     password Proxmox returned), and offers the browser an RFB session without authentication.
 *     The token, its secret, the ticket and the password stay in this process.
 *  5. Bytes then flow both ways: the browser's RFB messages through RfbFilter (screen, keyboard,
 *     pointer, clipboard; never XVP power messages), Proxmox's to the browser, every frame under
 *     a size cap. A frame from Proxmox that carries the secret, the ticket or the password ends
 *     the session instead of reaching the browser.
 *  6. Every CONSOLE_RELAY_RECHECK seconds (default 10) the session, the user, their role and the
 *     console rules are checked again; when one no longer holds the session ends.
 *
 * The audit log gets one line per connection: proxmox.guest.console.denied (refused before the
 * console opened), or .open when it opened and .close when it ended, with why and how long
 * (virtualizor.vps.console.* for a VPS).
 */
final class Relay
{
    public const BANNER = 'roxipam-console-relay';

    private const UPSTREAM_MAX_FRAME = 16777216;
    /** The shortest start of a credential held back at the end of a frame from Proxmox. */
    private const HOLD_MIN = 4;
    /** How long held-back bytes may wait for the frame that shows they are not a credential. */
    private const HOLD_SECONDS = 2.0;

    /** @var resource */
    private $client;

    /** @var resource|null */
    private $upstream = null;

    private string $cIn = '';
    private string $cData = '';
    private string $uIn = '';
    private string $uData = '';

    /** @var list<string> */
    private array $secrets = [];
    private string $tail = '';
    private string $held = '';
    private float $heldSince = 0.0;

    /** @var list<resource> Streams a write gave up on: part of a frame may be out, so nothing more goes to them. */
    private array $broken = [];

    private ?string $sid = null;
    private string $provider = 'proxmox';
    private string $label = 'Proxmox';
    private string $auditAction = 'proxmox.guest.console';
    /** The upstream is a plain TCP RFB stream (a VNC port), not websocket frames. */
    private bool $raw = false;
    private int $guestId = 0;
    private ?array $who = null;
    private string $target = '';
    private array $detail = [];
    private float $openedAt = 0.0;
    private int $toGuest = 0;
    private int $toBrowser = 0;

    public static bool $stopping = false;

    public static function maxFrame(): int
    {
        return max(4096, min(16777216, (int) env('CONSOLE_RELAY_MAX_FRAME', 1048576)));
    }

    public static function recheckSeconds(): int
    {
        return max(1, min(300, (int) env('CONSOLE_RELAY_RECHECK', 10)));
    }

    public static function maxSeconds(): int
    {
        return max(60, (int) env('CONSOLE_RELAY_MAX_SECONDS', 28800));
    }

    /** @param resource $client */
    public function __construct($client)
    {
        $this->client = $client;
    }

    public function handle(): void
    {
        try {
            $this->run();
        } catch (\Throwable $e) {
            self::log('error: ' . get_class($e) . ' at ' . basename($e->getFile()) . ':' . $e->getLine());
            if ($this->openedAt > 0) {
                $this->end(1011, 'The console relay failed.', 'relay error');
            }
        } finally {
            if (is_resource($this->upstream)) {
                @fclose($this->upstream);
            }
            if (is_resource($this->client)) {
                @fclose($this->client);
            }
        }
    }

    private function run(): void
    {
        $head = WebSocket::readHead($this->client, 8192, 5.0);
        if ($head === null) {
            return;
        }
        [$first, $h] = WebSocket::headers($head[0]);
        if (!preg_match('#^([A-Z]+) (\S+) HTTP/1\.[01]$#', $first, $m)) {
            $this->http(400, 'Bad request');
            return;
        }
        $path = (string) parse_url($m[2], PHP_URL_PATH);
        if ($path === '/health' || $path === '/console-relay/ping') {
            $this->http(200, self::BANNER, ['X-Roxipam-Console-Relay: 1', 'Cache-Control: no-store']);
            return;
        }
        if (!preg_match('#^/console-relay/(proxmox|virtualizor)/([1-9][0-9]{0,9})$#', $path, $pm) || $m[1] !== 'GET') {
            $this->http(404, 'Not found');
            return;
        }
        if ($pm[1] === 'virtualizor') {
            $this->provider = 'virtualizor';
            $this->label = 'Virtualizor';
            $this->auditAction = 'virtualizor.vps.console';
        }
        $this->guestId = (int) $pm[2];
        if (!WebSocket::hasToken($h['upgrade'] ?? null, 'websocket') || !WebSocket::hasToken($h['connection'] ?? null, 'upgrade')
            || ($h['sec-websocket-version'] ?? '') !== '13' || !WebSocket::validKey($h['sec-websocket-key'] ?? '')) {
            $this->http(400, 'A websocket upgrade is required');
            return;
        }
        $host = strtolower((string) ($h['host'] ?? ''));
        if (!preg_match('/^[a-z0-9.\-]{1,253}(:\d{1,5})?$|^\[[0-9a-f:.]+\](:\d{1,5})?$/', $host)) {
            $this->http(400, 'Bad Host header');
            return;
        }
        $proto = strtolower((string) ($h['x-forwarded-proto'] ?? 'http')) === 'https' ? 'https' : 'http';
        $_SERVER['HTTP_HOST'] = $host;
        $_SERVER['REQUEST_URI'] = $path;
        $_SERVER['REMOTE_ADDR'] = (string) ($h['x-real-ip'] ?? '127.0.0.1');

        $this->sid = self::sessionId($h['cookie'] ?? '');
        if (!$this->authenticate()) {
            $this->http(401, 'Sign in to ROXIPAM first');
            return;
        }
        $this->who = ['id' => (int) Auth::id(), 'username' => (string) Auth::username(), 'tenant' => Tenant::id()];
        $this->target = ($this->provider === 'proxmox' ? 'guest-row:' : 'vps-row:') . $this->guestId;
        $origin = (string) ($h['origin'] ?? '');
        if (!hash_equals("{$proto}://{$host}", $origin)) {
            $this->deny('wrong origin', null, ['origin' => mb_substr($origin, 0, 200)]);
            $this->http(403, 'Wrong origin');
            return;
        }

        $sub = WebSocket::hasToken($h['sec-websocket-protocol'] ?? null, 'binary') ? "Sec-WebSocket-Protocol: binary\r\n" : '';
        $this->write($this->client, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            . 'Sec-WebSocket-Accept: ' . WebSocket::accept((string) $h['sec-websocket-key']) . "\r\n{$sub}\r\n");
        $this->cIn = $head[1];

        $gate = $this->gate();
        if (!$gate['ok']) {
            $this->refuse($gate['code'], $gate['error'], $gate['guest'] ?? null);
            return;
        }
        $g = $gate['guest'];
        $srv = $gate['server'];
        $this->target = ($this->provider === 'proxmox' ? 'guest:' : 'vps:') . $g['vpsid'];
        $this->detail = $this->provider === 'proxmox' ? ['server' => $srv['name'], 'node' => $g['node'], 'via' => 'relay'] : ['server' => $srv['name'], 'via' => 'relay'];
        if (($limited = ActionLimit::action()) !== null) {
            $this->refuse(4429, $limited, $g);
            return;
        }
        $problem = $this->provider === 'proxmox' ? $this->connectUpstream($srv, $g) : $this->connectVirtualizor($srv, $g);
        if ($problem !== null) {
            $this->refuse(4502, $problem, $g);
            return;
        }
        if (!$this->browserHandshake()) {
            $this->deny('browser RFB handshake failed', $g);
            $this->sendClose(1002, 'The viewer did not speak RFB 3.8.');
            return;
        }
        $this->openedAt = microtime(true);
        $this->audit($this->auditAction . '.open', $this->detail);
        self::log("open {$this->target} user {$this->who['id']}");
        $this->pump();
    }

    /** The provider's console rules for this guest row, in the current tenant. */
    private function gate(): array
    {
        return $this->provider === 'proxmox' ? ProxmoxConsole::check($this->guestId) : VirtualizorConsole::check($this->guestId);
    }

    // ---- authentication ------------------------------------------------------------------------

    /** The panel's session id from a Cookie header, or null when absent or malformed. */
    private static function sessionId(string $cookie): ?string
    {
        $name = (string) env('SESSION_COOKIE', 'roxy_ipam_sid');
        foreach (explode(';', $cookie) as $part) {
            $kv = explode('=', trim($part), 2);
            if (count($kv) === 2 && $kv[0] === $name && preg_match('/^[A-Za-z0-9,\-]{22,256}$/', $kv[1])) {
                return $kv[1];
            }
        }
        return null;
    }

    /**
     * Loads the session the cookie names (as PHP-FPM wrote it), enters the request tenant the way
     * the web app does (Auth::enterRequestTenant: host tenant, the user reloaded, a suspended
     * tenant or a user on another tenant's domain signed out) and says whether a user is signed
     * in. Opening and closing the session marks it used, like a page request would, so an open
     * console keeps its session alive; it never changes the session's contents.
     */
    private function authenticate(): bool
    {
        $_SESSION = [];
        if ($this->sid === null) {
            return false;
        }
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_abort();
        }
        if (headers_sent()) {
            self::log('error: cannot read sessions: something was written to standard output');
            return false;
        }
        session_name((string) env('SESSION_COOKIE', 'roxy_ipam_sid'));
        session_id($this->sid);
        if (!@session_start(['use_cookies' => 0, 'use_only_cookies' => 0, 'use_strict_mode' => 0, 'cache_limiter' => '', 'gc_probability' => 0])) {
            return false;
        }
        $data = $_SESSION;
        session_write_close();
        $_SESSION = $data;
        if (empty($_SESSION['userId'])) {
            $_SESSION = [];
            return false;
        }
        Acl::clearCache();
        Auth::enterRequestTenant((string) $_SERVER['REQUEST_URI']);
        if (Auth::check() && (!isset($data['auth_at']) || !isset($data['auth_fp'])) && isset($_SESSION['auth_at'], $_SESSION['auth_fp'])) {
            $this->keepBaseline((int) $_SESSION['auth_at'], (string) $_SESSION['auth_fp']);
        }
        return Auth::check() && !Auth::viaApiKey() && Auth::policyState()['status'] !== 'setup';
    }

    /**
     * A session signed in before sessions recorded their sign-in time and password fingerprint gets
     * them at its first check (Auth::enterRequestTenant). The web app saves them with the session;
     * the relay has already closed it, so it writes them back here, once, or a console-only session
     * would start counting afresh at every re-check and outlive a password change.
     */
    private function keepBaseline(int $at, string $fingerprint): void
    {
        $mine = $_SESSION;
        session_id((string) $this->sid);
        if (@session_start(['use_cookies' => 0, 'use_only_cookies' => 0, 'use_strict_mode' => 0, 'cache_limiter' => '', 'gc_probability' => 0])) {
            if (!empty($_SESSION['userId']) && (int) $_SESSION['userId'] === (int) ($mine['userId'] ?? 0)) {
                $_SESSION['auth_at'] ??= $at;
                $_SESSION['auth_fp'] ??= $fingerprint;
                session_write_close();
            } else {
                session_abort();
            }
        }
        $_SESSION = $mine;
    }

    /** The same checks again, for a session that is open; null while they hold, else why not. */
    private function recheck(): ?string
    {
        try {
            if (!$this->authenticate()) {
                return 'Your ROXIPAM session ended.';
            }
            if ((int) Auth::id() !== $this->who['id'] || Tenant::id() !== $this->who['tenant']) {
                return 'Your ROXIPAM session changed.';
            }
            $gate = $this->gate();
            return $gate['ok'] ? null : $gate['error'];
        } catch (\Throwable $e) {
            self::log('recheck failed: ' . get_class($e));
            Database::disconnect();
            return 'The console could not re-check your access.';
        }
    }

    // ---- Proxmox side --------------------------------------------------------------------------

    /** Mints a ticket, opens vncwebsocket and authenticates the RFB session; null on success, else why not. */
    private function connectUpstream(array $srv, array $g): ?string
    {
        $base = (string) Client::guestPath((string) $g['node'], 'qemu', (string) $g['vpsid']);
        $this->secrets = array_values(array_filter([(string) $srv['secret'], 'PVEAPIToken=' . $srv['token_id'] . '=' . $srv['secret']]));
        $r = Client::request($srv, 'POST', "{$base}/vncproxy", ['websocket' => 1], false, 10);
        if (!$r['ok']) {
            return 'Proxmox did not open a console: ' . $this->scrub((string) $r['error']);
        }
        $d = is_array($r['data']) ? $r['data'] : [];
        $ticket = is_string($d['ticket'] ?? null) ? $d['ticket'] : '';
        $vncPort = filter_var($d['port'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 5900, 'max_range' => 5999]]);
        $password = is_string($d['password'] ?? null) && $d['password'] !== '' ? $d['password'] : $ticket;
        if ($ticket === '' || strlen($ticket) > 512 || $vncPort === false || strlen($password) > 512) {
            return 'Proxmox returned no usable console ticket.';
        }
        $this->secrets[] = $ticket;
        if (strlen($password) >= 6) {
            $this->secrets[] = $password;
        }
        $wsPath = "/api2/json{$base}/vncwebsocket";
        if (!Client::allowedCall('GET', "{$base}/vncwebsocket", [])) {
            return 'The console path was refused.';
        }

        $host = (string) $srv['host'];
        $port = $srv['api_port'] === null ? Client::DEFAULT_PORT : (int) $srv['api_port'];
        $dest = Egress::check($host, $port);
        if (!$dest['ok']) {
            return $dest['error'];
        }
        $ip = $dest['addresses'][0];
        $verify = !array_key_exists('verify_tls', $srv) || $srv['verify_tls'] === null || (bool) (int) $srv['verify_tls'];
        $ssl = ['peer_name' => trim($host, '[]'), 'verify_peer' => $verify, 'verify_peer_name' => $verify, 'allow_self_signed' => !$verify, 'SNI_enabled' => true];
        $ca = trim((string) env('PROXMOX_CA_FILE', ''));
        if ($verify && $ca !== '') {
            $ssl['cafile'] = $ca;
        }
        $addr = str_contains($ip, ':') ? "[{$ip}]" : $ip;
        $up = @stream_socket_client("tls://{$addr}:{$port}", $errno, $errstr, 10, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $ssl]));
        if ($up === false) {
            return "Cannot open a TLS connection to {$host}:{$port}" . ($verify ? ' (check the certificate, or turn off "Verify TLS certificate" for this server)' : '') . '.';
        }
        $this->upstream = $up;
        $key = WebSocket::newKey();
        $hostHeader = (str_contains($host, ':') && !str_starts_with($host, '[') ? "[{$host}]" : $host) . ':' . $port;
        $this->write($up, "GET {$wsPath}?" . http_build_query(['port' => $vncPort, 'vncticket' => $ticket], '', '&', PHP_QUERY_RFC3986) . " HTTP/1.1\r\n"
            . "Host: {$hostHeader}\r\nAuthorization: PVEAPIToken={$srv['token_id']}={$srv['secret']}\r\nUser-Agent: ROXIPAM\r\n"
            . "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {$key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n");
        $resp = WebSocket::readHead($up, 16384, 10.0);
        if ($resp === null) {
            return 'Proxmox did not answer the console request.';
        }
        [$status, $rh] = WebSocket::headers($resp[0]);
        $code = preg_match('#^HTTP/1\.[01] (\d{3})#', $status, $sm) ? (int) $sm[1] : 0;
        if ($code !== 101) {
            return match (true) {
                $code === 401 => 'Proxmox refused the console ticket or the API token (HTTP 401).',
                $code === 403 => 'Proxmox refused the console: the API token lacks VM.Console on /vms (HTTP 403).',
                $code === 0 => 'Proxmox answered the console request with something that is not HTTP.',
                default => "Proxmox refused the console request (HTTP {$code}).",
            };
        }
        if (!hash_equals(WebSocket::accept($key), (string) ($rh['sec-websocket-accept'] ?? ''))) {
            return 'Proxmox answered the console request with a bad websocket handshake.';
        }
        $this->uIn = $resp[1];
        stream_set_blocking($up, false);
        stream_set_blocking($this->client, false);
        return $this->rfbUpstream($password);
    }

    // ---- Virtualizor side -----------------------------------------------------------------------

    /**
     * Asks the Admin API for the VPS's VNC details (act=vnc&novnc=<vpsid>), then authenticates an
     * RFB session with the VNC password, trying in order:
     *
     *  1. Virtualizor's own noVNC websocket on the panel's TLS port, the one its "Launch VNC"
     *     page uses: wss://<server>:4085/novnc/?virttoken=<vpsid> (nginx on the panel hands it to
     *     websockify, which runs on the master or on the VPS's node);
     *  2. the VNC port itself, only when Virtualizor reports it on an address the server's own
     *     host resolves to: a VNC port on another node of a cluster is never dialled.
     *
     * Both go only to the server that was added in ROXIPAM, with addresses the egress policy
     * checked. The API key, its pass and the VNC password stay in this process. Null on success,
     * else why not (the last attempt's reason).
     */
    private function connectVirtualizor(array $srv, array $g): ?string
    {
        $this->secrets = array_values(array_filter([(string) $srv['key'], (string) $srv['pass']], static fn ($s) => strlen($s) >= self::HOLD_MIN));
        $vpsid = (string) $g['vpsid'];
        $info = VirtualizorClient::vnc($srv, $vpsid);
        if (!$info['ok']) {
            $why = $this->scrub((string) $info['error']);
            return str_contains($why, 'Launch VNC') ? $why : 'Virtualizor did not hand out the console: ' . $why;
        }
        $password = $info['password'];
        if (strlen($password) >= 6) {
            $this->secrets[] = $password;
        }
        $host = (string) $srv['host'];
        $dest = Egress::check($host, VirtualizorClient::PORT);
        if (!$dest['ok']) {
            return $dest['error'];
        }

        $problem = $this->openNoVnc($host, $dest['addresses'][0], $vpsid) ?? $this->rfbUpstream($password);
        if ($problem === null) {
            $this->detail['upstream'] = 'novnc';
            return null;
        }
        self::log("{$this->target}: noVNC websocket: " . $this->scrub($problem));
        $this->dropUpstream();

        $vncHost = $info['host'] === '' ? $host : $info['host'];
        $vnc = Egress::check($vncHost, $info['port']);
        if (!$vnc['ok']) {
            return $problem;
        }
        $packed = array_map(static fn (string $ip) => (string) inet_pton($ip), $dest['addresses']);
        $same = array_values(array_filter($vnc['addresses'], static fn (string $ip) => in_array((string) inet_pton($ip), $packed, true)));
        if ($same === []) {
            return $problem . ' Its VNC port is on another host, which the relay does not dial.';
        }
        $addr = str_contains($same[0], ':') ? "[{$same[0]}]" : $same[0];
        $up = @stream_socket_client("tcp://{$addr}:{$info['port']}", $errno, $errstr, 10);
        if ($up === false) {
            return $problem . ' Its VNC port does not answer either.';
        }
        $this->upstream = $up;
        $this->raw = true;
        stream_set_blocking($up, false);
        stream_set_blocking($this->client, false);
        $direct = $this->rfbUpstream($password);
        if ($direct !== null) {
            return $direct;
        }
        $this->detail['upstream'] = 'vnc';
        return null;
    }

    /** Opens Virtualizor's noVNC websocket for one VPS over TLS; null when upgraded, else why not. */
    private function openNoVnc(string $host, string $ip, string $vpsid): ?string
    {
        $port = VirtualizorClient::PORT;
        $verify = VirtualizorClient::verifyTls();
        $ssl = ['peer_name' => trim($host, '[]'), 'verify_peer' => $verify, 'verify_peer_name' => $verify, 'allow_self_signed' => !$verify, 'SNI_enabled' => true];
        $addr = str_contains($ip, ':') ? "[{$ip}]" : $ip;
        $up = @stream_socket_client("tls://{$addr}:{$port}", $errno, $errstr, 10, STREAM_CLIENT_CONNECT, stream_context_create(['ssl' => $ssl]));
        if ($up === false) {
            return "Cannot open a TLS connection to {$host}:{$port}" . ($verify ? ' (check the certificate, or set virtualizor_verify_tls to false)' : '') . '.';
        }
        $this->upstream = $up;
        $key = WebSocket::newKey();
        $hostHeader = (str_contains($host, ':') && !str_starts_with($host, '[') ? "[{$host}]" : $host) . ':' . $port;
        $this->write($up, 'GET /novnc/?' . http_build_query(['virttoken' => $vpsid], '', '&', PHP_QUERY_RFC3986) . " HTTP/1.1\r\n"
            . "Host: {$hostHeader}\r\nOrigin: https://{$hostHeader}\r\nUser-Agent: ROXIPAM\r\n"
            . "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {$key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n");
        $resp = WebSocket::readHead($up, 16384, 10.0);
        if ($resp === null) {
            return 'Virtualizor did not answer the console request.';
        }
        [$status, $rh] = WebSocket::headers($resp[0]);
        $code = preg_match('#^HTTP/1\.[01] (\d{3})#', $status, $sm) ? (int) $sm[1] : 0;
        if ($code !== 101) {
            return $code === 0 ? 'Virtualizor answered the console request with something that is not HTTP.'
                : "Virtualizor's noVNC refused the console (HTTP {$code}).";
        }
        if (!hash_equals(WebSocket::accept($key), (string) ($rh['sec-websocket-accept'] ?? ''))) {
            return 'Virtualizor answered the console request with a bad websocket handshake.';
        }
        $this->uIn = $resp[1];
        stream_set_blocking($up, false);
        stream_set_blocking($this->client, false);
        return null;
    }

    /** Forgets a failed upstream attempt, so the next one starts clean. */
    private function dropUpstream(): void
    {
        if (is_resource($this->upstream)) {
            @fclose($this->upstream);
        }
        $this->broken = array_values(array_filter($this->broken, fn ($s) => $s !== $this->upstream));
        $this->upstream = null;
        $this->uIn = '';
        $this->uData = '';
        $this->raw = false;
        $this->toGuest = 0;
    }

    /** RFB 3.8 with the guest's VNC server: VNC Authentication with the password the hypervisor returned (or None). */
    private function rfbUpstream(#[\SensitiveParameter] string $password): ?string
    {
        $vnc = "{$this->label}'s VNC server";
        $version = $this->readUpstream(12);
        if ($version === null || !preg_match('/^RFB 003\.(\d{3})\n$/', $version, $m) || (int) $m[1] < 8) {
            return "{$vnc} does not speak RFB 3.8.";
        }
        $this->sendUpstream("RFB 003.008\n");
        $n = $this->readUpstream(1);
        if ($n === null) {
            return "{$vnc} closed the connection.";
        }
        if (ord($n) === 0) {
            $this->readReason();
            return "{$vnc} refused the connection.";
        }
        $types = $this->readUpstream(ord($n));
        if ($types === null) {
            return "{$vnc} closed the connection.";
        }
        if (str_contains($types, "\x02")) {
            $this->sendUpstream("\x02");
            $challenge = $this->readUpstream(16);
            if ($challenge === null) {
                return "{$vnc} closed the connection.";
            }
            $this->sendUpstream(VncAuth::response($password, $challenge));
        } elseif (str_contains($types, "\x01")) {
            $this->sendUpstream("\x01");
        } else {
            return "{$vnc} offers no authentication the relay supports.";
        }
        $result = $this->readUpstream(4);
        if ($result === null) {
            return "{$vnc} closed the connection.";
        }
        if ($result !== "\0\0\0\0") {
            $this->readReason();
            return "{$vnc} refused the console password.";
        }
        return null;
    }

    private function readReason(): void
    {
        $len = $this->readUpstream(4);
        if ($len !== null) {
            $this->readUpstream(min(1024, unpack('N', $len)[1]));
        }
    }

    /** RFB 3.8 with the browser: no authentication (the relay did it), then ClientInit. */
    private function browserHandshake(): bool
    {
        $this->sendClient("RFB 003.008\n");
        if ($this->readClient(12) !== "RFB 003.008\n") {
            return false;
        }
        $this->sendClient("\x01\x01");
        if ($this->readClient(1) !== "\x01") {
            return false;
        }
        $this->sendClient("\0\0\0\0");
        $init = $this->readClient(1);
        if ($init === null) {
            return false;
        }
        $this->sendUpstream($init);
        return true;
    }

    // ---- the relay loop ------------------------------------------------------------------------

    private function pump(): void
    {
        $filter = new RfbFilter();
        $nextCheck = microtime(true) + self::recheckSeconds();
        $until = $this->openedAt + self::maxSeconds();
        if ($this->uData !== '') {
            $data = $this->uData;
            $this->uData = '';
            if (!$this->toBrowser($data)) {
                return;
            }
        }
        if ($this->cData !== '') {
            [$pass, $why] = $filter->feed($this->cData);
            $this->cData = '';
            if ($why !== null) {
                $this->end(1008, 'The viewer sent a message the console does not relay.', $why);
                return;
            }
            if (!$this->sendUpstream($pass)) {
                $this->end(1011, "The console relay could not reach {$this->label} in time.", "write to {$this->label} failed");
                return;
            }
        }
        while (true) {
            if ($this->broken !== []) {
                $toBrowser = in_array($this->client, $this->broken, true);
                $this->end(1011, $toBrowser ? '' : "The console relay could not reach {$this->label} in time.", $toBrowser ? 'write to the browser failed' : "write to {$this->label} failed");
                return;
            }
            if ($this->held !== '' && microtime(true) - $this->heldSince > self::HOLD_SECONDS) {
                $this->end(1011, "The console was closed: {$this->label} sent something the relay will not pass on.", "start of a credential in a frame from {$this->label}");
                return;
            }
            if (self::$stopping) {
                $this->end(1001, 'The console relay is restarting.', 'relay stopping');
                return;
            }
            $now = microtime(true);
            if ($now >= $until) {
                $this->end(4408, 'The console session reached its time limit.', 'time limit');
                return;
            }
            if ($now >= $nextCheck) {
                if (($why = $this->recheck()) !== null) {
                    $this->end(4401, $why, 'access re-check: ' . $why);
                    return;
                }
                $nextCheck = $now + self::recheckSeconds();
            }
            $r = [$this->client, $this->upstream];
            $w = $e = null;
            if (@stream_select($r, $w, $e, 1) === false) {
                $this->end(1011, 'The console relay failed.', 'select failed');
                return;
            }
            foreach ($r as $s) {
                $fromBrowser = $s === $this->client;
                $chunk = $this->drain($s);
                if ($chunk === null) {
                    $this->end(1000, $fromBrowser ? '' : "{$this->label} closed the console.", $fromBrowser ? 'browser disconnected' : "{$this->label} disconnected");
                    return;
                }
                if ($fromBrowser) {
                    $this->cIn .= $chunk;
                    while (true) {
                        $f = WebSocket::parse($this->cIn, true, self::maxFrame());
                        if ($f === null) {
                            break;
                        }
                        if (is_string($f)) {
                            $this->end($f === 'frame too large' ? 1009 : 1002, $f === 'frame too large' ? 'The viewer sent a frame larger than the relay accepts.' : 'The viewer broke the websocket protocol.', 'browser: ' . $f);
                            return;
                        }
                        if ($f['opcode'] === WebSocket::OP_CLOSE) {
                            $this->end(1000, '', 'closed by the viewer');
                            return;
                        }
                        if ($f['opcode'] === WebSocket::OP_PING) {
                            $this->write($this->client, WebSocket::encode(WebSocket::OP_PONG, $f['payload'], false));
                            continue;
                        }
                        if ($f['opcode'] === WebSocket::OP_PONG) {
                            continue;
                        }
                        if ($f['opcode'] === WebSocket::OP_TEXT) {
                            $this->end(1003, 'The console accepts binary frames only.', 'browser: text frame');
                            return;
                        }
                        [$pass, $why] = $filter->feed($f['payload']);
                        if ($pass !== '' && !$this->sendUpstream($pass)) {
                            break;
                        }
                        if ($why !== null) {
                            $this->end(1008, 'The viewer sent a message the console does not relay.', $why);
                            return;
                        }
                    }
                } elseif ($this->raw) {
                    if (!$this->toBrowser($chunk)) {
                        return;
                    }
                } else {
                    $this->uIn .= $chunk;
                    while (true) {
                        $f = WebSocket::parse($this->uIn, false, self::UPSTREAM_MAX_FRAME);
                        if ($f === null) {
                            break;
                        }
                        if (is_string($f)) {
                            $this->end(1011, "{$this->label} broke the websocket protocol.", "{$this->label}: " . $f);
                            return;
                        }
                        if ($f['opcode'] === WebSocket::OP_CLOSE) {
                            $this->end(1000, "{$this->label} closed the console.", "closed by {$this->label}");
                            return;
                        }
                        if ($f['opcode'] === WebSocket::OP_PING) {
                            $this->write($this->upstream, WebSocket::encode(WebSocket::OP_PONG, $f['payload'], true));
                            continue;
                        }
                        if ($f['opcode'] === WebSocket::OP_PONG) {
                            continue;
                        }
                        if (!$this->toBrowser($f['payload'])) {
                            return;
                        }
                    }
                }
            }
        }
    }

    /**
     * Forwards Proxmox's bytes, unless they carry a credential; false when the session was ended.
     * Bytes that end with the start of a credential (HOLD_MIN bytes or more) are held back until
     * the next frame shows whether the rest follows, so a credential split across frames never
     * leaves the relay in part. Held bytes that no frame completes within HOLD_SECONDS end the
     * session rather than going out.
     */
    private function toBrowser(string $data): bool
    {
        $seen = $this->tail . $data;
        foreach ($this->secrets as $s) {
            if ($s !== '' && str_contains($seen, $s)) {
                $this->end(1011, "The console was closed: {$this->label} sent something the relay will not pass on.", "credential in a frame from {$this->label}");
                return false;
            }
        }
        $keep = max(array_map('strlen', $this->secrets ?: [''])) - 1;
        $this->tail = $keep > 0 ? substr($seen, -$keep) : '';
        $window = $this->held . $data;
        $hold = 0;
        foreach ($this->secrets as $s) {
            for ($k = min(strlen($s) - 1, strlen($window)); $k >= self::HOLD_MIN && $k > $hold; $k--) {
                if (substr_compare($window, substr($s, 0, $k), -$k) === 0) {
                    $hold = $k;
                    break;
                }
            }
        }
        if ($hold > 0 && $this->held === '') {
            $this->heldSince = microtime(true);
        }
        $this->held = $hold > 0 ? substr($window, -$hold) : '';
        $out = $hold > 0 ? substr($window, 0, -$hold) : $window;
        if ($out !== '' && !$this->sendClient($out)) {
            $this->end(1011, '', 'write to the browser failed');
            return false;
        }
        return true;
    }

    // ---- I/O -------------------------------------------------------------------------------------

    /**
     * @param resource $s Everything readable now, '' when nothing, null at EOF. A TLS stream is read
     * until empty: OpenSSL may hold decrypted records that stream_select() cannot see, so every
     * wait is preceded by a drain.
     */
    private function drain($s): ?string
    {
        $out = '';
        while (true) {
            $c = @fread($s, 65536);
            if ($c === false || ($c === '' && feof($s))) {
                return $out === '' ? null : $out;
            }
            if ($c === '') {
                return $out;
            }
            $out .= $c;
            if (strlen($out) > 4194304) {
                return $out;
            }
        }
    }

    /** Reads $n RFB bytes from the hypervisor (inside websocket frames, or straight off a VNC port), within 10 s. */
    private function readUpstream(int $n): ?string
    {
        return $this->readFramed($n, false);
    }

    private function readClient(int $n): ?string
    {
        return $this->readFramed($n, true);
    }

    private function readFramed(int $n, bool $browser): ?string
    {
        $deadline = microtime(true) + 10;
        $data = $browser ? 'cData' : 'uData';
        $in = $browser ? 'cIn' : 'uIn';
        $sock = $browser ? $this->client : $this->upstream;
        $raw = !$browser && $this->raw;
        stream_set_blocking($sock, false);
        while (strlen($this->{$data}) < $n) {
            if ($raw && $this->{$in} !== '') {
                $this->{$data} .= $this->{$in};
                $this->{$in} = '';
            }
            while (!$raw && ($f = WebSocket::parse($this->{$in}, $browser, $browser ? self::maxFrame() : self::UPSTREAM_MAX_FRAME)) !== null) {
                if (is_string($f) || $f['opcode'] === WebSocket::OP_CLOSE || $f['opcode'] === WebSocket::OP_TEXT) {
                    return null;
                }
                if ($f['opcode'] === WebSocket::OP_PING) {
                    $this->write($sock, WebSocket::encode(WebSocket::OP_PONG, $f['payload'], !$browser));
                } elseif ($f['opcode'] !== WebSocket::OP_PONG) {
                    $this->{$data} .= $f['payload'];
                }
            }
            if (strlen($this->{$data}) >= $n) {
                break;
            }
            $c = $this->drain($sock);
            if ($c === null) {
                return null;
            }
            if ($c !== '') {
                $this->{$in} .= $c;
                continue;
            }
            $left = $deadline - microtime(true);
            if ($left <= 0 || self::$stopping) {
                return null;
            }
            $r = [$sock];
            $w = $e = null;
            @stream_select($r, $w, $e, 0, (int) min(1e6, $left * 1e6));
        }
        $out = substr($this->{$data}, 0, $n);
        $this->{$data} = (string) substr($this->{$data}, $n);
        return $out;
    }

    private function sendUpstream(string $bytes): bool
    {
        foreach (str_split($bytes, 65536) as $part) {
            if ($part === '') {
                continue;
            }
            $this->toGuest += strlen($part);
            if (!$this->write($this->upstream, $this->raw ? $part : WebSocket::encode(WebSocket::OP_BINARY, $part, true))) {
                return false;
            }
        }
        return true;
    }

    private function sendClient(string $bytes): bool
    {
        foreach (str_split($bytes, 1048576) as $part) {
            if ($part === '') {
                continue;
            }
            $this->toBrowser += strlen($part);
            if (!$this->write($this->client, WebSocket::encode(WebSocket::OP_BINARY, $part, false))) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param resource|null $s Writes everything within 30 s, or gives up on the stream for good:
     * part of a frame may already be out, so any later byte would corrupt it.
     */
    private function write($s, string $data): bool
    {
        if (!is_resource($s) || in_array($s, $this->broken, true)) {
            return false;
        }
        $deadline = microtime(true) + 30;
        while ($data !== '') {
            $n = @fwrite($s, $data);
            if ($n === false || ($n === 0 && !is_resource($s))) {
                $this->broken[] = $s;
                return false;
            }
            $data = (string) substr($data, $n);
            if ($data === '') {
                break;
            }
            if (microtime(true) > $deadline || !is_resource($s)) {
                $this->broken[] = $s;
                return false;
            }
            $r = $e = null;
            $w = [$s];
            @stream_select($r, $w, $e, 1);
        }
        return true;
    }

    private function http(int $status, string $body, array $headers = []): void
    {
        $text = [200 => 'OK', 400 => 'Bad Request', 401 => 'Unauthorized', 403 => 'Forbidden', 404 => 'Not Found'][$status] ?? 'Error';
        $this->write($this->client, "HTTP/1.1 {$status} {$text}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " . strlen($body . "\n")
            . "\r\nConnection: close\r\n" . implode('', array_map(static fn ($l) => $l . "\r\n", $headers)) . "\r\n{$body}\n");
    }

    private function sendClose(int $code, string $reason): void
    {
        $this->write($this->client, WebSocket::close($code, $reason, false));
    }

    // ---- outcomes --------------------------------------------------------------------------------

    /** Refused after the websocket was accepted: one denied line, then a close the page shows. */
    private function refuse(int $code, string $reason, ?array $g): void
    {
        $this->deny($reason, $g);
        $this->sendClose($code, $reason);
    }

    private function deny(string $reason, ?array $g, array $more = []): void
    {
        $this->audit($this->auditAction . '.denied', ['reason' => $this->scrub($reason)] + $this->detail + $more);
        self::log('denied ' . $this->provider . ' row ' . $this->guestId . ' user ' . ($this->who['id'] ?? 0) . ': ' . $this->scrub($reason));
    }

    /** Ends an open session: one close line with why and for how long, a close frame to both sides. */
    private function end(int $code, string $reason, string $why): void
    {
        if ($this->openedAt <= 0) {
            return;
        }
        if (!$this->raw) {
            $this->write($this->upstream, WebSocket::close(1000, '', true));
        }
        $this->sendClose($code, $reason);
        $this->audit($this->auditAction . '.close', $this->detail + [
            'reason' => $this->scrub($why), 'seconds' => (int) round(microtime(true) - $this->openedAt), 'bytes_to_guest' => $this->toGuest, 'bytes_to_browser' => $this->toBrowser,
        ]);
        self::log("close {$this->target} user {$this->who['id']}: " . $this->scrub($why));
        $this->openedAt = 0.0;
    }

    private function audit(string $action, array $details): void
    {
        if ($this->who === null) {
            return;
        }
        $who = $this->who;
        $target = $this->target;
        try {
            Tenant::run($who['tenant'], static fn () => Audit::log($who['id'], $who['username'], $action, $target, $details));
        } catch (\Throwable $e) {
            self::log('audit failed: ' . get_class($e));
        }
    }

    private function scrub(string $text): string
    {
        foreach ($this->secrets as $s) {
            if ($s !== '') {
                $text = str_replace([$s, rawurlencode($s), urlencode($s)], '[redacted]', $text);
            }
        }
        $text = (string) preg_replace(['/PVEAPIToken=\S+/i', '/PVEVNC:\S+/', '/((?:admin)?api(?:key|pass))=[^&\s"\']*/i'], ['PVEAPIToken=[redacted]', '[redacted]', '$1=[redacted]'], $text);
        return mb_substr($text, 0, 300);
    }

    public static function log(string $line): void
    {
        error_log('[console-relay ' . getmypid() . '] ' . $line);
    }
}
