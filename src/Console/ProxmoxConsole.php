<?php

declare(strict_types=1);

namespace App\Console;

use App\Hypervisor\Egress;
use App\Hypervisor\GuestFeatures;
use App\Proxmox\Client;
use App\Proxmox\Servers;
use App\Support\Acl;
use App\Support\Database;

/**
 * The rules for opening a guest's console through the relay, in one place: the Console button,
 * the console page and every relay connection (when it opens and again while it runs) ask
 * check(), so revoking any of them ends an open session within one re-check.
 *
 * The relay is a separate daemon (bin/console-relay.php) on a loopback port, fronted by an nginx
 * location (deploy/nginx-console-relay.conf). listen() says where it should be, relayUp() whether
 * it answers there.
 */
final class ProxmoxConsole
{
    /** The websocket path, under which nginx hands requests to the relay; the guest's row id follows. */
    public const PATH = '/console-relay/proxmox/';

    public const DEFAULT_LISTEN = '127.0.0.1:8095';

    /**
     * Where the relay listens (CONSOLE_RELAY_LISTEN, default 127.0.0.1:8095), or null when it is
     * turned off (CONSOLE_RELAY=off) or the address is not a loopback host:port: the relay trusts
     * the Host and X-Forwarded-Proto headers nginx sets, so it must never be reachable directly.
     *
     * @return array{host: string, port: int}|null
     */
    public static function listen(): ?array
    {
        $on = env('CONSOLE_RELAY', 'on');
        if ($on === false || $on === null || in_array(strtolower(trim((string) $on)), ['off', '0', 'no'], true)) {
            return null;
        }
        $v = trim((string) env('CONSOLE_RELAY_LISTEN', self::DEFAULT_LISTEN));
        if (!preg_match('/^(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]):(\d{2,5})$/', $v, $m) || (int) $m[2] < 1 || (int) $m[2] > 65535) {
            return null;
        }
        if ($m[1] !== '[::1]' && filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return null;
        }
        return ['host' => $m[1], 'port' => (int) $m[2]];
    }

    /** Whether the relay daemon answers its health check on its loopback port (half a second at most). */
    public static function relayUp(): bool
    {
        $l = self::listen();
        if ($l === null) {
            return false;
        }
        $s = @stream_socket_client("tcp://{$l['host']}:{$l['port']}", $errno, $errstr, 0.5);
        if ($s === false) {
            return false;
        }
        stream_set_timeout($s, 0, 500000);
        @fwrite($s, "GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n");
        $answer = (string) @fread($s, 512);
        fclose($s);
        return str_contains($answer, Relay::BANNER);
    }

    /**
     * Whether the signed-in user may open guest $id's console through the relay now, in the
     * current tenant: the proxmox execute right, a guest of this tenant on a Proxmox server, the
     * server's console switch on, its credentials readable, the guest still reported, a VM (not a
     * container), a valid API path and a host the egress policy allows. The rate limit is not
     * taken here (the caller decides when an attempt counts).
     *
     * @return array{ok: true, guest: array, server: array}|array{ok: false, status: int, code: int, error: string, guest?: array, server?: array}
     */
    public static function check(int $id): array
    {
        $deny = static fn (int $status, int $code, string $error, array $more = []) => ['ok' => false, 'status' => $status, 'code' => $code, 'error' => $error] + $more;
        if (!Acl::can('proxmox', 'execute')) {
            return $deny(403, 4403, 'Your role cannot open consoles.');
        }
        $g = Database::get(
            "SELECT v.* FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'proxmox'
             WHERE v.id = ? AND v.tenant_id = @tenant",
            [$id]
        );
        $srv = $g ? Servers::runtime((int) $g['server_id']) : null;
        if (!$g || !$srv) {
            return $deny(404, 4404, 'Guest not found.');
        }
        $more = ['guest' => $g, 'server' => $srv];
        if (($off = GuestFeatures::switchProblem($srv, 'console')) !== null) {
            return $deny(403, 4403, $off, $more);
        }
        if (isset($srv['credential_problem'])) {
            return $deny(409, 4409, 'This guest cannot be reached now: ' . $srv['credential_problem'] . '.', $more);
        }
        if ($g['removed_at'] !== null) {
            return $deny(409, 4409, 'This guest is no longer reported by Proxmox.', $more);
        }
        if ($g['virt'] !== 'qemu') {
            return $deny(409, 4409, 'Container consoles are not relayed; open the container in Proxmox.', $more);
        }
        if (Client::guestPath((string) $g['node'], (string) $g['virt'], (string) $g['vpsid']) === null) {
            return $deny(409, 4409, 'This guest record has an invalid node, type or VM ID; run a sync.', $more);
        }
        $port = $srv['api_port'] === null ? Client::DEFAULT_PORT : (int) $srv['api_port'];
        if (($egress = Egress::hostProblem((string) $srv['host'], $port)) !== null) {
            return $deny(409, 4409, Egress::refusal($egress), $more);
        }
        return ['ok' => true, 'guest' => $g, 'server' => $srv];
    }
}
