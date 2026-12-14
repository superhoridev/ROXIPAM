<?php

declare(strict_types=1);

namespace App\Console;

use App\Hypervisor\Egress;
use App\Hypervisor\GuestFeatures;
use App\Support\Acl;
use App\Support\Database;
use App\Virtualizor\Client;
use App\Virtualizor\Servers;

/**
 * The rules for opening a Virtualizor VPS's console through the relay (bin/console-relay.php),
 * asked by the Console button, the console page and every relay connection when it opens and
 * again while it runs, like ProxmoxConsole::check() for Proxmox guests.
 *
 * How the relay reaches the console (Relay::connectVirtualizor): it asks the Admin API for the
 * VPS's VNC details (act=vnc&novnc=<vpsid>: host, port, VNC password), then speaks RFB with VNC
 * Authentication to the guest's VNC server, first through Virtualizor's own noVNC websocket on
 * the panel's TLS port (wss://<server>:4085/novnc/?virttoken=<vpsid>), else straight to the VNC
 * port when Virtualizor reports it on the server's own address. Both go only to the server that
 * was added in ROXIPAM. The API key and the VNC password stay in the relay process.
 */
final class VirtualizorConsole
{
    /** The websocket path, under which nginx hands requests to the relay; the VPS's row id follows. */
    public const PATH = '/console-relay/virtualizor/';

    /** Virtualizor's container types (OpenVZ, Virtuozzo containers, LXC, Proxmox containers): no VNC console exists for them. Virtuozzo KVM (vzk) is a VM. */
    public const CONTAINERS = ['openvz', 'vzo', 'lxc', 'proxo', 'proxl'];

    /**
     * Whether the signed-in user may open VPS row $id's console through the relay now, in the
     * current tenant: the virtualizor execute right, a VPS of this tenant on a Virtualizor server,
     * the server's console switch on, its credentials readable, the VPS still reported, not a
     * container, a valid VPS id and a host the egress policy allows. The rate limit is not taken
     * here (the caller decides when an attempt counts).
     *
     * @return array{ok: true, guest: array, server: array}|array{ok: false, status: int, code: int, error: string, guest?: array, server?: array}
     */
    public static function check(int $id): array
    {
        $deny = static fn (int $status, int $code, string $error, array $more = []) => ['ok' => false, 'status' => $status, 'code' => $code, 'error' => $error] + $more;
        if (!Acl::can('virtualizor', 'execute')) {
            return $deny(403, 4403, 'Your role cannot open consoles.');
        }
        $v = Database::get(
            "SELECT v.* FROM virtualizor_vps v JOIN virtualizor_servers s ON s.id = v.server_id AND s.tenant_id = v.tenant_id AND s.provider = 'virtualizor'
             WHERE v.id = ? AND v.tenant_id = @tenant",
            [$id]
        );
        $srv = $v ? Servers::runtime((int) $v['server_id']) : null;
        if (!$v || !$srv) {
            return $deny(404, 4404, 'VPS not found.');
        }
        $more = ['guest' => $v, 'server' => $srv];
        if (($off = GuestFeatures::switchProblem($srv, 'console')) !== null) {
            return $deny(403, 4403, $off, $more);
        }
        if (isset($srv['credential_problem'])) {
            return $deny(409, 4409, 'This VPS cannot be reached now: ' . $srv['credential_problem'] . '.', $more);
        }
        if ($v['removed_at'] !== null) {
            return $deny(409, 4409, 'This VPS is no longer reported by Virtualizor.', $more);
        }
        if (in_array(strtolower((string) $v['virt']), self::CONTAINERS, true)) {
            return $deny(409, 4409, 'Container VPS have no VNC console; open the VPS in Virtualizor.', $more);
        }
        if (!preg_match('/^[1-9][0-9]{0,9}$/', (string) $v['vpsid'])) {
            return $deny(409, 4409, 'This VPS record has an invalid id; run a sync.', $more);
        }
        if (($egress = Egress::hostProblem((string) $srv['host'], Client::PORT)) !== null) {
            return $deny(409, 4409, Egress::refusal($egress), $more);
        }
        return ['ok' => true, 'guest' => $v, 'server' => $srv];
    }
}
