<?php

namespace App\Controllers;

use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scope;
use App\Support\Sql;

final class SearchController
{
    public function index(): void
    {
        Auth::requireAuth();
        $query = trim((string) Http::query('q', ''));
        if ($query === '') {
            Http::json(['subnets' => [], 'ips' => []]);
        }
        $s = Sql::contains($query);

        if (Scope::isClient()) {
            if (!Auth::groupId()) {
                Http::json(['subnets' => [], 'ips' => []]);
            }
            $client = Scope::clientIps('ia');
            $ips = Database::all(
                "SELECT ia.id, ia.ip, ia.hostname, ia.status, ia.os, ia.open_ports, ia.vname, ia.vmid, ia.vserver
                 FROM ip_addresses ia
                 WHERE ia.tenant_id = @tenant AND (ia.ip LIKE ? ESCAPE '!' OR ia.hostname LIKE ? ESCAPE '!' OR ia.os LIKE ? ESCAPE '!'
                    OR ia.open_ports LIKE ? ESCAPE '!' OR ia.vname LIKE ? ESCAPE '!' OR ia.vmid LIKE ? ESCAPE '!'
                    OR ia.vserver LIKE ? ESCAPE '!')" . $client['sql'] . '
                 LIMIT 15',
                [$s, $s, $s, $s, $s, $s, $s, ...$client['params']]
            );
            Http::json(['subnets' => [], 'ips' => $ips]);
        }

        $ips = [];
        $subnets = [];
        if (Acl::can('ips', 'read')) {
            $ips = Database::all(
                "SELECT id, ip, hostname, status, os, open_ports, vname, vmid, vserver FROM ip_addresses
                 WHERE tenant_id = @tenant AND (ip LIKE ? ESCAPE '!' OR hostname LIKE ? ESCAPE '!' OR os LIKE ? ESCAPE '!'
                    OR open_ports LIKE ? ESCAPE '!' OR vname LIKE ? ESCAPE '!' OR vmid LIKE ? ESCAPE '!' OR vserver LIKE ? ESCAPE '!') LIMIT 15",
                [$s, $s, $s, $s, $s, $s, $s]
            );
        }
        if (Acl::can('subnets', 'read')) {
            $subnets = Database::all(
                "SELECT id, name, cidr, description FROM subnets WHERE tenant_id = @tenant AND (name LIKE ? ESCAPE '!' OR cidr LIKE ? ESCAPE '!') LIMIT 5",
                [$s, $s]
            );
        }
        Http::json(['subnets' => $subnets, 'ips' => $ips]);
    }
}
