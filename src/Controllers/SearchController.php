<?php

namespace App\Controllers;

use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Scope;

final class SearchController
{
    public function index(): void
    {
        Auth::requireAuth();
        $query = trim((string) Http::query('q', ''));
        if ($query === '') {
            Http::json(['subnets' => [], 'ips' => []]);
        }
        $s = "%{$query}%";

        if (Scope::isClient()) {
            if (!Auth::groupId()) {
                Http::json(['subnets' => [], 'ips' => []]);
            }
            $client = Scope::clientIps('ia');
            $ips = Database::all(
                'SELECT ia.id, ia.ip, ia.hostname, ia.status, ia.os, ia.open_ports, ia.vname, ia.vmid, ia.vserver
                 FROM ip_addresses ia
                 WHERE ia.tenant_id = @tenant AND (ia.ip LIKE ? OR ia.hostname LIKE ? OR ia.os LIKE ? OR ia.open_ports LIKE ?
                    OR ia.vname LIKE ? OR ia.vmid LIKE ? OR ia.vserver LIKE ?)' . $client['sql'] . '
                 LIMIT 15',
                [$s, $s, $s, $s, $s, $s, $s, ...$client['params']]
            );
            Http::json(['subnets' => [], 'ips' => $ips]);
        }

        $ips = [];
        $subnets = [];
        if (Acl::can('ips', 'read')) {
            $ips = Database::all(
                'SELECT id, ip, hostname, status, os, open_ports, vname, vmid, vserver FROM ip_addresses
                 WHERE tenant_id = @tenant AND (ip LIKE ? OR hostname LIKE ? OR os LIKE ? OR open_ports LIKE ?
                    OR vname LIKE ? OR vmid LIKE ? OR vserver LIKE ?) LIMIT 15',
                [$s, $s, $s, $s, $s, $s, $s]
            );
        }
        if (Acl::can('subnets', 'read')) {
            $subnets = Database::all(
                'SELECT id, name, cidr, description FROM subnets WHERE tenant_id = @tenant AND (name LIKE ? OR cidr LIKE ?) LIMIT 5',
                [$s, $s]
            );
        }
        Http::json(['subnets' => $subnets, 'ips' => $ips]);
    }
}
