<?php

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Audit;
use App\Support\Http;
use App\Support\Settings;
use App\Support\Virtualizor;

final class VirtualizorController
{
    public function sync(): void
    {
        Auth::requireAdmin();
        try {
            $result = Virtualizor::sync();
            if ($result['success']) {
                $msg = "Virtualizor sync complete. Updated {$result['updated']}, added {$result['added']}";
                if (!empty($result['skipped'])) {
                    $msg .= ", skipped {$result['skipped']} (no matching subnet)";
                }
                Http::json([
                    'message' => $msg . '.',
                    'updated' => $result['updated'],
                    'added' => $result['added'],
                    'skipped' => $result['skipped'],
                ]);
            }
            Http::error($result['error'] ?? 'Sync failed', 500);
        } catch (\Throwable $e) {
            Http::error($e->getMessage(), 500);
        }
    }

    public function status(): void
    {
        Auth::requireAuth();
        Http::json(['lastSync' => Settings::get('virtualizor_last_sync')]);
    }

    public function servers(): void
    {
        Auth::requireAdmin();
        Http::json([
            'servers' => Virtualizor::serverList(),
            'lastSync' => Settings::get('virtualizor_last_sync'),
        ]);
    }

    public function test(string $slot): void
    {
        Auth::requireAdmin();
        Http::json(Virtualizor::testServer((int) $slot));
    }

    public function vps(string $slot): void
    {
        Auth::requireAdmin();
        Http::json(Virtualizor::serverVps((int) $slot));
    }

    public function synced(): void
    {
        Auth::requireAdmin();
        Http::json(['ips' => Virtualizor::syncedIps()]);
    }

    public function sso(string $ipId): void
    {
        Auth::requireAdmin();
        $result = Virtualizor::ssoForIp((int) $ipId);
        if (empty($result['ok'])) {
            Http::error($result['error'] ?? 'Could not generate SSO link', 400);
        }
        Audit::log(Auth::id(), $_SESSION['username'], 'virtualizor.sso', 'ip:' . $ipId, ['sso' => $result['sso'] ?? false]);
        Http::json(['url' => $result['url'], 'sso' => $result['sso'] ?? false]);
    }
}
