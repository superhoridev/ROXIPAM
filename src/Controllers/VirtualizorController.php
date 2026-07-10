<?php

namespace App\Controllers;

use App\Support\Auth;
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
                Http::json(['message' => "Virtualizor sync completed. Updated {$result['count']} IPs."]);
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
}
