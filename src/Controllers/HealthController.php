<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Health;
use App\Support\Http;

/** GET /api/health: read-only system status for admins and operators. */
final class HealthController
{
    public function index(): void
    {
        Auth::requireAuth();
        if (!Auth::isSuperAdmin() && !in_array(Auth::role(), ['admin', 'operator'], true)) {
            Http::error('Health is available to administrators and operators', 403);
        }
        Http::json(Health::collect());
    }
}
