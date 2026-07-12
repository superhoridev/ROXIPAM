<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Settings;

final class SettingsController
{
    private const ALLOWED = [
        'default_scan_type', 'max_concurrent_scans', 'scan_timeout', 'timezone',
        'date_format', 'auto_scan_enabled', 'auto_scan_interval', 'auto_scan_time',
        'site_url', 'alert_subnet_threshold', 'ping_monitor_enabled',
        'ripe_atlas_enabled', 'ripe_atlas_api_key', 'ripe_atlas_probe_count',
        'ripe_atlas_min_confirm', 'ripe_atlas_use_for_ambiguous',
    ];

    public function index(): void
    {
        Auth::requireAdmin();
        Http::json(Settings::all());
    }

    public function update(): void
    {
        Auth::requireAdmin();
        $body = Http::body();
        Database::transaction(function () use ($body) {
            foreach ($body as $key => $value) {
                if (in_array($key, self::ALLOWED, true)) {
                    Settings::set($key, is_bool($value) ? ($value ? 'true' : 'false') : (string) $value);
                }
            }
        });
        Audit::log(Auth::id(), $_SESSION['username'], 'settings.update', 'Global Settings', $body);
        Http::json(Settings::all());
    }
}
