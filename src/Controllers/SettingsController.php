<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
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
        'ripe_atlas_min_confirm', 'ripe_atlas_use_for_ambiguous', 'scanner_consensus',
    ];

    public function index(): void
    {
        Acl::require('settings', 'read');
        Http::json(Settings::all());
    }

    public function update(): void
    {
        Acl::require('settings', 'write');
        $body = Http::body();
        if (isset($body['scanner_consensus']) && !in_array($body['scanner_consensus'], \App\Scanner\Consensus::MODES, true)) {
            Http::error('scanner_consensus must be one of: ' . implode(', ', \App\Scanner\Consensus::MODES), 400);
        }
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
