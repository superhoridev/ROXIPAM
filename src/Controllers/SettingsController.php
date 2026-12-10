<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Notifications;
use App\Support\Settings;
use App\Support\SystemSettings;

final class SettingsController
{
    private const ALLOWED = [
        'default_scan_type', 'max_concurrent_scans', 'scan_timeout', 'timezone',
        'date_format', 'auto_scan_enabled', 'auto_scan_interval', 'auto_scan_time',
        'site_url', 'alert_subnet_threshold', 'ping_monitor_enabled',
        'ripe_atlas_enabled', 'ripe_atlas_api_key', 'ripe_atlas_probe_count',
        'ripe_atlas_min_confirm', 'ripe_atlas_use_for_ambiguous', 'scanner_consensus',
        'notify_group_window_hours', 'notify_dedupe_minutes',
    ];

    public function index(): void
    {
        Acl::require('settings', 'read');
        Http::json(self::merged());
    }

    public function update(): void
    {
        Acl::require('settings', 'write');
        $body = Http::body();
        if (isset($body['scanner_consensus']) && !in_array($body['scanner_consensus'], \App\Scanner\Consensus::MODES, true)) {
            Http::error('scanner_consensus must be one of: ' . implode(', ', \App\Scanner\Consensus::MODES), 400);
        }
        if (isset($body['notify_group_window_hours'])) {
            $hours = filter_var($body['notify_group_window_hours'], FILTER_VALIDATE_INT);
            if ($hours === false || $hours < 1 || $hours > Notifications::MAX_WINDOW_HOURS) {
                Http::error('notify_group_window_hours must be a whole number of hours from 1 to ' . Notifications::MAX_WINDOW_HOURS, 400);
            }
        }
        if (array_key_exists('notify_dedupe_minutes', $body)) {
            $dedupe = $body['notify_dedupe_minutes'];
            if (!is_array($dedupe)) {
                Http::error('notify_dedupe_minutes must be an object of type => minutes', 400);
            }
            $clean = [];
            foreach ($dedupe as $type => $minutes) {
                $minutes = filter_var($minutes, FILTER_VALIDATE_INT);
                if (!is_string($type) || $type === '' || strlen($type) > 64 || $minutes === false || $minutes < 0 || $minutes > Notifications::MAX_DEDUPE_MINUTES) {
                    Http::error('notify_dedupe_minutes: minutes must be whole numbers from 0 to ' . Notifications::MAX_DEDUPE_MINUTES, 400);
                }
                if ($minutes > 0) {
                    $clean[$type] = $minutes;
                }
            }
            $body['notify_dedupe_minutes'] = json_encode((object) $clean);
        }
        Database::transaction(function () use ($body) {
            foreach ($body as $key => $value) {
                if (in_array($key, self::ALLOWED, true)) {
                    $value = is_bool($value) ? ($value ? 'true' : 'false') : (string) $value;
                    SystemSettings::isSystem($key) ? SystemSettings::set($key, $value) : Settings::set($key, $value);
                }
            }
        });
        Audit::log(Auth::id(), $_SESSION['username'], 'settings.update', 'Global Settings', $body);
        Http::json(self::merged());
    }

    /** The system settings and the current tenant's settings in one object, ordered by key as before the split. */
    private static function merged(): array
    {
        $out = [];
        $rows = Database::all(
            'SELECT `key`, value FROM settings UNION ALL SELECT `key`, value FROM tenant_settings WHERE tenant_id = @tenant ORDER BY `key`'
        );
        foreach ($rows as $row) {
            $out[$row['key']] = $row['value'];
        }
        return $out;
    }
}
