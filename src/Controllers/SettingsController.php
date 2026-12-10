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

    /** Tenant secrets: write-only in the API, shown masked to their last 4 characters. */
    private const SECRETS = ['ripe_atlas_api_key'];

    public function index(): void
    {
        Acl::require('settings', 'read');
        Http::json(self::visible());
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
        $superAdmin = Auth::isSuperAdmin();
        foreach (self::SECRETS as $key) {
            if (array_key_exists($key, $body) && (string) $body[$key] !== '' && (string) $body[$key] === self::mask((string) Settings::get($key, ''))) {
                unset($body[$key]);
            }
        }
        Database::transaction(function () use ($body, $superAdmin) {
            foreach ($body as $key => $value) {
                if (!in_array($key, self::ALLOWED, true) || (SystemSettings::isSystem($key) && !$superAdmin)) {
                    continue;
                }
                $value = is_bool($value) ? ($value ? 'true' : 'false') : (string) $value;
                SystemSettings::isSystem($key) ? SystemSettings::set($key, $value) : Settings::set($key, $value);
            }
        });
        foreach (self::SECRETS as $key) {
            if (array_key_exists($key, $body)) {
                $body[$key] = (string) $body[$key] === '' ? '' : '(changed)';
            }
        }
        Audit::log(Auth::id(), Auth::username(), 'settings.update', 'Global Settings', $body);
        Http::json(self::visible());
    }

    /**
     * The current tenant's declared settings (never branding, sync state or another tenant's keys),
     * with secrets masked. The install-wide keys this page edits are added for super-admins only,
     * because they change the box for every tenant.
     */
    private static function visible(): array
    {
        $declared = array_values(array_unique([
            ...array_keys(Settings::TENANT_DEFAULTS),
            ...array_filter(self::ALLOWED, static fn (string $k) => !SystemSettings::isSystem($k)),
        ]));
        $stored = Settings::all();
        if (Auth::isSuperAdmin()) {
            $declared = [...$declared, ...array_keys(SystemSettings::DEFAULTS)];
            $stored += SystemSettings::all();
        }
        sort($declared);
        $out = [];
        foreach ($declared as $key) {
            if (array_key_exists($key, $stored)) {
                $out[$key] = in_array($key, self::SECRETS, true) ? self::mask((string) $stored[$key]) : $stored[$key];
            }
        }
        return $out;
    }

    /** Bullets plus the last 4 characters, or '' when the secret is not set. */
    private static function mask(string $secret): string
    {
        if ($secret === '') {
            return '';
        }
        return str_repeat('•', 8) . (strlen($secret) > 8 ? substr($secret, -4) : '');
    }
}
