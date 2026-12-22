<?php

namespace App\Controllers;

use App\Hypervisor\GuestAlerts;
use App\Hypervisor\HeldAddresses;
use App\Scanner\PingHistory;
use App\Scanner\PingMonitor;
use App\Scanner\Scanner;
use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Health;
use App\Support\Http;
use App\Support\IgnoredAddresses;
use App\Support\IpRequests;
use App\Support\Notifications;
use App\Support\Reservations;
use App\Support\Settings;
use App\Support\SignInPolicy;

final class SettingsController
{
    private const ALLOWED = [
        'default_scan_type', 'timezone',
        'date_format', 'auto_scan_enabled', 'auto_scan_interval', 'auto_scan_time',
        'site_url', 'alert_subnet_threshold', 'ping_monitor_enabled', PingMonitor::SETTING,
        'ripe_atlas_enabled', 'ripe_atlas_api_key', 'ripe_atlas_probe_count',
        'ripe_atlas_min_confirm', 'ripe_atlas_use_for_ambiguous', 'scanner_consensus',
        'notify_group_window_hours', 'notify_dedupe_minutes', GuestAlerts::SETTING, Scanner::NSE_SETTING,
        PingHistory::SETTING_ENABLED, PingHistory::SETTING_KEEP_DAYS, PingHistory::SETTING_MAX_ROWS,
        Health::SETTING_WORKER_STALE, Health::SETTING_PING_STALE,
        'reservation_default_days', 'reservation_reminders', 'reservation_reminder_days', 'reservation_expiry_action',
        'reservation_notify_expired', 'ip_requests_enabled', 'ip_request_max_pending',
    ];

    /** Tenant secrets: write-only in the API, shown masked to their last 4 characters. */
    private const SECRETS = ['ripe_atlas_api_key'];

    public function index(): void
    {
        Acl::require('settings', 'read');
        Http::json(self::visible());
    }

    /** The tenant's ignored address ranges: every built-in class with its ranges, plus the custom list. */
    public function ignoredRanges(): void
    {
        Acl::require('settings', 'read');
        Http::json(IgnoredAddresses::fromSettings()->forApi());
    }

    /** Saves the class switches and the custom CIDRs as one tenant override; only a CIDR is accepted. */
    public function saveIgnoredRanges(): void
    {
        Acl::require('settings', 'write');
        $body = Http::body();
        $classes = IgnoredAddresses::normalizeClasses($body['classes'] ?? null);
        if (is_string($classes)) {
            Http::error($classes, 422);
        }
        $custom = IgnoredAddresses::normalizeCustom($body['custom'] ?? []);
        if (is_string($custom)) {
            Http::error($custom, 422);
        }
        $ignored = IgnoredAddresses::fromState($classes, $custom);
        Settings::set(IgnoredAddresses::KEY, $ignored->toJson());
        HeldAddresses::forgetComplete();
        Audit::log(Auth::id(), Auth::username(), 'settings.update', 'Global Settings', ['ignored_ranges' => ['classes' => $classes, 'custom' => $custom]]);
        Http::json($ignored->forApi());
    }

    /** Back to the built-in defaults: every class on, no custom range (the tenant override is removed). */
    public function resetIgnoredRanges(): void
    {
        Acl::require('settings', 'write');
        Settings::delete(IgnoredAddresses::KEY);
        HeldAddresses::forgetComplete();
        Audit::log(Auth::id(), Auth::username(), 'settings.update', 'Global Settings', ['ignored_ranges' => 'defaults']);
        Http::json(IgnoredAddresses::defaults()->forApi());
    }

    /** The tenant's sign-in policy: required two-factor sign-in and session lifetime. */
    public function signInPolicy(): void
    {
        Acl::require('settings', 'read');
        Http::json(SignInPolicy::forApi() + ['can_edit' => Auth::role() === 'admin']);
    }

    /** Admins only, whatever settings write is granted to: a delegated role must not weaken the admins' sign-in. */
    public function saveSignInPolicy(): void
    {
        Auth::requireAdmin();
        $changed = SignInPolicy::save(Http::body());
        if (is_string($changed)) {
            Http::error($changed, 400);
        }
        if ($changed) {
            Audit::log(Auth::id(), Auth::username(), 'settings.sign_in_policy', 'Sign-in policy', $changed);
        }
        Http::json(SignInPolicy::forApi() + ['can_edit' => true, 'changed' => array_keys($changed)]);
    }

    public function update(): void
    {
        Acl::require('settings', 'write');
        $body = Http::body();
        if (isset($body['scanner_consensus']) && !in_array($body['scanner_consensus'], \App\Scanner\Consensus::MODES, true)) {
            Http::error('scanner_consensus must be one of: ' . implode(', ', \App\Scanner\Consensus::MODES), 400);
        }
        if (array_key_exists(GuestAlerts::SETTING, $body) && !in_array($body[GuestAlerts::SETTING], GuestAlerts::MODES, true)) {
            Http::error(GuestAlerts::SETTING . ' must be one of: ' . implode(', ', GuestAlerts::MODES), 400);
        }
        if (array_key_exists(Scanner::NSE_SETTING, $body)) {
            $v = $body[Scanner::NSE_SETTING];
            if (!is_bool($v) && !in_array($v, ['true', 'false'], true)) {
                Http::error(Scanner::NSE_SETTING . ' must be true or false', 400);
            }
        }
        if (array_key_exists(PingMonitor::SETTING, $body)) {
            $interval = PingMonitor::interval($body[PingMonitor::SETTING]);
            if ($interval === null) {
                Http::error(PingMonitor::SETTING . ' must be a whole number of seconds from ' . PingMonitor::MIN_INTERVAL . ' to ' . PingMonitor::MAX_INTERVAL, 400);
            }
            $body[PingMonitor::SETTING] = (string) $interval;
        }
        if (array_key_exists(PingHistory::SETTING_ENABLED, $body)) {
            $v = $body[PingHistory::SETTING_ENABLED];
            if (!is_bool($v) && !in_array($v, ['true', 'false'], true)) {
                Http::error(PingHistory::SETTING_ENABLED . ' must be true or false', 400);
            }
        }
        if (array_key_exists(PingHistory::SETTING_KEEP_DAYS, $body)) {
            $days = PingHistory::keepDays($body[PingHistory::SETTING_KEEP_DAYS]);
            if ($days === null) {
                Http::error(PingHistory::SETTING_KEEP_DAYS . ' must be a whole number of days from ' . PingHistory::MIN_KEEP_DAYS . ' to ' . PingHistory::MAX_KEEP_DAYS, 400);
            }
            $body[PingHistory::SETTING_KEEP_DAYS] = (string) $days;
        }
        if (array_key_exists(PingHistory::SETTING_MAX_ROWS, $body)) {
            $rows = PingHistory::maxRows($body[PingHistory::SETTING_MAX_ROWS]);
            if ($rows === null) {
                Http::error(PingHistory::SETTING_MAX_ROWS . ' must be a whole number of rows from 0 to ' . PingHistory::MAX_ROWS, 400);
            }
            $body[PingHistory::SETTING_MAX_ROWS] = (string) $rows;
        }
        foreach ([Health::SETTING_WORKER_STALE, Health::SETTING_PING_STALE] as $staleKey) {
            if (array_key_exists($staleKey, $body)) {
                $seconds = Health::staleSeconds($body[$staleKey]);
                if ($seconds === null) {
                    Http::error($staleKey . ' must be a whole number of seconds from ' . Health::MIN_STALE . ' to ' . Health::MAX_STALE, 400);
                }
                $body[$staleKey] = (string) $seconds;
            }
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
        foreach ($body as $key => $value) {
            $problem = Reservations::settingProblem((string) $key, $value) ?? IpRequests::settingProblem((string) $key, $value);
            if ($problem !== null) {
                Http::error($problem, 400);
            }
        }
        foreach (self::SECRETS as $key) {
            if (array_key_exists($key, $body) && (string) $body[$key] !== '' && (string) $body[$key] === self::mask((string) Settings::get($key, ''))) {
                unset($body[$key]);
            }
        }
        Database::transaction(function () use ($body) {
            foreach ($body as $key => $value) {
                if (!in_array($key, self::ALLOWED, true)) {
                    continue;
                }
                Settings::set($key, is_bool($value) ? ($value ? 'true' : 'false') : (string) $value);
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
     * with secrets masked. The install-wide keys live apart, in GET/PUT /api/system/settings.
     */    private static function visible(): array
    {
        $declared = array_values(array_unique([...array_keys(Settings::TENANT_DEFAULTS), ...self::ALLOWED]));
        $stored = Settings::all();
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
