<?php

declare(strict_types=1);

namespace App\Notify;

use App\Hypervisor\Sealer;
use App\Mail\SmtpConfig;
use App\Support\Acl;
use App\Support\Database;
use App\Support\Notifications;
use App\Support\Settings;
use App\Support\Tenant;

/**
 * The current tenant's choices for sending notifications out of the app (Settings > Notification
 * delivery), in three tenant_settings keys: one JSON object (KEY) and the webhook's URL and signing
 * secret, each sealed for this tenant (Hypervisor\Sealer), because a Discord or Slack webhook URL is
 * itself a credential. The URL and the secret are never returned, logged or audited.
 *
 * Event types are not listed anywhere here: a type is on unless DEFAULT_OFF or the tenant's own
 * choice says otherwise, and types nobody chose about follow `new_types`. A new producer therefore
 * needs no change in this layer: calling Audit::notify() with a new type is enough.
 */
final class DeliveryConfig
{
    public const KEY = 'notify_delivery';
    public const URL_KEY = 'notify_delivery_url';
    public const SECRET_KEY = 'notify_delivery_secret';

    public const CHANNELS = ['email', 'webhook'];
    public const SEVERITIES = ['any', 'warning', 'danger'];
    public const SCAN_ALERTS = ['off', 'failed', 'all'];
    /** Known types not sent unless chosen: routine news, not a problem. */
    public const DEFAULT_OFF = ['scan_completed'];
    /** Raised by this layer when a delivery fails for good; shown in the app only, so a failure never feeds itself. */
    public const FAILED_TYPE = 'delivery_failed';

    public const MAX_USERS = 50;
    public const MAX_ADDRESSES = 20;
    public const MAX_TYPES = 200;

    private const LABELS = [
        'exposure' => 'Exposure finding',
        'ping_failed' => 'Address unreachable (ping monitor)',
        'ping_recovered' => 'Address back online (ping monitor)',
        'ip_offline' => 'Address went offline (scan)',
        'guest_stopped' => 'Stopped guest, address expected offline',
        'guest_anomaly' => 'Stopped guest, address still answers',
        'virtualizor' => 'Virtualizor sync',
        'proxmox' => 'Proxmox VE sync',
        'reservation' => 'Reservation expiring or expired',
        'ip_request' => 'Client address request',
        'port_opened' => 'Port opened',
        'port_closed' => 'Port closed',
        'service_changed' => 'Service changed',
        'version_changed' => 'Software version changed',
        'tls_changed' => 'TLS certificate replaced or TLS removed',
        'title_changed' => 'HTTP title changed',
        'banner_changed' => 'Banner changed',
        'os_changed' => 'Operating system changed',
        'cert_expiry' => 'Certificate expiring or expired',
        'scan_completed' => 'Scan completed',
        'scan_failed' => 'Scan failed',
        'audit' => 'Audit record not saved',
    ];

    public static function defaults(): array
    {
        return [
            'email' => [
                'enabled' => false, 'mode' => 'immediate', 'digest_time' => '08:00', 'min_severity' => 'any', 'new_types' => true,
                'max_per_hour' => 10, 'admins' => true, 'users' => [], 'addresses' => [],
            ],
            'webhook' => [
                'enabled' => false, 'format' => 'json', 'min_severity' => 'any', 'new_types' => true,
                'max_per_hour' => 60, 'timeout' => 10, 'retries' => 5,
            ],
            'quiet' => ['enabled' => false, 'start' => '22:00', 'end' => '07:00', 'email' => true, 'webhook' => true, 'danger_bypass' => true],
            'types' => [],
            'scan_alerts' => 'off',
            'log_days' => 30,
        ];
    }

    /** The stored configuration over the defaults; a value of the wrong type (edited by hand) falls back to its default. */
    public static function load(): array
    {
        $stored = json_decode((string) Settings::get(self::KEY, ''), true);
        $cfg = self::defaults();
        if (!is_array($stored)) {
            return $cfg;
        }
        foreach ($cfg as $section => $value) {
            if (!array_key_exists($section, $stored) || gettype($stored[$section]) !== gettype($value)) {
                continue;
            }
            if (!is_array($value) || $section === 'types') {
                $cfg[$section] = $stored[$section];
                continue;
            }
            foreach ($value as $k => $default) {
                if (array_key_exists($k, $stored[$section]) && gettype($stored[$section][$k]) === gettype($default)) {
                    $cfg[$section][$k] = $stored[$section][$k];
                }
            }
        }
        return $cfg;
    }

    /** Whether notifications of $type go to $channel, leaving the channel's own switch and severity aside. */
    public static function wants(array $cfg, string $channel, string $type): bool
    {
        if ($type === self::FAILED_TYPE) {
            return false;
        }
        $own = $cfg['types'][$type][$channel] ?? null;
        if (is_bool($own)) {
            return $own;
        }
        if (in_array($type, self::DEFAULT_OFF, true)) {
            return false;
        }
        return isset(self::LABELS[$type]) || $cfg[$channel]['new_types'];
    }

    public static function severe(string $severity, string $minimum): bool
    {
        return match ($minimum) {
            'danger' => $severity === 'danger',
            'warning' => in_array($severity, ['warning', 'danger'], true),
            default => true,
        };
    }

    public static function label(string $type): string
    {
        return self::LABELS[$type] ?? ucfirst(str_replace(['_', '-', '.'], ' ', $type));
    }

    /** The tenant's timezone setting, UTC when it is not a known zone. */
    public static function timezone(): \DateTimeZone
    {
        $name = (string) Settings::get('timezone', 'UTC');
        return new \DateTimeZone(self::validTimezone($name) ? $name : 'UTC');
    }

    public static function validTimezone(string $name): bool
    {
        return $name === 'UTC' || in_array($name, \DateTimeZone::listIdentifiers(), true);
    }

    private static function ad(string $what): string
    {
        return Sealer::ad('notify-' . $what, Tenant::id(), '');
    }

    /** The stored webhook URL, '' when none is stored, null when it is stored but does not open. */
    public static function url(): ?string
    {
        return self::open(self::URL_KEY, 'url');
    }

    /** The signing secret, '' when none is stored, null when it is stored but does not open. */
    public static function secret(): ?string
    {
        return self::open(self::SECRET_KEY, 'secret');
    }

    private static function open(string $key, string $what): ?string
    {
        $sealed = (string) Settings::get($key, '');
        return $sealed === '' ? '' : (Sealer::open(self::ad($what), $sealed, [$what])[$what] ?? null);
    }

    public static function sealUrl(#[\SensitiveParameter] string $url): void
    {
        Settings::set(self::URL_KEY, Sealer::seal(self::ad('url'), ['url' => $url]));
    }

    /**
     * The addresses notification mail goes to: the verified addresses of the tenant's admins and of
     * the chosen users (never a client user or a role without Alerts read, who do not see notifications in the app either), and
     * the custom list. Each address once.
     *
     * @return list<string>
     */
    public static function recipients(array $cfg): array
    {
        $out = [];
        foreach (self::users() as $u) {
            if ($u['email'] !== null && (($cfg['email']['admins'] && $u['role'] === 'admin') || in_array($u['id'], $cfg['email']['users'], true))) {
                $out[strtolower($u['email'])] = $u['email'];
            }
        }
        foreach ($cfg['email']['addresses'] as $a) {
            if (is_string($a)) {
                $out[strtolower($a)] ??= $a;
            }
        }
        return array_values($out);
    }

    /** @return list<array{id: int, username: string, role: string, email: ?string}> every user who may get mail; email only when verified */
    private static function users(): array
    {
        return array_values(array_map(static fn (array $u): array => [
            'id' => (int) $u['id'], 'username' => (string) $u['username'], 'role' => (string) $u['role'], 'email' => $u['email'] === null || $u['email'] === '' ? null : (string) $u['email'],
        ], array_filter(Database::all(
            "SELECT id, username, role, IF(email_verified_at IS NULL, NULL, email) AS email FROM users WHERE tenant_id = @tenant AND role <> 'client' ORDER BY username"
        ), static fn (array $u): bool => Acl::allows((string) $u['role'], 'alerts', 'read'))));
    }

    /** What the settings page shows. Addresses are masked for someone who may not change them. */
    public static function view(bool $full): array
    {
        $cfg = self::load();
        $url = self::url();
        $secret = self::secret();
        $hint = '';
        if ($url !== null && $url !== '') {
            try {
                $hint = WebhookTarget::parse($url)->origin() . '/…';
            } catch (\InvalidArgumentException) {
                $hint = 'stored, but no longer allowed: enter it again';
            }
        }
        $types = [];
        foreach (Notifications::types() as $type) {
            if ($type !== self::FAILED_TYPE) {
                $types[] = ['type' => $type, 'label' => self::label($type), 'email' => self::wants($cfg, 'email', $type), 'webhook' => self::wants($cfg, 'webhook', $type)];
            }
        }
        $email = $cfg['email'];
        if (!$full) {
            $email['addresses'] = array_map(self::maskAddress(...), $email['addresses']);
        }
        $relay = SmtpConfig::relayFor(Tenant::id());
        return [
            'email' => $email + ['recipient_count' => count(self::recipients($cfg)), 'mail_ready' => SmtpConfig::ready(Tenant::id()), 'relay' => $relay === SmtpConfig::MAIN ? 'main' : 'tenant'],
            'webhook' => $cfg['webhook'] + [
                'has_url' => $url !== '', 'url_hint' => $hint, 'has_secret' => $secret !== '',
                'problem' => $url === null || $secret === null ? 'The stored webhook URL or secret cannot be decrypted (DEPLOY_SECRET_KEY missing or changed); enter it again' : null,
            ],
            'quiet' => $cfg['quiet'],
            'scan_alerts' => $cfg['scan_alerts'],
            'log_days' => $cfg['log_days'],
            'timezone' => self::timezone()->getName(),
            'types' => $types,
            'users' => array_map(static fn (array $u): array => ['id' => $u['id'], 'username' => $u['username'], 'role' => $u['role'], 'verified' => $u['email'] !== null], self::users()),
            'sealing_problem' => Sealer::problem(),
        ];
    }

    public static function maskAddress(string $address): string
    {
        [$local, $domain] = array_pad(explode('@', $address, 2), 2, null);
        return $domain === null ? $address : mb_substr($local, 0, 1) . '***@' . $domain;
    }

    /**
     * Validates and stores a change; a missing key keeps its value. `webhook.url` and
     * `webhook.secret` replace the stored ones when not blank, `webhook.clear_url` and
     * `webhook.clear_secret` remove them. Turning a channel off also drops what still waits for it.
     * Returns the audit details (never the URL or the secret). Throws \InvalidArgumentException
     * with a message for the form.
     */
    public static function save(array $in): array
    {
        $old = self::load();
        $cfg = $old;
        $section = static function (string $name) use ($in): array {
            $s = $in[$name] ?? [];
            return is_array($s) ? $s : throw new \InvalidArgumentException("{$name} must be an object");
        };
        $bool = static function (array $s, string $k, string $label, bool &$to): void {
            if (array_key_exists($k, $s)) {
                $to = is_bool($s[$k]) ? $s[$k] : throw new \InvalidArgumentException("{$label} must be true or false");
            }
        };
        $choice = static function (array $s, string $k, string $label, array $of, string &$to): void {
            if (array_key_exists($k, $s)) {
                $to = in_array($s[$k], $of, true) ? $s[$k] : throw new \InvalidArgumentException("{$label} must be one of: " . implode(', ', $of));
            }
        };
        $int = static function (array $s, string $k, string $label, int $min, int $max, int &$to): void {
            if (array_key_exists($k, $s)) {
                $v = is_scalar($s[$k]) && !is_bool($s[$k]) ? filter_var($s[$k], FILTER_VALIDATE_INT) : false;
                $to = $v !== false && $v >= $min && $v <= $max ? $v : throw new \InvalidArgumentException("{$label} must be a whole number from {$min} to {$max}");
            }
        };
        $time = static function (array $s, string $k, string $label, string &$to): void {
            if (array_key_exists($k, $s)) {
                $to = is_string($s[$k]) && preg_match('/^([01]\d|2[0-3]):[0-5]\d$/D', $s[$k]) ? $s[$k] : throw new \InvalidArgumentException("{$label} must be a time as HH:MM");
            }
        };

        $e = $section('email');
        $bool($e, 'enabled', 'email.enabled', $cfg['email']['enabled']);
        $choice($e, 'mode', 'email.mode', ['immediate', 'digest'], $cfg['email']['mode']);
        $time($e, 'digest_time', 'email.digest_time', $cfg['email']['digest_time']);
        $int($e, 'max_per_hour', 'email.max_per_hour', 1, 60, $cfg['email']['max_per_hour']);
        $bool($e, 'admins', 'email.admins', $cfg['email']['admins']);
        if (array_key_exists('users', $e)) {
            $known = array_column(self::users(), 'id');
            $ids = is_array($e['users']) ? array_values(array_unique(array_filter($e['users'], 'is_int'))) : null;
            if ($ids === null || count($ids) !== count($e['users']) || count($ids) > self::MAX_USERS || array_diff($ids, $known)) {
                throw new \InvalidArgumentException('email.users must be up to ' . self::MAX_USERS . ' different user ids of this organisation who may see alerts');
            }
            $cfg['email']['users'] = $ids;
        }
        if (array_key_exists('addresses', $e)) {
            $cfg['email']['addresses'] = self::addresses($e['addresses']);
        }

        $w = $section('webhook');
        $bool($w, 'enabled', 'webhook.enabled', $cfg['webhook']['enabled']);
        $choice($w, 'format', 'webhook.format', Webhook::FORMATS, $cfg['webhook']['format']);
        $int($w, 'max_per_hour', 'webhook.max_per_hour', 1, 600, $cfg['webhook']['max_per_hour']);
        $int($w, 'timeout', 'webhook.timeout', 1, 30, $cfg['webhook']['timeout']);
        $int($w, 'retries', 'webhook.retries', 0, count(Dispatcher::WEBHOOK_BACKOFF), $cfg['webhook']['retries']);
        foreach (['email' => $e, 'webhook' => $w] as $channel => $s) {
            $choice($s, 'min_severity', "{$channel}.min_severity", self::SEVERITIES, $cfg[$channel]['min_severity']);
            $bool($s, 'new_types', "{$channel}.new_types", $cfg[$channel]['new_types']);
        }

        $q = $section('quiet');
        foreach (['enabled', 'email', 'webhook', 'danger_bypass'] as $k) {
            $bool($q, $k, "quiet.{$k}", $cfg['quiet'][$k]);
        }
        $time($q, 'start', 'quiet.start', $cfg['quiet']['start']);
        $time($q, 'end', 'quiet.end', $cfg['quiet']['end']);
        if ($cfg['quiet']['enabled'] && $cfg['quiet']['start'] === $cfg['quiet']['end']) {
            throw new \InvalidArgumentException('Quiet hours need a start and an end that differ');
        }

        foreach ($section('types') as $type => $channels) {
            $type = (string) $type;
            if (!preg_match('/^[a-z0-9][a-z0-9_.-]{0,63}$/D', $type) || !is_array($channels)) {
                throw new \InvalidArgumentException('types must be an object of notification type => {"email": true or false, "webhook": true or false}');
            }
            foreach (self::CHANNELS as $c) {
                if (array_key_exists($c, $channels)) {
                    $v = false;
                    $bool($channels, $c, "types.{$type}.{$c}", $v);
                    $cfg['types'][$type][$c] = $v;
                }
            }
        }
        if (count($cfg['types']) > self::MAX_TYPES) {
            throw new \InvalidArgumentException('types holds at most ' . self::MAX_TYPES . ' notification types');
        }
        $choice($in, 'scan_alerts', 'scan_alerts', self::SCAN_ALERTS, $cfg['scan_alerts']);
        $int($in, 'log_days', 'log_days', 1, 365, $cfg['log_days']);

        $oldZone = self::timezone()->getName();
        $zone = $oldZone;
        if (array_key_exists('timezone', $in)) {
            $zone = is_string($in['timezone']) && self::validTimezone($in['timezone']) ? $in['timezone'] : throw new \InvalidArgumentException('timezone must be a time zone name like Europe/Bucharest or UTC');
        }

        $url = self::secretInput($w, 'url', WebhookTarget::MAX_URL);
        $target = $url === null || $url === '' ? null : WebhookTarget::parse($url);
        $secret = self::secretInput($w, 'secret', 256);
        if ($secret !== null && $secret !== '' && strlen($secret) < 16) {
            throw new \InvalidArgumentException('The signing secret needs at least 16 characters');
        }
        if (($url ?? '') !== '' || ($secret ?? '') !== '') {
            $problem = Sealer::problem();
            if ($problem !== null) {
                throw new \InvalidArgumentException('The webhook URL and secret cannot be stored: ' . $problem);
            }
        }
        if ($cfg['webhook']['enabled'] && $target === null && ($url === '' || (string) Settings::get(self::URL_KEY, '') === '')) {
            throw new \InvalidArgumentException('Enter the webhook URL before turning webhook delivery on');
        }
        if ($cfg['email']['enabled'] && !$cfg['email']['admins'] && !$cfg['email']['users'] && !$cfg['email']['addresses']) {
            throw new \InvalidArgumentException('Choose at least one recipient before turning email delivery on');
        }

        Database::transaction(static function () use ($cfg, $url, $target, $secret, $zone, $oldZone): void {
            Settings::set(self::KEY, (string) json_encode($cfg, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
            if ($zone !== $oldZone) {
                Settings::set('timezone', $zone);
            }
            if ($target !== null) {
                self::sealUrl($target->url());
            } elseif ($url === '') {
                Settings::delete(self::URL_KEY);
            }
            if (($secret ?? '') !== '') {
                Settings::set(self::SECRET_KEY, Sealer::seal(self::ad('secret'), ['secret' => $secret]));
            } elseif ($secret === '') {
                Settings::delete(self::SECRET_KEY);
            }
            foreach (self::CHANNELS as $c) {
                if (!$cfg[$c]['enabled']) {
                    Outbox::drop($c);
                }
            }
        });

        $changes = [];
        foreach ($cfg as $name => $value) {
            if (!is_array($value)) {
                if ($value !== $old[$name]) {
                    $changes[$name] = $value;
                }
                continue;
            }
            foreach ($value as $k => $v) {
                if ($v !== ($old[$name][$k] ?? null)) {
                    $changes[$name][$k] = $v;
                }
            }
        }
        if ($zone !== $oldZone) {
            $changes['timezone'] = $zone;
        }
        if ($url !== null) {
            $changes['webhook']['url'] = $target === null ? '(removed)' : '(changed) ' . $target->origin();
        }
        if ($secret !== null) {
            $changes['webhook']['secret'] = $secret === '' ? '(removed)' : '(changed)';
        }
        return $changes;
    }

    /** A write-only field: null keeps the stored value, '' (from clear_*) removes it, anything else replaces it. */
    private static function secretInput(array $s, string $key, int $max): ?string
    {
        $v = $s[$key] ?? '';
        if (!is_string($v)) {
            throw new \InvalidArgumentException("webhook.{$key} must be text");
        }
        $v = trim($v);
        if (strlen($v) > $max || preg_match('/[\x00-\x1f\x7f]/', $v)) {
            throw new \InvalidArgumentException("webhook.{$key} must be at most {$max} characters on one line");
        }
        if ($v !== '') {
            return $v;
        }
        return ($s["clear_{$key}"] ?? false) === true ? '' : null;
    }

    /** @return list<string> */
    private static function addresses(mixed $in): array
    {
        if (is_string($in)) {
            $in = preg_split('/[\s,;]+/', $in, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        }
        if (!is_array($in)) {
            throw new \InvalidArgumentException('email.addresses must be a list of email addresses');
        }
        $out = [];
        foreach ($in as $a) {
            if (!is_string($a) || strlen($a) > 191 || filter_var($a, FILTER_VALIDATE_EMAIL) === false) {
                throw new \InvalidArgumentException('Not a valid email address: ' . (is_string($a) ? mb_strimwidth(mb_scrub($a, 'UTF-8'), 0, 100, '…') : 'not text'));
            }
            $out[strtolower($a)] ??= $a;
        }
        if (count($out) > self::MAX_ADDRESSES) {
            throw new \InvalidArgumentException('email.addresses holds at most ' . self::MAX_ADDRESSES . ' addresses');
        }
        return array_values($out);
    }

    /**
     * Schema version 15: a `discord_webhook` value (never settable in the app, so only ever entered
     * by hand) becomes the sealed webhook URL in Discord format, left off for an admin to turn on.
     * Returns whether the old row can go.
     */
    public static function adoptDiscordWebhook(#[\SensitiveParameter] string $url): bool
    {
        if (Sealer::problem() !== null || (string) Settings::get(self::URL_KEY, '') !== '') {
            return false;
        }
        try {
            self::sealUrl(WebhookTarget::parse($url)->url());
        } catch (\InvalidArgumentException) {
            return false;
        }
        $cfg = self::load();
        $cfg['webhook']['format'] = 'discord';
        Settings::set(self::KEY, (string) json_encode($cfg, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        return true;
    }
}
