<?php

declare(strict_types=1);

namespace App\Mail;

use App\Hypervisor\Sealer;
use App\Support\Database;
use App\Support\SystemSettings;
use App\Support\Tenant;

/**
 * The install-wide SMTP relay, in the `settings` table (super-admin only; every tenant sends through
 * it, each with its own branding). The password is sealed like the hypervisor credentials
 * (Hypervisor\Sealer: XChaCha20-Poly1305 under DEPLOY_SECRET_KEY), together with the username and
 * bound to the host, so a sealed value copied to another install, or a host changed without typing
 * the password again, does not open. The password is never returned by any endpoint.
 */
final class SmtpConfig
{
    public const ENCRYPTIONS = ['none', 'starttls', 'tls'];
    public const DEFAULT_PORTS = ['none' => 25, 'starttls' => 587, 'tls' => 465];

    /** settings key => default (also SystemSettings::UNSEEDED, so a migration never moves them into a tenant) */
    public const KEYS = [
        'smtp_host' => '',
        'smtp_port' => '587',
        'smtp_encryption' => 'starttls',
        'smtp_verify_tls' => 'true',
        'smtp_username' => '',
        'smtp_password' => '',
        'smtp_from_address' => '',
        'smtp_from_name' => '',
    ];

    /**
     * @return array{host: string, port: int, encryption: string, verify_tls: bool, username: string, sealed: string, from_address: string, from_name: string}
     */
    public static function load(): array
    {
        $stored = Tenant::system(static function (): array {
            $out = [];
            foreach (Database::all("SELECT `key`, value FROM settings WHERE `key` LIKE 'smtp\\_%'") as $row) {
                $out[(string) $row['key']] = (string) $row['value'];
            }
            return $out;
        });
        $v = static fn (string $k): string => $stored[$k] ?? self::KEYS[$k];
        $enc = in_array($v('smtp_encryption'), self::ENCRYPTIONS, true) ? $v('smtp_encryption') : 'starttls';
        return [
            'host' => $v('smtp_host'),
            'port' => (int) $v('smtp_port') ?: self::DEFAULT_PORTS[$enc],
            'encryption' => $enc,
            'verify_tls' => $v('smtp_verify_tls') !== 'false',
            'username' => $v('smtp_username'),
            'sealed' => $v('smtp_password'),
            'from_address' => $v('smtp_from_address'),
            'from_name' => $v('smtp_from_name'),
        ];
    }

    /** Whether mail can be sent at all: a host and a from address are set. */
    public static function configured(?array $cfg = null): bool
    {
        $cfg ??= self::load();
        return $cfg['host'] !== '' && $cfg['from_address'] !== '';
    }

    public static function ad(string $host): string
    {
        return Sealer::ad('smtp', 0, strtolower($host));
    }

    /** The stored password in clear, '' when none is stored, null when it is stored but does not open. */
    public static function password(array $cfg): ?string
    {
        if ($cfg['sealed'] === '') {
            return '';
        }
        $open = Sealer::open(self::ad($cfg['host']), $cfg['sealed'], ['username', 'password']);
        if ($open === null || $open['username'] !== $cfg['username']) {
            return null;
        }
        return $open['password'];
    }

    /** What the settings page shows: everything but the password, which is only "stored" or not. */
    public static function view(): array
    {
        $cfg = self::load();
        $problem = null;
        if ($cfg['sealed'] !== '' && self::password($cfg) === null) {
            $problem = 'The stored password cannot be decrypted (DEPLOY_SECRET_KEY missing or changed); enter it again';
        }
        return [
            'host' => $cfg['host'],
            'port' => $cfg['port'],
            'encryption' => $cfg['encryption'],
            'verify_tls' => $cfg['verify_tls'],
            'username' => $cfg['username'],
            'has_password' => $cfg['sealed'] !== '',
            'password_problem' => $problem,
            'from_address' => $cfg['from_address'],
            'from_name' => $cfg['from_name'],
            'configured' => self::configured($cfg),
            'sealing_problem' => Sealer::problem(),
            'encryptions' => self::ENCRYPTIONS,
            'default_ports' => self::DEFAULT_PORTS,
        ];
    }

    /**
     * Validates and stores a new configuration. $in may carry host, port, encryption, verify_tls,
     * username, password (absent or null: keep the stored one; a string: replace it), clear_password,
     * from_address and from_name; a missing key keeps its stored value. Returns the audit details
     * (never the password). Throws \InvalidArgumentException with a message for the form.
     *
     * @return array<string, mixed>
     */
    public static function save(array $in): array
    {
        $cur = self::load();
        $str = static function (string $key, string $current, int $max) use ($in): string {
            if (!array_key_exists($key, $in) || $in[$key] === null) {
                return $current;
            }
            if (!is_string($in[$key]) && !is_int($in[$key])) {
                throw new \InvalidArgumentException("{$key} must be text");
            }
            $value = trim((string) $in[$key]);
            if (strlen($value) > $max) {
                throw new \InvalidArgumentException("{$key} is longer than {$max} characters");
            }
            if (preg_match('/[\x00-\x1f\x7f]/', $value)) {
                throw new \InvalidArgumentException("{$key} cannot contain line breaks or control characters");
            }
            return $value;
        };

        $host = strtolower($str('host', $cur['host'], 253));
        $encryption = $str('encryption', $cur['encryption'], 16);
        if (!in_array($encryption, self::ENCRYPTIONS, true)) {
            throw new \InvalidArgumentException('encryption must be one of: ' . implode(', ', self::ENCRYPTIONS));
        }
        $port = $cur['port'];
        if (array_key_exists('port', $in) && $in['port'] !== null && $in['port'] !== '') {
            $p = filter_var($in['port'], FILTER_VALIDATE_INT);
            if ($p === false || $p < 1 || $p > 65535) {
                throw new \InvalidArgumentException('port must be a whole number from 1 to 65535');
            }
            $port = $p;
        }
        $verify = $cur['verify_tls'];
        if (array_key_exists('verify_tls', $in) && $in['verify_tls'] !== null) {
            $b = filter_var($in['verify_tls'], FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE);
            if ($b === null) {
                throw new \InvalidArgumentException('verify_tls is true or false');
            }
            $verify = $b;
        }
        $username = $str('username', $cur['username'], 191);
        $fromAddress = $str('from_address', $cur['from_address'], 191);
        $fromName = $str('from_name', $cur['from_name'], 100);

        if ($host !== '' && !self::validHost($host)) {
            throw new \InvalidArgumentException('host must be a host name or an IP address, without a scheme or port');
        }
        if ($fromAddress !== '' && filter_var($fromAddress, FILTER_VALIDATE_EMAIL) === false) {
            throw new \InvalidArgumentException('from_address is not a valid email address');
        }
        if ($host !== '' && $fromAddress === '') {
            throw new \InvalidArgumentException('from_address is required: messages need a sender');
        }

        $newPassword = null;
        if (array_key_exists('password', $in) && $in['password'] !== null && $in['password'] !== '') {
            if (!is_string($in['password'])) {
                throw new \InvalidArgumentException('password must be text');
            }
            if (strlen($in['password']) > 1024 || preg_match('/[\x00\r\n]/', $in['password'])) {
                throw new \InvalidArgumentException('password must be at most 1024 characters, without line breaks');
            }
            $newPassword = $in['password'];
        }
        $clear = filter_var($in['clear_password'] ?? false, FILTER_VALIDATE_BOOL) || $username === '';

        $sealed = $cur['sealed'];
        if ($clear && $newPassword === null) {
            $sealed = '';
        } elseif ($newPassword !== null) {
            if ($username === '') {
                throw new \InvalidArgumentException('Enter the username that goes with the password');
            }
            if (Sealer::problem() !== null) {
                throw new \InvalidArgumentException('The password cannot be stored: ' . Sealer::problem());
            }
            $sealed = Sealer::seal(self::ad($host), ['username' => $username, 'password' => $newPassword]);
        } elseif ($sealed !== '' && ($host !== $cur['host'] || $username !== $cur['username'])) {
            throw new \InvalidArgumentException('Changing the host or the username needs the password again');
        }
        if (($sealed !== '' || $username !== '') && $encryption === 'none') {
            throw new \InvalidArgumentException('A username and password are only sent over STARTTLS or TLS; choose one, or clear them for a relay that needs no sign-in');
        }

        $values = [
            'smtp_host' => $host,
            'smtp_port' => (string) $port,
            'smtp_encryption' => $encryption,
            'smtp_verify_tls' => $verify ? 'true' : 'false',
            'smtp_username' => $username,
            'smtp_password' => $sealed,
            'smtp_from_address' => $fromAddress,
            'smtp_from_name' => $fromName,
        ];
        Tenant::system(static fn () => Database::transaction(static function () use ($values): void {
            foreach ($values as $k => $v) {
                SystemSettings::set($k, $v);
            }
        }));

        $changes = [];
        $before = ['host' => $cur['host'], 'port' => $cur['port'], 'encryption' => $cur['encryption'], 'verify_tls' => $cur['verify_tls'], 'username' => $cur['username'], 'from_address' => $cur['from_address'], 'from_name' => $cur['from_name']];
        $after = ['host' => $host, 'port' => $port, 'encryption' => $encryption, 'verify_tls' => $verify, 'username' => $username, 'from_address' => $fromAddress, 'from_name' => $fromName];
        foreach ($after as $k => $v) {
            if ($before[$k] !== $v) {
                $changes[$k] = $v;
            }
        }
        if ($sealed !== $cur['sealed']) {
            $changes['password'] = $sealed === '' ? '(removed)' : '(changed)';
        }
        return $changes;
    }

    public static function validHost(string $host): bool
    {
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return true;
        }
        return strlen($host) <= 253 && (bool) preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/', $host);
    }
}
