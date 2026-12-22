<?php

declare(strict_types=1);

namespace App\Sso;

use App\Hypervisor\Sealer;
use App\Support\Database;
use App\Support\Settings;
use App\Support\Tenant;

/**
 * A tenant's identity providers (oidc_providers), its password sign-in switch, and the client
 * secrets. A secret is sealed like the SMTP and hypervisor credentials (Hypervisor\Sealer under
 * DEPLOY_SECRET_KEY), bound to the tenant, the provider row, the issuer and the client id, so a
 * value copied to another tenant or provider does not open and a changed issuer never receives the
 * old secret. Every method works in the current tenant.
 */
final class Providers
{
    /** Tenant setting: 'false' hides password and passkey sign-in while a provider is enabled. */
    public const PASSWORD_SETTING = 'sso_password_login';

    /** Provider presets. `issuer` null: the admin enters it (oidc) or it is built from the directory id (microsoft). */
    public const TYPES = [
        'google' => ['name' => 'Google', 'issuer' => 'https://accounts.google.com', 'scopes' => 'openid email profile'],
        'microsoft' => ['name' => 'Microsoft', 'issuer' => null, 'scopes' => 'openid email profile'],
        'github' => ['name' => 'GitHub', 'issuer' => 'https://github.com', 'scopes' => 'read:user user:email'],
        'oidc' => ['name' => 'Single sign-on', 'issuer' => null, 'scopes' => 'openid email profile'],
    ];

    /** Roles a provisioned account may start with: never admin. */
    public const ROLES = ['operator', 'viewer', 'client'];

    /** Which existing accounts a first sign-in may link to by email. */
    public const LINK_POLICIES = ['verified', 'any', 'off'];

    public const MAX_PROVIDERS = 10;
    private const MAX_DOMAINS = 50;
    private const FLAGS = ['enabled', 'require_verified_email', 'trust_email', 'auto_provision', 'require_2fa'];

    /** @return array<string, mixed> a row with its columns in PHP types */
    private static function hydrate(array $row): array
    {
        foreach (self::FLAGS as $flag) {
            $row[$flag] = (int) $row[$flag] === 1;
        }
        $row['id'] = (int) $row['id'];
        $row['tenant_id'] = (int) $row['tenant_id'];
        $row['allowed_domains'] = array_values(array_filter(explode(',', (string) $row['allowed_domains'])));
        return $row;
    }

    /** @return list<array<string, mixed>> */
    public static function all(): array
    {
        return array_map(self::hydrate(...), Database::all('SELECT * FROM oidc_providers WHERE tenant_id = @tenant ORDER BY id'));
    }

    /** @return list<array<string, mixed>> */
    public static function enabled(): array
    {
        return array_values(array_filter(self::all(), static fn (array $p): bool => $p['enabled']));
    }

    public static function find(int $id): ?array
    {
        $row = Database::get('SELECT * FROM oidc_providers WHERE id = ? AND tenant_id = @tenant', [$id]);
        return $row === null ? null : self::hydrate($row);
    }

    public static function enabledBySlug(string $slug): ?array
    {
        $row = Database::get('SELECT * FROM oidc_providers WHERE slug = ? AND tenant_id = @tenant AND enabled = 1', [$slug]);
        return $row === null ? null : self::hydrate($row);
    }

    /** Whether the tenant's users may sign in with a password or passkey: yes unless switched off while a provider is enabled. */
    public static function passwordLogin(): bool
    {
        return Settings::bool(self::PASSWORD_SETTING, true) || !self::enabled();
    }

    private static function ad(array $p): string
    {
        return Sealer::ad('oidc', (int) $p['tenant_id'], $p['id'] . '|' . $p['issuer'] . '|' . $p['client_id']);
    }

    /** The client secret in clear, '' when none is stored, null when the stored one does not open. */
    public static function secret(array $p): ?string
    {
        if ((string) $p['client_secret'] === '') {
            return '';
        }
        return Sealer::open(self::ad($p), (string) $p['client_secret'], ['secret'])['secret'] ?? null;
    }

    /** What the settings page and API show: everything but the secret. */
    public static function view(array $p): array
    {
        $links = (int) Database::scalar('SELECT COUNT(*) FROM user_identities WHERE provider_id = ? AND tenant_id = @tenant', [$p['id']], 0);
        return [
            'id' => $p['id'], 'slug' => $p['slug'], 'type' => $p['type'], 'label' => $p['label'], 'issuer' => $p['issuer'],
            'directory_id' => $p['type'] === 'microsoft' ? self::directoryId($p['issuer']) : null,
            'client_id' => $p['client_id'], 'has_secret' => (string) $p['client_secret'] !== '',
            'secret_problem' => self::secret($p) === null ? 'The stored client secret cannot be decrypted (DEPLOY_SECRET_KEY changed, or it was saved elsewhere); enter it again' : null,
            'scopes' => $p['scopes'], 'enabled' => $p['enabled'], 'require_verified_email' => $p['require_verified_email'],
            'trust_email' => $p['trust_email'], 'link_policy' => $p['link_policy'], 'auto_provision' => $p['auto_provision'],
            'default_role' => $p['default_role'], 'allowed_domains' => $p['allowed_domains'], 'require_2fa' => $p['require_2fa'],
            'links' => $links,
        ];
    }

    private static function directoryId(string $issuer): string
    {
        return preg_match('#^https://login\.microsoftonline\.com/([0-9a-f-]{36})/v2\.0$#', $issuer, $m) ? $m[1] : '';
    }

    /**
     * Creates ($id null) or changes a provider from form input; a missing key keeps its value and a
     * blank client_secret keeps the stored one. Changing the issuer or the client id needs the secret
     * again and removes the provider's account links, whose subjects belonged to the old application.
     * Throws \InvalidArgumentException with a message for the form.
     *
     * @return array{provider: array<string, mixed>, changes: array<string, mixed>, unlinked: int}
     */
    public static function save(array $in, ?int $id = null): array
    {
        $cur = $id === null ? null : (self::find($id) ?? throw new \InvalidArgumentException('Provider not found'));
        $type = $cur['type'] ?? self::text($in, 'type', '', 16);
        if (!isset(self::TYPES[$type])) {
            throw new \InvalidArgumentException('type must be one of: ' . implode(', ', array_keys(self::TYPES)));
        }
        $preset = self::TYPES[$type];
        $cur ??= [
            'slug' => '', 'label' => $type === 'oidc' ? 'Sign in with SSO' : 'Sign in with ' . $preset['name'], 'issuer' => (string) $preset['issuer'],
            'client_id' => '', 'client_secret' => '', 'scopes' => $preset['scopes'], 'enabled' => false, 'require_verified_email' => true,
            'trust_email' => false, 'link_policy' => 'verified', 'auto_provision' => false, 'default_role' => 'viewer', 'allowed_domains' => [], 'require_2fa' => false,
        ];

        $new = $cur;
        $new['label'] = self::text($in, 'label', $cur['label'], 60);
        $new['client_id'] = self::text($in, 'client_id', $cur['client_id'], 255);
        $new['issuer'] = match ($type) {
            'oidc' => rtrim(self::text($in, 'issuer', $cur['issuer'], 255), '/'),
            'microsoft' => self::microsoftIssuer($in, $cur['issuer']),
            default => $preset['issuer'],
        };
        $new['scopes'] = self::scopes($in, $cur['scopes'], $type);
        foreach (self::FLAGS as $flag) {
            $new[$flag] = self::flag($in, $flag, $cur[$flag]);
        }
        $new['default_role'] = self::choice($in, 'default_role', $cur['default_role'], self::ROLES);
        $new['link_policy'] = self::choice($in, 'link_policy', $cur['link_policy'], self::LINK_POLICIES);
        $new['allowed_domains'] = self::domains($in, $cur['allowed_domains']);

        if ($new['label'] === '') {
            throw new \InvalidArgumentException('Enter the text of the sign-in button');
        }
        if ($type === 'oidc' && $new['issuer'] !== '') {
            $problem = OidcHttp::urlProblem($new['issuer']);
            if ($problem !== null || parse_url($new['issuer'], PHP_URL_QUERY) !== null) {
                throw new \InvalidArgumentException('Issuer URL: ' . ($problem ?? 'the address cannot carry a query'));
            }
        }

        $secret = self::text($in, 'client_secret', '', 2048);
        $clear = self::flag($in, 'clear_secret', false);
        $moved = $id !== null && ($new['issuer'] !== $cur['issuer'] || $new['client_id'] !== $cur['client_id']);
        if ($secret === '' && !$clear && $moved && (string) $cur['client_secret'] !== '') {
            throw new \InvalidArgumentException('Changing the issuer or the client ID needs the client secret again');
        }
        if ($secret !== '' && Sealer::problem() !== null) {
            throw new \InvalidArgumentException('The client secret cannot be stored: ' . Sealer::problem());
        }
        self::checkPolicy($new, $type, $secret !== '' || (!$clear && (string) $cur['client_secret'] !== ''));

        return Database::transaction(static function () use ($id, $new, $cur, $in, $type, $secret, $clear, $moved): array {
            if ($id === null) {
                if (count(self::all()) >= self::MAX_PROVIDERS) {
                    throw new \InvalidArgumentException('An organisation can have at most ' . self::MAX_PROVIDERS . ' providers');
                }
                $slug = self::newSlug($in, $type);
                $id = (int) Database::run(
                    'INSERT INTO oidc_providers (tenant_id, slug, type, label, issuer, client_id, scopes) VALUES (@tenant, ?, ?, ?, ?, ?, ?)',
                    [$slug, $type, $new['label'], $new['issuer'], $new['client_id'], $new['scopes']]
                )->lastInsertRowid;
            }
            $sealed = match (true) {
                $secret !== '' => Sealer::seal(self::ad(['id' => $id, 'tenant_id' => Tenant::id()] + $new), ['secret' => $secret]),
                $clear => '',
                default => (string) $cur['client_secret'],
            };
            Database::run(
                'UPDATE oidc_providers SET label = ?, issuer = ?, client_id = ?, client_secret = ?, scopes = ?, enabled = ?, require_verified_email = ?, trust_email = ?,
                        link_policy = ?, auto_provision = ?, default_role = ?, allowed_domains = ?, require_2fa = ?
                 WHERE id = ? AND tenant_id = @tenant',
                [$new['label'], $new['issuer'], $new['client_id'], $sealed, $new['scopes'], (int) $new['enabled'], (int) $new['require_verified_email'], (int) $new['trust_email'],
                    $new['link_policy'], (int) $new['auto_provision'], $new['default_role'], implode(',', $new['allowed_domains']), (int) $new['require_2fa'], $id]
            );
            $unlinked = $moved ? Database::run('DELETE FROM user_identities WHERE provider_id = ? AND tenant_id = @tenant', [$id])->changes : 0;
            $changes = [];
            foreach (['label', 'issuer', 'client_id', 'scopes', ...self::FLAGS, 'link_policy', 'default_role', 'allowed_domains'] as $k) {
                if ($new[$k] !== $cur[$k]) {
                    $changes[$k] = $new[$k];
                }
            }
            if ($sealed !== (string) $cur['client_secret']) {
                $changes['client_secret'] = $sealed === '' ? '(removed)' : '(changed)';
            }
            if ($unlinked > 0) {
                $changes['unlinked'] = $unlinked;
            }
            return ['provider' => (array) self::find($id), 'changes' => $changes, 'unlinked' => $unlinked];
        });
    }

    /** Rules between fields, so no combination opens the tenant to strangers. */
    private static function checkPolicy(array $p, string $type, bool $hasSecret): void
    {
        if ($p['enabled'] && ($p['client_id'] === '' || $p['issuer'] === '')) {
            throw new \InvalidArgumentException($type === 'microsoft' ? 'Enter the directory (tenant) ID and the client ID before enabling the provider' : 'Enter the issuer and the client ID before enabling the provider');
        }
        if ($p['enabled'] && !$hasSecret && $type !== 'oidc') {
            throw new \InvalidArgumentException('Enter the client secret before enabling the provider');
        }
        if ($p['trust_email'] && in_array($type, ['google', 'github'], true)) {
            throw new \InvalidArgumentException(self::TYPES[$type]['name'] . ' says itself whether an address is verified; that switch is for providers that do not');
        }
        if ($p['trust_email'] && !$p['allowed_domains']) {
            throw new \InvalidArgumentException('Treating addresses as verified needs a list of allowed email domains: the domains this provider manages');
        }
        if ($p['auto_provision'] && in_array($type, ['google', 'github'], true) && !$p['allowed_domains']) {
            throw new \InvalidArgumentException('Anyone can have a ' . self::TYPES[$type]['name'] . ' account: list the allowed email domains before creating accounts automatically');
        }
    }

    public static function delete(int $id): bool
    {
        return Database::run('DELETE FROM oidc_providers WHERE id = ? AND tenant_id = @tenant', [$id])->changes === 1;
    }

    private static function newSlug(array $in, string $type): string
    {
        $slug = strtolower(self::text($in, 'slug', '', 32));
        $taken = array_column(self::all(), 'slug');
        if ($slug !== '') {
            if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/', $slug)) {
                throw new \InvalidArgumentException('The name in the callback address is 1 to 32 lower-case letters, digits and dashes');
            }
            if (in_array($slug, $taken, true)) {
                throw new \InvalidArgumentException("Another provider already uses the callback name {$slug}");
            }
            return $slug;
        }
        for ($n = 1, $slug = $type; in_array($slug, $taken, true); $slug = $type . '-' . ++$n);
        return $slug;
    }

    private static function text(array $in, string $key, string $current, int $max): string
    {
        if (!array_key_exists($key, $in) || $in[$key] === null) {
            return $current;
        }
        if (!is_string($in[$key])) {
            throw new \InvalidArgumentException("{$key} must be text");
        }
        $value = trim($in[$key]);
        if (mb_strlen($value) > $max || !mb_check_encoding($value, 'UTF-8')) {
            throw new \InvalidArgumentException("{$key} is longer than {$max} characters or not valid text");
        }
        if (preg_match('/[\x00-\x1f\x7f]/', $value)) {
            throw new \InvalidArgumentException("{$key} cannot contain line breaks or control characters");
        }
        return $value;
    }

    private static function flag(array $in, string $key, bool $current): bool
    {
        if (!array_key_exists($key, $in) || $in[$key] === null) {
            return $current;
        }
        $value = is_scalar($in[$key]) ? filter_var($in[$key], FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE) : null;
        return $value ?? throw new \InvalidArgumentException("{$key} is true or false");
    }

    /** @param list<string> $allowed */
    private static function choice(array $in, string $key, string $current, array $allowed): string
    {
        $value = self::text($in, $key, $current, 32);
        if (!in_array($value, $allowed, true)) {
            throw new \InvalidArgumentException("{$key} must be one of: " . implode(', ', $allowed));
        }
        return $value;
    }

    private static function microsoftIssuer(array $in, string $current): string
    {
        if (!array_key_exists('directory_id', $in) || $in['directory_id'] === null) {
            return $current;
        }
        $id = strtolower(self::text($in, 'directory_id', '', 64));
        if ($id === '') {
            return '';
        }
        if (!preg_match('/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/', $id)) {
            throw new \InvalidArgumentException('The directory (tenant) ID looks like 00000000-0000-0000-0000-000000000000; common, organizations and consumers are not accepted, because they let any Microsoft account in');
        }
        return "https://login.microsoftonline.com/{$id}/v2.0";
    }

    private static function scopes(array $in, string $current, string $type): string
    {
        $value = (string) preg_replace('/\s+/', ' ', self::text($in, 'scopes', $current, 255));
        if ($value === '') {
            $value = self::TYPES[$type]['scopes'];
        }
        if (!preg_match('/^[\x21\x23-\x5b\x5d-\x7e]+(?: [\x21\x23-\x5b\x5d-\x7e]+)*$/', $value)) {
            throw new \InvalidArgumentException('scopes are words separated by spaces');
        }
        if ($type !== 'github' && !in_array('openid', explode(' ', $value), true)) {
            throw new \InvalidArgumentException('scopes must include openid');
        }
        return $value;
    }

    /** @param list<string> $current @return list<string> */
    private static function domains(array $in, array $current): array
    {
        if (!array_key_exists('allowed_domains', $in) || $in['allowed_domains'] === null) {
            return $current;
        }
        $raw = $in['allowed_domains'];
        if (is_string($raw)) {
            $raw = preg_split('/[\s,;]+/', $raw, -1, PREG_SPLIT_NO_EMPTY);
        }
        if (!is_array($raw) || count($raw) > self::MAX_DOMAINS) {
            throw new \InvalidArgumentException('allowed_domains is a list of at most ' . self::MAX_DOMAINS . ' domains');
        }
        $out = [];
        foreach ($raw as $domain) {
            $d = is_string($domain) ? strtolower(ltrim(trim($domain), '@')) : '';
            if (strlen($d) > 191 || !preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $d)) {
                throw new \InvalidArgumentException('allowed_domains: use plain domains such as example.com, without wildcards');
            }
            $out[$d] = $d;
        }
        return array_values($out);
    }
}
