<?php

declare(strict_types=1);

namespace App\Sso;

use App\Support\Audit;
use App\Support\Database;
use App\Support\Http;
use App\Support\Uuid;

/**
 * Which local account an identity signs in to, in the current tenant.
 *
 * The link (user_identities) is the provider plus its subject, never the email address, and a user
 * has at most one per provider. Without a link, a first sign-in may link to the one existing account
 * whose address the provider verified, under the provider's link policy, or create an account when
 * auto-provisioning is on. It never links to a super-admin, whose rights reach beyond the tenant
 * whose admins chose the provider: a super-admin links from their own Security page. The email
 * comparison is made here on exact strings, because the column's collation treats é as e.
 */
final class Accounts
{
    /**
     * Applies the provider's email rules, on every sign-in and link. Returns whether the address
     * counts as verified.
     */
    public static function admit(array $provider, Identity $identity): bool
    {
        $domain = $identity->emailDomain();
        $listed = $domain !== null && in_array($domain, $provider['allowed_domains'], true);
        $verified = $identity->emailVerified || ($provider['trust_email'] && $listed);
        if ($provider['allowed_domains'] && $domain !== null && !$listed) {
            throw new SsoError('domain_not_allowed', 'The email domain is not in the allowed list');
        }
        if (!$verified && ($provider['require_verified_email'] || $provider['allowed_domains'])) {
            throw new SsoError('email_unverified', $identity->email === null ? 'The provider sent no email address' : 'The provider does not say the email address is verified');
        }
        return $verified;
    }

    /**
     * The user row $identity signs in as, the link id, and how it came about: 'linked' (known
     * already), 'new_link' or 'provisioned'. Throws SsoError when it may not sign in. A 'new_link' is
     * not stored yet (link 0): adoptFor() stores it once the sign-in, second factor included, is done.
     *
     * @return array{user: array<string, mixed>, link: int, how: string}
     */
    public static function resolve(array $provider, Identity $identity): array
    {
        $verified = self::admit($provider, $identity);
        try {
            return self::known($provider, $identity) ?? self::adopt($provider, $identity, $verified) ?? self::provision($provider, $identity, $verified);
        } catch (\PDOException $e) {
            if ((int) ($e->errorInfo[1] ?? 0) !== 1062) {
                throw $e;
            }
            return self::known($provider, $identity) ?? throw new SsoError('already_linked', 'Another sign-in took the link or the username at the same moment');
        }
    }

    /** Stores the link resolve() found by email, under the rules as they are now, and returns its id. */
    public static function adoptFor(array $provider, Identity $identity, int $userId): int
    {
        $verified = self::admit($provider, $identity);
        $match = self::known($provider, $identity);
        if ($match === null) {
            $match = self::adopt($provider, $identity, $verified) ?? throw new SsoError('not_linked', 'The account no longer has this address');
        }
        if ((int) $match['user']['id'] !== $userId) {
            throw new SsoError('subject_taken', 'The subject belongs to another account');
        }
        try {
            return $match['link'] ?: self::insertLink($provider, $identity, $match['user'], 'email');
        } catch (\PDOException $e) {
            throw (int) ($e->errorInfo[1] ?? 0) === 1062 ? new SsoError('already_linked', 'Another sign-in took the link at the same moment') : $e;
        }
    }

    /** @return array{user: array<string, mixed>, link: int, how: string}|null */
    private static function known(array $provider, Identity $identity): ?array
    {
        $link = Database::get('SELECT id, user_id FROM user_identities WHERE provider_id = ? AND subject_hash = ? AND tenant_id = @tenant', [$provider['id'], $identity->subjectHash()]);
        $user = $link === null ? null : Database::get('SELECT * FROM users WHERE id = ? AND tenant_id = @tenant', [$link['user_id']]);
        if ($user === null) {
            return null;
        }
        Database::run('UPDATE user_identities SET email = ?, name = ?, last_login_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$identity->email, $identity->name, $link['id']]);
        return ['user' => $user, 'link' => (int) $link['id'], 'how' => 'linked'];
    }

    /** @return array{user: array<string, mixed>, link: int, how: string}|null null when no account has the address */
    private static function adopt(array $provider, Identity $identity, bool $verified): ?array
    {
        if ($identity->email === null) {
            return null;
        }
        $matches = array_values(array_filter(
            Database::all('SELECT * FROM users WHERE email = ? AND tenant_id = @tenant', [$identity->email]),
            static fn (array $u): bool => strtolower((string) $u['email']) === $identity->email
        ));
        if (!$matches) {
            return null;
        }
        $user = $matches[0];
        $why = match (true) {
            count($matches) > 1 => 'several accounts have this address',
            !$verified => 'the address is not verified by the provider',
            (int) $user['is_super_admin'] === 1 => 'a super-admin links from the Security page only',
            $provider['link_policy'] === 'off' => 'linking by email is off for this provider',
            $provider['link_policy'] === 'verified' && $user['email_verified_at'] === null => "the account's own address is not verified",
            self::linkOf($provider, (int) $user['id']) !== null => 'the account is linked to another subject at this provider',
            default => null,
        };
        if ($why !== null) {
            throw new SsoError('link_first', "An account with this address exists but was not linked: {$why}");
        }
        return ['user' => $user, 'link' => 0, 'how' => 'new_link'];
    }

    /** @return array{user: array<string, mixed>, link: int, how: string} */
    private static function provision(array $provider, Identity $identity, bool $verified): array
    {
        if (!$provider['auto_provision']) {
            throw new SsoError('not_linked', 'No account is linked and creating accounts is off for this provider');
        }
        return Database::transaction(static function () use ($provider, $identity, $verified): array {
            $username = self::freeUsername($identity, $provider);
            $id = (int) Database::run(
                'INSERT INTO users (tenant_id, username, password_hash, role, email, email_verified_at, uuid) VALUES (@tenant, ?, ?, ?, ?, IF(? = 1, UTC_TIMESTAMP(), NULL), ?)',
                [$username, self::noPassword(), $provider['default_role'], $identity->email, $verified ? 1 : 0, Uuid::v4()]
            )->lastInsertRowid;
            $user = (array) Database::get('SELECT * FROM users WHERE id = ? AND tenant_id = @tenant', [$id]);
            $link = self::insertLink($provider, $identity, $user, 'provision');
            Audit::log($id, $username, 'auth.sso_provisioned', $username, ['provider' => $provider['slug'], 'role' => $provider['default_role'], 'email' => $identity->email, 'ip' => Http::ip()]);
            return ['user' => $user, 'link' => $link, 'how' => 'provisioned'];
        });
    }

    /** A password_hash no password matches; random, so sessions can still be ended by changing it. */
    private static function noPassword(): string
    {
        return '!sso:' . bin2hex(random_bytes(24));
    }

    public static function hasPassword(string $hash): bool
    {
        return password_get_info($hash)['algo'] !== null;
    }

    /** The address (or a name made from the provider and subject), made unique: usernames are unique across tenants. */
    private static function freeUsername(Identity $identity, array $provider): string
    {
        $base = $identity->email ?? $provider['slug'] . '-' . substr($identity->subjectHash(), 0, 10);
        $name = $base;
        while (\App\Support\Tenant::system(static fn () => Database::scalar('SELECT 1 FROM users WHERE username = ?', [$name])) !== null) {
            $name = mb_substr($base, 0, 180) . '-' . bin2hex(random_bytes(3));
        }
        return $name;
    }

    private static function linkOf(array $provider, int $userId): ?array
    {
        return Database::get('SELECT id, subject_hash FROM user_identities WHERE provider_id = ? AND user_id = ? AND tenant_id = @tenant', [$provider['id'], $userId]);
    }

    private static function insertLink(array $provider, Identity $identity, array $user, string $by): int
    {
        $id = (int) Database::run(
            'INSERT INTO user_identities (tenant_id, provider_id, user_id, subject, subject_hash, email, name, last_login_at) VALUES (@tenant, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())',
            [$provider['id'], $user['id'], $identity->subject, $identity->subjectHash(), $identity->email, $identity->name]
        )->lastInsertRowid;
        Audit::log((int) $user['id'], (string) $user['username'], 'auth.sso_linked', (string) $user['username'], ['provider' => $provider['slug'], 'by' => $by, 'email' => $identity->email, 'ip' => Http::ip()]);
        return $id;
    }

    /** Links $identity to the signed-in $user, who confirmed with their password. */
    public static function link(array $provider, Identity $identity, array $user): void
    {
        self::admit($provider, $identity);
        $owner = Database::scalar('SELECT user_id FROM user_identities WHERE provider_id = ? AND subject_hash = ? AND tenant_id = @tenant', [$provider['id'], $identity->subjectHash()]);
        if ($owner !== null && (int) $owner !== (int) $user['id']) {
            throw new SsoError('subject_taken', 'The subject is linked to another account');
        }
        if ($owner !== null) {
            return;
        }
        if (self::linkOf($provider, (int) $user['id']) !== null) {
            throw new SsoError('already_linked', 'The account is linked to another subject at this provider');
        }
        try {
            self::insertLink($provider, $identity, $user, 'user');
        } catch (\PDOException $e) {
            throw (int) ($e->errorInfo[1] ?? 0) === 1062 ? new SsoError('subject_taken', 'The subject was linked at the same moment') : $e;
        }
    }

    /** Whether $identity is the one linked to $userId at $provider. */
    public static function owns(array $provider, Identity $identity, int $userId): bool
    {
        $link = self::linkOf($provider, $userId);
        return $link !== null && hash_equals((string) $link['subject_hash'], $identity->subjectHash());
    }

    /** @return list<array<string, mixed>> the accounts linked to a provider */
    public static function linksOf(int $providerId): array
    {
        return array_map(static fn (array $r): array => [
            'id' => (int) $r['id'], 'user_id' => (int) $r['user_id'], 'username' => $r['username'], 'role' => $r['role'], 'email' => $r['email'], 'name' => $r['name'],
            'has_password' => self::hasPassword((string) $r['password_hash']), 'created_at' => $r['created_at'], 'last_login_at' => $r['last_login_at'],
        ], Database::all(
            'SELECT i.id, i.user_id, i.email, i.name, i.created_at, i.last_login_at, u.username, u.role, u.password_hash
             FROM user_identities i JOIN users u ON u.id = i.user_id AND u.tenant_id = i.tenant_id
             WHERE i.provider_id = ? AND i.tenant_id = @tenant ORDER BY u.username',
            [$providerId]
        ));
    }

    /** @return array<int, array<string, mixed>> the user's links by provider id */
    public static function linksFor(int $userId): array
    {
        return array_column(Database::all('SELECT id, provider_id, email, name, created_at, last_login_at FROM user_identities WHERE user_id = ? AND tenant_id = @tenant', [$userId]), null, 'provider_id');
    }

    /** Whether the user can sign in through a provider that is on, not counting the link $except. */
    public static function hasEnabledLink(int $userId, int $except = 0): bool
    {
        return Database::scalar(
            'SELECT 1 FROM user_identities i JOIN oidc_providers p ON p.id = i.provider_id AND p.tenant_id = i.tenant_id
             WHERE i.user_id = ? AND i.id <> ? AND i.tenant_id = @tenant AND p.enabled = 1 LIMIT 1',
            [$userId, $except]
        ) !== null;
    }

    public static function unlink(int $linkId): bool
    {
        return Database::run('DELETE FROM user_identities WHERE id = ? AND tenant_id = @tenant', [$linkId])->changes === 1;
    }
}
