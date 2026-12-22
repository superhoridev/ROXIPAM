<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Hypervisor\Sealer;
use App\Sso\Accounts;
use App\Sso\Client;
use App\Sso\Providers;
use App\Sso\SignIn;
use App\Sso\SsoError;
use App\Sso\SsoSession;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Login;
use App\Support\Reauth;
use App\Support\Settings;
use App\Support\Tenant;
use App\Support\Throttle;

/**
 * Single sign-on: the browser flow (/auth/oidc/...), a user's own linked sign-ins (/api/auth/sso)
 * and the organisation's providers (/api/settings/sso). The providers decide who gets in as whom,
 * administrators included, so they are for the admin role only, not for Settings write, and every
 * change asks for the admin's password.
 */
final class SsoController
{
    /** GET /auth/oidc/{provider}: sends the browser to the provider. */
    public function start(string $slug): void
    {
        if (Auth::check()) {
            $this->redirect('/');
        }
        $next = Login::safeNext(is_string($_GET['next'] ?? null) ? $_GET['next'] : '/');
        try {
            $this->redirect(SignIn::begin($slug, 'login', $next));
        } catch (SsoError $e) {
            $this->failed($e, 'login', $next);
        }
    }

    /** GET /auth/oidc/{provider}/callback: the provider's answer. */
    public function callback(string $slug): void
    {
        $signedIn = Auth::check();
        try {
            $r = SignIn::finish($slug, $_GET);
        } catch (SsoError $e) {
            $this->failed($e, $signedIn ? 'account' : 'login', '/');
        }
        if ($r['purpose'] !== 'login') {
            $_SESSION['sso_notice'] = ['ok' => true, 'text' => $r['purpose'] === 'link' ? 'Sign-in linked to your account' : 'Confirmed. You can make changes for the next 5 minutes.'];
        }
        $this->redirect($r['status'] === 'pending' ? '/login/2fa' : $r['next']);
    }

    /** Back to where the person was, with the reason in words; the provider's answer leaves the address bar. */
    private function failed(SsoError $e, string $where, string $next): never
    {
        $_SESSION['sso_notice'] = ['ok' => false, 'text' => $e->userMessage()];
        $this->redirect($where === 'login' ? '/login' . ($next !== '/' ? '?next=' . rawurlencode($next) : '') : '/security#sso');
    }

    private function redirect(string $to): never
    {
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
        header('Location: ' . $to, true, 303);
        exit;
    }

    /** The one-time message left by a flow. @return array{ok: bool, text: string}|null */
    public static function takeNotice(): ?array
    {
        $notice = $_SESSION['sso_notice'] ?? null;
        unset($_SESSION['sso_notice']);
        return is_array($notice) ? $notice : null;
    }

    /** @return array{0: int, 1: int, 2: string} user id, home tenant, username */
    private function self(): array
    {
        Auth::requireAuth();
        if (Auth::viaApiKey()) {
            Http::error('Sign-in factors are managed from a browser session, not with an API key', 403);
        }
        return [(int) Auth::id(), (int) Auth::homeTenantId(), (string) Auth::username()];
    }

    /** GET /api/auth/sso: the user's linked sign-ins, and whether the account has a password. */
    public function mine(): void
    {
        [$uid, $tid] = $this->self();
        $here = SignIn::hostTenant() === $tid && !Tenant::isSuspended($tid);
        $out = Tenant::run($tid, static function () use ($uid, $tid, $here): array {
            $links = Accounts::linksFor($uid);
            $providers = [];
            foreach (Providers::all() as $p) {
                $link = $links[$p['id']] ?? null;
                if (!$p['enabled'] && $link === null) {
                    continue;
                }
                $providers[] = [
                    'slug' => $p['slug'], 'type' => $p['type'], 'label' => $p['label'], 'enabled' => $p['enabled'], 'usable_here' => $here && $p['enabled'],
                    'linked' => $link === null ? null : ['email' => $link['email'], 'name' => $link['name'], 'created_at' => $link['created_at'], 'last_login_at' => $link['last_login_at']],
                ];
            }
            $hash = (string) Database::scalar('SELECT password_hash FROM users WHERE id = ? AND tenant_id = @tenant', [$uid]);
            return ['has_password' => Accounts::hasPassword($hash), 'confirm_with' => SsoSession::confirmsHere($uid, $tid, $hash) ? 'sso' : 'password', 'providers' => $providers];
        });
        Http::json($out + ['confirmed' => SsoSession::confirmed(), 'must_enrol' => !empty($_SESSION['sso']['enrol']), 'notice' => self::takeNotice()]);
    }

    /** POST /api/auth/sso/{provider}/link {password}: the address to visit to link a sign-in. */
    public function link(string $slug): void
    {
        [$uid, $tid, $username] = $this->self();
        Reauth::require($uid, $tid, $username);
        $this->beginFor($slug, 'link', $uid, $tid);
    }

    /** POST /api/auth/sso/{provider}/confirm: the address to visit to confirm a change without a password. */
    public function confirm(string $slug): void
    {
        [$uid, $tid] = $this->self();
        $this->beginFor($slug, 'confirm', $uid, $tid);
    }

    private function beginFor(string $slug, string $purpose, int $uid, int $tid): never
    {
        if (SignIn::hostTenant() !== $tid) {
            Http::error("Open ROXIPAM on your own organisation's domain to do this", 409);
        }
        try {
            Http::json(['url' => SignIn::begin($slug, $purpose, '/', $uid)]);
        } catch (SsoError $e) {
            Http::error($e->userMessage(), match ($e->reason) { 'locked' => 429, 'unavailable' => 404, 'suspended' => 403, default => 502 });
        }
    }

    /** DELETE /api/auth/sso/{provider} {password}: removes the user's own link. */
    public function unlink(string $slug): void
    {
        [$uid, $tid, $username] = $this->self();
        Reauth::require($uid, $tid, $username);
        Tenant::run($tid, static function () use ($slug, $uid, $username): void {
            $provider = array_column(Providers::all(), null, 'slug')[$slug] ?? null;
            $links = Accounts::linksFor($uid);
            if ($provider === null || !isset($links[$provider['id']])) {
                Http::error('That sign-in is not linked to your account', 404);
            }
            $hash = (string) Database::scalar('SELECT password_hash FROM users WHERE id = ? AND tenant_id = @tenant', [$uid]);
            $password = Accounts::hasPassword($hash) && (Providers::passwordLogin() || Auth::isSuperAdmin());
            if (!$password && !Accounts::hasEnabledLink($uid, (int) $links[$provider['id']]['id'])) {
                Http::error('This is your only way to sign in, so it cannot be unlinked. Ask an administrator.', 409);
            }
            Accounts::unlink((int) $links[$provider['id']]['id']);
            Audit::log($uid, $username, 'auth.sso_unlinked', $username, ['provider' => $slug, 'by' => 'user']);
        });
        Http::json(['ok' => true]);
    }

    // ----- the organisation's providers (admin role) -----

    private function reauthAdmin(): void
    {
        Auth::requireAdmin();
        Reauth::require((int) Auth::id(), (int) Auth::homeTenantId(), (string) Auth::username());
    }

    private function providerOr404(string $id): array
    {
        return Providers::find((int) $id) ?? Http::error('Provider not found', 404);
    }

    private static function overview(): array
    {
        $providers = [];
        foreach (Providers::all() as $p) {
            $providers[] = Providers::view($p) + ['redirect_uris' => SignIn::redirectUris($p['slug'])];
        }
        $callbacks = SignIn::redirectUris('{name}');
        return [
            'password_login' => Settings::bool(Providers::PASSWORD_SETTING, true),
            'password_login_effective' => Providers::passwordLogin(),
            'providers' => $providers,
            'types' => array_map(static fn (string $t, array $v): array => ['type' => $t, 'name' => $t === 'oidc' ? 'Other (OpenID Connect)' : $v['name'], 'scopes' => $v['scopes']], array_keys(Providers::TYPES), Providers::TYPES),
            'roles' => Providers::ROLES,
            'callbacks' => $callbacks,
            'sealing_problem' => Sealer::problem(),
        ];
    }

    /** GET /api/settings/sso: the providers (secrets only as has_secret) and the password switch. */
    public function settings(): void
    {
        Auth::requireAdmin();
        Http::json(self::overview());
    }

    /**
     * PUT /api/settings/sso {password_login, password}: whether passwords and passkeys sign in.
     * Off needs an enabled provider that the admin (super-admins excepted) is linked to, so nobody
     * locks themselves out.
     */
    public function saveSettings(): void
    {
        $this->reauthAdmin();
        $on = Http::input('password_login');
        if (!is_bool($on)) {
            Http::error('password_login is true or false', 400);
        }
        if (!$on && !Providers::enabled()) {
            Http::error('Enable a provider before switching password sign-in off', 409);
        }
        if (!$on && !Auth::isSuperAdmin() && !Accounts::hasEnabledLink((int) Auth::id())) {
            Http::error('Link your own account to an enabled provider on your Security page first, so you do not lock yourself out', 409);
        }
        if ($on !== Settings::bool(Providers::PASSWORD_SETTING, true)) {
            Settings::set(Providers::PASSWORD_SETTING, $on ? 'true' : 'false');
            Audit::log(Auth::id(), Auth::username(), 'settings_sso.update', 'Single sign-on', ['password_login' => $on]);
        }
        Http::json(self::overview());
    }

    /** POST /api/settings/sso/providers {type, ..., password}. */
    public function create(): void
    {
        $this->reauthAdmin();
        $this->saveProvider(null);
    }

    /** PUT /api/settings/sso/providers/{id} {..., password}. */
    public function update(string $id): void
    {
        Auth::requireAdmin();
        $this->providerOr404($id);
        $this->reauthAdmin();
        $this->saveProvider((int) $id);
    }

    private function saveProvider(?int $id): never
    {
        try {
            $r = Providers::save(Http::body(), $id);
        } catch (\InvalidArgumentException $e) {
            Http::error($e->getMessage(), 400);
        }
        if ($id === null || $r['changes']) {
            Audit::log(Auth::id(), Auth::username(), $id === null ? 'settings_sso.provider_add' : 'settings_sso.provider_update', (string) $r['provider']['slug'], ['type' => $r['provider']['type']] + $r['changes']);
        }
        Http::json(['id' => $r['provider']['id'], 'unlinked' => $r['unlinked']] + self::overview(), $id === null ? 201 : 200);
    }

    /** DELETE /api/settings/sso/providers/{id} {password}: with its account links; sessions opened through it end. */
    public function destroy(string $id): void
    {
        Auth::requireAdmin();
        $provider = $this->providerOr404($id);
        $this->reauthAdmin();
        $links = Providers::view($provider)['links'];
        Providers::delete($provider['id']);
        Audit::log(Auth::id(), Auth::username(), 'settings_sso.provider_delete', $provider['slug'], ['type' => $provider['type'], 'unlinked' => $links]);
        Http::json(self::overview());
    }

    /** POST /api/settings/sso/providers/{id}/test: fetches the discovery document and the signing keys. */
    public function test(string $id): void
    {
        Auth::requireAdmin();
        $provider = $this->providerOr404($id);
        $uid = (string) Auth::id();
        $retry = Throttle::lockedFor('sso-test-user', $uid);
        if ($retry > 0) {
            Http::error('Too many tests; try again in ' . Throttle::minutes($retry) . ' min.', 429);
        }
        Throttle::fail('sso-test-user', $uid);
        if ($provider['issuer'] === '') {
            Http::error('Enter the issuer first', 409);
        }
        $client = new Client($provider);
        try {
            if (Providers::secret($provider) === null) {
                throw new SsoError('provider', 'The stored client secret cannot be decrypted; enter it again');
            }
            $client->forget();
            $meta = $client->metadata();
            $keys = $provider['type'] === 'github' ? null : count($client->keys());
            if ($keys === 0) {
                throw new SsoError('provider', 'The provider publishes no signing keys');
            }
        } catch (SsoError $e) {
            Http::json(['ok' => false, 'error' => $e->getMessage()], 502);
        }
        Http::json(['ok' => true, 'keys' => $keys, 'authorization_host' => parse_url((string) $meta['authorization_endpoint'], PHP_URL_HOST)]);
    }

    /** GET /api/settings/sso/providers/{id}/links: the accounts linked to it. */
    public function links(string $id): void
    {
        Auth::requireAdmin();
        Http::json(['links' => Accounts::linksOf($this->providerOr404($id)['id'])]);
    }

    /** DELETE /api/settings/sso/providers/{id}/links/{link}: unlinks one account; its sessions through the provider end. */
    public function destroyLink(string $id, string $linkId): void
    {
        Auth::requireAdmin();
        $provider = $this->providerOr404($id);
        $link = array_column(Accounts::linksOf($provider['id']), null, 'id')[(int) $linkId] ?? Http::error('Link not found', 404);
        UserController::guardSuperAdmin((array) Database::get('SELECT is_super_admin FROM users WHERE id = ? AND tenant_id = @tenant', [$link['user_id']]));
        Accounts::unlink($link['id']);
        Audit::log(Auth::id(), Auth::username(), 'auth.sso_unlinked', (string) $link['username'], ['provider' => $provider['slug'], 'by' => 'admin']);
        Http::json(['ok' => true]);
    }
}
