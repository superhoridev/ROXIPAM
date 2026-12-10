<?php

namespace App\Controllers;

use App\Support\AppKey;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Branding;
use App\Support\Database;
use App\Support\Http;
use App\Support\Login;
use App\Support\Passkeys;
use App\Support\Scoped;
use App\Support\Tenant;
use App\Support\Throttle;
use App\Support\Totp;
use App\Support\TwoFactor;
use chillerlan\QRCode\Common\EccLevel;
use chillerlan\QRCode\Output\QROutputInterface;
use chillerlan\QRCode\QRCode;
use chillerlan\QRCode\QROptions;

/**
 * The signed-in user's own sign-in factors (the Security page), passwordless passkey sign-in,
 * the second step of a pending sign-in, and an admin's 2FA reset of a user in their tenant.
 * A user's factors live in their home tenant, which for a super-admin acting in another tenant is
 * not the acting one, so the self-service endpoints always work on (Auth::id(), home tenant).
 */
final class SecurityController
{
    /** @return array{0: int, 1: int, 2: string} user id, home tenant, username */
    private function self(): array
    {
        Auth::requireAuth();
        if (Auth::viaApiKey()) {
            Http::error('Sign-in factors are managed from a browser session, not with an API key', 403);
        }
        return [(int) Auth::id(), (int) Auth::homeTenantId(), (string) Auth::username()];
    }

    /** Re-authentication for sensitive changes: the current password, throttled like a sign-in. */
    private function reauth(int $uid, int $tid, string $username): void
    {
        $retry = Login::passwordLockedFor($username);
        if ($retry > 0) {
            Http::error('Too many attempts. Try again in ' . Throttle::minutes($retry) . ' minute(s).', 429);
        }
        $password = (string) Http::input('password', '');
        $hash = Tenant::run($tid, static fn () => Database::scalar('SELECT password_hash FROM users WHERE id = ? AND tenant_id = @tenant', [$uid]));
        if ($password === '' || !is_string($hash) || !password_verify($password, $hash)) {
            Login::recordPasswordFailure($username);
            Tenant::run($tid, static fn () => Audit::log($uid, $username, 'auth.reauth_failed', $username, ['ip' => Http::ip()]));
            Http::error('Current password is incorrect', 403);
        }
    }

    private function audit(int $tid, string $action, string $target, mixed $details = ''): void
    {
        [$uid, $username] = [(int) Auth::id(), (string) Auth::username()];
        Tenant::run($tid, static fn () => Audit::log($uid, $username, $action, $target, $details));
    }

    public function status(): void
    {
        [$uid, $tid] = $this->self();
        Http::json(TwoFactor::status($uid, $tid) + ['passkeys_here' => Passkeys::supportedHere(), 'domain' => Passkeys::rpId()]);
    }

    public function totpSetup(): void
    {
        [$uid, $tid, $username] = $this->self();
        if (!AppKey::available()) {
            Http::error('Authenticator apps are unavailable: the server has no APP_KEY. Ask the administrator to run database/migrate.php.', 503);
        }
        if (TwoFactor::totpEnabled($uid, $tid)) {
            Http::error('An authenticator app is already set up. Turn it off first to set up a new one.', 409);
        }
        $secret = TwoFactor::beginTotp($uid, $tid);
        $issuer = (string) (Branding::all()['site_name'] ?? 'ROXIPAM');
        $uri = Totp::uri($secret, $username . '@' . Passkeys::rpId(), $issuer);
        $qr = (new QRCode(new QROptions([
            'outputType' => QROutputInterface::MARKUP_SVG,
            'eccLevel' => EccLevel::M,
            'outputBase64' => true,
            'addQuietzone' => true,
            'svgUseFillAttributes' => true,
            'drawLightModules' => true,
        ])))->render($uri);
        Http::json(['secret' => implode(' ', str_split($secret, 4)), 'uri' => $uri, 'qr' => $qr]);
    }

    public function totpEnable(): void
    {
        [$uid, $tid, $username] = $this->self();
        $codes = TwoFactor::confirmTotp($uid, $tid, (string) Http::input('code', ''));
        if ($codes === null) {
            Http::error('That code does not match. Check the time on your phone and try the next code.', 400);
        }
        $this->audit($tid, 'auth.totp_enabled', $username);
        Http::json(['ok' => true, 'recovery_codes' => $codes]);
    }

    public function totpDisable(): void
    {
        [$uid, $tid, $username] = $this->self();
        $this->reauth($uid, $tid, $username);
        if (!TwoFactor::disableTotp($uid, $tid)) {
            Http::error('No authenticator app is set up', 409);
        }
        $this->audit($tid, 'auth.totp_disabled', $username);
        Http::json(['ok' => true]);
    }

    public function recoveryCodes(): void
    {
        [$uid, $tid, $username] = $this->self();
        $this->reauth($uid, $tid, $username);
        if (!TwoFactor::totpEnabled($uid, $tid)) {
            Http::error('Recovery codes come with an authenticator app; set one up first', 409);
        }
        $codes = TwoFactor::newRecoveryCodes($uid, $tid);
        $this->audit($tid, 'auth.recovery_codes_regenerated', $username);
        Http::json(['recovery_codes' => $codes]);
    }

    public function passkeys(): void
    {
        [$uid, $tid] = $this->self();
        Http::json(['domain' => Passkeys::rpId(), 'supported' => Passkeys::supportedHere(), 'passkeys' => Passkeys::list($uid, $tid)]);
    }

    public function passkeyCreateOptions(): void
    {
        [$uid, $tid, $username] = $this->self();
        if (!Passkeys::supportedHere()) {
            Http::error('Passkeys need HTTPS', 400);
        }
        Http::json(Passkeys::createOptions($uid, $tid, $username));
    }

    public function passkeyRegister(): void
    {
        [$uid, $tid, $username] = $this->self();
        $name = Passkeys::cleanName(Http::input('name'));
        try {
            $id = Passkeys::register($uid, $tid, Http::body(), $name);
        } catch (\RuntimeException $e) {
            $this->audit($tid, 'auth.passkey_register_failed', $username, ['domain' => Passkeys::rpId(), 'reason' => $e->getMessage()]);
            Http::error($e->getMessage(), 400);
        }
        $this->audit($tid, 'auth.passkey_registered', $username, ['id' => $id, 'name' => $name, 'domain' => Passkeys::rpId()]);
        Http::json(['id' => $id, 'name' => $name, 'domain' => Passkeys::rpId()], 201);
    }

    private function ownPasskey(string $id, int $uid, int $tid): array
    {
        $row = Tenant::run($tid, static fn () => Database::get(
            'SELECT id, name, rp_id FROM webauthn_credentials WHERE id = ? AND user_id = ? AND tenant_id = @tenant',
            [$id, $uid]
        ));
        return $row ?? Http::error('Passkey not found', 404);
    }

    public function passkeyRename(string $id): void
    {
        [$uid, $tid, $username] = $this->self();
        $row = $this->ownPasskey($id, $uid, $tid);
        $name = Passkeys::cleanName(Http::input('name'));
        Tenant::run($tid, static fn () => Database::run('UPDATE webauthn_credentials SET name = ? WHERE id = ? AND user_id = ? AND tenant_id = @tenant', [$name, $row['id'], $uid]));
        $this->audit($tid, 'auth.passkey_renamed', $username, ['id' => (int) $row['id'], 'from' => $row['name'], 'to' => $name, 'domain' => $row['rp_id']]);
        Http::json(['ok' => true, 'name' => $name]);
    }

    public function passkeyDelete(string $id): void
    {
        [$uid, $tid, $username] = $this->self();
        $row = $this->ownPasskey($id, $uid, $tid);
        Tenant::run($tid, static fn () => Database::run('DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ? AND tenant_id = @tenant', [$row['id'], $uid]));
        $this->audit($tid, 'auth.passkey_deleted', $username, ['id' => (int) $row['id'], 'name' => $row['name'], 'domain' => $row['rp_id']]);
        Http::json(['ok' => true]);
    }

    /** Anonymous: options for a passwordless sign-in. XHR only, like the rest of the API. */
    public function passkeyLoginOptions(): void
    {
        $this->requireXhr();
        if (!Passkeys::supportedHere()) {
            Http::error('Passkeys need HTTPS', 400);
        }
        Http::json(Passkeys::getOptions());
    }

    /**
     * Anonymous: a passwordless sign-in. Every refusal (unknown passkey, a passkey of another
     * domain, a user of another tenant, a bad signature) gets the same 'Invalid credentials' as a
     * wrong password; the reason goes to the audit log only.
     */
    public function passkeyLogin(): void
    {
        $this->requireXhr();
        $ip = Http::ip();
        $retry = Throttle::blocked([['passkey-ip', $ip]]);
        if ($retry > 0) {
            Http::error('Too many attempts. Try again in ' . Throttle::minutes($retry) . ' minute(s).', 429);
        }
        [$cred, $reason] = Passkeys::verifyAssertion(Http::body());
        $owner = $cred !== null ? (string) $cred['user_id'] : null;
        if ($owner !== null) {
            $retry = Throttle::blocked([['passkey-user-ip', Throttle::pair($owner, $ip)]]);
            if ($retry > 0) {
                Http::error('Too many attempts. Try again in ' . Throttle::minutes($retry) . ' minute(s).', 429);
            }
        }
        $user = null;
        if ($reason === null) {
            $user = Tenant::system(static fn () => Database::get('SELECT * FROM users WHERE id = ?', [$cred['user_id']]));
            $reason = $user === null || (int) $user['tenant_id'] !== (int) $cred['tenant_id'] ? 'unknown' : Auth::gate($user, 'passkey');
        }
        if ($reason !== null) {
            $ipLocked = Throttle::fail('passkey-ip', $ip);
            $pairLocked = $owner !== null && Throttle::fail('passkey-user-ip', Throttle::pair($owner, $ip));
            $signal = $owner !== null && Throttle::fail('passkey-user', $owner);
            $details = ['ip' => $ip, 'host' => Branding::currentDomain(), 'reason' => $reason] + ($ipLocked || $pairLocked ? ['locked' => true, 'by' => $pairLocked ? 'user+address' : 'address'] : []);
            if ($cred !== null) {
                $name = $user['username'] ?? Tenant::system(static fn () => Database::scalar('SELECT username FROM users WHERE id = ?', [$cred['user_id']]));
                Tenant::run((int) $cred['tenant_id'], static function () use ($cred, $name, $reason, $details, $signal): void {
                    $username = is_string($name) ? $name : null;
                    Audit::log((int) $cred['user_id'], $username, $reason === 'counter' ? 'auth.passkey_clone_warning' : 'auth.passkey_failed', (string) $cred['name'], $details + ['passkey' => (int) $cred['id'], 'domain' => $cred['rp_id']]);
                    if ($signal) {
                        Audit::log((int) $cred['user_id'], $username, 'auth.passkey_suspicious', (string) $cred['name'], $details + ['failures' => Throttle::LIMITS['passkey-user'][0], 'window' => Throttle::LIMITS['passkey-user'][1]]);
                    }
                });
                if ($signal) {
                    error_log("roxipam: passkey user {$owner} reached " . Throttle::LIMITS['passkey-user'][0] . " failed passkey sign-ins in 15 minutes (latest from {$ip})");
                }
                Throttle::softDelay('passkey-user', $owner);
            } else {
                Tenant::system(static fn () => Audit::log(null, null, 'auth.passkey_failed', '', $details));
            }
            if ($reason === 'suspended') {
                Http::error('This organisation is suspended', 403);
            }
            Http::error('Invalid credentials', 401);
        }
        Throttle::clear('passkey-user-ip', Throttle::pair($owner, $ip));
        Login::complete($user, 'passkey', 'passkey');
        Audit::log((int) $user['id'], (string) $user['username'], 'auth.passkey_used', (string) $cred['name'], ['passkey' => (int) $cred['id'], 'domain' => $cred['rp_id']]);
        Http::json(['ok' => true, 'next' => '/']);
    }

    /** Anonymous with a pending sign-in: the second step as JSON ({code} or {recovery_code}). */
    public function secondFactor(): void
    {
        $this->requireXhr();
        $recovery = trim((string) Http::input('recovery_code', ''));
        $r = Login::secondFactor($recovery !== '' ? $recovery : (string) Http::input('code', ''), $recovery !== '' ? 'recovery' : 'totp');
        match ($r['status']) {
            'ok' => Http::json(['id' => Auth::id(), 'username' => Auth::username(), 'role' => Auth::role(), 'group_id' => Auth::groupId(), 'next' => $r['next']]),
            'locked' => Http::error('Too many attempts. Try again in ' . Throttle::minutes((int) $r['retry']) . ' minute(s).', 429),
            'expired' => Http::error('The sign-in expired. Start again.', 401),
            'suspended' => Http::error('This organisation is suspended', 403),
            'invalid' => Http::error('Invalid credentials', 401),
            'unreadable' => Http::error('Authenticator codes cannot be checked right now. Use a recovery code.', 401),
            default => Http::error('Invalid code', 401),
        };
    }

    /** An admin resets a user's 2FA in the acting tenant: TOTP, recovery codes and passkeys. */
    public function adminReset(string $id): void
    {
        Auth::requireAdmin();
        $target = Scoped::findOr404('users', $id, 'User');
        UserController::guardSuperAdmin($target);
        $removed = TwoFactor::reset((int) $target['id']);
        Audit::log(Auth::id(), Auth::username(), 'auth.2fa_reset', $target['username'], $removed);
        Http::json(['ok' => true, 'removed' => $removed]);
    }

    private function requireXhr(): void
    {
        if (Http::header('X-Requested-With') !== 'XMLHttpRequest') {
            Http::error('Direct API access is not allowed', 403);
        }
    }
}
