<?php

namespace App\Controllers;

use App\Support\AppKey;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Branding;
use App\Support\Database;
use App\Support\EmailTwoFactor;
use App\Support\EmailVerification;
use App\Support\Http;
use App\Support\Login;
use App\Support\Passkeys;
use App\Support\Reauth;
use App\Support\Scoped;
use App\Support\Sessions;
use App\Support\SignInPolicy;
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

    /**
     * Re-authentication for sensitive changes: the current password, throttled like a sign-in. A
     * session that must set up its second step before anything else and typed the password moments ago
     * or came from their provider (Login::complete) is not asked again.
     */
    private function reauth(int $uid, int $tid, string $username): void
    {
        if (self::freshSetup($uid)) {
            return;
        }
        Reauth::require($uid, $tid, $username);
    }

    private static function freshSetup(int $uid): bool
    {
        return Auth::policyState()['status'] === 'setup' && Reauth::granted('second-step', $uid);
    }

    private function audit(int $tid, string $action, string $target, mixed $details = ''): void
    {
        [$uid, $username] = [(int) Auth::id(), (string) Auth::username()];
        Tenant::run($tid, static fn () => Audit::log($uid, $username, $action, $target, $details));
    }

    public function status(): void
    {
        [$uid, $tid] = $this->self();
        $email = EmailTwoFactor::status($uid, $tid);
        $email['refusal'] = $email['enabled'] ? null : EmailTwoFactor::refusal($uid, $tid);
        Http::json(TwoFactor::status($uid, $tid) + ['passkeys_here' => Passkeys::supportedHere(), 'domain' => Passkeys::rpId(), 'email' => $email,
            'policy' => ['required' => Auth::policyState()['required'], 'setup_required' => Auth::policyState()['status'] === 'setup',
                'deadline' => Auth::policyState()['deadline'] === null ? null : gmdate('Y-m-d H:i:s', Auth::policyState()['deadline']),
                'email_allowed' => SignInPolicy::of($tid)['email']],
            'password_needed' => !self::freshSetup($uid), 'sso_session' => isset($_SESSION['sso'])]);
    }

    /**
     * PUT /api/auth/email {email, password}: sets (or with an empty email removes) the user's own
     * address. It starts unverified, earlier links and codes stop working, email sign-in codes turn
     * off, and a verification link is mailed when the server can send mail.
     */
    public function setEmail(): void
    {
        [$uid, $tid, $username] = $this->self();
        $this->reauth($uid, $tid, $username);
        $raw = Http::input('email', '');
        $address = is_string($raw) ? trim($raw) : null;
        if ($address === null || ($address !== '' && !EmailVerification::validAddress($address))) {
            Http::error('Enter a valid email address (at most 191 characters), or leave it empty to remove it', 400);
        }
        $before = EmailVerification::state($uid, $tid)['email'];
        $r = EmailVerification::setAddress($uid, $tid, $address === '' ? null : $address);
        if ($r['changed']) {
            $this->audit($tid, 'auth.email_changed', $username, ['from' => $before, 'to' => $address === '' ? null : $address, 'email_2fa_off' => $r['email_2fa_off']]);
        }
        $sent = $address !== '' && $r['changed'] ? $this->sendVerification($uid, $tid, $username) : null;
        Http::json(['ok' => true, 'changed' => $r['changed'], 'email_2fa_off' => $r['email_2fa_off'], 'verification' => $sent, 'email' => EmailTwoFactor::status($uid, $tid)]);
    }

    /** POST /api/auth/email/verify: mails a new verification link to the user's own unverified address. */
    public function resendVerification(): void
    {
        [$uid, $tid, $username] = $this->self();
        $sent = $this->sendVerification($uid, $tid, $username);
        $code = match ($sent['status']) {
            'sent' => 200,
            'cooldown', 'limited' => 429,
            'failed' => 502,
            default => 409,
        };
        Http::json(['ok' => $code === 200] + $sent + ($code !== 200 ? ['error' => $sent['message']] : []), $code);
    }

    /** @return array{status: string, retry?: int, message: string} */
    private function sendVerification(int $uid, int $tid, string $username): array
    {
        $r = EmailVerification::send($uid, $tid);
        $message = match ($r['status']) {
            'sent' => 'A verification link was sent to ' . $r['address'] . '. Open it while signed in to confirm the address.',
            'none' => 'There is no email address on your account',
            'verified' => 'Your address is already verified',
            'not_configured' => 'This server cannot send mail yet, so the address stays unverified; an admin sets up mail under Settings > Mail',
            'cooldown' => 'A link was sent moments ago; ask again in ' . (int) $r['retry'] . ' s',
            'limited' => 'Too many links were sent; try again in ' . Throttle::minutes((int) $r['retry']) . ' minute(s)',
            default => 'The link could not be sent right now; try again later, or ask an admin to check Settings > Mail',
        };
        if ($r['status'] === 'sent') {
            $this->audit($tid, 'auth.email_verification_sent', $username, ['to' => $r['address']]);
        } elseif ($r['status'] === 'failed') {
            $this->audit($tid, 'auth.email_verification_failed', $username, ['to' => $r['address'], 'category' => $r['error']->category, 'error' => $r['error']->getMessage()]);
        } elseif ($r['status'] === 'limited') {
            $this->audit($tid, 'auth.email_verification_limited', $username, ['to' => $r['address'], 'retry' => (int) $r['retry']]);
        }
        $out = ['status' => $r['status'], 'message' => $message];
        if (isset($r['retry'])) {
            $out['retry'] = (int) $r['retry'];
        }
        return $out;
    }

    /** POST /api/auth/email-2fa/enable {password}: email codes on (refused with TOTP, a passkey or an unverified address); new recovery codes. */
    public function emailTwoFactorEnable(): void
    {
        [$uid, $tid, $username] = $this->self();
        $this->reauth($uid, $tid, $username);
        try {
            $codes = EmailTwoFactor::enable($uid, $tid);
        } catch (\DomainException $e) {
            Http::error($e->getMessage(), 409);
        }
        Auth::secondStepProven();
        $this->audit($tid, 'auth.email_2fa_enabled', $username, ['to' => EmailTwoFactor::mask((string) EmailVerification::state($uid, $tid)['email'])]);
        Http::json(['ok' => true, 'recovery_codes' => $codes]);
    }

    /** POST /api/auth/email-2fa/disable {password}: email codes off; recovery codes go too unless an authenticator app is on. */
    public function emailTwoFactorDisable(): void
    {
        [$uid, $tid, $username] = $this->self();
        $this->reauth($uid, $tid, $username);
        if (!EmailTwoFactor::disable($uid, $tid)) {
            Http::error('Email sign-in codes are not on', 409);
        }
        $this->audit($tid, 'auth.email_2fa_disabled', $username, ['reason' => 'turned off by the user']);
        Http::json(['ok' => true]);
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
        $this->reauth($uid, $tid, $username);
        Reauth::grant('totp', $uid);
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
        Reauth::requireGrant('totp', $uid);
        $codes = TwoFactor::confirmTotp($uid, $tid, (string) Http::input('code', ''));
        if ($codes === null) {
            Http::error('That code does not match. Check the time on your phone and try the next code.', 400);
        }
        Reauth::consume('totp');
        Auth::secondStepProven();
        $this->audit($tid, 'auth.totp_enabled', $username);
        EmailTwoFactor::supersede($uid, $tid, $username, 'an authenticator app');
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
        if (!TwoFactor::totpEnabled($uid, $tid) && !EmailTwoFactor::active($uid, $tid)) {
            Http::error('Recovery codes come with an authenticator app or email sign-in codes; turn one on first', 409);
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
        $this->reauth($uid, $tid, $username);
        Reauth::grant('passkey', $uid);
        Http::json(Passkeys::createOptions($uid, $tid, $username));
    }

    public function passkeyRegister(): void
    {
        [$uid, $tid, $username] = $this->self();
        Reauth::requireGrant('passkey', $uid);
        Reauth::consume('passkey');
        $name = Passkeys::cleanName(Http::input('name'));
        try {
            $id = Passkeys::register($uid, $tid, Http::body(), $name);
        } catch (\PDOException $e) {
            throw $e;
        } catch (\RuntimeException $e) {
            $this->audit($tid, 'auth.passkey_register_failed', $username, ['domain' => Passkeys::rpId(), 'reason' => $e->getMessage()]);
            Http::error($e->getMessage(), 400);
        }
        Auth::secondStepProven();
        $this->audit($tid, 'auth.passkey_registered', $username, ['id' => $id, 'name' => $name, 'domain' => Passkeys::rpId()]);
        EmailTwoFactor::supersede($uid, $tid, $username, 'a passkey');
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
     * wrong password; the reason goes to the audit log only. It is also the second step of a pending
     * single sign-on of the same user (Login::stepAfterSso), which then counts as the sign-in.
     */
    public function passkeyLogin(): void
    {
        $this->requireXhr();
        $ip = Http::ip();
        $net = Throttle::address($ip);
        $retry = Throttle::blocked([['passkey-ip', $net]]);
        if ($retry > 0) {
            Http::error('Too many attempts. Try again in ' . Throttle::minutes($retry) . ' minute(s).', 429);
        }
        [$cred, $reason] = Passkeys::verifyAssertion(Http::body());
        $owner = $cred !== null ? (string) $cred['user_id'] : null;
        if ($owner !== null) {
            $retry = Throttle::blocked([['passkey-user-ip', Throttle::pair($owner, $net)]]);
            if ($retry > 0) {
                Http::error('Too many attempts. Try again in ' . Throttle::minutes($retry) . ' minute(s).', 429);
            }
        }
        $pending = Login::pending();
        $second = $owner !== null && ($pending['method'] ?? '') === 'passkey' && (int) $pending['user_id'] === (int) $owner;
        $user = null;
        if ($reason === null) {
            $user = Tenant::system(static fn () => Database::get('SELECT * FROM users WHERE id = ?', [$cred['user_id']]));
            $reason = $user === null || (int) $user['tenant_id'] !== (int) $cred['tenant_id'] ? 'unknown' : Auth::gate($user, $second ? 'sso' : 'passkey');
        }
        if ($reason !== null) {
            $ipLocked = Throttle::fail('passkey-ip', $net);
            $pairLocked = $owner !== null && Throttle::fail('passkey-user-ip', Throttle::pair($owner, $net));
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
        Throttle::clear('passkey-user-ip', Throttle::pair($owner, $net));
        if (!$second) {
            Login::complete($user, 'passkey', 'passkey');
        } elseif (Login::completePending($pending, $user, 'passkey') !== 'ok') {
            Http::error('Invalid credentials', 401);
        }
        Audit::log((int) $user['id'], (string) $user['username'], 'auth.passkey_used', (string) $cred['name'], ['passkey' => (int) $cred['id'], 'domain' => $cred['rp_id']]);
        Http::json(['ok' => true, 'next' => $second ? $pending['next'] : '/']);
    }

    /** Anonymous with a pending sign-in: the second step as JSON ({code} or {recovery_code}). */
    public function secondFactor(): void
    {
        $this->requireXhr();
        $recovery = trim((string) Http::input('recovery_code', ''));
        $r = Login::secondFactor($recovery !== '' ? $recovery : (string) Http::input('code', ''), $recovery !== '' ? 'recovery' : 'code');
        match ($r['status']) {
            'ok' => Http::json(['id' => Auth::id(), 'username' => Auth::username(), 'role' => Auth::role(), 'group_id' => Auth::groupId(), 'next' => $r['next']]),
            'locked' => Http::error('Too many attempts. Try again in ' . Throttle::minutes((int) $r['retry']) . ' minute(s).', 429),
            'expired' => Http::error('The sign-in expired. Start again.', 401),
            'suspended' => Http::error('This organisation is suspended', 403),
            'invalid' => Http::error('Invalid credentials', 401),
            'unreadable' => Http::error('Authenticator codes cannot be checked right now. Use a recovery code.', 401),
            'code_expired' => Http::error('That code expired, was replaced or was tried too often. Send a new code.', 401),
            default => Http::error('Invalid code', 401),
        };
    }

    /** Anonymous with a pending email sign-in: POST /api/auth/2fa/resend sends a new code (cooldown and limits apply). */
    public function secondFactorResend(): void
    {
        $this->requireXhr();
        $p = Login::pending();
        if ($p === null) {
            Http::error('The sign-in expired. Start again.', 401);
        }
        if (($p['method'] ?? '') !== 'email') {
            Http::error('This sign-in does not use emailed codes', 409);
        }
        $r = EmailTwoFactor::issue($p);
        $_SESSION['mfa']['sent'] = $r;
        if ($r['status'] === 'sent') {
            $_SESSION['mfa']['expires'] = time() + EmailTwoFactor::TTL;
        }
        match ($r['status']) {
            'sent' => Http::json(['ok' => true, 'expires_in' => EmailTwoFactor::TTL]),
            'cooldown', 'limited' => Http::json(['error' => 'Wait before asking for another code', 'retry' => (int) $r['retry']], 429),
            'failed' => Http::json(['error' => 'The code could not be sent right now. Try again shortly, or use a recovery code.'], 502),
            default => Http::error('Email codes are not available for this sign-in', 409),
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

    /** GET /api/auth/sessions: the browsers the user is signed in on. */
    public function sessions(): void
    {
        [$uid, $tid] = $this->self();
        Http::json(['sessions' => Sessions::all($uid, $tid)]);
    }

    /** DELETE /api/auth/sessions/{id}: signs one of the user's other browsers out. */
    public function sessionRevoke(string $id): void
    {
        [$uid, $tid, $username] = $this->self();
        foreach (Sessions::all($uid, $tid) as $s) {
            if ($s['id'] === (int) $id && $s['current']) {
                Http::error('This is the session you are using: sign out instead', 409);
            }
        }
        $s = Sessions::revoke($uid, $tid, (int) $id) ?? Http::error('Session not found', 404);
        $this->audit($tid, 'auth.session_revoked', $username, ['session' => $s['id'], 'device' => $s['device'], 'session_ip' => $s['ip'], 'ip' => Http::ip()]);
        Http::json(['ok' => true]);
    }

    /** DELETE /api/auth/sessions: signs every other browser of the user out. */
    public function sessionsRevokeOthers(): void
    {
        [$uid, $tid, $username] = $this->self();
        $n = Sessions::revokeOthers($uid, $tid);
        $this->audit($tid, 'auth.sessions_revoked', $username, ['sessions' => $n, 'ip' => Http::ip()]);
        Http::json(['ok' => true, 'revoked' => $n]);
    }

    /** The user of an admin's session route: in the acting tenant, and a super-admin only for a super-admin. */
    private function managedUser(string $id): array
    {
        Auth::requireAdmin();
        $target = Scoped::findOr404('users', $id, 'User');
        UserController::guardSuperAdmin($target);
        return $target;
    }

    public function adminSessions(string $id): void
    {
        $target = $this->managedUser($id);
        Http::json(['sessions' => Sessions::all((int) $target['id'], Tenant::id())]);
    }

    public function adminSessionRevoke(string $id, string $sessionId): void
    {
        $target = $this->managedUser($id);
        $s = Sessions::revoke((int) $target['id'], Tenant::id(), (int) $sessionId) ?? Http::error('Session not found', 404);
        Audit::log(Auth::id(), Auth::username(), 'auth.session_revoked', $target['username'], ['session' => $s['id'], 'device' => $s['device'], 'session_ip' => $s['ip'], 'admin' => Auth::username()]);
        Http::json(['ok' => true]);
    }

    /** Signs the user out everywhere (an admin doing this to their own account keeps the session in use). */
    public function adminSessionsRevoke(string $id): void
    {
        $target = $this->managedUser($id);
        $n = Sessions::revokeOthers((int) $target['id'], Tenant::id());
        Audit::log(Auth::id(), Auth::username(), 'auth.sessions_revoked', $target['username'], ['sessions' => $n, 'admin' => Auth::username()]);
        Http::json(['ok' => true, 'revoked' => $n]);
    }

    private function requireXhr(): void
    {
        if (Http::header('X-Requested-With') !== 'XMLHttpRequest') {
            Http::error('Direct API access is not allowed', 403);
        }
    }
}
