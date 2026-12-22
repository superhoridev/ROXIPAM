<?php

namespace App\Controllers;

use App\Sso\SignIn;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Branding;
use App\Support\Docs;
use App\Support\Csrf;
use App\Support\EmailTwoFactor;
use App\Support\EmailVerification;
use App\Support\Http;
use App\Support\Login;
use App\Support\Passkeys;
use App\Support\Scope;
use App\Support\SignInPolicy;
use App\Support\Tenant;
use App\Support\Throttle;

final class FrontendController
{
    private function shell(string $view, string $title, string $activeNav, ?string $script, array $data = []): void
    {
        if (!Auth::check()) {
            header('Location: /login');
            exit;
        }
        $user = Auth::user() ?? ['username' => Auth::username() ?? 'user', 'role' => Auth::role()];
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = $title . ' - ' . $branding['site_name'];

        $content = render('app/' . $view, $data);
        echo render('app/layout', [
            'pageTitle' => $title,
            'activeNav' => $activeNav,
            'content'   => $content,
            'pageScript' => $script,
            'user'      => $user,
            'branding'  => $branding,
            'payload'   => $payload,
        ]);
        exit;
    }

    private function requireAdmin(): void
    {
        if (Auth::role() !== 'admin') {
            header('Location: /');
            exit;
        }
    }

    private function requireSuperAdmin(): void
    {
        if (!Auth::isSuperAdmin()) {
            header('Location: /');
            exit;
        }
    }

    private function blockClient(): void
    {
        if (Scope::isClient()) {
            header('Location: /');
            exit;
        }
    }

    private function requirePage(string $resource): void
    {
        if (!\App\Support\Acl::can($resource, 'read')) {
            header('Location: /');
            exit;
        }
    }

    public function login(): void
    {
        if (Auth::check()) {
            header('Location: /');
            exit;
        }
        Login::cancelPending();
        $next = Login::safeNext((string) ($_GET['next'] ?? '/'));
        $sso = SsoController::takeNotice();
        if ($sso !== null && !$sso['ok']) {
            $this->renderLogin($sso['text'], '', null, 200, $next);
        }
        $notice = isset($_GET['expired']) ? 'The sign-in expired. Enter your password again.' : (str_starts_with($next, '/verify-email') ? 'Sign in to confirm your email address.' : null);
        if (!empty($_SESSION['second_step_notice'])) {
            unset($_SESSION['second_step_notice']);
            $notice = 'Your organisation requires two-factor sign-in. Sign in again with your second step.';
        }
        $this->renderLogin(null, '', $notice, 200, $next);
    }

    /**
     * The /login form posts here as a plain form submission, so password managers see a normal
     * login: the page navigates away (303) on success and comes back with the form on failure.
     */
    public function loginSubmit(): void
    {
        $username = trim((string) ($_POST['username'] ?? ''));
        $password = (string) ($_POST['password'] ?? '');
        $next = Login::safeNext((string) ($_POST['next'] ?? '/'));
        if (!Csrf::valid($_POST['csrf'] ?? null)) {
            $this->renderLogin('The page expired. Sign in again.', $username, null, 400, $next);
        }
        if ($username === '' || $password === '') {
            $this->renderLogin('Username and password required', $username, null, 400, $next);
        }
        $r = Login::password($username, $password, 'app');
        match ($r['status']) {
            'ok' => null,
            'locked' => $this->renderLogin('Too many attempts. Try again in ' . Throttle::minutes((int) $r['retry']) . ' minute(s).', $username, null, 429, $next),
            'suspended' => $this->renderLogin('This organisation is suspended', $username, null, 403, $next),
            default => $this->renderLogin('Invalid credentials', $username, null, 401, $next),
        };
        $step = Login::afterPassword($r['user'], 'app', $next);
        if ($step === 'passkey') {
            $this->renderLogin(Login::PASSKEY_NEEDED, $username, null, 403, $next);
        }
        $this->redirect($step === 'pending' ? '/login/2fa' : $next);
    }

    /**
     * GET /two-factor-setup: where a session lands whose tenant requires two-factor sign-in and that has
     * no second step yet (Auth::enforceSignInPolicy); every other page redirects here until it has one.
     */
    public function twoFactorSetup(): void
    {
        $next = Login::safeNext((string) ($_GET['next'] ?? '/'));
        if (Auth::policyState()['status'] !== 'setup') {
            $this->redirect(Auth::check() ? $next : '/login', 302);
        }
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = 'Set up two-factor sign-in - ' . $branding['site_name'];
        header('Cache-Control: no-store');
        echo render('app/two-factor-setup', [
            'branding' => $branding, 'payload' => $payload, 'username' => (string) Auth::username(), 'next' => $next,
            'policy' => SignInPolicy::of((int) Auth::homeTenantId()), 'passkeys' => Passkeys::supportedHere(),
        ]);
        exit;
    }

    public function twoFactor(): void
    {
        $pending = Login::pending();
        if ($pending === null) {
            $this->redirect(Auth::check() ? '/' : '/login?expired=1');
        }
        $this->renderTwoFactor($pending, null);
    }

    public function twoFactorSubmit(): void
    {
        $pending = Login::pending();
        if ($pending === null) {
            $this->redirect('/login?expired=1');
        }
        if (!Csrf::valid($_POST['csrf'] ?? null)) {
            $this->renderTwoFactor($pending, 'The page expired. Try again.', 400);
        }
        $recovery = trim((string) ($_POST['recovery_code'] ?? ''));
        $email = ($pending['method'] ?? 'totp') === 'email';
        $r = Login::secondFactor($recovery !== '' ? $recovery : (string) ($_POST['code'] ?? ''), $recovery !== '' ? 'recovery' : 'code');
        match ($r['status']) {
            'ok' => $this->redirect((string) $r['next']),
            'expired' => $this->redirect('/login?expired=1'),
            'locked' => $this->renderTwoFactor($pending, 'Too many attempts. Try again in ' . Throttle::minutes((int) $r['retry']) . ' minute(s).', 429),
            'invalid' => $this->renderLogin('Invalid credentials', (string) $pending['username'], null, 401),
            'suspended' => $this->renderLogin('This organisation is suspended', (string) $pending['username'], null, 403),
            'unreadable' => $this->renderTwoFactor($pending, 'Authenticator codes cannot be checked right now. Use a recovery code, or ask an administrator.', 401, true),
            'code_expired' => $this->renderTwoFactor($pending, 'That code expired, was replaced or was tried too often. Send a new code.', 401),
            default => $this->renderTwoFactor($pending, $recovery !== '' ? 'That recovery code is not valid or was already used.' : ($email ? 'Invalid code. Use the code in the latest email.' : 'Invalid code. Try the next code from your app.'), 401, $recovery !== ''),
        };
    }

    /** POST /login/2fa/resend: a new emailed code for the pending sign-in (cooldown and limits apply). */
    public function twoFactorResend(): void
    {
        $pending = Login::pending();
        if ($pending === null) {
            $this->redirect('/login?expired=1');
        }
        if (!Csrf::valid($_POST['csrf'] ?? null)) {
            $this->renderTwoFactor($pending, 'The page expired. Try again.', 400);
        }
        if (($pending['method'] ?? '') !== 'email') {
            $this->redirect('/login/2fa');
        }
        $_SESSION['mfa']['sent'] = EmailTwoFactor::issue($pending);
        if ($_SESSION['mfa']['sent']['status'] === 'sent') {
            $_SESSION['mfa']['expires'] = time() + EmailTwoFactor::TTL;
        }
        $this->redirect('/login/2fa');
    }

    /**
     * GET /verify-email?token=: the emailed link. Signed out it asks to sign in first (and comes
     * back); signed in it shows the address and a Confirm button, for the token's own user only.
     * Every invalid case reads the same.
     */
    public function verifyEmail(): void
    {
        $token = (string) ($_GET['token'] ?? '');
        if (!Auth::check()) {
            $this->redirect('/login?next=' . rawurlencode('/verify-email?token=' . $token), 302);
        }
        [$uid, $tid] = [(int) Auth::id(), (int) Auth::homeTenantId()];
        $check = EmailVerification::check($token, $uid, $tid);
        $this->renderVerify($check['status'] === 'ok' ? 'confirm' : 'invalid', $token, $check['address'] ?? null, $check['status'] === 'ok' ? 200 : 404);
    }

    /** POST /verify-email: confirms the link for the signed-in user. */
    public function verifyEmailSubmit(): void
    {
        if (!Auth::check()) {
            $this->redirect('/login', 302);
        }
        $token = (string) ($_POST['token'] ?? '');
        if (!Csrf::valid($_POST['csrf'] ?? null)) {
            $this->renderVerify('expired-page', $token, null, 400);
        }
        [$uid, $tid, $name] = [(int) Auth::id(), (int) Auth::homeTenantId(), (string) Auth::username()];
        $ip = Http::ip();
        $retry = Throttle::lockedFor('email-verify-ip', Throttle::address($ip));
        if ($retry > 0) {
            $this->renderVerify('locked', $token, null, 429);
        }
        $address = EmailVerification::check($token, $uid, $tid)['address'] ?? null;
        if (!EmailVerification::confirm($token, $uid, $tid)) {
            Throttle::fail('email-verify-ip', Throttle::address($ip));
            Tenant::run($tid, static fn () => Audit::log($uid, $name, 'auth.email_verify_failed', $name, ['ip' => $ip]));
            $this->renderVerify('invalid', $token, null, 404);
        }
        Tenant::run($tid, static fn () => Audit::log($uid, $name, 'auth.email_verified', $name, ['address' => $address, 'ip' => $ip]));
        $this->renderVerify('done', '', $address, 200);
    }

    private function renderVerify(string $state, string $token, ?string $address, int $status): never
    {
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = 'Verify your email address - ' . $branding['site_name'];
        http_response_code($status);
        header('Cache-Control: no-store');
        header('Referrer-Policy: same-origin');
        echo render('app/verify-email', [
            'branding' => $branding, 'payload' => $payload, 'csrf' => Csrf::token(), 'state' => $state,
            'token' => $token, 'address' => $address, 'username' => (string) Auth::username(),
        ]);
        exit;
    }

    private static function resendIn(array $pending): int
    {
        $ago = Tenant::run((int) $pending['tenant_id'], static fn () => \App\Support\Database::scalar(
            'SELECT TIMESTAMPDIFF(SECOND, MAX(created_at), UTC_TIMESTAMP()) FROM email_login_codes WHERE user_id = ? AND tenant_id = @tenant',
            [(int) $pending['user_id']]
        ));
        return $ago === null ? 0 : max(0, EmailTwoFactor::RESEND_COOLDOWN - (int) $ago);
    }

    /** The old /admin branding panel is gone; its bookmarks land on the sign-in or Branding page. */
    public function legacyAdmin(): void
    {
        $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
        header('Location: ' . ($path === '/admin/login' ? '/login' : '/branding'), true, 301);
        exit;
    }

    public function security(): void { $this->shell('security', 'Security', 'security', 'security'); }

    /** https://w3c.github.io/webappsec-change-password-url/ - password managers link here. */
    public function changePasswordWellKnown(): void
    {
        $this->redirect('/security#password', 302);
    }

    private function redirect(string $to, int $status = 303): never
    {
        header('Cache-Control: no-store');
        header('Location: ' . $to, true, $status);
        exit;
    }

    private function renderLogin(?string $error, string $username, ?string $notice = null, int $status = 200, string $next = '/'): never
    {
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = 'Sign In - ' . $branding['site_name'];
        $sso = SignIn::options();
        http_response_code($status);
        header('Cache-Control: no-store');
        echo render('app/login', [
            'branding' => $branding, 'payload' => $payload, 'csrf' => Csrf::token(), 'error' => $error,
            'notice' => $notice, 'username' => $username, 'passkeys' => Passkeys::supportedHere(), 'next' => $next,
            'ssoProviders' => $sso['providers'], 'passwordLogin' => $sso['password'],
        ]);
        exit;
    }

    private function renderTwoFactor(array $pending, ?string $error, int $status = 200, bool $recovery = false): never
    {
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = 'Two-factor sign-in - ' . $branding['site_name'];
        http_response_code($status);
        header('Cache-Control: no-store');
        echo render('app/login-2fa', [
            'branding' => $branding, 'payload' => $payload, 'csrf' => Csrf::token(), 'error' => $error,
            'username' => (string) $pending['username'], 'recovery' => $recovery,
            'expiresIn' => max(0, (int) $pending['expires'] - time()),
            'method' => (string) ($pending['method'] ?? 'totp'),
            'sent' => $_SESSION['mfa']['sent'] ?? null,
            'maskedTo' => ($pending['method'] ?? '') === 'email' ? EmailTwoFactor::mask((string) (EmailVerification::state((int) $pending['user_id'], (int) $pending['tenant_id'])['email'] ?? '')) : '',
            'resendIn' => ($pending['method'] ?? '') === 'email' ? self::resendIn($pending) : 0,
        ]);
        exit;
    }

    public function dashboard(): void { $this->shell('dashboard', 'Dashboard', 'dashboard', 'dashboard'); }
    public function subnets(): void { $this->requirePage('subnets'); $this->shell('subnets', 'Subnets', 'subnets', 'subnets'); }
    public function subnetDetail(): void { $this->requirePage('subnets'); $this->shell('subnet-detail', 'Subnet', 'subnets', 'subnet-detail'); }
    public function scan(): void { $this->requirePage('scans'); $this->shell('scan', 'Scan', 'scan', 'scan'); }
    public function scanners(): void { $this->requirePage('scanners'); $this->shell('scanners', 'Scanners', 'scanners', 'scanners'); }
    public function exposure(): void { $this->requirePage('exposure'); $this->shell('exposure', 'Exposure', 'exposure', 'exposure'); }
    public function ipRequests(): void { if (!Scope::isClient() && !\App\Support\Acl::can('ips', 'write')) { $this->redirect('/'); } $this->shell('ip-requests', 'IP Requests', 'ip-requests', 'ip-requests'); }
    public function inventory(): void { $this->blockClient(); $this->requirePage('ips'); $this->shell('inventory', 'Inventory', 'inventory', 'inventory'); }
    public function certificates(): void { $this->blockClient(); $this->requirePage('ips'); $this->shell('certificates', 'Certificates', 'certificates', 'certificates'); }
    public function groups(): void { $this->requirePage('groups'); $this->shell('groups', 'Groups', 'groups', 'groups'); }
    public function groupDetail(): void { $this->requirePage('groups'); $this->shell('group-detail', 'Group', 'groups', 'group-detail'); }
    public function history(): void { $this->requirePage('history'); $this->shell('history', 'History', 'history', 'history'); }
    public function alerts(): void { $this->blockClient(); $this->requirePage('alerts'); $this->shell('alerts', 'Alerts', 'alerts', 'alerts'); }
    public function settings(): void { $this->requirePage('settings'); $this->shell('settings', 'Settings', 'settings', 'settings'); }
    public function health(): void
    {
        if (!Auth::check()) {
            header('Location: /login');
            exit;
        }
        if (!Auth::isSuperAdmin() && !in_array(Auth::role(), ['admin', 'operator'], true)) {
            header('Location: /');
            exit;
        }
        $this->shell('health', 'Health', 'health', 'health');
    }
    public function users(): void { $this->requirePage('users'); $this->shell('users', 'Users', 'users', 'users'); }
    public function permissions(): void { $this->requireAdmin(); $this->shell('permissions', 'Permissions', 'permissions', 'permissions'); }
    public function tags(): void { $this->requirePage('tags'); $this->shell('tags', 'Tags', 'tags', 'tags'); }
    public function audit(): void { $this->requirePage('audit'); $this->shell('audit', 'Audit Log', 'audit', 'audit'); }
    public function virtualizor(): void { $this->requirePage('virtualizor'); $this->shell('virtualizor', 'Virtualizor', 'virtualizor', 'virtualizor'); }
    public function proxmox(): void { $this->requirePage('proxmox'); $this->shell('proxmox', 'Proxmox VE', 'proxmox', 'proxmox'); }
    public function branding(): void { $this->requirePage('branding'); $this->shell('branding', 'Branding', 'branding', 'branding'); }
    public function mailPreview(): void { $this->requirePage('branding'); $this->shell('mail-preview', 'Email preview', 'branding', 'mail-preview', ['templates' => MailController::catalogue()]); }
    public function ipDetail(): void { $this->shell('ip-detail', 'IP Detail', 'subnets', 'ip-detail'); }
    public function tenants(): void { $this->requireSuperAdmin(); $this->shell('tenants', 'Tenants', 'tenants', 'tenants'); }
    public function domains(): void { $this->requireSuperAdmin(); $this->shell('domains', 'Domains', 'domains', 'domains'); }
    public function superAdmins(): void { $this->requireSuperAdmin(); $this->shell('super-admins', 'Super-admins', 'super-admins', 'super-admins'); }
    public function system(): void { $this->requireSuperAdmin(); $this->shell('system', 'System Settings', 'system', 'system'); }

    public function help(string $path = ''): void
    {
        if (!Auth::check()) {
            header('Location: /login');
            exit;
        }
        $path = trim($path, '/');
        if (preg_match('#^([A-Za-z0-9_/-]*)\.md$#', $path, $m)) {
            $slug = preg_replace('#(^|/)index$#', '', $m[1]);
            header('Location: ' . Docs::url(trim((string) $slug, '/')), true, 301);
            exit;
        }
        $docs = Docs::make();
        $page = $docs->resolve($path);
        $nav = $docs->nav();
        $doc = $page !== null ? $docs->render($page) : null;
        if ($doc === null) {
            http_response_code(404);
        }
        $this->shell('help', $doc !== null ? $doc['title'] : 'Help', 'help', 'help', [
            'docNav'  => $nav,
            'docPage' => $page,
            'doc'     => $doc,
        ]);
    }
}
