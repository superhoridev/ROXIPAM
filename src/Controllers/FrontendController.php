<?php

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Branding;
use App\Support\Docs;
use App\Support\Csrf;
use App\Support\Login;
use App\Support\Passkeys;
use App\Support\Scope;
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
        $this->renderLogin(null, '', isset($_GET['expired']) ? 'The sign-in expired. Enter your password again.' : null);
    }

    /**
     * The /login form posts here as a plain form submission, so password managers see a normal
     * login: the page navigates away (303) on success and comes back with the form on failure.
     */
    public function loginSubmit(): void
    {
        $username = trim((string) ($_POST['username'] ?? ''));
        $password = (string) ($_POST['password'] ?? '');
        if (!Csrf::valid($_POST['csrf'] ?? null)) {
            $this->renderLogin('The page expired. Sign in again.', $username, null, 400);
        }
        if ($username === '' || $password === '') {
            $this->renderLogin('Username and password required', $username, null, 400);
        }
        $r = Login::password($username, $password, 'app');
        match ($r['status']) {
            'ok' => null,
            'locked' => $this->renderLogin('Too many attempts. Try again in ' . Throttle::minutes((int) $r['retry']) . ' minute(s).', $username, null, 429),
            'suspended' => $this->renderLogin('This organisation is suspended', $username, null, 403),
            default => $this->renderLogin('Invalid credentials', $username, null, 401),
        };
        $this->redirect(Login::afterPassword($r['user'], 'app') === 'pending' ? '/login/2fa' : '/');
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
        $r = Login::secondFactor($recovery !== '' ? $recovery : (string) ($_POST['code'] ?? ''), $recovery !== '' ? 'recovery' : 'totp');
        match ($r['status']) {
            'ok' => $this->redirect((string) $r['next']),
            'expired' => $this->redirect('/login?expired=1'),
            'locked' => $this->renderTwoFactor($pending, 'Too many attempts. Try again in ' . Throttle::minutes((int) $r['retry']) . ' minute(s).', 429),
            'invalid' => $this->renderLogin('Invalid credentials', (string) $pending['username'], null, 401),
            'suspended' => $this->renderLogin('This organisation is suspended', (string) $pending['username'], null, 403),
            'unreadable' => $this->renderTwoFactor($pending, 'Authenticator codes cannot be checked right now. Use a recovery code, or ask an administrator.', 401, true),
            default => $this->renderTwoFactor($pending, $recovery !== '' ? 'That recovery code is not valid or was already used.' : 'Invalid code. Try the next code from your app.', 401, $recovery !== ''),
        };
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

    private function renderLogin(?string $error, string $username, ?string $notice = null, int $status = 200): never
    {
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = 'Sign In - ' . $branding['site_name'];
        http_response_code($status);
        header('Cache-Control: no-store');
        echo render('app/login', [
            'branding' => $branding, 'payload' => $payload, 'csrf' => Csrf::token(), 'error' => $error,
            'notice' => $notice, 'username' => $username, 'passkeys' => Passkeys::supportedHere(),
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
        ]);
        exit;
    }

    public function dashboard(): void { $this->shell('dashboard', 'Dashboard', 'dashboard', 'dashboard'); }
    public function subnets(): void { $this->requirePage('subnets'); $this->shell('subnets', 'Subnets', 'subnets', 'subnets'); }
    public function subnetDetail(): void { $this->requirePage('subnets'); $this->shell('subnet-detail', 'Subnet', 'subnets', 'subnet-detail'); }
    public function scan(): void { $this->requirePage('scans'); $this->shell('scan', 'Scan', 'scan', 'scan'); }
    public function scanners(): void { $this->requirePage('scanners'); $this->shell('scanners', 'Scanners', 'scanners', 'scanners'); }
    public function exposure(): void { $this->requirePage('exposure'); $this->shell('exposure', 'Exposure', 'exposure', 'exposure'); }
    public function groups(): void { $this->requirePage('groups'); $this->shell('groups', 'Groups', 'groups', 'groups'); }
    public function groupDetail(): void { $this->requirePage('groups'); $this->shell('group-detail', 'Group', 'groups', 'group-detail'); }
    public function history(): void { $this->requirePage('history'); $this->shell('history', 'History', 'history', 'history'); }
    public function alerts(): void { $this->blockClient(); $this->shell('alerts', 'Alerts', 'alerts', 'alerts'); }
    public function settings(): void { $this->requirePage('settings'); $this->shell('settings', 'Settings', 'settings', 'settings'); }
    public function users(): void { $this->requirePage('users'); $this->shell('users', 'Users', 'users', 'users'); }
    public function permissions(): void { $this->requireAdmin(); $this->shell('permissions', 'Permissions', 'permissions', 'permissions'); }
    public function tags(): void { $this->requirePage('tags'); $this->shell('tags', 'Tags', 'tags', 'tags'); }
    public function audit(): void { $this->requirePage('audit'); $this->shell('audit', 'Audit Log', 'audit', 'audit'); }
    public function virtualizor(): void { $this->requirePage('virtualizor'); $this->shell('virtualizor', 'Virtualizor', 'virtualizor', 'virtualizor'); }
    public function proxmox(): void { $this->requirePage('proxmox'); $this->shell('proxmox', 'Proxmox VE', 'proxmox', 'proxmox'); }
    public function branding(): void { $this->requirePage('branding'); $this->shell('branding', 'Branding', 'branding', 'branding'); }
    public function mailPreview(): void { $this->requirePage('branding'); $this->shell('mail-preview', 'Email preview', 'branding', null, ['templates' => MailController::catalogue()]); }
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
