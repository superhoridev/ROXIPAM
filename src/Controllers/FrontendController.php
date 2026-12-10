<?php

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Branding;
use App\Support\Scope;

final class FrontendController
{
    private function shell(string $view, string $title, string $activeNav, ?string $script): void
    {
        if (!Auth::check()) {
            header('Location: /login');
            exit;
        }
        $user = Auth::user() ?? ['username' => Auth::username() ?? 'user', 'role' => Auth::role()];
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = $title . ' - ' . $branding['site_name'];

        $content = render('app/' . $view, []);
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
        $branding = Branding::all();
        $payload = Branding::publicPayload();
        $payload['title'] = 'Sign In - ' . $branding['site_name'];
        echo render('app/login', ['branding' => $branding, 'payload' => $payload]);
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
    public function branding(): void { $this->requirePage('branding'); $this->shell('branding', 'Branding', 'branding', 'branding'); }
    public function ipDetail(): void { $this->shell('ip-detail', 'IP Detail', 'subnets', 'ip-detail'); }
    public function tenants(): void { $this->requireSuperAdmin(); $this->shell('tenants', 'Tenants', 'tenants', 'tenants'); }
    public function domains(): void { $this->requireSuperAdmin(); $this->shell('domains', 'Domains', 'domains', 'domains'); }
    public function superAdmins(): void { $this->requireSuperAdmin(); $this->shell('super-admins', 'Super-admins', 'super-admins', 'super-admins'); }
    public function system(): void { $this->requireSuperAdmin(); $this->shell('system', 'System Settings', 'system', 'system'); }
}
