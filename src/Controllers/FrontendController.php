<?php

namespace App\Controllers;

use App\Support\Auth;
use App\Support\Branding;

final class FrontendController
{
    private function shell(string $view, string $title, string $activeNav, ?string $script): void
    {
        if (!Auth::check()) {
            header('Location: /login');
            exit;
        }
        $user = Auth::user() ?? ['username' => $_SESSION['username'] ?? 'user', 'role' => Auth::role()];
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

    private function blockClient(): void
    {
        if (Auth::role() === 'client') {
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
    public function subnets(): void { $this->blockClient(); $this->shell('subnets', 'Subnets', 'subnets', 'subnets'); }
    public function subnetDetail(): void { $this->blockClient(); $this->shell('subnet-detail', 'Subnet', 'subnets', 'subnet-detail'); }
    public function scan(): void { $this->blockClient(); $this->shell('scan', 'Scan', 'scan', 'scan'); }
    public function groups(): void { $this->blockClient(); $this->shell('groups', 'Groups', 'groups', 'groups'); }
    public function groupDetail(): void { $this->blockClient(); $this->shell('group-detail', 'Group', 'groups', 'group-detail'); }
    public function history(): void { $this->blockClient(); $this->shell('history', 'History', 'history', 'history'); }
    public function alerts(): void { $this->blockClient(); $this->shell('alerts', 'Alerts', 'alerts', 'alerts'); }
    public function settings(): void { $this->requireAdmin(); $this->shell('settings', 'Settings', 'settings', 'settings'); }
    public function users(): void { $this->requireAdmin(); $this->shell('users', 'Users', 'users', 'users'); }
    public function tags(): void { $this->blockClient(); $this->shell('tags', 'Tags', 'tags', 'tags'); }
    public function audit(): void { $this->blockClient(); $this->shell('audit', 'Audit Log', 'audit', 'audit'); }
    public function virtualizor(): void { $this->requireAdmin(); $this->shell('virtualizor', 'Virtualizor', 'virtualizor', 'virtualizor'); }
    public function branding(): void { $this->requireAdmin(); $this->shell('branding', 'Branding', 'branding', 'branding'); }
    public function ipDetail(): void { $this->shell('ip-detail', 'IP Detail', 'subnets', 'ip-detail'); }
}
