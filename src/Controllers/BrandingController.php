<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Auth;
use App\Support\Branding;
use App\Support\Database;
use App\Support\Http;
use App\Support\RateLimiter;

final class BrandingController
{
    private const ALLOWED_IMAGE = [
        'image/png'     => 'png',
        'image/jpeg'    => 'jpg',
        'image/svg+xml' => 'svg',
        'image/webp'    => 'webp',
        'image/x-icon'  => 'ico',
        'image/vnd.microsoft.icon' => 'ico',
    ];
    private const MAX_UPLOAD = 3 * 1024 * 1024;

    public function publicConfig(): void
    {
        Http::json(Branding::publicPayload());
    }

    public function serveLogo(): void
    {
        self::sendImage(Branding::logoPath());
    }

    public function serveFavicon(): void
    {
        self::sendImage(Branding::faviconPath());
    }

    public function apiGet(): void
    {
        Auth::requireAdmin();
        Http::json(['branding' => Branding::all(), 'payload' => Branding::publicPayload()]);
    }

    public function apiSave(): void
    {
        Auth::requireAdmin();
        $fields = [
            'site_name'      => trim((string) ($_POST['site_name'] ?? '')),
            'tagline'        => trim((string) ($_POST['tagline'] ?? '')),
            'primary_color'  => trim((string) ($_POST['primary_color'] ?? '')),
            'accent_color'   => trim((string) ($_POST['accent_color'] ?? '')),
            'login_subtitle' => trim((string) ($_POST['login_subtitle'] ?? '')),
            'footer_text'    => trim((string) ($_POST['footer_text'] ?? '')),
        ];
        if ($fields['site_name'] === '') {
            Http::error('Site name cannot be empty', 400);
        }
        foreach (['primary_color', 'accent_color'] as $c) {
            if ($fields[$c] !== '' && !preg_match('/^#[0-9a-fA-F]{6}$/', $fields[$c])) {
                Http::error(ucfirst(str_replace('_', ' ', $c)) . ' must be a hex color like #ff2bd6', 400);
            }
        }
        Branding::save($fields);
        try {
            if ($logo = $this->handleUpload('logo', 'logo')) {
                Branding::save(['logo_file' => $logo]);
            }
            if ($favicon = $this->handleUpload('favicon', 'favicon')) {
                Branding::save(['favicon_file' => $favicon]);
            }
        } catch (\RuntimeException $e) {
            Http::error($e->getMessage(), 400);
        }
        Audit::log(Auth::id(), $_SESSION['username'], 'branding.update', $fields['site_name']);
        Http::json(['ok' => true, 'branding' => Branding::all(), 'payload' => Branding::publicPayload()]);
    }

    public function apiReset(): void
    {
        Auth::requireAdmin();
        foreach (array_keys(Branding::DEFAULTS) as $key) {
            Database::run('DELETE FROM settings WHERE `key` = ?', ['branding_' . $key]);
        }
        foreach (glob(base_path(Branding::UPLOAD_DIR . '/*')) ?: [] as $file) {
            if (is_file($file) && basename($file) !== '.gitkeep') {
                @unlink($file);
            }
        }
        Audit::log(Auth::id(), $_SESSION['username'], 'branding.reset', 'defaults');
        Http::json(['ok' => true, 'branding' => Branding::all(), 'payload' => Branding::publicPayload()]);
    }

    private static function sendImage(?string $file): void
    {
        if ($file === null || !is_file($file)) {
            http_response_code(404);
            exit;
        }
        $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));
        $types = ['png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'gif' => 'image/gif', 'svg' => 'image/svg+xml', 'webp' => 'image/webp', 'ico' => 'image/x-icon'];
        header('Content-Type: ' . ($types[$ext] ?? 'application/octet-stream'));
        header('Content-Length: ' . filesize($file));
        header('Cache-Control: public, max-age=3600');
        readfile($file);
        exit;
    }

    public function adminHome(): void
    {
        header('Location: /admin/branding');
        exit;
    }

    public function loginForm(): void
    {
        if ($this->isAdmin()) {
            header('Location: /admin/branding');
            exit;
        }
        echo render('admin/login', ['error' => null, 'branding' => Branding::all()]);
    }

    public function login(): void
    {
        $username = (string) ($_POST['username'] ?? '');
        $password = (string) ($_POST['password'] ?? '');

        $rate = RateLimiter::check('admin:' . $username);
        if (!$rate['allowed']) {
            echo render('admin/login', ['error' => "Locked. Try again in {$rate['remaining_minutes']} min.", 'branding' => Branding::all()]);
            return;
        }

        $user = Database::get('SELECT * FROM users WHERE username = ?', [$username]);
        if (!$user || !password_verify($password, $user['password_hash']) || $user['role'] !== 'admin') {
            RateLimiter::recordFailure('admin:' . $username);
            Audit::log(null, $username, 'branding.login_failed', $username, 'Admin panel');
            echo render('admin/login', ['error' => 'Invalid credentials or not an admin.', 'branding' => Branding::all()]);
            return;
        }

        RateLimiter::clear('admin:' . $username);
        Auth::login($user);
        Database::run('UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = ?', [$user['id']]);
        header('Location: /admin/branding');
        exit;
    }

    public function logout(): void
    {
        Auth::logout();
        header('Location: /admin/login');
        exit;
    }

    public function brandingForm(): void
    {
        $this->requireAdminHtml();
        echo render('admin/branding', [
            'branding' => Branding::all(),
            'payload'  => Branding::publicPayload(),
            'user'     => Auth::user(),
            'saved'    => isset($_GET['saved']),
            'error'    => $_GET['error'] ?? null,
        ]);
    }

    public function saveBranding(): void
    {
        $this->requireAdminHtml();

        $fields = [
            'site_name'      => trim((string) ($_POST['site_name'] ?? '')),
            'tagline'        => trim((string) ($_POST['tagline'] ?? '')),
            'primary_color'  => trim((string) ($_POST['primary_color'] ?? '')),
            'accent_color'   => trim((string) ($_POST['accent_color'] ?? '')),
            'login_subtitle' => trim((string) ($_POST['login_subtitle'] ?? '')),
            'footer_text'    => trim((string) ($_POST['footer_text'] ?? '')),
        ];
        if ($fields['site_name'] === '') {
            header('Location: /admin/branding?error=' . rawurlencode('Site name cannot be empty'));
            exit;
        }
        Branding::save($fields);

        try {
            if ($logo = $this->handleUpload('logo', 'logo')) {
                Branding::save(['logo_file' => $logo]);
            }
            if ($favicon = $this->handleUpload('favicon', 'favicon')) {
                Branding::save(['favicon_file' => $favicon]);
            }
        } catch (\RuntimeException $e) {
            header('Location: /admin/branding?error=' . rawurlencode($e->getMessage()));
            exit;
        }

        Audit::log(Auth::id(), $_SESSION['username'], 'branding.update', $fields['site_name']);
        header('Location: /admin/branding?saved=1');
        exit;
    }

    public function resetBranding(): void
    {
        $this->requireAdminHtml();
        foreach (array_keys(Branding::DEFAULTS) as $key) {
            Database::run('DELETE FROM settings WHERE `key` = ?', ['branding_' . $key]);
        }

        foreach (glob(base_path(Branding::UPLOAD_DIR . '/*')) ?: [] as $file) {
            if (is_file($file) && basename($file) !== '.gitkeep') {
                @unlink($file);
            }
        }
        Audit::log(Auth::id(), $_SESSION['username'], 'branding.reset', 'defaults');
        header('Location: /admin/branding?saved=1');
        exit;
    }

    private function isAdmin(): bool
    {
        return Auth::check() && Auth::role() === 'admin';
    }

    private function requireAdminHtml(): void
    {
        if (!$this->isAdmin()) {
            header('Location: /admin/login');
            exit;
        }
    }

    private function handleUpload(string $field, string $basename): ?string
    {
        if (empty($_FILES[$field]) || ($_FILES[$field]['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
            return null;
        }
        $file = $_FILES[$field];
        if ($file['error'] !== UPLOAD_ERR_OK) {
            throw new \RuntimeException('Upload failed (code ' . $file['error'] . ')');
        }
        if ($file['size'] > self::MAX_UPLOAD) {
            throw new \RuntimeException(ucfirst($field) . ' is too large (max 3 MB)');
        }

        $mime = (new \finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']) ?: '';
        if (!isset(self::ALLOWED_IMAGE[$mime])) {
            throw new \RuntimeException(ucfirst($field) . ': unsupported type (' . $mime . '). Use PNG, JPG, SVG, WEBP or ICO.');
        }
        $ext = self::ALLOWED_IMAGE[$mime];
        $filename = $basename . '.' . $ext;
        $dest = base_path(Branding::UPLOAD_DIR . '/' . $filename);

        foreach (glob(base_path(Branding::UPLOAD_DIR . '/' . $basename . '.*')) ?: [] as $old) {
            @unlink($old);
        }
        if (!move_uploaded_file($file['tmp_name'], $dest)) {

            if (!@rename($file['tmp_name'], $dest)) {
                throw new \RuntimeException('Could not save ' . $field);
            }
        }
        return $filename;
    }
}
