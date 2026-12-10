<?php

namespace App\Controllers;

use App\Support\Audit;
use App\Support\Acl;
use App\Support\Auth;
use App\Support\Branding;
use App\Support\Database;
use App\Support\Http;
use App\Support\Provisioner;
use App\Support\RateLimiter;
use App\Support\Tenant;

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
        Acl::require('branding', 'read');
        $domain = isset($_GET['domain']) ? Branding::normalizeDomain((string) $_GET['domain']) : null;
        $hasDomains = Database::tableExists('domains');
        Http::json([
            'branding' => Branding::all(null, $domain),
            'payload'  => Branding::publicPayload($domain),
            'domain'   => $domain,
            'domains'  => $hasDomains ? Database::all('SELECT id, domain, is_primary FROM domains WHERE tenant_id = @tenant ORDER BY is_primary DESC, domain ASC') : [],
            'domains_ready' => $hasDomains,
            'provision_enabled' => Provisioner::enabled(),
        ]);
    }

    public function apiSave(): void
    {
        Acl::require('branding', 'write');
        $domain = isset($_POST['domain']) ? Branding::normalizeDomain((string) $_POST['domain']) : null;
        self::assertOwnDomain($domain);
        $fields = [
            'site_name'      => trim((string) ($_POST['site_name'] ?? '')),
            'tagline'        => trim((string) ($_POST['tagline'] ?? '')),
            'login_subtitle' => trim((string) ($_POST['login_subtitle'] ?? '')),
            'footer_text'    => trim((string) ($_POST['footer_text'] ?? '')),
        ];
        foreach (Branding::COLOR_KEYS as $ck) {
            if (isset($_POST[$ck])) {
                $fields[$ck] = trim((string) $_POST[$ck]);
            }
        }
        if ($fields['site_name'] === '') {
            Http::error('Site name cannot be empty', 400);
        }
        foreach (Branding::COLOR_KEYS as $c) {
            if (isset($fields[$c]) && $fields[$c] !== '' && !preg_match('/^#[0-9a-fA-F]{6}$/', $fields[$c])) {
                Http::error(ucfirst(str_replace('_', ' ', str_replace('color_', '', $c))) . ' must be a hex color like #ff2bd6', 400);
            }
        }
        Branding::save($fields, $domain);
        try {
            $prefix = self::uploadPrefix() . ($domain !== null && $domain !== '' ? $domain . '-' : '');
            if ($logo = $this->handleUpload('logo', $prefix . 'logo')) {
                Branding::save(['logo_file' => $logo], $domain);
            }
            if ($favicon = $this->handleUpload('favicon', $prefix . 'favicon')) {
                Branding::save(['favicon_file' => $favicon], $domain);
            }
        } catch (\RuntimeException $e) {
            Http::error($e->getMessage(), 400);
        }
        Audit::log(Auth::id(), Auth::username(), 'branding.update', ($domain ?: 'default') . ': ' . $fields['site_name']);
        Http::json(['ok' => true, 'branding' => Branding::all(null, $domain), 'payload' => Branding::publicPayload($domain), 'domain' => $domain]);
    }

    public function apiReset(): void
    {
        Acl::require('branding', 'write');
        $domain = Http::input('domain') !== null ? Branding::normalizeDomain((string) Http::input('domain')) : null;
        self::assertOwnDomain($domain);
        Branding::forget(array_keys(Branding::DEFAULTS), $domain);
        self::removeUploads($domain);
        Audit::log(Auth::id(), Auth::username(), 'branding.reset', $domain ?: 'defaults');
        Http::json(['ok' => true, 'branding' => Branding::all(null, $domain), 'payload' => Branding::publicPayload($domain), 'domain' => $domain]);
    }

    public function apiResetColor(): void
    {
        Acl::require('branding', 'write');
        $domain = Http::input('domain') !== null ? Branding::normalizeDomain((string) Http::input('domain')) : null;
        self::assertOwnDomain($domain);
        $key = trim((string) (Http::input('key') ?? ''));
        if (!in_array($key, Branding::COLOR_KEYS, true)) {
            Http::error('Unknown color', 400);
        }
        Branding::forget([$key], $domain);
        Audit::log(Auth::id(), Auth::username(), 'branding.reset_color', ($domain ?: 'default') . ':' . $key);
        Http::json(['ok' => true, 'key' => $key, 'value' => Branding::get($key, $domain), 'branding' => Branding::all(null, $domain), 'payload' => Branding::publicPayload($domain)]);
    }

    public function domainsList(): void
    {
        Acl::require('branding', 'read');
        if (!Database::tableExists('domains')) {
            Http::json(['domains' => [], 'domains_ready' => false]);
            return;
        }
        Http::json(['domains' => Database::all('SELECT id, domain, is_primary, created_at FROM domains WHERE tenant_id = @tenant ORDER BY is_primary DESC, domain ASC')]);
    }

    /**
     * POST /api/domains {domain, tenant_id?, is_primary?, provision?}: maps a new domain to a tenant
     * (the acting one when tenant_id is missing). Domains are a platform resource: only
     * super-admins write them, and every write below works on any tenant's domain.
     */
    public function domainAdd(): void
    {
        Auth::requireSuperAdmin();
        if (!Database::tableExists('domains')) {
            Http::error('The domains table does not exist yet. Run: php database/migrate.php', 400);
        }
        $domain = Branding::normalizeDomain((string) (Http::input('domain') ?? ''));
        if ($domain === '' || !preg_match('/^[a-z0-9.-]+\.[a-z]{2,}$/', $domain)) {
            Http::error('Enter a valid domain like ipam.example.com', 400);
        }
        if (Tenant::system(static fn () => Database::get('SELECT id FROM domains WHERE domain = ?', [$domain]))) {
            Http::error('Domain already exists', 409);
        }
        $tenant = self::targetTenant();
        $isPrimary = self::flag(Http::input('is_primary'));
        TenantController::plan(['steps' => [['op' => 'map', 'domain' => $domain, 'to' => $tenant['slug'], 'primary' => $isPrimary]]], false, 400);
        $row = Tenant::system(static fn () => Database::get('SELECT id, is_primary FROM domains WHERE domain = ?', [$domain]));
        Tenant::run($tenant['id'], static fn () => Audit::log(Auth::id(), Auth::username(), 'domain.add', $domain));

        $provision = null;
        if (self::flag(Http::input('provision')) && Provisioner::enabled()) {
            $provision = Provisioner::provision($domain);
            Audit::log(Auth::id(), Auth::username(), 'domain.provision', $domain, ['ok' => $provision['ok'] ?? false]);
        }
        Http::json(['id' => (int) $row['id'], 'domain' => $domain, 'tenant_id' => $tenant['id'], 'is_primary' => (int) $row['is_primary'], 'provision' => $provision], 201);
    }

    /** PUT /api/domains/{id} {tenant_id, is_primary?}: points a mapped domain at another tenant. */
    public function domainMove(string $id): void
    {
        Auth::requireSuperAdmin();
        $d = self::platformDomain($id);
        $tenant = self::targetTenant();
        if ($tenant['id'] === (int) $d['tenant_id']) {
            Http::json(['ok' => true, 'changed' => false]);
        }
        TenantController::plan(['steps' => [['op' => 'map', 'domain' => $d['domain'], 'to' => $tenant['slug'], 'primary' => self::flag(Http::input('is_primary'))]]], false, 400);
        Http::json(['ok' => true, 'changed' => true, 'tenant_id' => $tenant['id']]);
    }

    public function domainProvision(string $id): void
    {
        Auth::requireSuperAdmin();
        $d = self::platformDomain($id);
        if (!Provisioner::enabled()) {
            Http::error('Auto-provisioning is disabled. Set PROVISION_ENABLED=true and configure sudoers (see README).', 400);
        }
        $result = Provisioner::provision($d['domain']);
        Tenant::run((int) $d['tenant_id'], static fn () => Audit::log(Auth::id(), Auth::username(), 'domain.provision', $d['domain'], ['ok' => $result['ok'] ?? false]));
        if (empty($result['ok'])) {
            Http::json(['ok' => false, 'error' => $result['error'] ?? 'Provisioning failed', 'output' => $result['output'] ?? ''], 200);
        }
        Http::json(['ok' => true, 'message' => $result['message'] ?? 'Provisioned', 'output' => $result['output'] ?? '']);
    }

    public function domainRenewCert(string $id): void
    {
        Auth::requireSuperAdmin();
        $d = self::platformDomain($id);
        if (!Provisioner::enabled()) {
            Http::error('Auto-provisioning is disabled. Set PROVISION_ENABLED=true and configure sudoers (see README).', 400);
        }
        $result = Provisioner::renew($d['domain']);
        Tenant::run((int) $d['tenant_id'], static fn () => Audit::log(Auth::id(), Auth::username(), 'domain.renew_cert', $d['domain'], ['ok' => $result['ok'] ?? false]));
        if (empty($result['ok'])) {
            Http::json(['ok' => false, 'error' => $result['error'] ?? 'Renewal failed', 'output' => $result['output'] ?? ''], 200);
        }
        Http::json(['ok' => true, 'message' => $result['message'] ?? 'Certificate regenerated', 'output' => $result['output'] ?? '']);
    }

    /**
     * DELETE /api/domains/{id}: unmaps a domain (its host then lands in the default tenant) and drops
     * its branding overrides. ?deprovision=1 also removes its nginx config and certificate.
     */
    public function domainDelete(string $id): void
    {
        Auth::requireSuperAdmin();
        $d = self::platformDomain($id);
        $deprovision = Http::query('deprovision') === null || self::flag(Http::query('deprovision'));
        Tenant::run((int) $d['tenant_id'], static function () use ($d, $deprovision): void {
            if ($deprovision && Provisioner::enabled()) {
                Provisioner::deprovision($d['domain']);
                Audit::log(Auth::id(), Auth::username(), 'domain.deprovision', $d['domain']);
            }
            Database::run('DELETE FROM domains WHERE id = ? AND tenant_id = @tenant', [$d['id']]);
            if ((int) $d['is_primary'] === 1) {
                $next = Database::scalar('SELECT id FROM domains WHERE tenant_id = @tenant ORDER BY id LIMIT 1');
                if ($next !== null) {
                    Database::run('UPDATE domains SET is_primary = 1 WHERE id = ? AND tenant_id = @tenant', [$next]);
                }
            }
            Branding::forget(array_keys(Branding::DEFAULTS), $d['domain']);
            self::removeUploads($d['domain']);
            Audit::log(Auth::id(), Auth::username(), 'domain.delete', $d['domain']);
        });
        Tenant::system(static fn () => Audit::log(Auth::id(), Auth::username(), 'domain.unmap', $d['domain'], ['tenant_id' => (int) $d['tenant_id']]));
        Http::json(['ok' => true]);
    }

    public function domainPrimary(string $id): void
    {
        Auth::requireSuperAdmin();
        $d = self::platformDomain($id);
        Tenant::run((int) $d['tenant_id'], static function () use ($d): void {
            Database::run('UPDATE domains SET is_primary = (id = ?) WHERE tenant_id = @tenant', [$d['id']]);
            Audit::log(Auth::id(), Auth::username(), 'domain.primary', $d['domain']);
        });
        Http::json(['ok' => true]);
    }

    /** Any tenant's domain by id (super-admin endpoints only). */
    private static function platformDomain(string $id): array
    {
        $d = Tenant::system(static fn () => Database::get('SELECT id, tenant_id, domain, is_primary FROM domains WHERE id = ?', [(int) $id]));
        if (!$d) {
            Http::error('Domain not found', 404);
        }
        return $d;
    }

    /** The tenant named by tenant_id in the body, else the acting tenant. */
    private static function targetTenant(): array
    {
        $ref = Http::input('tenant_id');
        $tenant = $ref === null || $ref === '' ? Tenant::find(Tenant::id()) : (is_numeric($ref) ? Tenant::find((int) $ref) : null);
        if ($tenant === null) {
            Http::error('Tenant not found', 404);
        }
        return $tenant;
    }

    private static function flag(mixed $v): bool
    {
        return $v === true || $v === 'true' || $v === '1' || $v === 1;
    }

    public function nginxConfig(): void
    {
        Auth::requireSuperAdmin();
        $domains = Tenant::system(static fn () => Database::all('SELECT domain, is_primary FROM domains ORDER BY is_primary DESC, domain ASC'));
        $root = trim((string) ($_GET['root'] ?? '/var/www/ipam/public'));
        $fpm = trim((string) ($_GET['fpm'] ?? 'unix:/run/php/php8.3-fpm.sock'));
        $email = trim((string) ($_GET['email'] ?? 'admin@example.com'));
        $config = self::buildNginx($domains, $root, $fpm, $email);
        header('Content-Type: text/plain; charset=utf-8');
        header('Content-Disposition: attachment; filename="ipam-nginx.conf"');
        echo $config;
        exit;
    }

    private static function buildNginx(array $domains, string $root, string $fpm, string $email): string
    {
        if (!$domains) {
            return "# No domains configured yet. Add domains in the Branding page first.\n";
        }
        $allNames = implode(' ', array_map(static fn ($d) => $d['domain'], $domains));
        $certbotDomains = implode(' ', array_map(static fn ($d) => '-d ' . $d['domain'], $domains));

        $out = "# ROXIPAM nginx configuration\n";
        $out .= "# Generated for domains: {$allNames}\n";
        $out .= "# PHP-FPM: {$fpm}\n";
        $out .= "# Web root: {$root}\n#\n";
        $out .= "# 1) Place this file at /etc/nginx/sites-available/ipam.conf\n";
        $out .= "# 2) ln -s /etc/nginx/sites-available/ipam.conf /etc/nginx/sites-enabled/\n";
        $out .= "# 3) Obtain certificates (see certbot block at the bottom), then: nginx -t && systemctl reload nginx\n\n";

        foreach ($domains as $d) {
            $dom = $d['domain'];
            $out .= "server {\n";
            $out .= Provisioner::listenLines('80');
            $out .= "    server_name {$dom};\n\n";
            $out .= "    location /.well-known/acme-challenge/ { root /var/www/certbot; }\n";
            $out .= "    location / { return 301 https://\$host\$request_uri; }\n";
            $out .= "}\n\n";
            $out .= "server {\n";
            $out .= Provisioner::listenLines('443', true, true);
            $out .= "    server_name {$dom};\n\n";
            $out .= "    ssl_certificate     /etc/letsencrypt/live/{$dom}/fullchain.pem;\n";
            $out .= "    ssl_certificate_key /etc/letsencrypt/live/{$dom}/privkey.pem;\n";
            $out .= "    ssl_protocols TLSv1.2 TLSv1.3;\n";
            $out .= "    ssl_ciphers HIGH:!aNULL:!MD5;\n\n";
            $out .= "    root {$root};\n";
            $out .= "    index index.php;\n\n";
            $out .= "    client_max_body_size 12m;\n\n";
            $out .= "    location / {\n        try_files \$uri \$uri/ /index.php\$is_args\$args;\n    }\n\n";
            $out .= "    location ~ \\.php\$ {\n";
            $out .= "        include fastcgi_params;\n";
            $out .= "        fastcgi_pass {$fpm};\n";
            $out .= "        fastcgi_param SCRIPT_FILENAME \$document_root/index.php;\n";
            $out .= "        fastcgi_param HTTP_HOST \$host;\n";
            $out .= "    }\n\n";
            $out .= "    location ~* \\.(?:css|js|gif|png|jpg|jpeg|svg|ico|webp|woff2?)\$ {\n";
            $out .= "        try_files \$uri /index.php\$is_args\$args;\n";
            $out .= "        expires 7d;\n";
            $out .= "        access_log off;\n";
            $out .= "    }\n\n";
            $out .= "    location ~ /\\.(?!well-known) { deny all; }\n";
            $out .= "}\n\n";
        }

        $out .= "# ----------------------------------------------------------------------\n";
        $out .= "# Let's Encrypt certificates (run once, before enabling the HTTPS blocks)\n";
        $out .= "# Webroot method (recommended; keeps nginx running):\n";
        $out .= "#   mkdir -p /var/www/certbot\n";
        $out .= "#   certbot certonly --webroot -w /var/www/certbot {$certbotDomains} \\\n";
        $out .= "#     --email {$email} --agree-tos --no-eff-email\n#\n";
        $out .= "# Or issue per-domain certificates individually:\n";
        foreach ($domains as $d) {
            $out .= "#   certbot certonly --webroot -w /var/www/certbot -d {$d['domain']} --email {$email} --agree-tos --no-eff-email\n";
        }
        $out .= "#\n# Auto-renewal is handled by the certbot systemd timer. Test with:\n";
        $out .= "#   certbot renew --dry-run\n";

        return $out;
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
        header('X-Content-Type-Options: nosniff');
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox");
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

        [$user, $refused] = Auth::attempt($username, $password, 'admin-panel');
        $admin = $user !== null && ($user['role'] === 'admin' || (int) $user['is_super_admin'] === 1);
        if (!$admin) {
            RateLimiter::recordFailure('admin:' . $username);
            Audit::log(null, $username, 'branding.login_failed', $username, 'Admin panel');
            $error = $refused === 'suspended' ? 'This organisation is suspended.' : 'Invalid credentials or not an admin.';
            echo render('admin/login', ['error' => $error, 'branding' => Branding::all()]);
            return;
        }

        RateLimiter::clear('admin:' . $username);
        Auth::login($user);
        Tenant::run((int) $user['tenant_id'], static fn () => Database::run('UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = ? AND tenant_id = @tenant', [$user['id']]));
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
            if ($logo = $this->handleUpload('logo', self::uploadPrefix() . 'logo')) {
                Branding::save(['logo_file' => $logo]);
            }
            if ($favicon = $this->handleUpload('favicon', self::uploadPrefix() . 'favicon')) {
                Branding::save(['favicon_file' => $favicon]);
            }
        } catch (\RuntimeException $e) {
            header('Location: /admin/branding?error=' . rawurlencode($e->getMessage()));
            exit;
        }

        Audit::log(Auth::id(), Auth::username(), 'branding.update', $fields['site_name']);
        header('Location: /admin/branding?saved=1');
        exit;
    }

    public function resetBranding(): void
    {
        $this->requireAdminHtml();
        Branding::forget(array_keys(Branding::DEFAULTS));
        self::removeUploads(null);
        Audit::log(Auth::id(), Auth::username(), 'branding.reset', 'defaults');
        header('Location: /admin/branding?saved=1');
        exit;
    }

    /** A domain-scoped branding write must name one of the current tenant's own domains. */
    private static function assertOwnDomain(?string $domain): void
    {
        if ($domain === null || $domain === '') {
            return;
        }
        if (!Auth::isSuperAdmin()) {
            Http::error('Per-domain branding is managed by a super-admin', 403);
        }
        if (!Database::get('SELECT id FROM domains WHERE tenant_id = @tenant AND domain = ?', [$domain])) {
            Http::error('Domain not found', 404);
        }
    }

    /**
     * Uploads are named t<tenant>_<name> so tenants never overwrite or delete each other's files
     * ("_" cannot occur in a domain, so the prefix never collides with a <domain>-<name> file).
     * Unprefixed files predate tenancy and belong to the default tenant.
     */
    private static function uploadPrefix(): string
    {
        return 't' . Tenant::id() . '_';
    }

    private static function removeUploads(?string $domain): void
    {
        $dir = base_path(Branding::UPLOAD_DIR);
        if ($domain !== null && $domain !== '') {
            $files = array_merge(
                glob($dir . '/' . self::uploadPrefix() . $domain . '-*') ?: [],
                glob($dir . '/' . $domain . '-*') ?: []
            );
        } else {
            $files = glob($dir . '/' . self::uploadPrefix() . '*') ?: [];
            if (Tenant::id() === Tenant::defaultId()) {
                foreach (glob($dir . '/*') ?: [] as $file) {
                    if (!preg_match('/^t\d+_/', basename($file))) {
                        $files[] = $file;
                    }
                }
            }
        }
        foreach ($files as $file) {
            if (is_file($file) && basename($file) !== '.gitkeep') {
                @unlink($file);
            }
        }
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
        $basename = preg_replace('/[^a-zA-Z0-9._-]/', '', $basename);
        $basename = str_replace('..', '', (string) $basename);
        if ($basename === '') {
            $basename = $field;
        }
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
