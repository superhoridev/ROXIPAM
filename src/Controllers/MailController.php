<?php

declare(strict_types=1);

namespace App\Controllers;

use App\Mail\MailBrand;
use App\Mail\MailError;
use App\Mail\Mailer;
use App\Mail\SmtpConfig;
use App\Mail\Templates;
use App\Support\Acl;
use App\Support\Audit;
use App\Support\Auth;
use App\Support\Database;
use App\Support\Http;
use App\Support\Tenant;
use App\Support\Throttle;

/**
 * The install-wide Main SMTP (super-admin, System settings > Main SMTP), each tenant's own SMTP (that
 * tenant's Settings read/write, Settings > Mail; a super-admin acting in the tenant counts as its
 * admin) and the template preview (anyone who can read Branding, for their tenant's branding).
 */
final class MailController
{
    /** GET /api/system/mail: the relay settings, the password only as has_password. */
    public function settings(): void
    {
        Auth::requireSuperAdmin();
        Http::json(SmtpConfig::view());
    }

    /** PUT /api/system/mail: saves the relay; a blank password keeps the stored one. */
    public function save(): void
    {
        Auth::requireSuperAdmin();
        try {
            $changes = SmtpConfig::save(Http::body());
        } catch (\InvalidArgumentException $e) {
            Http::error($e->getMessage(), 400);
        }
        if ($changes) {
            [$uid, $name] = [Auth::id(), Auth::username()];
            Tenant::system(static fn () => Audit::log($uid, $name, 'system_mail.update', 'Mail settings', $changes));
        }
        Http::json(SmtpConfig::view());
    }

    /**
     * POST /api/system/mail/test {to}: sends one test message through the saved Main SMTP, five per
     * user per 15 minutes (shared with the tenant Test). A relay that is not set up (or whose
     * password does not open) is a 409; a failed delivery is a 502; both with a readable, scrubbed
     * reason and its category, and both outcomes are audited install-wide.
     */
    public function test(): void
    {
        Auth::requireSuperAdmin();
        [$uid, $name] = [Auth::id(), Auth::username()];
        self::sendTest(SmtpConfig::MAIN, 'system_mail.test', static fn (string $action, array $details) => Tenant::system(static fn () => Audit::log($uid, $name, $action, 'Mail settings', $details)));
    }

    /** GET /api/settings/mail: this tenant's own SMTP (password only as has_password) and which relay its mail uses now. */
    public function tenantSettings(): void
    {
        Acl::require('settings', 'read');
        Http::json(SmtpConfig::view(Tenant::id()));
    }

    /** PUT /api/settings/mail: saves this tenant's SMTP; a blank password keeps the stored one. Audited in the tenant. */
    public function tenantSave(): void
    {
        Acl::require('settings', 'write');
        $tid = Tenant::id();
        try {
            $changes = SmtpConfig::save(Http::body(), $tid);
        } catch (\InvalidArgumentException $e) {
            Http::error($e->getMessage(), 400);
        }
        if ($changes) {
            Audit::log(Auth::id(), Auth::username(), 'settings_mail.update', 'Mail settings', $changes);
        }
        Http::json(SmtpConfig::view($tid));
    }

    /** DELETE /api/settings/mail: removes this tenant's SMTP; its mail goes through the Main SMTP again. */
    public function tenantClear(): void
    {
        Acl::require('settings', 'write');
        $tid = Tenant::id();
        if (SmtpConfig::clear($tid)) {
            Audit::log(Auth::id(), Auth::username(), 'settings_mail.remove', 'Mail settings', ['relay' => 'main']);
        }
        Http::json(SmtpConfig::view($tid));
    }

    /**
     * POST /api/settings/mail/test {to}: one test message through this tenant's own SMTP, never the
     * Main SMTP (409 not_configured while it has none). Same limits, answers and scrubbing as the
     * Main SMTP's Test; audited in the tenant.
     */
    public function tenantTest(): void
    {
        Acl::require('settings', 'write');
        self::sendTest(Tenant::id(), 'settings_mail.test', static fn (string $action, array $details) => Audit::log(Auth::id(), Auth::username(), $action, 'Mail settings', $details));
    }

    /** @param callable(string, array): void $audit */
    private static function sendTest(int $scope, string $action, callable $audit): never
    {
        $to = trim((string) Http::input('to', ''));
        if ($to === '' || strlen($to) > 191 || filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
            Http::error('Enter a valid email address to send the test to', 400);
        }
        $uid = (int) Auth::id();
        $retry = Throttle::lockedFor('mail-test-user', (string) $uid);
        if ($retry > 0) {
            Http::error('Too many test messages; try again in ' . Throttle::minutes($retry) . ' min.', 429);
        }
        Throttle::fail('mail-test-user', (string) $uid);
        $cfg = SmtpConfig::load($scope);
        $relay = $cfg['host'] . ':' . $cfg['port'] . ' (' . match ($cfg['encryption']) { 'tls' => 'TLS', 'starttls' => 'STARTTLS', default => 'no encryption' } . ')';
        $username = (string) Auth::username();
        $started = microtime(true);
        try {
            Mailer::sendTemplateVia($scope, 'smtp-test', $to, MailBrand::forTenant(Tenant::id()), ['by' => $username, 'relay' => $relay, 'at' => gmdate('Y-m-d H:i') . ' UTC']);
        } catch (MailError $e) {
            $audit($action, ['to' => $to, 'relay' => $relay, 'result' => 'failed', 'category' => $e->category, 'error' => $e->getMessage()]);
            Http::json(['ok' => false, 'error' => $e->getMessage(), 'category' => $e->category], in_array($e->category, ['not_configured', 'config'], true) ? 409 : 502);
        }
        $ms = (int) round((microtime(true) - $started) * 1000);
        $audit($action, ['to' => $to, 'relay' => $relay, 'result' => 'sent', 'ms' => $ms]);
        Http::json(['ok' => true, 'to' => $to, 'ms' => $ms]);
    }

    /**
     * GET /mail/preview/{template}: one template rendered with sample data for this tenant's
     * branding at this host (or ?domain=, one of the tenant's own domains, to see its override).
     * ?format=text gives the plain-text part. Served under a CSP that allows no script or fetch.
     */
    public function preview(string $name): void
    {
        if (!Auth::check()) {
            header('Location: /login', true, 302);
            exit;
        }
        if (!Acl::can('branding', 'read')) {
            http_response_code(403);
            Http::send('Branding access required', 'text/plain; charset=utf-8');
        }
        if (!Templates::exists($name)) {
            http_response_code(404);
            Http::send('No such template', 'text/plain; charset=utf-8');
        }
        $domain = null;
        $asked = trim((string) Http::query('domain', ''));
        if ($asked !== '') {
            $own = Database::scalar('SELECT domain FROM domains WHERE tenant_id = @tenant AND domain = ?', [strtolower($asked)]);
            if ($own === null) {
                http_response_code(404);
                Http::send('That domain is not one of this organisation\'s domains', 'text/plain; charset=utf-8');
            }
            $domain = (string) $own;
        }
        $class = Templates::ALL[$name];
        $msg = Templates::render($name, MailBrand::forTenant(Tenant::id(), $domain), $class::sample(), 'preview@example.com');
        $headers = [
            'Cache-Control' => 'no-store',
            'Content-Security-Policy' => "default-src 'none'; img-src http: https: data:; style-src 'unsafe-inline'; frame-ancestors 'self'; sandbox allow-same-origin allow-popups allow-popups-to-escape-sandbox",
            'X-Mail-Subject' => rawurlencode($msg->subject),
        ];
        if (Http::query('format') === 'text') {
            Http::send($msg->text, 'text/plain; charset=utf-8', $headers);
        }
        Http::send(self::linksInNewTab($msg->html), 'text/html; charset=utf-8', $headers);
    }

    /**
     * The preview's links open in a new tab (the frame's sandbox allows popups that escape it): a
     * link followed inside the frame would navigate it to a page the panel's frame-src refuses.
     * Only the preview is changed; sent mail keeps its anchors as they are.
     */
    private static function linksInNewTab(string $html): string
    {
        return (string) preg_replace_callback('/<a\b([^>]*)>/i', static function (array $m): string {
            $attrs = (string) preg_replace('/\s(?:target|rel)\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s>]+)/i', '', $m[1]);
            return '<a' . $attrs . ' target="_blank" rel="noopener noreferrer">';
        }, $html);
    }

    /** The preview page's list: each template's name, label and sample subject. */
    public static function catalogue(): array
    {
        $brand = MailBrand::forTenant(Tenant::id());
        $out = [];
        foreach (Templates::ALL as $name => $class) {
            $out[] = ['name' => $name, 'label' => $class::label(), 'subject' => $class::subject($brand, $class::sample())];
        }
        return $out;
    }
}
