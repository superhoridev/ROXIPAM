<?php

$router->post('/api/auth/login', 'AuthController@login');
$router->post('/api/auth/logout', 'AuthController@logout');
$router->put('/api/auth/password', 'AuthController@changePassword');
$router->put('/api/auth/reset-password/(\d+)', 'AuthController@resetPassword');
$router->get('/api/auth/me', 'AuthController@me');
$router->post('/api/auth/2fa', 'SecurityController@secondFactor');
$router->post('/api/auth/2fa/resend', 'SecurityController@secondFactorResend');
$router->get('/api/auth/2fa', 'SecurityController@status');
$router->post('/api/auth/totp/setup', 'SecurityController@totpSetup');
$router->post('/api/auth/totp/enable', 'SecurityController@totpEnable');
$router->post('/api/auth/totp/disable', 'SecurityController@totpDisable');
$router->post('/api/auth/recovery-codes', 'SecurityController@recoveryCodes');
$router->put('/api/auth/email', 'SecurityController@setEmail');
$router->post('/api/auth/email/verify', 'SecurityController@resendVerification');
$router->post('/api/auth/email-2fa/enable', 'SecurityController@emailTwoFactorEnable');
$router->post('/api/auth/email-2fa/disable', 'SecurityController@emailTwoFactorDisable');
$router->post('/api/auth/passkey/options', 'SecurityController@passkeyLoginOptions');
$router->post('/api/auth/passkey/login', 'SecurityController@passkeyLogin');
$router->get('/api/auth/passkeys', 'SecurityController@passkeys');
$router->post('/api/auth/passkeys/options', 'SecurityController@passkeyCreateOptions');
$router->post('/api/auth/passkeys', 'SecurityController@passkeyRegister');
$router->put('/api/auth/passkeys/(\d+)', 'SecurityController@passkeyRename');
$router->delete('/api/auth/passkeys/(\d+)', 'SecurityController@passkeyDelete');
$router->post('/api/users/(\d+)/reset-2fa', 'SecurityController@adminReset');

$router->get('/api/auth/sessions', 'SecurityController@sessions');
$router->delete('/api/auth/sessions', 'SecurityController@sessionsRevokeOthers');
$router->delete('/api/auth/sessions/(\d+)', 'SecurityController@sessionRevoke');
$router->get('/api/users/(\d+)/sessions', 'SecurityController@adminSessions');
$router->delete('/api/users/(\d+)/sessions', 'SecurityController@adminSessionsRevoke');
$router->delete('/api/users/(\d+)/sessions/(\d+)', 'SecurityController@adminSessionRevoke');
$router->get('/api/auth/sso', 'SsoController@mine');
$router->post('/api/auth/sso/([a-z0-9-]+)/link', 'SsoController@link');
$router->post('/api/auth/sso/([a-z0-9-]+)/confirm', 'SsoController@confirm');
$router->delete('/api/auth/sso/([a-z0-9-]+)', 'SsoController@unlink');

$router->get('/api/tenants', 'TenantController@index');
$router->post('/api/tenants/switch', 'TenantController@switch');
$router->post('/api/tenants', 'TenantController@store');
$router->post('/api/tenants/move', 'TenantController@move');
$router->put('/api/tenants/(\d+)', 'TenantController@update');
$router->post('/api/tenants/(\d+)/suspend', 'TenantController@suspend');
$router->post('/api/tenants/(\d+)/resume', 'TenantController@resume');
$router->get('/api/tenants/(\d+)/movable', 'TenantController@movable');
$router->get('/api/platform/audit', 'TenantController@audit');
$router->get('/api/platform/domains', 'PlatformController@domains');
$router->get('/api/platform/users', 'PlatformController@users');
$router->put('/api/platform/users/(\d+)/super-admin', 'PlatformController@setSuperAdmin');
$router->get('/api/system/settings', 'PlatformController@systemSettings');
$router->put('/api/system/settings', 'PlatformController@updateSystemSettings');
$router->get('/api/system/mail', 'MailController@settings');
$router->put('/api/system/mail', 'MailController@save');
$router->post('/api/system/mail/test', 'MailController@test');

$router->get('/api/branding', 'BrandingController@publicConfig');
$router->get('/api/branding/admin', 'BrandingController@apiGet');
$router->post('/api/branding/save', 'BrandingController@apiSave');
$router->post('/api/branding/reset', 'BrandingController@apiReset');
$router->post('/api/branding/reset-color', 'BrandingController@apiResetColor');
$router->get('/api/domains', 'BrandingController@domainsList');
$router->post('/api/domains', 'BrandingController@domainAdd');
$router->put('/api/domains/(\d+)', 'BrandingController@domainMove');
$router->delete('/api/domains/(\d+)', 'BrandingController@domainDelete');
$router->post('/api/domains/(\d+)/primary', 'BrandingController@domainPrimary');
$router->post('/api/domains/(\d+)/provision', 'BrandingController@domainProvision');
$router->post('/api/domains/(\d+)/renew-cert', 'BrandingController@domainRenewCert');
$router->get('/api/nginx-config', 'BrandingController@nginxConfig');

$router->get('/api/subnets/(\d+)/ips', 'IpController@listForSubnet');
$router->post('/api/ips/import', 'IpController@import');
$router->put('/api/ips/bulk', 'IpController@bulkUpdate');
$router->get('/api/ips/all', 'IpController@all');
$router->get('/api/ips/(\d+)', 'IpController@show');
$router->put('/api/ips/(\d+)', 'IpController@update');
$router->post('/api/ips', 'IpController@store');
$router->delete('/api/ips/(\d+)', 'IpController@destroy');

$router->get('/api/ip-requests', 'IpRequestController@index');
$router->post('/api/ip-requests', 'IpRequestController@store');
$router->post('/api/ip-requests/(\d+)/cancel', 'IpRequestController@cancel');
$router->post('/api/ip-requests/(\d+)/approve', 'IpRequestController@approve');
$router->post('/api/ip-requests/(\d+)/reject', 'IpRequestController@reject');

$router->get('/api/subnets', 'SubnetController@index');
$router->post('/api/subnets', 'SubnetController@store');
$router->get('/api/subnets/(\d+)', 'SubnetController@show');
$router->put('/api/subnets/(\d+)', 'SubnetController@update');
$router->delete('/api/subnets/(\d+)', 'SubnetController@destroy');

$router->post('/api/scans', 'ScanController@store');
$router->get('/api/scans', 'ScanController@index');
$router->get('/api/scans/(\d+)/stream', 'ScanController@stream');
$router->get('/api/scans/(\d+)', 'ScanController@show');
$router->get('/api/scans/(\d+)/comparison', 'ScanController@comparison');

$router->get('/api/exposure/findings', 'ExposureController@index');
$router->get('/api/exposure/findings/(\d+)', 'ExposureController@show');
$router->post('/api/exposure/findings/bulk', 'ExposureController@bulk');
$router->post('/api/exposure/findings/(\d+)/acknowledge', 'ExposureController@acknowledge');
$router->post('/api/exposure/findings/(\d+)/accept', 'ExposureController@accept');
$router->post('/api/exposure/findings/(\d+)/reopen', 'ExposureController@reopen');
$router->get('/api/exposure/policy', 'ExposureController@policy');
$router->post('/api/exposure/policy', 'ExposureController@storeRule');
$router->put('/api/exposure/policy/(\d+)', 'ExposureController@updateRule');
$router->delete('/api/exposure/policy/(\d+)', 'ExposureController@destroyRule');
$router->get('/api/exposure/coverage', 'ExposureController@coverage');
$router->get('/api/subnets/(\d+)/scanning', 'ExposureController@scanning');
$router->put('/api/subnets/(\d+)/auto-scan', 'ExposureController@updateAutoScan');
$router->put('/api/subnets/(\d+)/schedule', 'ExposureController@updateSchedule');
$router->put('/api/subnets/(\d+)/perspective', 'ExposureController@setPerspective');
$router->get('/api/exposure/ip-perspective', 'ExposureController@ipPerspective');
$router->put('/api/exposure/ip-perspective', 'ExposureController@setIpPerspective');

$router->get('/api/inventory/services', 'InventoryController@services');
$router->get('/api/inventory/services/export', 'InventoryController@exportServices');
$router->get('/api/inventory/software', 'InventoryController@software');
$router->get('/api/inventory/certificates', 'InventoryController@certificates');
$router->get('/api/inventory/certificates/export', 'InventoryController@exportCertificates');
$router->get('/api/inventory/filters', 'InventoryController@filters');

$router->get('/api/scanners', 'ScannerController@index');
$router->post('/api/scanners', 'ScannerController@store');
$router->put('/api/scanners/(\d+)', 'ScannerController@update');
$router->post('/api/scanners/(\d+)/rotate', 'ScannerController@rotate');
$router->post('/api/scanners/(\d+)/revoke', 'ScannerController@revoke');
$router->delete('/api/scanners/(\d+)', 'ScannerController@destroy');
$router->put('/api/scanners/(\d+)/sharing', 'ScannerController@share');
$router->get('/api/scanners/tailnet', 'ScannerDeployController@tailnet');
$router->post('/api/scanners/(\d+)/deploy', 'ScannerDeployController@deploy');
$router->get('/api/scanners/(\d+)/deploys', 'ScannerDeployController@history');
$router->post('/api/scanners/(\d+)/retrust', 'ScannerDeployController@retrust');
$router->delete('/api/scanners/(\d+)/credentials', 'ScannerDeployController@forget');
$router->get('/api/scanner-deploys/(\d+)', 'ScannerDeployController@show');
$router->get('/api/scanner-deploys/(\d+)/stream', 'ScannerDeployController@stream');

$router->post('/api/agent/heartbeat', 'AgentController@heartbeat');
$router->post('/api/agent/claim', 'AgentController@claim');
$router->post('/api/agent/progress', 'AgentController@progress');
$router->post('/api/agent/results', 'AgentController@results');
$router->get('/api/agent/bundle', 'AgentController@bundle');

$router->get('/api/dashboard/client', 'DashboardController@client');
$router->get('/api/dashboard/activity', 'DashboardController@activity');
$router->get('/api/dashboard/trends', 'DashboardController@trends');
$router->get('/api/dashboard/health', 'DashboardController@health');
$router->get('/api/dashboard', 'DashboardController@index');
$router->get('/api/health', 'HealthController@index');

$router->get('/api/settings', 'SettingsController@index');
$router->put('/api/settings', 'SettingsController@update');
$router->get('/api/settings/sign-in-policy', 'SettingsController@signInPolicy');
$router->put('/api/settings/sign-in-policy', 'SettingsController@saveSignInPolicy');
$router->get('/api/settings/ignored-ranges', 'SettingsController@ignoredRanges');
$router->put('/api/settings/ignored-ranges', 'SettingsController@saveIgnoredRanges');
$router->delete('/api/settings/ignored-ranges', 'SettingsController@resetIgnoredRanges');
$router->get('/api/settings/scan-alerts', 'InventoryController@alertSettings');
$router->put('/api/settings/scan-alerts', 'InventoryController@saveAlertSettings');
$router->get('/api/settings/mail', 'MailController@tenantSettings');
$router->put('/api/settings/mail', 'MailController@tenantSave');
$router->delete('/api/settings/mail', 'MailController@tenantClear');
$router->post('/api/settings/mail/test', 'MailController@tenantTest');
$router->get('/api/settings/sso', 'SsoController@settings');
$router->put('/api/settings/sso', 'SsoController@saveSettings');
$router->post('/api/settings/sso/providers', 'SsoController@create');
$router->put('/api/settings/sso/providers/(\d+)', 'SsoController@update');
$router->delete('/api/settings/sso/providers/(\d+)', 'SsoController@destroy');
$router->post('/api/settings/sso/providers/(\d+)/test', 'SsoController@test');
$router->get('/api/settings/sso/providers/(\d+)/links', 'SsoController@links');
$router->delete('/api/settings/sso/providers/(\d+)/links/(\d+)', 'SsoController@destroyLink');
$router->get('/api/settings/notification-delivery', 'NotificationDeliveryController@show');
$router->put('/api/settings/notification-delivery', 'NotificationDeliveryController@save');
$router->post('/api/settings/notification-delivery/test', 'NotificationDeliveryController@test');
$router->get('/api/settings/notification-delivery/log', 'NotificationDeliveryController@log');

$router->get('/api/groups', 'GroupController@index');
$router->post('/api/groups', 'GroupController@store');
$router->post('/api/groups/(\d+)/members', 'GroupController@addMembers');
$router->delete('/api/groups/(\d+)/members', 'GroupController@removeMembers');
$router->get('/api/groups/(\d+)', 'GroupController@show');
$router->put('/api/groups/(\d+)', 'GroupController@update');
$router->delete('/api/groups/(\d+)', 'GroupController@destroy');

$router->get('/api/search', 'SearchController@index');

$router->get('/api/ports', 'PortController@index');
$router->post('/api/ports', 'PortController@store');
$router->delete('/api/ports/(\d+)', 'PortController@destroy');

$router->get('/api/users', 'UserController@index');
$router->post('/api/users', 'UserController@store');
$router->get('/api/roles', 'AclController@assignable');
$router->get('/api/acl', 'AclController@index');
$router->post('/api/acl/save', 'AclController@save');
$router->post('/api/acl/roles', 'AclController@createRole');
$router->delete('/api/acl/roles/([a-z0-9_]+)', 'AclController@deleteRole');
$router->put('/api/users/(\d+)', 'UserController@update');
$router->delete('/api/users/(\d+)', 'UserController@destroy');

$router->get('/api/audit/stats', 'AuditController@stats');
$router->get('/api/audit/export', 'AuditController@export');
$router->get('/api/audit', 'AuditController@index');

$router->get('/api/tags/ip/(\d+)', 'TagController@forIp');
$router->post('/api/tags/ip/(\d+)', 'TagController@assign');
$router->delete('/api/tags/ip/(\d+)/(\d+)', 'TagController@unassign');
$router->get('/api/tags', 'TagController@index');
$router->post('/api/tags', 'TagController@store');
$router->delete('/api/tags/(\d+)', 'TagController@destroy');

$router->get('/api/apikeys', 'ApiKeyController@index');
$router->post('/api/apikeys', 'ApiKeyController@store');
$router->delete('/api/apikeys/(\d+)', 'ApiKeyController@destroy');

$router->get('/api/history/ip/(\d+)', 'HistoryController@forIp');
$router->get('/api/history/recent', 'HistoryController@recent');
$router->get('/api/history/stats', 'HistoryController@stats');
$router->get('/api/history/timeline', 'HistoryController@timeline');
$router->get('/api/history/export/subnet/(\d+)', 'HistoryController@exportSubnet');
$router->get('/api/history/export/all', 'HistoryController@exportAll');
$router->get('/api/history/export', 'HistoryController@export');
$router->get('/api/history/scan-diff', 'HistoryController@scanDiff');

$router->get('/api/export/all', 'HistoryController@exportAll');
$router->get('/api/export/subnet/(\d+)', 'HistoryController@exportSubnet');
$router->get('/api/export/scan-diff', 'HistoryController@scanDiff');

$router->get('/api/ping/targets', 'PingController@targets');
$router->post('/api/ping/targets', 'PingController@addTarget');
$router->delete('/api/ping/targets/(\d+)', 'PingController@removeTarget');
$router->get('/api/ping/history/(\d+)', 'PingController@history');
$router->post('/api/ping/history/prune', 'PingController@pruneHistory');

$router->get('/api/notifications/preview', 'NotificationController@preview');
$router->put('/api/notifications/read-all', 'NotificationController@markAllRead');
$router->delete('/api/notifications/clear', 'NotificationController@clear');
$router->put('/api/notifications/(\d+)/read', 'NotificationController@markRead');
$router->put('/api/notifications/(\d+)/dismiss', 'NotificationController@dismiss');
$router->delete('/api/notifications/(\d+)', 'NotificationController@delete');
$router->get('/api/notifications/settings', 'NotificationController@settings');
$router->get('/api/notifications/groups/(\d+)', 'NotificationController@group');
$router->put('/api/notifications/groups/(\d+)/read', 'NotificationController@markGroupRead');
$router->put('/api/notifications/groups/(\d+)/dismiss', 'NotificationController@dismissGroup');
$router->delete('/api/notifications/groups/(\d+)', 'NotificationController@deleteGroup');
$router->get('/api/notifications', 'NotificationController@index');

$router->get('/api/tools/traceroute', 'ToolController@traceroute');
$router->post('/api/virtualizor/sync', 'VirtualizorController@sync');
$router->get('/api/virtualizor/status', 'VirtualizorController@status');
$router->get('/api/virtualizor/servers', 'VirtualizorController@servers');
$router->post('/api/virtualizor/test/(\d+)', 'VirtualizorController@test');
$router->get('/api/virtualizor/vps/(\d+)', 'VirtualizorController@vps');
$router->get('/api/virtualizor/synced', 'VirtualizorController@synced');
$router->post('/api/virtualizor/sso/(\d+)', 'VirtualizorController@sso');
$router->get('/api/virtualizor/vps', 'VirtualizorController@vpsList');
$router->get('/api/virtualizor/ips/(\d+)', 'VirtualizorController@forIp');
$router->post('/api/virtualizor/orphans/(\d+)', 'VirtualizorController@resolveOrphan');
$router->put('/api/virtualizor/settings', 'VirtualizorController@saveSettings');
$router->get('/api/virtualizor/guests/(\d+)/detail', 'VirtualizorController@detail');
$router->post('/api/virtualizor/guests/(\d+)/power', 'VirtualizorController@power');
$router->post('/api/virtualizor/guests/(\d+)/console', 'VirtualizorController@console');
$router->get('/console/virtualizor/(\d+)', 'VirtualizorController@consolePage');
$router->put('/api/virtualizor/guests/(\d+)/notes', 'VirtualizorController@setNotes');
$router->put('/api/virtualizor/guests/(\d+)/tags', 'VirtualizorController@setTags');
$router->post('/api/virtualizor/servers/test', 'VirtualizorController@testDraft');
$router->post('/api/virtualizor/servers', 'VirtualizorController@createServer');
$router->put('/api/virtualizor/servers/(\d+)', 'VirtualizorController@updateServer');
$router->delete('/api/virtualizor/servers/(\d+)', 'VirtualizorController@deleteServer');
$router->post('/api/virtualizor/servers/(\d+)/sso', 'VirtualizorController@serverSso');

$router->get('/api/proxmox/servers', 'ProxmoxController@servers');
$router->post('/api/proxmox/servers/test', 'ProxmoxController@testDraft');
$router->post('/api/proxmox/servers', 'ProxmoxController@createServer');
$router->put('/api/proxmox/servers/(\d+)', 'ProxmoxController@updateServer');
$router->delete('/api/proxmox/servers/(\d+)', 'ProxmoxController@deleteServer');
$router->post('/api/proxmox/test/(\d+)', 'ProxmoxController@test');
$router->post('/api/proxmox/sync', 'ProxmoxController@sync');
$router->put('/api/proxmox/settings', 'ProxmoxController@saveSettings');
$router->get('/api/proxmox/guests', 'ProxmoxController@guests');
$router->put('/api/proxmox/guests/(\d+)/ips', 'ProxmoxController@setIps');
$router->post('/api/proxmox/guests/(\d+)/power', 'ProxmoxController@power');
$router->post('/api/proxmox/guests/(\d+)/console', 'ProxmoxController@console');
$router->get('/console/proxmox/(\d+)', 'ProxmoxController@consolePage');
$router->all('/console-relay(/.*)?', 'ProxmoxController@relayMissing');
$router->get('/api/proxmox/guests/(\d+)/detail', 'ProxmoxController@detail');
$router->put('/api/proxmox/guests/(\d+)/notes', 'ProxmoxController@setNotes');
$router->put('/api/proxmox/guests/(\d+)/tags', 'ProxmoxController@setTags');
$router->get('/api/proxmox/ips/(\d+)', 'ProxmoxController@forIp');
$router->post('/api/proxmox/orphans/(\d+)', 'ProxmoxController@resolveOrphan');

$router->get('/admin', 'FrontendController@legacyAdmin');
$router->get('/admin/login', 'FrontendController@legacyAdmin');
$router->get('/admin/branding', 'FrontendController@legacyAdmin');

$router->get('/logo.png', 'BrandingController@serveLogo');
$router->get('/favicon.ico', 'BrandingController@serveFavicon');

$router->get('/manifest.webmanifest', 'PwaController@manifest');
$router->get('/pwa/([a-z0-9-]+)\.png', 'PwaController@icon');
$router->get('/apple-touch-icon.png', 'PwaController@appleTouchIcon');
$router->get('/apple-touch-icon-precomposed.png', 'PwaController@appleTouchIcon');
$router->get('/sw.js', 'PwaController@serviceWorker');
$router->get('/offline', 'PwaController@offline');

$router->get('/setup', 'SetupController@show');
$router->post('/setup', 'SetupController@store');
$router->get('/login', 'FrontendController@login');
$router->post('/login', 'FrontendController@loginSubmit');
$router->get('/login/2fa', 'FrontendController@twoFactor');
$router->post('/login/2fa', 'FrontendController@twoFactorSubmit');
$router->post('/login/2fa/resend', 'FrontendController@twoFactorResend');
$router->get('/auth/oidc/([a-z0-9-]+)', 'SsoController@start');
$router->get('/auth/oidc/([a-z0-9-]+)/callback', 'SsoController@callback');
$router->get('/two-factor-setup', 'FrontendController@twoFactorSetup');
$router->get('/verify-email', 'FrontendController@verifyEmail');
$router->post('/verify-email', 'FrontendController@verifyEmailSubmit');
$router->get('/security', 'FrontendController@security');
$router->get('/.well-known/change-password', 'FrontendController@changePasswordWellKnown');
$router->get('/', 'FrontendController@dashboard');
$router->get('/subnets', 'FrontendController@subnets');
$router->get('/subnets/detail', 'FrontendController@subnetDetail');
$router->get('/scan', 'FrontendController@scan');
$router->get('/ip-requests', 'FrontendController@ipRequests');
$router->get('/groups', 'FrontendController@groups');
$router->get('/groups/detail', 'FrontendController@groupDetail');
$router->get('/history', 'FrontendController@history');
$router->get('/alerts', 'FrontendController@alerts');
$router->get('/settings', 'FrontendController@settings');
$router->get('/health', 'FrontendController@health');
$router->get('/users', 'FrontendController@users');
$router->get('/permissions', 'FrontendController@permissions');
$router->get('/tags', 'FrontendController@tags');
$router->get('/audit', 'FrontendController@audit');
$router->get('/virtualizor', 'FrontendController@virtualizor');
$router->get('/proxmox', 'FrontendController@proxmox');
$router->get('/branding', 'FrontendController@branding');
$router->get('/mail/preview', 'FrontendController@mailPreview');
$router->get('/mail/preview/([a-z0-9-]+)', 'MailController@preview');
$router->get('/scanners', 'FrontendController@scanners');
$router->get('/exposure', 'FrontendController@exposure');
$router->get('/inventory', 'FrontendController@inventory');
$router->get('/certificates', 'FrontendController@certificates');
$router->get('/ip/detail', 'FrontendController@ipDetail');
$router->get('/tenants', 'FrontendController@tenants');
$router->get('/domains', 'FrontendController@domains');
$router->get('/super-admins', 'FrontendController@superAdmins');
$router->get('/system', 'FrontendController@system');
$router->get('/help', 'FrontendController@help');
$router->get('/help/search-index.json', 'HelpController@searchIndex');
$router->get('/help/assets/(.+)', 'HelpController@asset');
$router->get('/help/(.+)', 'FrontendController@help');

$router->set404(function () {
    $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    if (str_starts_with($path, '/api/')) {
        \App\Support\Http::error('Not found', 404);
    }
    http_response_code(404);
    header('Content-Type: text/html; charset=utf-8');
    $home = \App\Support\Auth::check() ? '/' : '/login';
    echo '<!doctype html><html><head><meta charset="utf-8"><title>404</title>'
        . '<meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<style>body{background:#0c0511;color:#fbf1f8;font-family:system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;text-align:center;margin:0}'
        . 'a{color:#ff2bd6;text-decoration:none;border:1px solid #ff2bd6;padding:10px 20px;display:inline-block;margin-top:20px}'
        . 'h1{font-size:80px;margin:0;color:#ff2bd6}</style></head>'
        . '<body><div><h1>404</h1><p>This route does not exist.</p><a href="' . $home . '">Return</a></div></body></html>';
});

