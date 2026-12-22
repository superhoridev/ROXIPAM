<?php
$role = $user['role'] ?? 'viewer';
$isClient = $role === 'client';
$isAdmin = $role === 'admin';
$isViewer = $role === 'viewer';
$canManage = $isAdmin || $role === 'operator';
$appUrl = rtrim((string) env('APP_URL', ''), '/');
$logoUrl = $payload['logo_url'];
$primary = $branding['primary_color'] ?: '#ff2bd6';
$accent = $branding['accent_color'] ?: '#ff8a55';
$initial = strtoupper(substr($user['username'] ?? 'U', 0, 1));
$userGroupName = null;
if (!empty($user['group_id'])) {
    $ug = \App\Support\Database::get('SELECT name FROM ip_groups WHERE id = ? AND tenant_id = @tenant', [$user['group_id']]);
    $userGroupName = $ug['name'] ?? null;
}

$isSuperAdmin = \App\Support\Auth::isSuperAdmin();
$actingTenantId = \App\Support\Tenant::idOrNull();
$actingTenant = $actingTenantId !== null ? \App\Support\Tenant::find($actingTenantId) : null;
$homeTenantId = \App\Support\Auth::homeTenantId();
$homeTenant = $isSuperAdmin && $homeTenantId !== null && $actingTenant !== null && $homeTenantId !== $actingTenant['id'] ? \App\Support\Tenant::find($homeTenantId) : null;

$can = fn($res, $act = 'read') => \App\Support\Acl::can($res, $act);
$requestsPending = !$isClient && $can('ips', 'write') ? \App\Support\IpRequests::pendingCount() : 0;
$showRequests = $requestsPending > 0 || (($isClient ? $can('ips') : $can('ips', 'write')) && \App\Support\IpRequests::enabled());
$nav = [
    ['id' => 'dashboard', 'label' => 'Dashboard', 'icon' => 'fa-gauge-high', 'href' => '/', 'show' => true],
    ['id' => 'subnets', 'label' => 'Subnets', 'icon' => 'fa-sitemap', 'href' => '/subnets', 'show' => !$isClient && $can('subnets')],
    ['id' => 'scan', 'label' => 'Scan', 'icon' => 'fa-terminal', 'href' => '/scan', 'show' => !$isClient && $can('scans')],
    ['id' => 'groups', 'label' => 'Groups', 'icon' => 'fa-layer-group', 'href' => '/groups', 'show' => !$isClient && $can('groups')],
    ['id' => 'ip-requests', 'label' => 'IP Requests', 'icon' => 'fa-inbox', 'href' => '/ip-requests', 'show' => $showRequests, 'count' => $requestsPending],
    ['id' => 'exposure', 'label' => 'Exposure', 'icon' => 'fa-shield-virus', 'href' => '/exposure', 'show' => !$isClient && $can('exposure')],
    ['id' => 'inventory', 'label' => 'Inventory', 'icon' => 'fa-cubes', 'href' => '/inventory', 'show' => !$isClient && $can('ips')],
    ['id' => 'certificates', 'label' => 'Certificates', 'icon' => 'fa-certificate', 'href' => '/certificates', 'show' => !$isClient && $can('ips')],
    ['id' => 'history', 'label' => 'History', 'icon' => 'fa-clock-rotate-left', 'href' => '/history', 'show' => !$isClient && $can('history')],
    ['id' => 'alerts', 'label' => 'Alerts', 'icon' => 'fa-bell', 'href' => '/alerts', 'show' => !$isClient && $can('alerts')],
    ['id' => 'settings', 'label' => 'Settings', 'icon' => 'fa-gear', 'href' => '/settings', 'show' => $can('settings')],
    ['id' => 'help', 'label' => 'Help', 'icon' => 'fa-circle-question', 'href' => '/help', 'show' => true],
];
$adminNav = [
    ['id' => 'users', 'label' => 'Users', 'icon' => 'fa-users', 'href' => '/users', 'show' => $can('users')],
    ['id' => 'permissions', 'label' => 'Permissions', 'icon' => 'fa-user-shield', 'href' => '/permissions', 'show' => $isAdmin],
    ['id' => 'tags', 'label' => 'Tags', 'icon' => 'fa-tags', 'href' => '/tags', 'show' => $can('tags')],
    ['id' => 'audit', 'label' => 'Audit Log', 'icon' => 'fa-shield-halved', 'href' => '/audit', 'show' => $can('audit')],
    ['id' => 'scanners', 'label' => 'Scanners', 'icon' => 'fa-satellite-dish', 'href' => '/scanners', 'show' => $can('scanners')],
    ['id' => 'virtualizor', 'label' => 'Virtualizor', 'icon' => 'fa-server', 'href' => '/virtualizor', 'show' => $can('virtualizor')],
    ['id' => 'proxmox', 'label' => 'Proxmox VE', 'icon' => 'fa-cubes-stacked', 'href' => '/proxmox', 'show' => $can('proxmox')],
    ['id' => 'branding', 'label' => 'Branding', 'icon' => 'fa-palette', 'href' => '/branding', 'show' => $can('branding')],
    ['id' => 'health', 'label' => 'Health', 'icon' => 'fa-heart-pulse', 'href' => '/health', 'show' => $isAdmin || $role === 'operator' || $isSuperAdmin],
];
$platformNav = [
    ['id' => 'tenants', 'label' => 'Tenants', 'icon' => 'fa-building', 'href' => '/tenants'],
    ['id' => 'domains', 'label' => 'Domains', 'icon' => 'fa-globe', 'href' => '/domains'],
    ['id' => 'super-admins', 'label' => 'Super-admins', 'icon' => 'fa-user-astronaut', 'href' => '/super-admins'],
    ['id' => 'system', 'label' => 'System', 'icon' => 'fa-sliders', 'href' => '/system'],
];
$hasAdminNav = false;
foreach ($adminNav as $navItem) {
    if ($navItem['show']) {
        $hasAdminNav = true;
        break;
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title><?= e($payload['title']) ?></title>
    <link rel="icon" href="<?= e($payload['favicon_url']) ?>">
    <meta property="og:site_name" content="<?= e($branding['site_name']) ?>">
    <meta property="og:title" content="<?= e($payload['title']) ?>">
    <meta property="og:description" content="<?= e($branding['login_subtitle'] ?: $branding['tagline']) ?>">
    <meta property="og:image" content="<?= e($appUrl . $logoUrl) ?>">
    <meta property="og:type" content="website">
    <meta name="twitter:card" content="summary">
    <meta name="theme-color" content="<?= e($primary) ?>">
<?php require __DIR__ . '/pwa-head.php'; ?>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Michroma&family=Rajdhani:wght@500;600;700&family=Share+Tech+Mono&family=Titillium+Web:wght@300;400;600&display=swap" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css" rel="stylesheet" integrity="sha512-Evv84Mr4kqVGRNSgIGL/F/aIDqQb7xQ2vcrdIwxfjThSH8CSR7PBEakCr51Ck+w+/U6swU2Im1vVX0SVk9ABhg==" crossorigin="anonymous" referrerpolicy="no-referrer">
    <link rel="stylesheet" href="/assets/app.css?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/app.css') ?>">
    <style>:root { <?= \App\Support\Branding::cssVars() ?> }</style>
</head>
<body data-page="<?= e($activeNav) ?>">
<div class="bg"><div class="bg-grid"></div></div>
<div class="shell">
    <aside class="sidebar" id="sidebar">
        <button class="icon-btn sidebar-close" id="sidebar-close" type="button" aria-label="Close navigation"><i class="fa-solid fa-xmark"></i></button>
        <a href="/" class="sidebar-brand">
            <img src="<?= e($logoUrl) ?>" alt="logo" class="logo">
            <div>
                <div class="bname"><?= e($branding['site_name']) ?></div>
                <div class="btag"><?= e($branding['tagline']) ?></div>
            </div>
        </a>
        <nav class="nav">
            <?php foreach ($nav as $item): if (!$item['show']) continue; ?>
                <a href="<?= e($item['href']) ?>" class="nav-item <?= $activeNav === $item['id'] ? 'active' : '' ?>">
                    <i class="fa-solid <?= e($item['icon']) ?>"></i><span><?= e($item['label']) ?></span><?php if (!empty($item['count'])): ?><span class="nav-count" title="Waiting for a decision"><?= (int) $item['count'] ?></span><?php endif; ?>
                </a>
            <?php endforeach; ?>
            <?php if ($hasAdminNav): ?>
                <div class="nav-section">Administration</div>
                <?php foreach ($adminNav as $item): if (!$item['show']) continue; ?>
                    <a href="<?= e($item['href']) ?>" class="nav-item <?= $activeNav === $item['id'] ? 'active' : '' ?>">
                        <i class="fa-solid <?= e($item['icon']) ?>"></i><span><?= e($item['label']) ?></span>
                    </a>
                <?php endforeach; ?>
            <?php endif; ?>
            <?php if ($isSuperAdmin): ?>
                <div class="nav-section nav-section-platform">Platform</div>
                <?php foreach ($platformNav as $item): ?>
                    <a href="<?= e($item['href']) ?>" class="nav-item <?= $activeNav === $item['id'] ? 'active' : '' ?>">
                        <i class="fa-solid <?= e($item['icon']) ?>"></i><span><?= e($item['label']) ?></span>
                    </a>
                <?php endforeach; ?>
            <?php endif; ?>
        </nav>
        <?php if (!empty($branding['footer_text'])): ?>
        <div class="sidebar-footer"><?= e($branding['footer_text']) ?></div>
        <?php endif; ?>
        <div class="sidebar-user">
            <div class="user-avatar"><?= e($initial) ?></div>
            <div class="user-meta">
                <div class="user-name"><?= e($user['username'] ?? 'user') ?></div>
                <div class="user-role"><?= e($role) ?><?php if ($actingTenant !== null): ?> &middot; <span class="user-tenant"><?= e($actingTenant['name']) ?></span><?php endif; ?><?php if ($userGroupName): ?> &middot; <?= e($userGroupName) ?><?php endif; ?></div>
            </div>
            <a href="/security" class="user-logout<?= $activeNav === 'security' ? ' active' : '' ?>" title="Security: password, 2FA, passkeys" aria-label="Security settings"><i class="fa-solid fa-user-shield"></i></a>
            <a href="#" class="user-logout" data-action="logout" title="Log out"><i class="fa-solid fa-right-from-bracket"></i></a>
        </div>
    </aside>
    <div class="sidebar-backdrop" id="sidebar-backdrop"></div>
    <div class="main">
        <div class="topbar">
            <button class="icon-btn menu-toggle" id="menu-toggle" type="button" aria-label="Toggle navigation" aria-controls="sidebar" aria-expanded="false"><i class="fa-solid fa-bars"></i></button>
            <div class="search">
                <i class="fa-solid fa-magnifying-glass"></i>
                <input type="text" id="global-search" placeholder="Search IPs, Hostnames, Subnets..." autocomplete="off">
                <kbd>Ctrl K</kbd>
                <div class="search-results" id="search-results"></div>
            </div>
            <div class="topbar-actions">
                <?php if ($isSuperAdmin && $actingTenant !== null): ?>
                <div class="tenant-wrap">
                    <button class="tenant-pill<?= $homeTenant !== null ? ' is-away' : '' ?>" id="tenant-pill" type="button" title="Acting tenant: <?= e($actingTenant['name']) ?>" aria-haspopup="true" aria-expanded="false">
                        <span class="tenant-pill-dot"></span><span class="tenant-pill-name"><?= e($actingTenant['name']) ?></span><i class="fa-solid fa-chevron-down"></i>
                    </button>
                    <div class="tenant-menu" id="tenant-menu" role="menu"></div>
                </div>
                <?php endif; ?>
                <div class="bell-wrap">
                    <button class="icon-btn" id="notif-bell" title="Alerts" aria-haspopup="true" aria-expanded="false"><i class="fa-solid fa-bell"></i><span class="dot" id="notif-count" style="display:none">0</span></button>
                    <div class="bell-menu" id="bell-menu" role="menu"></div>
                </div>
            </div>
        </div>
        <?php if ($homeTenant !== null): ?>
        <div class="tenant-strip" role="status">
            <i class="fa-solid fa-user-astronaut"></i>
            <span>Super-admin &middot; viewing <b><?= e($actingTenant['name']) ?></b><?php if ($actingTenant['status'] === 'suspended'): ?> <span class="badge badge-red">suspended</span><?php endif; ?></span>
            <button type="button" class="tenant-strip-return" data-tenant-switch="<?= (int) $homeTenant['id'] ?>">Return to <?= e($homeTenant['name']) ?> <i class="fa-solid fa-arrow-right-to-bracket"></i></button>
        </div>
        <?php endif; ?>
        <?php $emailState = \App\Support\Auth::check() && !\App\Support\Auth::viaApiKey() && \App\Support\Auth::homeTenantId() !== null ? \App\Support\EmailVerification::state((int) \App\Support\Auth::id(), (int) \App\Support\Auth::homeTenantId()) : null; ?>
        <?php if ($emailState !== null && $emailState['email'] !== null && !$emailState['verified'] && $activeNav !== 'security'): ?>
        <div class="verify-strip" role="status"><i class="fa-solid fa-envelope"></i><span>Your email address <b><?= e($emailState['email']) ?></b> is not verified yet: open the link we sent to it.</span><a href="/security#email">Send a new link</a></div>
        <?php endif; ?>
        <?php $policyState = \App\Support\Auth::policyState(); ?>
        <?php if ($policyState['status'] === 'grace' && $activeNav !== 'security'): ?>
        <div class="verify-strip" role="status" id="policy-strip"><i class="fa-solid fa-shield-halved"></i><span>Your organisation requires two-factor sign-in. Set it up by <b><?= e(gmdate('Y-m-d H:i', (int) $policyState['deadline'])) ?> UTC</b>; after that you cannot use the app without it.</span><a href="/security#totp">Set it up</a></div>
        <?php endif; ?>
        <div class="content">
            <?= $content ?>
        </div>
    </div>
</div>
<script type="application/json" id="app-boot"><?= json_encode(['isAdmin' => (bool) $isAdmin, 'isClient' => (bool) $isClient, 'isViewer' => (bool) $isViewer, 'canManage' => (bool) $canManage, 'role' => $role, 'isSuperAdmin' => (bool) $isSuperAdmin, 'tenant' => $actingTenant !== null ? ['id' => $actingTenant['id'], 'slug' => $actingTenant['slug'], 'name' => $actingTenant['name']] : null, 'homeTenantId' => $homeTenantId], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?></script>
<script src="/assets/app.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/app.js') ?>"></script>
<?php if (($pageScript ?? '') === 'security'): ?><script src="/assets/passkeys.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/passkeys.js') ?>"></script><?php endif; ?>
<?php if (in_array($pageScript ?? '', ['security', 'users'], true)): ?><script src="/assets/sessions.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/sessions.js') ?>"></script><?php endif; ?>
<?php if (($pageScript ?? '') === 'settings'): ?><script src="/assets/sign-in-policy.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/sign-in-policy.js') ?>"></script><?php endif; ?>
<?php if (in_array($pageScript ?? '', ['proxmox', 'virtualizor'], true)): ?><script src="/assets/hypervisor-guest.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/hypervisor-guest.js') ?>"></script><?php endif; ?>
<?php if (in_array($pageScript ?? '', ['system', 'settings'], true)): ?><script src="/assets/mail-relay.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/mail-relay.js') ?>"></script><?php endif; ?>
<?php if (($pageScript ?? '') === 'settings'): ?><script src="/assets/notification-delivery.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/notification-delivery.js') ?>"></script><?php endif; ?>
<?php if (in_array($pageScript ?? '', ['subnets', 'subnet-detail'], true)): ?><script src="/assets/scan-schedule.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/scan-schedule.js') ?>"></script><?php endif; ?>
<?php if (($pageScript ?? '') === 'settings'): ?><script src="/assets/scan-alerts.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/scan-alerts.js') ?>"></script><?php endif; ?>
<?php if (in_array($pageScript ?? '', ['inventory', 'certificates'], true)): ?><script src="/assets/inventory-list.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/inventory-list.js') ?>"></script><?php endif; ?>
<?php if (($pageScript ?? '') === 'settings' && $isAdmin): ?><script src="/assets/sso-settings.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/sso-settings.js') ?>"></script><?php endif; ?>
<?php if (!empty($pageScript)): ?><script src="/assets/pages/<?= e($pageScript) ?>.js?v=<?= (int) @filemtime(__DIR__ . '/../../../public/assets/pages/' . basename((string) $pageScript) . '.js') ?>"></script><?php endif; ?>
</body>
</html>
