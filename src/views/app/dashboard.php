<?php
$isClient = \App\Support\Scope::isClient();
$sees = static fn (string $resource, string $action = 'read'): bool => $isClient || \App\Support\Acl::can($resource, $action);
$hide = static fn (string ...$resources): string => array_filter($resources, $sees) ? '' : ' hidden';
?>
<div class="page-head">
    <div>
        <h1 class="page-title">Dashboard</h1>
        <div class="page-sub">Network Overview</div>
    </div>
    <div class="page-head-actions">
        <button class="btn btn-ghost" data-href="/subnets"<?= $hide('subnets') ?>><i class="fa-solid fa-sitemap"></i> Subnets</button>
        <button class="btn btn-primary" data-href="/scan"<?= $sees('scans', 'execute') ? '' : ' hidden' ?>><i class="fa-solid fa-terminal"></i> New Scan</button>
    </div>
</div>

<div id="stat-grid" class="stat-grid"><div class="loading"><span class="spinner"></span> Loading metrics</div></div>

<div class="grid-3">
    <div class="panel"<?= $hide('subnets') ?>>
        <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-sitemap"></i> Subnet Utilization</div></div>
        <div class="panel-body" id="subnet-usage"><div class="loading"><span class="spinner"></span></div></div>
    </div>
    <div class="panel"<?= $hide('ips') ?>>
        <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-microchip"></i> OS Distribution</div></div>
        <div class="panel-body" id="os-dist"><div class="loading"><span class="spinner"></span></div></div>
    </div>
</div>

<div class="panel"<?= $hide('ips') ?>>
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-plug"></i> Services Found</div><div class="muted mono" id="svc-summary" style="font-size:12px"></div></div>
    <div class="panel-body" id="svc-dist"><div class="loading"><span class="spinner"></span></div></div>
</div>

<div class="panel" id="all-ips-panel"<?= $hide('ips') ?>>
    <div class="panel-head" style="flex-wrap:wrap;gap:10px">
        <div class="panel-title"><i class="fa-solid fa-network-wired"></i> All IP Addresses</div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <input class="input mono" id="aip-search" placeholder="Search IP, host, VM ID, OS..." style="width:240px;padding-top:6px;padding-bottom:6px;line-height:1.4">
            <select class="select" id="aip-status" style="width:150px;padding-top:6px;padding-bottom:6px;line-height:1.4">
                <option value="">All statuses</option>
                <option value="in_use">In Use</option>
                <option value="reserved">Reserved</option>
                <option value="offline">Offline (held by a guest)</option>
                <option value="free">Free</option>
            </select>
            <select class="select" id="aip-os" style="width:170px;padding-top:6px;padding-bottom:6px;line-height:1.4">
                <option value="">All OS</option>
                <?php foreach (\App\Scanner\OsCatalog::KEYS as $osKey => [$osLabel]): ?>
                <option value="<?= e($osKey) ?>"><?= e($osLabel) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
    </div>
    <div class="panel-body panel-flush">
        <div id="all-ips-list" style="max-height:420px;overflow-y:auto"><div class="loading"><span class="spinner"></span></div></div>
    </div>
    <div class="panel-body" id="all-ips-footer" style="display:none;border-top:1px solid var(--line-2);padding:10px 16px">
        <div style="display:flex;justify-content:space-between;align-items:center">
            <span class="muted mono" id="aip-count" style="font-size:12px"></span>
            <div style="display:flex;gap:8px">
                <button class="btn btn-sm btn-ghost" id="aip-prev"><i class="fa-solid fa-chevron-left"></i> Prev</button>
                <button class="btn btn-sm btn-ghost" id="aip-next">Next <i class="fa-solid fa-chevron-right"></i></button>
            </div>
        </div>
    </div>
</div>

<div class="panel">
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-chart-line"></i> Network Changes - Last 7 Days</div></div>
    <div class="panel-body"><div id="trends-chart"><div class="loading"><span class="spinner"></span></div></div></div>
</div>

<div class="grid-2">
    <div class="panel">
        <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-heart-pulse"></i> System Health</div></div>
        <div class="panel-body" id="sys-health"><div class="loading"><span class="spinner"></span></div></div>
    </div>
    <div class="panel">
        <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-calendar-check"></i> Records & Scheduling</div></div>
        <div class="panel-body" id="records-sched"><div class="loading"><span class="spinner"></span></div></div>
    </div>
</div>

<div class="panel"<?= $hide('audit', 'history') ?>>
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-wave-square"></i> Recent Activity</div>
        <a href="/history" class="btn btn-sm btn-ghost"<?= $hide('history') ?>>View All <i class="fa-solid fa-arrow-right"></i></a>
    </div>
    <div class="panel-body panel-flush"><div id="activity"><div class="loading"><span class="spinner"></span></div></div></div>
</div>
