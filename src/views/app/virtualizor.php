<?php
$canWrite = \App\Support\Acl::can('virtualizor', 'write');
$canExecute = \App\Support\Acl::can('virtualizor', 'execute');
?>
<?php require __DIR__ . '/hypervisor-style.php'; ?>
<div class="page-head">
    <div><h1 class="page-title">Virtualizor</h1><div class="page-sub">Hypervisor Integration</div></div>
    <div class="page-head-actions">
        <span class="mono muted" id="last-sync" style="font-size:12px;align-self:center"></span>
        <?php if ($canWrite): ?>
        <button class="btn btn-ghost" id="add-server"><i class="fa-solid fa-plus"></i> Add Server</button>
        <?php endif; ?>
        <?php if ($canExecute): ?>
        <button class="btn btn-primary" id="sync-all"><i class="fa-solid fa-arrows-rotate"></i> Sync All</button>
        <?php endif; ?>
    </div>
</div>
<div id="virt-page" data-can-write="<?= $canWrite ? '1' : '0' ?>" data-can-execute="<?= $canExecute ? '1' : '0' ?>"></div>
<div id="virt-stats" class="stat-grid"></div>
<div class="panel panel-flush">
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-server"></i> Servers</div></div>
    <div id="manage-notice"></div>
    <div id="servers-list"><div class="loading"><span class="spinner"></span> Loading servers</div></div>
    <div id="sync-settings"></div>
</div>
<div class="panel panel-flush">
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-cubes"></i> Virtual Servers</div>
        <div class="virt-toolbar">
            <select class="select" id="vps-server" style="width:170px"><option value="">All servers</option></select>
            <div class="tabs" id="vps-filter"></div>
            <input class="input" id="vps-search" placeholder="Filter by name, IP, owner, plan..." style="width:240px">
        </div>
    </div>
    <div id="vps-list"><div class="loading"><span class="spinner"></span> Loading VPS</div></div>
</div>
<div class="panel panel-flush">
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-network-wired"></i> Synced IPs</div>
        <div class="virt-toolbar">
            <label class="switch"><input type="checkbox" id="synced-orphaned"><span class="track"></span>Orphaned only</label>
            <input class="input" id="synced-filter" placeholder="Filter by IP, server, vName, VM ID, OS, hostname..." style="min-width:280px;max-width:360px">
        </div>
    </div>
    <div id="synced-list"><div class="loading"><span class="spinner"></span> Loading synced IPs</div></div>
</div>
