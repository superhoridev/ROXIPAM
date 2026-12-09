<?php
$canWrite = \App\Support\Acl::can('virtualizor', 'write');
$canExecute = \App\Support\Acl::can('virtualizor', 'execute');
?>
<style>
.virt-group td { background: rgba(255,43,214,0.05); font-family: var(--font-display); font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: var(--paper); padding-top: 10px; padding-bottom: 10px; }
.virt-group td .muted { font-family: var(--font-mono); font-weight: 400; text-transform: none; letter-spacing: 0; margin-left: 10px; }
.virt-ips { display: flex; flex-direction: column; gap: 2px; font-family: var(--font-mono); font-size: 12px; }
.virt-ips .v4 { color: var(--cyan); }
.virt-ips .v6 { color: var(--paper-dimmer); font-size: 11px; }
.virt-res { font-family: var(--font-mono); font-size: 11px; white-space: nowrap; color: var(--paper-dim); min-width: 170px; }
.virt-res .head { font-size: 12px; color: var(--paper); }
.virt-res .head .cpu { margin-left: 10px; color: var(--cyan); }
.virt-meter { display: grid; grid-template-columns: 34px 1fr; gap: 6px; align-items: center; margin-top: 3px; }
.virt-meter .k { color: var(--paper-dimmer); text-transform: uppercase; font-size: 10px; letter-spacing: .05em; }
.virt-meter .bar { height: 4px; background: var(--void-2); border: 1px solid var(--line-2); margin-top: 2px; }
.virt-meter .bar i { display: block; height: 100%; background: var(--cyan); }
.virt-meter .bar i.hot { background: var(--amber); }
.virt-meter .bar i.over { background: var(--red); }
.virt-net { margin-top: 3px; color: var(--paper-dimmer); cursor: help; }
.virt-net span + span { margin-left: 10px; }
.virt-bw .badge { margin-top: 4px; font-size: 10px; }
.virt-bw { min-width: 110px; font-family: var(--font-mono); font-size: 11px; color: var(--paper-dim); }
.virt-bw .bar { height: 4px; background: var(--void-2); border: 1px solid var(--line-2); margin-top: 4px; }
.virt-bw .bar i { display: block; height: 100%; background: var(--cyan); }
.virt-bw .bar i.hot { background: var(--amber); }
.virt-bw .bar i.over { background: var(--red); }
.virt-sub { font-family: var(--font-mono); font-size: 11px; color: var(--paper-dimmer); margin-top: 2px; }
.virt-err { font-family: var(--font-mono); font-size: 11px; color: var(--red); margin-top: 4px; max-width: 360px; white-space: normal; }
.virt-toolbar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.virt-toolbar .tabs { margin: 0; border: 0; }
.virt-toolbar .tab { padding: 6px 12px; }
.virt-toolbar .tab .n { font-family: var(--font-mono); font-weight: 400; color: var(--paper-dimmer); margin-left: 6px; }
.virt-notice { padding: 12px 20px; border-bottom: 1px solid var(--line-2); font-family: var(--font-mono); font-size: 12px; color: var(--amber); }
.virt-settings { display: flex; gap: 18px; align-items: flex-end; flex-wrap: wrap; padding: 16px 20px; }
.virt-settings .field { margin: 0; min-width: 200px; }
.virt-gone { text-decoration: line-through; color: var(--paper-dimmer); }
.stat.clickable { cursor: pointer; }
</style>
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
