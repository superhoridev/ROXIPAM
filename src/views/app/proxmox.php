<?php
$canWrite = \App\Support\Acl::can('proxmox', 'write');
$canExecute = \App\Support\Acl::can('proxmox', 'execute');
?>
<?php require __DIR__ . '/hypervisor-style.php'; ?>
<style>
.pve-nodes { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
.pve-node { font-family: var(--font-mono); font-size: 11px; padding: 2px 8px; border: 1px solid var(--line-2); color: var(--paper-dim); }
.pve-node.up::before { content: ''; display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: var(--green); margin-right: 6px; vertical-align: middle; }
.pve-node.down { color: var(--red); border-color: rgba(255,80,80,0.4); }
.pve-type { font-family: var(--font-mono); font-size: 10px; letter-spacing: .06em; padding: 1px 6px; border: 1px solid var(--line-2); margin-left: 8px; vertical-align: middle; }
.pve-type.qemu { color: var(--cyan); border-color: rgba(77,225,255,0.35); }
.pve-type.lxc { color: var(--amber); border-color: rgba(255,138,85,0.35); }
.pve-tags { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.pve-tags span { font-family: var(--font-mono); font-size: 10px; padding: 0 6px; background: rgba(255,43,214,0.08); color: var(--magenta); border: 1px solid rgba(255,43,214,0.25); }
.pve-addr { display: flex; align-items: center; gap: 6px; font-family: var(--font-mono); font-size: 12px; margin: 1px 0; white-space: nowrap; }
.pve-addr a { color: var(--cyan); }
.pve-addr .st { font-size: 10px; padding: 0 5px; border: 1px solid var(--line-2); color: var(--paper-dimmer); }
.pve-addr .st.unowned { color: var(--amber); border-color: rgba(255,138,85,0.45); }
.pve-addr .st.other { color: var(--red); border-color: rgba(255,80,80,0.4); }
.pve-addr .st.linked { color: var(--green); border-color: rgba(80,220,140,0.35); }
.pve-addr.ignored { color: var(--paper-dim); white-space: normal; }
.pve-addr.ignored i { color: var(--paper-dimmer); margin-right: 2px; }
.pve-src { font-family: var(--font-mono); font-size: 10px; color: var(--paper-dimmer); margin-top: 3px; }
.pve-src .warn { color: var(--amber); }
.pve-src.override { color: var(--magenta); }
.pve-actions { display: flex; gap: 4px; justify-content: flex-end; flex-wrap: wrap; }
.pve-warn { font-family: var(--font-mono); font-size: 11px; color: var(--amber); margin-top: 4px; max-width: 360px; white-space: normal; }
</style>
<div class="page-head">
    <div><h1 class="page-title">Proxmox VE</h1><div class="page-sub">Hypervisor Integration</div></div>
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
<div id="pve-page" data-can-write="<?= $canWrite ? '1' : '0' ?>" data-can-execute="<?= $canExecute ? '1' : '0' ?>"></div>
<div id="pve-stats" class="stat-grid"></div>
<div class="panel panel-flush">
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-server"></i> Servers</div></div>
    <div id="manage-notice"></div>
    <div id="servers-list"><div class="loading"><span class="spinner"></span> Loading servers</div></div>
    <div id="sync-settings"></div>
</div>
<div class="panel panel-flush">
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-cubes-stacked"></i> Guests</div>
        <div class="virt-toolbar">
            <select class="select" id="guest-server" style="width:170px"><option value="">All servers</option></select>
            <div class="tabs" id="guest-filter"></div>
            <input class="input" id="guest-search" placeholder="Filter by name, ID, node, tag, IP..." style="width:240px">
        </div>
    </div>
    <div id="guest-list"><div class="loading"><span class="spinner"></span> Loading guests</div></div>
</div>
