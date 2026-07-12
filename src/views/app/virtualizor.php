<div class="page-head">
    <div><h1 class="page-title">Virtualizor</h1><div class="page-sub">Hypervisor Integration</div></div>
    <div class="page-head-actions">
        <span class="mono muted" id="last-sync" style="font-size:12px;align-self:center"></span>
        <button class="btn btn-primary" id="sync-all"><i class="fa-solid fa-arrows-rotate"></i> Sync All</button>
    </div>
</div>
<div id="virt-stats" class="stat-grid"></div>
<div class="panel panel-flush">
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-server"></i> Configured Servers</div></div>
    <div id="servers-list"><div class="loading"><span class="spinner"></span> Loading servers</div></div>
</div>
<div class="panel panel-flush">
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-network-wired"></i> Synced IPs</div>
        <input class="input" id="synced-filter" placeholder="Filter by IP, server, vName, VM ID, OS, hostname..." style="min-width:280px;max-width:360px">
    </div>
    <div id="synced-list"><div class="loading"><span class="spinner"></span> Loading synced IPs</div></div>
</div>
