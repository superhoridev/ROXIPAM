<div class="page-head">
    <div>
        <h1 class="page-title" id="sd-title">Subnet</h1>
        <div class="page-sub" id="sd-sub">Loading...</div>
    </div>
    <div class="page-head-actions">
        <button class="btn btn-ghost" data-href="/subnets"><i class="fa-solid fa-arrow-left"></i> Back</button>
        <button class="btn btn-ghost" id="sd-scan"><i class="fa-solid fa-terminal"></i> Scan</button>
        <button class="btn btn-primary" data-action="newIp"><i class="fa-solid fa-plus"></i> Add IP</button>
    </div>
</div>
<div id="sd-stats" class="stat-grid"></div>
<div class="filter-bar">
    <input class="input" id="sd-filter" placeholder="Filter by IP, hostname, vName, VM ID, server, OS..." style="min-width:240px">
    <select class="select" id="sd-status"><option value="">All statuses</option><option value="in_use">In Use</option><option value="free">Free</option><option value="offline">Offline (held by a guest)</option><option value="reserved">Reserved</option><option value="expired">Reservation ended</option></select>
</div>
<div class="panel panel-flush">
    <div id="ip-table"><div class="loading"><span class="spinner"></span> Loading IPs</div></div>
</div>
<div class="panel" id="scanning">
    <div class="panel-head" style="flex-wrap:wrap;gap:10px">
        <div class="panel-title"><i class="fa-solid fa-satellite-dish"></i> Automatic scans, nodes and perspective</div>
        <div class="muted mono" id="sd-scan-times" style="font-size:12px"></div>
    </div>
    <div class="panel-body" id="sd-scanning"><div class="loading"><span class="spinner"></span></div></div>
</div>
