<div class="page-head">
    <div>
        <h1 class="page-title">Dashboard</h1>
        <div class="page-sub">Network Overview</div>
    </div>
    <div class="page-head-actions">
        <button class="btn btn-ghost" onclick="window.location='/subnets'"><i class="fa-solid fa-sitemap"></i> Subnets</button>
        <button class="btn btn-primary" onclick="window.location='/scan'"><i class="fa-solid fa-terminal"></i> New Scan</button>
    </div>
</div>

<div id="stat-grid" class="stat-grid"><div class="loading"><span class="spinner"></span> Loading metrics</div></div>

<div class="grid-3">
    <div class="panel">
        <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-sitemap"></i> Subnet Utilization</div></div>
        <div class="panel-body" id="subnet-usage"><div class="loading"><span class="spinner"></span></div></div>
    </div>
    <div class="panel">
        <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-microchip"></i> OS Distribution</div></div>
        <div class="panel-body" id="os-dist"><div class="loading"><span class="spinner"></span></div></div>
    </div>
</div>

<div class="panel" id="all-ips-panel">
    <div class="panel-head" style="flex-wrap:wrap;gap:10px">
        <div class="panel-title"><i class="fa-solid fa-network-wired"></i> All IP Addresses</div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <input class="input mono" id="aip-search" placeholder="Search IP, host, VM ID, OS..." style="width:240px;padding-top:6px;padding-bottom:6px;line-height:1.4">
            <select class="select" id="aip-status" style="width:150px;padding-top:6px;padding-bottom:6px;line-height:1.4">
                <option value="">All statuses</option>
                <option value="in_use">In Use</option>
                <option value="reserved">Reserved</option>
                <option value="free">Free</option>
            </select>
            <select class="select" id="aip-os" style="width:130px;padding-top:6px;padding-bottom:6px;line-height:1.4">
                <option value="">All OS</option>
                <option value="windows">Windows</option>
                <option value="linux">Linux</option>
                <option value="ubuntu">Ubuntu</option>
                <option value="debian">Debian</option>
                <option value="centos">CentOS</option>
                <option value="almalinux">AlmaLinux</option>
                <option value="rocky">Rocky</option>
                <option value="fedora">Fedora</option>
                <option value="alpine">Alpine</option>
                <option value="proxmox">Proxmox</option>
                <option value="freebsd">FreeBSD</option>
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

<div class="panel">
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-wave-square"></i> Recent Activity</div>
        <a href="/history" class="btn btn-sm btn-ghost">View All <i class="fa-solid fa-arrow-right"></i></a>
    </div>
    <div class="panel-body panel-flush"><div id="activity"><div class="loading"><span class="spinner"></span></div></div></div>
</div>
