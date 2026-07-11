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
