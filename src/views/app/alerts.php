<div class="page-head">
    <div><h1 class="page-title">Alerts</h1><div class="page-sub">Notifications, grouped by subject</div></div>
    <div class="page-head-actions">
        <button class="btn btn-ghost" id="mark-all"><i class="fa-solid fa-check-double"></i> Mark All Read</button>
        <button class="btn btn-danger" id="clear-read"><i class="fa-solid fa-broom"></i> Clear Read</button>
    </div>
</div>
<div class="filter-bar">
    <select class="select" id="a-sev"><option value="">All severities</option><option value="danger">Danger</option><option value="warning">Warning</option><option value="success">Success</option><option value="info">Info</option></select>
    <select class="select" id="a-type"><option value="">All types</option></select>
    <input class="input" id="a-search" type="search" placeholder="Search title, message, group" style="min-width:220px">
    <label class="check-opt"><input type="checkbox" id="a-unread"> Unread only</label>
    <label class="check-opt"><input type="checkbox" id="a-dismissed"> Show dismissed</label>
    <label class="check-opt" title="Groups whose up/down changes were folded into one alert, dismissed ones included"><input type="checkbox" id="a-flapping"> Flapping <span class="muted mono" id="a-flapping-n"></span></label>
    <span class="muted mono" id="a-window" style="font-size:11px;margin-left:auto"></span>
</div>
<div class="panel panel-flush"><div id="alerts-list"><div class="loading"><span class="spinner"></span> Loading alerts</div></div></div>
<div id="alerts-pager" class="alerts-pager"></div>
