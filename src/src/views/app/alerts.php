<div class="page-head">
    <div><h1 class="page-title">Alerts</h1><div class="page-sub">Notifications</div></div>
    <div class="page-head-actions">
        <button class="btn btn-ghost" id="mark-all"><i class="fa-solid fa-check-double"></i> Mark All Read</button>
        <button class="btn btn-danger" id="clear-read"><i class="fa-solid fa-broom"></i> Clear Read</button>
    </div>
</div>
<div class="filter-bar">
    <select class="select" id="a-sev"><option value="">All severities</option><option value="danger">Danger</option><option value="warning">Warning</option><option value="success">Success</option><option value="info">Info</option></select>
    <label class="check-opt"><input type="checkbox" id="a-unread"> Unread only</label>
</div>
<div class="panel panel-flush"><div id="alerts-list"><div class="loading"><span class="spinner"></span> Loading alerts</div></div></div>
