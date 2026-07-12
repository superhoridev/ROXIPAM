<div class="page-head">
    <div><h1 class="page-title">Audit Log</h1><div class="page-sub">Activity Trail</div></div>
    <div class="page-head-actions"><a class="btn btn-ghost" href="/api/audit/export?format=csv&days=90"><i class="fa-solid fa-download"></i> Export CSV</a></div>
</div>
<div class="filter-bar">
    <input class="input" id="au-user" placeholder="Filter by user..." style="min-width:180px">
    <input class="input" id="au-action" placeholder="Filter by action..." style="min-width:180px">
</div>
<div class="panel panel-flush"><div id="audit-table"><div class="loading"><span class="spinner"></span> Loading audit log</div></div></div>
