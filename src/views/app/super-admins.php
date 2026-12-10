<div class="page-head">
    <div><h1 class="page-title">Super-admins</h1><div class="page-sub">Platform &middot; who runs every tenant</div></div>
</div>
<p class="muted" style="margin:-8px 0 20px;max-width:76ch;font-size:14px">A super-admin logs in at any domain, acts as admin in every tenant, and alone manages tenants, domains, system settings and moves. There is always at least one.</p>
<div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-user-astronaut"></i> Current super-admins</div><span class="mono muted" id="sa-count" style="font-size:12px"></span></div>
    <div class="panel-body"><div id="sa-cards" class="sa-grid"><div class="loading"><span class="spinner"></span></div></div></div></div>
<div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-user-plus"></i> Promote a user</div></div><div class="panel-body">
    <div class="field" style="max-width:420px"><input class="input" id="sa-q" placeholder="Search by username or tenant" autocomplete="off"></div>
    <div id="sa-users" class="panel-flush"></div>
</div></div>
