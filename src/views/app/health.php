<div class="page-head">
    <div>
        <h1 class="page-title">Health</h1>
        <div class="page-sub">Read-only system status</div>
    </div>
    <div class="page-head-actions">
        <?php if (\App\Support\Acl::can('settings', 'read')): ?><a class="btn btn-ghost" href="/settings"><i class="fa-solid fa-gear"></i> Settings</a><?php endif; ?>
        <button class="btn btn-primary" id="health-refresh" type="button"><i class="fa-solid fa-rotate"></i> Refresh</button>
    </div>
</div>
<div id="health-warnings" class="panel" hidden></div>
<div id="health-body"><div class="loading"><span class="spinner"></span> Loading health status</div></div>
