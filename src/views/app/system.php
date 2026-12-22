<div class="page-head">
    <div><h1 class="page-title">System settings</h1><div class="page-sub">Platform &middot; this server, for every tenant</div></div>
    <div class="page-head-actions">
        <a class="btn btn-ghost" href="/health"><i class="fa-solid fa-heart-pulse"></i> Health</a>
        <button class="btn btn-primary" id="sys-save"><i class="fa-solid fa-floppy-disk"></i> Save</button>
    </div>
</div>
<p class="muted" style="margin:-8px 0 20px;max-width:76ch;font-size:14px">These limits belong to the box, not to a tenant. Each tenant's own scanning, alerts and integrations are on its Settings page. Read-only system status is on <a href="/health">Health</a>.</p>
<div class="panel panel-flush"><div id="sys-body"><div class="loading"><span class="spinner"></span></div></div></div>
<?= render('app/mail-relay', ['mailScope' => 'main', 'mailCanWrite' => true]) ?>
