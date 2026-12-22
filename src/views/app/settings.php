<div class="page-head">
    <div><h1 class="page-title">Settings</h1><div class="page-sub">Configuration</div></div>
    <div class="page-head-actions">
        <a class="btn btn-ghost" href="/health"><i class="fa-solid fa-heart-pulse"></i> Health</a>
        <button class="btn btn-primary" id="save-settings"><i class="fa-solid fa-floppy-disk"></i> Save Changes</button>
    </div>
</div>
<div id="settings-body"><div class="loading"><span class="spinner"></span> Loading settings</div></div>
<?= render('app/sign-in-policy', ['policyCanEdit' => \App\Support\Auth::role() === 'admin']) ?>
<?= render('app/scan-alerts', ['canWrite' => \App\Support\Acl::can('settings', 'write')]) ?>
<?= render('app/notification-delivery', ['ndCanWrite' => \App\Support\Acl::can('settings', 'write')]) ?>
<?= render('app/mail-relay', ['mailScope' => 'tenant', 'mailCanWrite' => \App\Support\Acl::can('settings', 'write')]) ?>
<?php if (\App\Support\Auth::role() === 'admin'): ?>
<?= render('app/sso-settings') ?>
<?php endif; ?>
