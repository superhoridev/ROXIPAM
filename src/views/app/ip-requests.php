<?php $isClient = \App\Support\Scope::isClient(); ?>
<div class="page-head">
    <div><h1 class="page-title">IP Requests</h1><div class="page-sub"><?= $isClient ? 'Ask for an address' : 'Addresses asked for by clients' ?></div></div>
    <?php if ($isClient): ?><div class="page-head-actions"><button class="btn btn-primary" data-action="newIpRequest" id="ipr-new" hidden><i class="fa-solid fa-plus"></i> Request an IP</button></div><?php endif; ?>
</div>
<div id="ipr-note"></div>
<?php if (!$isClient): ?>
<div class="filter-bar">
    <select class="select" id="ipr-status" aria-label="Status"><option value="pending">Waiting for a decision</option><option value="">All requests</option><option value="approved">Approved</option><option value="rejected">Rejected</option><option value="cancelled">Cancelled</option></select>
</div>
<?php endif; ?>
<div class="panel panel-flush"><div id="ipr-list"><div class="loading"><span class="spinner"></span> Loading requests</div></div></div>
<div id="ipr-pager" class="alerts-pager"></div>
