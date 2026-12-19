<?php
$canWrite = \App\Support\Acl::can('scanners', 'write');
$canExecute = \App\Support\Acl::can('scanners', 'execute');
$consensus = \App\Scanner\Consensus::normalizeMode(\App\Support\Settings::get('scanner_consensus'));
?>
<div class="page-head">
    <div><h1 class="page-title">Scanners</h1><div class="page-sub">Distributed Scanner Nodes</div></div>
    <?php if ($canWrite): ?>
    <div class="page-head-actions"><button class="btn btn-primary" data-action="newScanner"><i class="fa-solid fa-plus"></i> Add Node</button></div>
    <?php endif; ?>
</div>

<div class="panel">
    <div class="panel-body" style="display:flex;gap:28px;flex-wrap:wrap;align-items:center;font-size:13px;color:var(--paper-dim)">
        <div><i class="fa-solid fa-satellite-dish" style="color:var(--magenta);margin-right:8px"></i>Nodes run <span class="mono">bin/agent.php</span>, poll this server for assignments and report what they see. They never hold database credentials. Deploy one over SSH from here; afterwards it updates itself.</div>
        <div>Consensus: <span class="badge badge-magenta" id="consensus-mode"><?= e($consensus) ?></span> <span class="muted mono" style="font-size:11px">(Settings &rsaquo; Scanning)</span></div>
    </div>
</div>

<div class="panel panel-flush" id="scanners-page" data-can-write="<?= $canWrite ? '1' : '0' ?>" data-can-execute="<?= $canExecute ? '1' : '0' ?>" data-remember="<?= \App\Deploy\Credentials::available() ? '1' : '0' ?>" data-app-url="<?= e(\App\Deploy\ServerUrl::public()) ?>" data-super-admin="<?= \App\Support\Auth::isSuperAdmin() ? '1' : '0' ?>">
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-server"></i> Nodes</div>
        <button class="btn btn-sm btn-ghost" id="refresh-scanners"><i class="fa-solid fa-rotate"></i> Refresh</button>
    </div>
    <div id="scanners-table"><div class="loading"><span class="spinner"></span> Loading nodes</div></div>
</div>
