<?php $canWrite = \App\Support\Acl::can('exposure', 'write'); ?>
<div class="page-head">
    <div><h1 class="page-title">Exposure</h1><div class="page-sub">What answers from outside that should only answer from inside</div></div>
    <div class="page-head-actions">
        <button class="btn btn-ghost" id="ex-refresh"><i class="fa-solid fa-rotate"></i> Refresh</button>
    </div>
</div>
<div id="ex-stats" class="stat-grid" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr))"><div class="loading"><span class="spinner"></span> Loading</div></div>
<div id="exposure-page" data-can-write="<?= $canWrite ? '1' : '0' ?>">
    <div class="tabs" id="ex-tabs">
        <div class="tab active" data-tab="findings">Findings</div>
        <div class="tab" data-tab="policy">Policy</div>
        <div class="tab" data-tab="coverage">Coverage</div>
    </div>
    <div data-panel="findings">
        <div class="filter-bar">
            <select class="select" id="ex-state">
                <option value="active">Open and accepted</option>
                <option value="open">Open</option>
                <option value="accepted">Accepted</option>
                <option value="resolved">Resolved</option>
                <option value="all">All states</option>
            </select>
            <select class="select" id="ex-sev"><option value="">All severities</option><option value="alert">Alert</option><option value="warn">Warn</option><option value="info">Info</option></select>
            <select class="select" id="ex-kind"><option value="">All findings</option><option value="exposed_sensitive">Exposed sensitive</option><option value="new_external">New external</option><option value="internal_only">Internal only</option></select>
            <select class="select" id="ex-subnet"><option value="">All subnets</option></select>
        </div>
        <div class="panel panel-flush"><div id="ex-findings"><div class="loading"><span class="spinner"></span> Loading findings</div></div></div>
    </div>
    <div data-panel="policy" style="display:none">
        <div class="panel panel-flush">
            <div class="panel-head">
                <div class="panel-title"><i class="fa-solid fa-list-check"></i> Sensitive ports and exceptions</div>
                <?php if ($canWrite): ?><button class="btn btn-sm btn-primary" id="ex-add-rule"><i class="fa-solid fa-plus"></i> Add rule</button><?php endif; ?>
            </div>
            <div class="panel-body muted" style="font-size:13px;line-height:1.6;border-bottom:1px solid var(--line);padding:14px 18px">
                A port is judged by the narrowest scope that has a rule for it: IP, then subnet, then global. Within one scope an
                <b>allowed public</b> exception beats a sensitive rule. Sensitive ports open from an external node raise
                <i>exposed_sensitive</i>; any other port that newly opens from outside raises <i>new_external</i>. Changes apply from the next scan.
            </div>
            <div id="ex-policy"><div class="loading"><span class="spinner"></span></div></div>
        </div>
    </div>
    <div data-panel="coverage" style="display:none">
        <div class="panel panel-flush">
            <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-satellite-dish"></i> External coverage per subnet</div></div>
            <div class="panel-body muted" style="font-size:13px;line-height:1.6;border-bottom:1px solid var(--line);padding:14px 18px">
                Exposure is only as fresh as the last scan that included an external node. Pick which nodes run each subnet's scheduled scan on the subnet page.
            </div>
            <div id="ex-coverage"><div class="loading"><span class="spinner"></span></div></div>
        </div>
    </div>
</div>
