<div class="page-head">
    <div><h1 class="page-title mono" id="ipd-title">-</h1><div class="page-sub" id="ipd-sub">Loading...</div></div>
    <div class="page-head-actions">
        <button class="btn btn-ghost" id="ipd-back"><i class="fa-solid fa-arrow-left"></i> Back</button>
        <?php if (\App\Support\Acl::can('tools', 'execute')): ?>
        <button class="btn btn-ghost" id="ipd-trace"><i class="fa-solid fa-route"></i> Traceroute</button>
        <?php endif; ?>
        <button class="btn btn-ghost" id="ipd-ping"><i class="fa-solid fa-heart-pulse"></i> Ping Monitor</button>
    </div>
</div>
<div class="grid-3">
    <div>
        <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-circle-info"></i> Details</div></div><div class="panel-body" id="ipd-info"><div class="loading"><span class="spinner"></span></div></div></div>
        <?php if (\App\Support\Acl::can('exposure', 'read')): ?>
        <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-binoculars"></i> Scanner Perspective</div></div><div class="panel-body" id="ipd-perspective"></div></div>
        <?php endif; ?>
        <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-clock-rotate-left"></i> Change History</div></div><div class="panel-body panel-flush"><div id="ipd-history"></div></div></div>
    </div>
    <div>
        <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-plug"></i> Open Ports</div></div><div class="panel-body" id="ipd-ports"></div></div>
        <?php if (\App\Support\Acl::can('virtualizor', 'read')): ?>
        <div class="panel" id="ipd-vps-panel" style="display:none"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-cubes"></i> Virtualizor VPS</div></div><div class="panel-body" id="ipd-vps"></div></div>
        <?php endif; ?>
        <?php if (\App\Support\Acl::can('proxmox', 'read')): ?>
        <div class="panel" id="ipd-pve-panel" style="display:none"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-cubes-stacked"></i> Proxmox Guest</div></div><div class="panel-body" id="ipd-pve"></div></div>
        <?php endif; ?>
    </div>
</div>
