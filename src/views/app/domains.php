<div class="page-head">
    <div><h1 class="page-title">Domains</h1><div class="page-sub">Platform &middot; which host lands in which tenant</div></div>
</div>
<div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-link"></i> Map a domain</div></div><div class="panel-body">
    <div class="form-row dm-row">
        <div class="field"><label>Domain</label><input class="input mono" id="dm-name" placeholder="ipam.example.com" autocomplete="off"></div>
        <div class="field"><label>Tenant</label><select class="select" id="dm-tenant"></select></div>
        <div class="field"><button class="btn btn-primary" id="dm-add" style="width:100%;justify-content:center"><i class="fa-solid fa-plus"></i> Map</button></div>
    </div>
    <div style="display:flex;gap:18px;flex-wrap:wrap">
        <label class="check-opt"><input type="checkbox" id="dm-primary"> Primary domain of that tenant</label>
        <label class="check-opt" id="dm-provision-row" style="display:none"><input type="checkbox" id="dm-provision"> Provision now (nginx + TLS)</label>
    </div>
    <p class="muted" style="font-size:13px;margin:14px 0 0;max-width:80ch">Login at a mapped domain lands in its tenant with that tenant's branding. Hosts that match no domain (the server's IP, localhost, tailnet names) land in the default tenant, <b id="dm-default" class="mono" style="font-weight:400;color:var(--paper)"></b>. DNS must already point at this server.</p>
</div></div>
<div class="panel panel-flush"><div id="dm-table"><div class="loading"><span class="spinner"></span> Loading domains</div></div></div>
<div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-server"></i> Nginx config generator</div></div><div class="panel-body">
    <p class="muted ng-intro">An nginx config (PHP-FPM) for every mapped domain, with an HTTP to HTTPS redirect and a TLS block each, plus the certbot commands.</p>
    <div class="form-row ng-row">
        <div class="field"><label>Web root</label><input class="input mono" id="ng-root" value="/var/www/ipam/public"></div>
        <div class="field"><label>PHP-FPM socket or port</label><input class="input mono" id="ng-fpm" value="unix:/run/php/php8.3-fpm.sock"></div>
        <div class="field"><label>Let's Encrypt email</label><input class="input mono" id="ng-email" placeholder="admin@example.com"></div>
    </div>
    <button class="btn btn-ghost" id="ng-download"><i class="fa-solid fa-download"></i> Download nginx config</button>
</div></div>
