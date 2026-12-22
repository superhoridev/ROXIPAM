<div class="page-head">
    <div><h1 class="page-title">Certificates</h1><div class="page-sub">TLS certificates found by scans</div></div>
    <div class="page-head-actions">
        <a class="btn btn-ghost" id="inv-csv" href="/api/inventory/certificates/export?format=csv" download><i class="fa-solid fa-file-csv"></i> CSV</a>
        <a class="btn btn-ghost" id="inv-json" href="/api/inventory/certificates/export?format=json" download><i class="fa-solid fa-file-code"></i> JSON</a>
    </div>
</div>
<div class="stat-grid" id="cert-stats"></div>
<p class="muted cert-alerts" id="cert-alerts"></p>
<form class="filter-bar inv-filters" id="inv-filters" role="search">
    <input class="input" name="search" type="search" placeholder="Name, issuer, IP, fingerprint..." aria-label="Search certificates">
    <select class="select" name="state" aria-label="Validity">
        <option value="">All certificates</option>
        <option value="expired">Expired</option>
        <option value="expiring">Expiring soon</option>
        <option value="self_signed">Self-signed</option>
    </select>
    <label class="check-opt" id="cert-days" hidden>within <input class="input inv-days" name="days" type="number" inputmode="numeric" min="1" max="3650" value="30" aria-label="Days"> days</label>
    <select class="select" name="issuer" aria-label="Issuer"><option value="">All issuers</option></select>
    <select class="select" name="subnet_id" aria-label="Subnet"><option value="">All subnets</option></select>
    <input class="input inv-narrow" name="port" type="number" inputmode="numeric" min="1" max="65535" placeholder="Port" aria-label="Port">
    <label class="check-opt"><input type="checkbox" name="offline" value="true"> Include offline addresses</label>
    <button class="btn btn-sm btn-ghost" type="reset"><i class="fa-solid fa-filter-circle-xmark"></i> Clear</button>
</form>
<div class="inv-count muted mono" id="inv-count" role="status"></div>
<div class="panel panel-flush"><div id="inv-table"><div class="loading"><span class="spinner"></span> Loading certificates</div></div></div>
<div class="inv-pager" id="inv-pager"></div>
