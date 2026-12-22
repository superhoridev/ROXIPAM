<div class="page-head">
    <div><h1 class="page-title">Inventory</h1><div class="page-sub">Services and software found by scans</div></div>
    <div class="page-head-actions">
        <a class="btn btn-ghost" id="inv-csv" href="/api/inventory/services/export?format=csv" download><i class="fa-solid fa-file-csv"></i> CSV</a>
        <a class="btn btn-ghost" id="inv-json" href="/api/inventory/services/export?format=json" download><i class="fa-solid fa-file-code"></i> JSON</a>
    </div>
</div>
<div class="tabs" id="inv-tabs" role="tablist">
    <button type="button" class="tab active" role="tab" aria-selected="true" data-tab="services">Services</button>
    <button type="button" class="tab" role="tab" aria-selected="false" data-tab="software">Software</button>
</div>
<form class="filter-bar inv-filters" id="inv-filters" role="search">
    <input class="input" name="search" type="search" placeholder="IP, hostname, product, title, banner..." aria-label="Search services">
    <select class="select" name="service" aria-label="Service"><option value="">All services</option></select>
    <select class="select" name="product" aria-label="Product"><option value="">All products</option></select>
    <input class="input inv-narrow" name="version" placeholder="Version starts with" aria-label="Version starts with">
    <input class="input inv-narrow" name="port" type="number" inputmode="numeric" min="1" max="65535" placeholder="Port" aria-label="Port">
    <select class="select" name="os" aria-label="Operating system"><option value="">All systems</option></select>
    <select class="select" name="subnet_id" aria-label="Subnet"><option value="">All subnets</option></select>
    <select class="select" name="tag" aria-label="Tag"><option value="">All tags</option></select>
    <select class="select" name="exposure" aria-label="Exposure" hidden><option value="">Any exposure</option><option value="any">Reachable from outside</option><option value="open">Open finding</option><option value="accepted">Accepted as intended</option></select>
    <label class="check-opt" id="inv-exact" hidden><input type="checkbox" name="exact" value="true"> Exactly this service, product and version</label>
    <label class="check-opt"><input type="checkbox" name="offline" value="true"> Include offline addresses</label>
    <button class="btn btn-sm btn-ghost" type="reset"><i class="fa-solid fa-filter-circle-xmark"></i> Clear</button>
</form>
<div class="inv-count muted mono" id="inv-count" role="status"></div>
<div class="panel panel-flush"><div id="inv-table"><div class="loading"><span class="spinner"></span> Loading services</div></div></div>
<div class="inv-pager" id="inv-pager"></div>
