<div class="page-head">
    <div><h1 class="page-title">Tenants</h1><div class="page-sub">Platform &middot; every organisation on this install</div></div>
    <div class="page-head-actions"><button class="btn btn-primary" id="tn-new"><i class="fa-solid fa-plus"></i> New tenant</button></div>
</div>
<div class="tabs" role="tablist">
    <div class="tab active" data-tab="list" role="tab">Tenants</div>
    <div class="tab" data-tab="move" role="tab">Move data</div>
    <div class="tab" data-tab="audit" role="tab">Platform audit</div>
</div>
<section data-pane="list">
    <div class="panel panel-flush"><div id="tn-table"><div class="loading"><span class="spinner"></span> Loading tenants</div></div></div>
</section>
<section data-pane="move" hidden>
    <div class="panel"><div class="panel-head"><div class="panel-title"><i class="fa-solid fa-right-left"></i> Move between tenants</div></div><div class="panel-body">
        <p class="muted" style="margin:0 0 16px;max-width:72ch">A subnet moves with its IPs, history, ping data and exposure findings. Group memberships, Virtualizor links and perspective overrides that would point back at the source are cleared or reported first. Preview runs the whole move and rolls it back, so the counts are exact.</p>
        <div class="move-route">
            <div class="field"><label>From</label><select class="select" id="mv-from"></select></div>
            <div class="route-arrow"><i class="fa-solid fa-arrow-right"></i></div>
            <div class="field"><label>To</label><select class="select" id="mv-to"></select></div>
        </div>
        <div id="mv-picks"></div>
        <details class="pick-group" id="mv-options"><summary><i class="fa-solid fa-code-merge" style="color:var(--amber)"></i> Conflict handling <span class="n">off unless ticked</span></summary><div id="mv-options-list" style="padding:10px 14px"></div></details>
        <div style="display:flex;gap:10px;flex-wrap:wrap"><button class="btn btn-primary" id="mv-preview"><i class="fa-solid fa-eye"></i> Preview move</button></div>
    </div></div>
    <div id="mv-result"></div>
</section>
<section data-pane="audit" hidden>
    <div class="panel panel-flush"><div id="tn-audit"><div class="loading"><span class="spinner"></span> Loading</div></div></div>
</section>
