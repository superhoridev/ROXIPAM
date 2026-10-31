<div class="page-head">
    <div><h1 class="page-title" id="gd-title">Group</h1><div class="page-sub" id="gd-sub">Loading...</div></div>
    <div class="page-head-actions"><?php if (\App\Support\Acl::can('groups', 'write')): ?><button class="btn btn-primary" id="gd-add"><i class="fa-solid fa-plus"></i> Add IPs</button><?php endif; ?><button class="btn btn-ghost" onclick="window.location='/groups'"><i class="fa-solid fa-arrow-left"></i> Back</button></div>
</div>
<div class="panel panel-flush">
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-network-wired"></i> Members</div></div>
    <div id="gd-members"><div class="loading"><span class="spinner"></span> Loading members</div></div>
</div>
<script>window.GROUP_WRITE = <?= \App\Support\Acl::can('groups', 'write') ? 'true' : 'false' ?>;</script>
