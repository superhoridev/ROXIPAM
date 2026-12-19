<div class="page-head">
    <div><h1 class="page-title" id="gd-title">Group</h1><div class="page-sub" id="gd-sub">Loading...</div></div>
    <div class="page-head-actions"><?php if (\App\Support\Acl::can('groups', 'write')): ?><button class="btn btn-primary" id="gd-add"><i class="fa-solid fa-plus"></i> Add IPs</button><?php endif; ?><button class="btn btn-ghost" data-href="/groups"><i class="fa-solid fa-arrow-left"></i> Back</button></div>
</div>
<div class="panel panel-flush">
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-network-wired"></i> Members</div></div>
    <div id="gd-members" data-write="<?= \App\Support\Acl::can('groups', 'write') ? '1' : '0' ?>"><div class="loading"><span class="spinner"></span> Loading members</div></div>
</div>
