<div class="page-head">
    <div>
        <h1 class="page-title">Permissions</h1>
        <div class="page-sub">Role Access Control</div>
    </div>
    <div class="page-head-actions">
        <button class="btn btn-ghost" id="perm-add-role"><i class="fa-solid fa-plus"></i> New Role</button>
        <button class="btn btn-primary" id="perm-save"><i class="fa-solid fa-floppy-disk"></i> Save Changes</button>
    </div>
</div>

<div class="panel">
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-users-gear"></i> Roles</div></div>
    <div class="panel-body">
        <p class="muted" style="margin-top:0;font-size:13px">Every role and what it grants now. Give a role to someone on <a href="/users" style="color:var(--cyan)">Users</a>; press a role to edit it below.</p>
        <div id="perm-roles" class="role-list"><div class="loading"><span class="spinner"></span> Loading roles</div></div>
    </div>
</div>

<div class="panel" id="perm-edit">
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-user-shield"></i> Role Permissions</div>
        <div style="display:flex;gap:8px;align-items:center">
            <label class="muted" style="font-size:13px" for="perm-role">Role</label>
            <select class="select" id="perm-role" style="width:auto;max-width:200px;padding-top:6px;padding-bottom:6px;line-height:1.4"></select>
            <button class="btn btn-sm btn-danger" id="perm-del-role" style="display:none"><i class="fa-solid fa-trash"></i> Delete Role</button>
        </div>
    </div>
    <div class="panel-body">
        <p class="muted" style="margin-top:0;font-size:13px">Read lets a role view a resource. Write lets it create, edit, and delete. Execute covers actions like running scans, traceroutes, SSO, and provisioning. The Admin role always has full access and cannot be changed.</p>
        <div id="perm-matrix"><div class="loading"><span class="spinner"></span> Loading permissions</div></div>
    </div>
</div>
