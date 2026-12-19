'use strict';
(function () {
  async function load() {
    try {
      const groups = await API.get('/api/groups');
      const box = document.getElementById('groups-grid');
      if (!groups.length) { box.innerHTML = '<div class="empty" style="grid-column:1/-1"><i class="fa-solid fa-layer-group"></i>No groups yet.</div>'; return; }
      box.innerHTML = '';
      groups.forEach(g => {
        const card = el('div', 'stat');
        card.style.cursor = 'pointer';
        card.style.borderColor = (g.color || '#ff2bd6') + '55';
        card.dataset.href = '/groups/detail?id=' + Number(g.id);
        card.innerHTML = `
          <div class="flex-between">
            <div class="stat-label"><i class="fa-solid fa-layer-group" style="color:${esc(g.color)}"></i> ${esc(g.name)}</div>
            <span data-stop><button class="btn btn-sm btn-danger btn-icon" ${act('delGroup', g.id, g.name)}><i class="fa-solid fa-trash"></i></button></span>
          </div>
          <div class="stat-value sm" style="color:${esc(g.color)}">${g.member_count}</div>
          <div class="stat-foot">${esc(g.description || 'members')}</div>`;
        box.appendChild(card);
      });
    } catch (e) { toast(e.message, 'err'); }
  }
  function form(g) {
    return `<div class="field"><label>Name <span class="req">*</span></label><input class="input" id="g-name" value="${esc(g?.name || '')}"></div>
      <div class="form-row"><div class="field"><label>Color</label><input type="color" class="input" id="g-color" value="${esc(g?.color || '#ff2bd6')}" style="height:42px;padding:4px"></div>
      <div class="field"><label>Description</label><input class="input" id="g-desc" value="${esc(g?.description || '')}"></div></div>`;
  }
  window.newGroup = function () {
    Modal.open('Add Group', form(null), '<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="g-save">Create</button>');
    document.getElementById('g-save').onclick = save;
  };
  async function save() {
    const body = { name: document.getElementById('g-name').value.trim(), color: document.getElementById('g-color').value, description: document.getElementById('g-desc').value.trim() };
    if (!body.name) { toast('Name required', 'warn'); return; }
    try { await API.post('/api/groups', body); Modal.close(); toast('Group created', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  }
  window.delGroup = async function (gid, name) {
    if (!await confirmAction('Delete Group', `Delete group "${name}"? Member IPs are not deleted.`, 'Delete')) return;
    try { await API.del('/api/groups/' + gid); toast('Deleted', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };
  load();
  onAction('delGroup', (...a) => window.delGroup(...a));
  onAction('newGroup', () => window.newGroup());
})();
