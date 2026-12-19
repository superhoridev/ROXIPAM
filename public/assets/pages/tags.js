'use strict';
(function () {
  async function load() {
    try {
      const tags = await API.get('/api/tags');
      const box = document.getElementById('tags-body');
      if (!tags.length) { box.innerHTML = '<div class="empty"><i class="fa-solid fa-tags"></i>No tags yet.</div>'; return; }
      box.innerHTML = '<div style="display:flex;flex-wrap:wrap;gap:12px">' + tags.map(t => `
        <div class="badge" style="color:${esc(t.color)};border-color:${esc(t.color)};font-size:13px;padding:8px 14px">
          <i class="fa-solid fa-tag"></i> ${esc(t.name)} <span class="muted" style="margin-left:4px">${t.usage_count}</span>
          <i class="fa-solid fa-xmark" style="cursor:pointer;margin-left:6px" ${act('delTag', t.id, t.name)}></i>
        </div>`).join('') + '</div>';
    } catch (e) { toast(e.message, 'err'); }
  }
  window.newTag = function () {
    Modal.open('Add Tag', `
      <div class="field"><label>Name <span class="req">*</span></label><input class="input" id="t-name"></div>
      <div class="field"><label>Color</label><input type="color" class="input" id="t-color" value="#ff2bd6" style="height:42px;padding:4px"></div>`,
      '<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="t-save">Create</button>');
    document.getElementById('t-save').onclick = async () => {
      const body = { name: document.getElementById('t-name').value.trim(), color: document.getElementById('t-color').value };
      if (!body.name) { toast('Name required', 'warn'); return; }
      try { await API.post('/api/tags', body); Modal.close(); toast('Tag created', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
    };
  };
  window.delTag = async function (tid, name) {
    if (!await confirmAction('Delete Tag', `Delete tag "${name}"?`, 'Delete')) return;
    try { await API.del('/api/tags/' + tid); toast('Deleted', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  };
  load();
  onAction('delTag', (...a) => window.delTag(...a));
  onAction('newTag', () => window.newTag());
})();
