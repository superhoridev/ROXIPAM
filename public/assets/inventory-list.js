'use strict';
/**
 * What the Inventory and Certificates pages share: a filter form kept in the address bar, sortable
 * columns, paging and export links that follow the filters.
 */
function InventoryList(opts) {
  const form = document.getElementById('inv-filters');
  const table = document.getElementById('inv-table');
  const pager = document.getElementById('inv-pager');
  const count = document.getElementById('inv-count');
  let page = 1;
  let sort = '';
  let dir = '';
  let seq = 0;
  let timer = null;

  function filters() {
    const q = new URLSearchParams();
    new FormData(form).forEach((v, k) => {
      const field = form.elements[k];
      if (String(v).trim() !== '' && !(field.closest && field.closest('[hidden]'))) q.set(k, String(v).trim());
    });
    if (sort) { q.set('sort', sort); q.set('dir', dir); }
    return q;
  }

  function restore() {
    const q = new URLSearchParams(location.search);
    q.forEach((v, k) => {
      const f = form.elements[k];
      if (!f || !f.name) return;
      if (f.type === 'checkbox') { f.checked = v === 'true'; return; }
      if (f.tagName === 'SELECT' && ![...f.options].some(o => o.value === v)) f.add(new Option(v, v));
      f.value = v;
    });
    sort = q.get('sort') || '';
    dir = q.get('dir') === 'desc' ? 'desc' : (sort ? 'asc' : '');
    page = Math.max(1, Number(q.get('page')) || 1);
  }

  function header(cols) {
    return '<thead><tr>' + cols.map(([key, label]) => {
      if (!key) return `<th>${esc(label)}</th>`;
      const on = sort === key;
      return `<th aria-sort="${on ? (dir === 'desc' ? 'descending' : 'ascending') : 'none'}"><button type="button" class="th-sort${on ? ' active' : ''}" data-sort="${esc(key)}">${esc(label)} <i class="fa-solid ${on ? (dir === 'desc' ? 'fa-sort-down' : 'fa-sort-up') : 'fa-sort'}" aria-hidden="true"></i></button></th>`;
    }).join('') + '</tr></thead>';
  }

  async function load() {
    if (opts.beforeLoad) opts.beforeLoad(form);
    const mine = ++seq;
    const view = opts.view();
    const q = filters();
    const links = new URLSearchParams(q);
    ['csv', 'json'].forEach(f => { links.set('format', f); document.getElementById('inv-' + f).href = opts.exportUrl + '?' + links; });
    const url = new URLSearchParams(q);
    if (view.name) url.set('tab', view.name);
    if (page > 1) url.set('page', page);
    history.replaceState(null, '', location.pathname + (url.toString() ? '?' + url : ''));
    q.set('page', page);
    q.set('limit', 50);
    try {
      const d = await API.get(view.url + '?' + q);
      if (mine !== seq) return;
      const p = d.pagination;
      if (page > 1 && page > p.totalPages) { page = Math.max(1, p.totalPages); load(); return; }
      const rows = d[view.key];
      count.textContent = view.count(d);
      if (opts.onData) opts.onData(d);
      table.innerHTML = rows.length
        ? `<div class="table-wrap"><table class="grid inv-grid">${header(view.cols(d))}<tbody>${rows.map(r => view.row(r, d)).join('')}</tbody></table></div>`
        : `<div class="empty"><i class="fa-solid ${view.icon}"></i>${[...filters().keys()].some(k => k !== 'sort' && k !== 'dir') ? 'Nothing matches these filters.' : esc(view.empty)}</div>`;
      pager.innerHTML = p.totalPages > 1 ? `<button type="button" class="btn btn-sm btn-ghost" data-page="${page - 1}" aria-label="Previous page" ${page <= 1 ? 'disabled' : ''}><i class="fa-solid fa-chevron-left"></i></button><span class="mono muted">Page ${page} of ${Number(p.totalPages)}</span><button type="button" class="btn btn-sm btn-ghost" data-page="${page + 1}" aria-label="Next page" ${page >= p.totalPages ? 'disabled' : ''}><i class="fa-solid fa-chevron-right"></i></button>` : '';
    } catch (e) {
      if (mine === seq) table.innerHTML = `<div class="empty"><i class="fa-solid fa-triangle-exclamation"></i>${esc(e.message)}</div>`;
    }
  }

  function reload() { page = 1; load(); }

  form.addEventListener('submit', e => { e.preventDefault(); reload(); });
  form.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(reload, 300); });
  form.addEventListener('reset', () => setTimeout(() => { sort = ''; dir = ''; reload(); }));
  table.addEventListener('click', e => {
    const b = e.target.closest('[data-sort]');
    if (!b) return;
    dir = sort === b.dataset.sort && dir === 'asc' ? 'desc' : 'asc';
    sort = b.dataset.sort;
    reload();
  });
  pager.addEventListener('click', e => { const b = e.target.closest('[data-page]'); if (b && !b.disabled) { page = Number(b.dataset.page); load(); } });

  return {
    form,
    load,
    reload,
    clearSort() { sort = ''; dir = ''; },
    async start() {
      try {
        const o = await API.get('/api/inventory/filters');
        const add = (name, list, value, label) => { const s = form.elements[name]; if (s) (list || []).forEach(x => s.add(new Option(label(x), value(x)))); };
        const withCount = f => x => `${f(x.value)} (${x.n})`;
        add('service', o.services, x => x.value, withCount(v => v));
        add('product', o.products, x => x.value, withCount(v => v));
        add('os', o.os, x => x.value, withCount(v => v === 'unknown' ? 'Unknown' : osLabel(v)));
        add('issuer', o.issuers, x => x.value, withCount(v => { const m = /(?:^|\/)commonName=(.+?)(?=\/[A-Za-z0-9.]+=|$)/.exec(v); return m ? m[1] : v; }));
        add('subnet_id', o.subnets, x => x.id, x => x.cidr.startsWith('custom:') ? x.name : `${x.name} (${x.cidr})`);
        add('tag', o.tags, x => x.id, x => x.name);
        if (form.elements.exposure && o.exposure) form.elements.exposure.hidden = false;
      } catch (e) { toast(e.message, 'err'); }
      restore();
      load();
    },
  };
}
