'use strict';
(function () {
  const tabs = document.getElementById('inv-tabs');
  let tab = new URLSearchParams(location.search).get('tab') === 'software' ? 'software' : 'services';
  const plural = (n, one, many) => `${Number(n).toLocaleString()} ${n === 1 ? one : many}`;

  function exposure(x) {
    if (!x) return '<span class="muted">-</span>';
    const open = x.state === 'open';
    const cls = open ? (x.severity === 'alert' ? 'badge-red' : 'badge-amber') : 'badge-gray';
    return `<a href="/exposure?finding=${Number(x.id)}" class="badge ${cls}" title="${open ? 'Answers from outside: open finding' : 'Answers from outside: accepted as intended'}"><i class="fa-solid ${open ? 'fa-triangle-exclamation' : 'fa-check'}"></i>${open ? 'Exposed' : 'Accepted'}</a>`;
  }
  function detail(r) {
    if (r.title) return `<span class="port-sum" title="HTTP title: ${esc(r.title)}"><i class="fa-solid fa-heading muted"></i> ${esc(r.title)}</span>`;
    if (r.banner) return `<span class="port-sum mono" title="Banner: ${esc(r.banner)}">${esc(r.banner.split('\n')[0])}</span>`;
    return r.extrainfo ? `<span class="port-sum" title="${esc(r.extrainfo)}">${esc(r.extrainfo)}</span>` : '';
  }

  const views = {
    services: {
      name: '', url: '/api/inventory/services', key: 'services', icon: 'fa-cubes', empty: 'No services yet. They appear after a scan finds open ports.',
      count: d => `${plural(d.pagination.total, 'open port', 'open ports')} on ${plural(d.hosts, 'address', 'addresses')}`,
      cols: d => [['ip', 'IP'], ['port', 'Port'], ['service', 'Service'], ['product', 'Product'], ['', 'Details'], ['os', 'OS'], ...(d.exposure ? [['', 'Exposure']] : []), ['last_seen', 'Last seen']],
      row: (r, d) => `<tr>
        <td><a class="mono inv-ip" href="/ip/detail?id=${Number(r.ip_id)}">${esc(r.ip)}</a>${r.status === 'free' ? ' <span class="badge badge-gray">Offline</span>' : ''}<div class="cell-meta">${esc(r.hostname || r.subnet_name)}</div></td>
        <td class="mono nowrap">${Number(r.port)}/${esc(r.proto)}</td>
        <td>${esc(r.service || '-')}${r.tls ? '<span class="tag-ssl" title="TLS">tls</span>' : ''}</td>
        <td class="port-product">${esc(r.product || '-')} <span class="muted">${esc(r.version)}</span></td>
        <td class="port-details">${detail(r)}</td>
        <td>${osBadge(r.os)}</td>
        ${d.exposure ? `<td>${exposure(r.exposure)}</td>` : ''}
        <td class="nowrap muted" title="First seen ${esc(fmtDate(r.first_seen))}, last seen ${esc(fmtDate(r.last_seen))}">${fmtRel(r.last_seen)}</td>
      </tr>`,
    },
    software: {
      name: 'software', url: '/api/inventory/software', key: 'software', icon: 'fa-cubes', empty: 'No software yet. It appears after a scan finds open ports.',
      count: d => plural(d.pagination.total, 'product version', 'product versions'),
      cols: () => [['service', 'Service'], ['product', 'Product'], ['version', 'Version'], ['hosts', 'Addresses'], ['endpoints', 'Ports open'], ['', 'On ports']],
      row: r => `<tr>
        <td>${esc(r.service || '-')}</td>
        <td class="port-product">${esc(r.product || '-')}</td>
        <td class="mono">${esc(r.version || '-')}</td>
        <td><button type="button" class="inv-drill" ${act('invDrill', r.service, r.product, r.version)} title="Show the addresses">${Number(r.hosts)}</button></td>
        <td class="mono">${Number(r.endpoints)}</td>
        <td class="mono inv-ports">${esc(r.ports || '')}</td>
      </tr>`,
    },
  };

  const list = InventoryList({
    exportUrl: '/api/inventory/services/export',
    view: () => views[tab],
    beforeLoad: form => { document.getElementById('inv-exact').hidden = !form.elements.exact.checked; },
  });
  list.form.addEventListener('input', e => { if (['service', 'product', 'version'].includes(e.target.name)) list.form.elements.exact.checked = false; });
  function show(next) {
    tab = next;
    tabs.querySelectorAll('.tab').forEach(b => { const on = b.dataset.tab === tab; b.classList.toggle('active', on); b.setAttribute('aria-selected', String(on)); });
  }
  tabs.addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b && b.dataset.tab !== tab) { show(b.dataset.tab); list.clearSort(); list.reload(); } });
  onAction('invDrill', (service, product, version) => {
    const set = (name, v) => { const f = list.form.elements[name]; if (f.tagName === 'SELECT' && ![...f.options].some(o => o.value === v)) f.add(new Option(v, v)); f.value = v; };
    set('service', service);
    set('product', product);
    set('version', version);
    list.form.elements.exact.checked = true;
    show('services');
    list.clearSort();
    list.reload();
  });
  show(tab);
  list.start();
})();
