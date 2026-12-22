'use strict';
(function () {
  function left(r) {
    if (r.days_left === null) return '<span class="badge badge-gray" title="The scan could not read when this certificate expires">Unknown</span>';
    const n = Number(r.days_left);
    if (n < 0) return `<span class="badge badge-red">Expired ${-n === 1 ? 'today' : `${-n} days ago`}</span>`;
    return `<span class="badge ${n < 7 ? 'badge-red' : (n < 30 ? 'badge-amber' : 'badge-green')}">${n === 0 ? 'Under a day' : `${n} day${n === 1 ? '' : 's'}`}</span>`;
  }
  const day = s => s ? `<span title="${esc(s)} UTC">${esc(s.slice(0, 10))}</span>` : '-';
  function names(r) {
    const list = (r.san || '').split(/,\s*/).map(s => s.replace(/^DNS:/, '')).filter(s => s && s !== r.name);
    if (!list.length) return '';
    return `<div class="cell-meta cert-names" title="${esc(list.join(', '))}">${esc(list.slice(0, 3).join(', '))}${list.length > 3 ? ` and ${list.length - 3} more` : ''}</div>`;
  }

  const view = {
    name: '', url: '/api/inventory/certificates', key: 'certificates', icon: 'fa-certificate',
    empty: 'No certificates yet. Standard and Deep scans read them from TLS ports.',
    count: d => `${Number(d.pagination.total).toLocaleString()} certificate${d.pagination.total === 1 ? '' : 's'} on ports`,
    cols: () => [['subject', 'Certificate'], ['', 'Left'], ['ip', 'Where'], ['issuer', 'Issuer'], ['expires', 'Valid until'], ['', 'Key and signature'], ['last_seen', 'Last seen']],
    row: r => `<tr>
      <td class="cert-subject"><span title="${esc(r.subject || '')}">${esc(r.name || 'No name')}</span>${names(r)}</td>
      <td class="nowrap">${left(r)}</td>
      <td class="cert-where"><a class="mono inv-ip" href="/ip/detail?id=${Number(r.ip_id)}">${esc(r.ip)}</a><span class="mono muted">:${Number(r.port)}</span>${r.status === 'free' ? ' <span class="badge badge-gray">Offline</span>' : ''}<div class="cell-meta">${esc(r.hostname || r.subnet_name)}</div></td>
      <td class="cert-subject">${r.self_signed ? '<span class="badge badge-gray">Self-signed</span>' : `<span title="${esc(r.issuer || '')}">${esc(r.issuer_name || '-')}</span>`}</td>
      <td class="mono nowrap">${day(r.not_after)}<div class="cell-meta">from ${day(r.not_before)}</div></td>
      <td class="mono cert-key">${esc(r.key || '-')}<div class="cell-meta" title="${esc(r.fingerprint || '')}">${esc(r.signature || '')}</div></td>
      <td class="muted" title="${esc(fmtDate(r.last_seen))}">${fmtRel(r.last_seen)}</td>
    </tr>`,
  };

  const list = InventoryList({
    exportUrl: '/api/inventory/certificates/export',
    view: () => view,
    beforeLoad: form => { document.getElementById('cert-days').hidden = form.elements.state.value !== 'expiring'; },
    onData: d => {
      const c = d.counts;
      document.getElementById('cert-stats').innerHTML = [
        ['Certificates', c.total, 'fa-certificate', '', 'on answering addresses'],
        ['Expired', c.expired, 'fa-calendar-xmark', 'accent-red', 'no longer valid'],
        ['Expiring', c.expiring, 'fa-hourglass-half', 'accent-amber', `within ${Number(c.warn_days)} days`],
        ['Self-signed', c.self_signed, 'fa-signature', 'accent-cyan', 'issued by themselves'],
      ].map(([l, v, i, cls, foot]) => `<div class="stat ${cls}"><div class="stat-label"><i class="fa-solid ${i}"></i> ${l}</div><div class="stat-value sm">${Number(v)}</div><div class="stat-foot">${foot}</div></div>`).join('');
      const a = d.alerts;
      const text = a.enabled ? `Expiry alerts are on: ${a.days.map(Number).join(', ')} days before${a.expired ? ', and once expired' : ''}.` : 'Expiry alerts are off.';
      document.getElementById('cert-alerts').innerHTML = `<i class="fa-solid ${a.enabled ? 'fa-bell' : 'fa-bell-slash'}"></i>&nbsp; ${esc(text)}${a.can_edit ? ' <a href="/settings#scan-alerts">Change</a>' : ''}`;
    },
  });
  list.start();
})();
