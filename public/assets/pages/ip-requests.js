'use strict';
(function () {
  const isClient = !!(window.APP && window.APP.isClient);
  const g = id => document.getElementById(id);
  const BADGE = { pending: ['badge-amber', 'Waiting'], approved: ['badge-green', 'Approved'], rejected: ['badge-red', 'Rejected'], cancelled: ['badge-gray', 'Cancelled'] };
  let data = null;
  let page = 1;

  function badge(s) {
    const [cls, label] = BADGE[s] || BADGE.cancelled;
    return `<span class="badge ${cls}">${label}</span>`;
  }
  const note = html => { g('ipr-note').innerHTML = html ? `<div class="ip-guest-note" style="margin-bottom:18px">${html}</div>` : ''; };
  const text = s => `<div class="ipr-text">${esc(s)}</div>`;

  function outcome(r) {
    const out = [badge(r.status)];
    if (r.ip) out.push(`<div class="mono ip-cell">${esc(r.ip)}</div>`);
    if (r.decision_reason) out.push(text(r.decision_reason));
    if (r.decided_at) out.push(`<div class="cell-meta">${r.decided_by ? `by ${esc(r.decided_by)}, ` : ''}${fmtRel(r.decided_at)}</div>`);
    return out.join('');
  }
  function buttons(r) {
    if (r.status !== 'pending') return '';
    if (isClient) return `<button class="btn btn-sm btn-ghost" ${act('cancelIpRequest', r.id)}>Cancel</button>`;
    return `<button class="btn btn-sm btn-ghost" ${act('rejectIpRequest', r.id)}>Reject</button><button class="btn btn-sm btn-primary" ${act('approveIpRequest', r.id)}>Approve</button>`;
  }
  function row(r) {
    return `<tr>
      <td class="muted mono nowrap" style="font-size:12px" title="${fmtDate(r.created_at)}">#${Number(r.id)}<div class="cell-meta">${fmtRel(r.created_at)}</div></td>
      ${isClient ? '' : `<td style="font-weight:600">${esc(r.username)}<div class="cell-meta">${r.group_name ? esc(r.group_name) : 'no IP group'}</div></td>`}
      <td>${esc(r.subnet_name)}${r.subnet_cidr ? `<div class="cell-meta mono">${esc(r.subnet_cidr)}</div>` : ''}</td>
      <td>${r.hostname ? `<div class="mono">${esc(r.hostname)}</div>` : ''}${r.note ? text(r.note) : ''}${r.hostname || r.note ? '' : '<span class="muted">-</span>'}</td>
      <td>${outcome(r)}</td>
      <td style="text-align:right"><div class="cell-actions">${buttons(r)}</div></td>
    </tr>`;
  }

  async function load() {
    try {
      const q = new URLSearchParams({ page });
      if (!isClient && g('ipr-status').value) q.set('status', g('ipr-status').value);
      data = await API.get('/api/ip-requests?' + q.toString());
      if (isClient) {
        const open = data.enabled && data.has_group && data.subnets.length > 0;
        g('ipr-new').hidden = !open;
        note(open ? '' : (!data.enabled ? 'Address requests are turned off at the moment.' : (!data.has_group ? 'Your account has no IP group yet, so an address could not be given to you. Ask your provider.' : 'No subnet is open for requests at the moment.')));
      } else if (!data.enabled) {
        note('Clients cannot send requests: IP requests are off in <a href="/settings#ip-requests">Settings</a>.');
      } else {
        note(data.open_subnets ? '' : 'No subnet is open for requests yet, so clients have nothing to pick. Edit a subnet on <a href="/subnets">Subnets</a> and tick "Clients may request addresses".');
      }
      const list = g('ipr-list');
      g('ipr-pager').innerHTML = '';
      if (!data.requests.length) {
        list.innerHTML = `<div class="empty"><i class="fa-solid fa-inbox"></i>${isClient ? 'You have not requested an address yet' : (g('ipr-status').value === 'pending' ? 'No request is waiting' : 'No requests')}</div>`;
        return;
      }
      list.innerHTML = `<div class="table-wrap"><table class="grid ipr-table"><thead><tr><th>Request</th>${isClient ? '' : '<th>Client</th>'}<th>Subnet</th><th>For</th><th>Outcome</th><th></th></tr></thead><tbody>${data.requests.map(row).join('')}</tbody></table></div>`;
      const pages = isClient ? 1 : data.pagination.totalPages;
      if (pages > 1) {
        g('ipr-pager').innerHTML = `<button class="btn btn-sm btn-ghost" ${act('ipRequestPage', page - 1)} ${page <= 1 ? 'disabled' : ''} aria-label="Previous page"><i class="fa-solid fa-chevron-left"></i></button><span class="mono muted">Page ${page} of ${pages}</span><button class="btn btn-sm btn-ghost" ${act('ipRequestPage', page + 1)} ${page >= pages ? 'disabled' : ''} aria-label="Next page"><i class="fa-solid fa-chevron-right"></i></button>`;
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  function dialog(title, body, label, submit) {
    const m = Modal.open(title, body, `<button class="btn btn-ghost" data-action="closeModal">Cancel</button><button class="btn btn-primary" id="ipr-ok">${label}</button>`);
    const ok = m.querySelector('#ipr-ok');
    ok.onclick = async () => {
      ok.disabled = true;
      try { toast(await submit(id => m.querySelector('#' + id).value.trim()), 'ok'); Modal.close(); load(); } catch (e) { toast(e.message, 'err'); ok.disabled = false; }
    };
  }
  const find = id => data.requests.find(r => r.id === id);

  onAction('newIpRequest', () => dialog('Request an IP', `
    <div class="field"><label for="ipr-subnet">Subnet <span class="req">*</span></label><select class="select" id="ipr-subnet">${data.subnets.map(s => `<option value="${Number(s.id)}">${esc(s.name)}</option>`).join('')}</select></div>
    <div class="field"><label for="ipr-host">Hostname</label><input class="input mono" id="ipr-host" maxlength="253" placeholder="web-01.example.com"></div>
    <div class="field"><label for="ipr-why">What is it for?</label><textarea class="input" id="ipr-why" maxlength="1000"></textarea><small>Saved as the note of the address once it is approved. Up to ${Number(data.max_pending)} open request${data.max_pending === 1 ? '' : 's'} at a time.</small></div>`,
  'Send request', async v => {
    await API.post('/api/ip-requests', { subnet_id: Number(v('ipr-subnet')), hostname: v('ipr-host'), note: v('ipr-why') });
    return 'Request sent';
  }));
  onAction('approveIpRequest', id => {
    const r = find(id);
    dialog(`Approve request #${id}`, `
      <p class="bulk-lede">Reserve an address in <b>${esc(r.subnet_name)}</b> for <b>${esc(r.username)}</b> and add it to ${r.group_name ? `the group <b>${esc(r.group_name)}</b>` : 'their IP group'}.</p>
      <div class="field"><label for="ipr-ip">Address</label><input class="input mono" id="ipr-ip" placeholder="lowest free address"><small>Leave empty to take the lowest free one. Addresses in an IP group or used by a guest are skipped.</small></div>
      <div class="field"><label for="ipr-until">Reserved until</label><input class="input" type="date" id="ipr-until" value="${esc(data.default_until || '')}"><small>Last day of the reservation (UTC). Empty for no end date.</small></div>`,
    'Approve', async v => {
      const got = await API.post(`/api/ip-requests/${id}/approve`, { ip: v('ipr-ip'), reserved_until: v('ipr-until') || null });
      return `${got.ip} reserved for ${r.username}`;
    });
  });
  onAction('rejectIpRequest', id => dialog(`Reject request #${id}`, `
    <div class="field"><label for="ipr-reason">Reason <span class="req">*</span></label><textarea class="input" id="ipr-reason" maxlength="500"></textarea><small>${esc(find(id).username)} sees this.</small></div>`,
  'Reject', async v => {
    await API.post(`/api/ip-requests/${id}/reject`, { reason: v('ipr-reason') });
    return 'Request rejected';
  }));
  onAction('cancelIpRequest', async id => {
    if (!await confirmAction('Cancel request', `Cancel request #${id}?`, 'Cancel request')) return;
    try { await API.post(`/api/ip-requests/${id}/cancel`, {}); toast('Request cancelled', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  });
  onAction('ipRequestPage', p => { page = p; load(); });
  if (!isClient) g('ipr-status').onchange = () => { page = 1; load(); };
  load();
})();
