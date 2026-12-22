'use strict';
/** Settings > Service Changes and Certificates: which scan findings raise a notification. */
(function () {
  const box = document.getElementById('scan-alerts');
  if (!box) return;
  const canWrite = box.dataset.canWrite === '1';
  const body = document.getElementById('sa-body');
  const save = document.getElementById('sa-save');
  const SEV = { info: 'Info', warning: 'Warning', danger: 'Critical' };
  let state = null;

  function render(d) {
    state = d;
    const off = canWrite ? '' : 'disabled';
    body.innerHTML = `
      <h3 class="sa-head">Service changes</h3>
      <p class="muted sa-lead">Every scan is compared with what earlier scans found on the same address. All changes go into the address history; choose which ones also raise an alert. The first scan of an address never does.</p>
      <label class="check-opt sa-master"><input type="checkbox" id="sa-changes" ${d.changes.enabled ? 'checked' : ''} ${off}> Alert on service changes</label>
      <div class="sa-kinds" id="sa-kinds">${d.kinds.map(k => {
        const s = d.changes.kinds[k.kind];
        return `<div class="sa-row">
          <label class="check-opt"><input type="checkbox" data-kind-on="${esc(k.kind)}" ${s.on ? 'checked' : ''} ${off}> <span>${esc(k.label)}<small class="mono muted">${esc(k.type)}</small></span></label>
          <select class="select" data-kind-sev="${esc(k.kind)}" aria-label="Severity: ${esc(k.label)}" ${off}>${d.severities.map(v => `<option value="${esc(v)}" ${v === s.severity ? 'selected' : ''}>${esc(SEV[v] || v)}</option>`).join('')}</select>
        </div>`;
      }).join('')}</div>
      <h3 class="sa-head">Certificate expiry</h3>
      <p class="muted sa-lead">One alert per certificate, port and threshold. A new certificate on the port starts over. <a href="/certificates">See all certificates</a></p>
      <label class="check-opt sa-master"><input type="checkbox" id="sa-certs" ${d.certificates.enabled ? 'checked' : ''} ${off}> Alert before certificates expire</label>
      <div class="sa-certs" id="sa-cert-opts">
        <div class="field"><label for="sa-days">Days before expiry</label>
          <input class="input mono" id="sa-days" inputmode="text" value="${esc(d.certificates.days.join(', '))}" placeholder="${esc(d.default_days.join(', '))}" aria-describedby="sa-days-hint" ${off}>
          <small id="sa-days-hint">Up to ${Number(d.max_thresholds)} numbers from 1 to ${Number(d.max_days)}, separated by commas. Default ${esc(d.default_days.join(', '))}.</small></div>
        <label class="check-opt"><input type="checkbox" id="sa-expired" ${d.certificates.expired ? 'checked' : ''} ${off}> Alert again when a certificate has expired</label>
      </div>`;
    const sync = () => {
      document.getElementById('sa-kinds').classList.toggle('is-off', !document.getElementById('sa-changes').checked);
      document.getElementById('sa-cert-opts').classList.toggle('is-off', !document.getElementById('sa-certs').checked);
    };
    document.getElementById('sa-changes').onchange = sync;
    document.getElementById('sa-certs').onchange = sync;
    sync();
  }

  async function submit() {
    const input = document.getElementById('sa-days');
    const days = input.value.split(/[\s,;]+/).filter(Boolean).map(Number);
    if (!days.length || days.length > state.max_thresholds || days.some(n => !Number.isInteger(n) || n < 1 || n > state.max_days)) {
      toast(`Days before expiry: list 1 to ${state.max_thresholds} whole numbers from 1 to ${state.max_days}`, 'err');
      input.focus();
      return;
    }
    const kinds = {};
    body.querySelectorAll('[data-kind-on]').forEach(i => { kinds[i.dataset.kindOn] = { on: i.checked, severity: body.querySelector(`[data-kind-sev="${i.dataset.kindOn}"]`).value }; });
    save.disabled = true;
    try {
      render(await API.put('/api/settings/scan-alerts', {
        changes: { enabled: document.getElementById('sa-changes').checked, kinds },
        certificates: { enabled: document.getElementById('sa-certs').checked, expired: document.getElementById('sa-expired').checked, days },
      }));
      toast('Scan alerts saved', 'ok');
    } catch (e) { toast(e.message, 'err'); }
    save.disabled = false;
  }

  if (save) save.onclick = submit;
  API.get('/api/settings/scan-alerts').then(d => {
    render(d);
    if (location.hash === '#scan-alerts') setTimeout(() => box.scrollIntoView(), 400);
  }).catch(e => { body.innerHTML = `<div class="empty">${esc(e.message)}</div>`; });
})();
