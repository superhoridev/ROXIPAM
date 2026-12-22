'use strict';
(function () {
  let loading = false;

  function badge(ok, okText, badText) {
    return `<span class="badge ${ok ? 'badge-green' : 'badge-amber'}">${esc(ok ? okText : badText)}</span>`;
  }

  function daemonBadge(d) {
    if (d.status === 'ok') return '<span class="badge badge-green">OK</span>';
    if (d.status === 'stale') return '<span class="badge badge-amber">Stale</span>';
    return '<span class="badge badge-red">Never ran</span>';
  }

  function timeText(s) {
    if (!s) return '<span class="muted">never</span>';
    return `${esc(fmtRel(s))} <span class="muted" title="${esc(fmtDate(s))}">(${esc(fmtDate(s))})</span>`;
  }

  function row(label, value, sub) {
    return `<div class="health-row"><div><div class="health-k">${esc(label)}</div>${sub ? `<div class="health-sub">${sub}</div>` : ''}</div><div class="health-v">${value}</div></div>`;
  }

  function render(h) {
    const wbox = document.getElementById('health-warnings');
    const warnings = h.warnings || [];
    if (warnings.length) {
      wbox.hidden = false;
      wbox.innerHTML = `
        <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-triangle-exclamation"></i> Warnings (${warnings.length})</div></div>
        <div class="panel-body"><ul class="health-warnings-list">${warnings.map(w => `<li><i class="fa-solid fa-triangle-exclamation"></i><span>${esc(w.message)}</span></li>`).join('')}</ul></div>`;
    } else {
      wbox.hidden = true;
      wbox.innerHTML = '';
    }

    const app = h.app || {};
    const db = h.database || {};
    const disk = h.disk || {};
    const worker = h.worker || {};
    const ping = h.ping_monitor || {};
    const scan = (h.queues && h.queues.scan) || {};
    const agent = (h.queues && h.queues.agent) || {};
    const deploys = (h.queues && h.queues.deploys) || {};
    const nodes = h.nodes || [];
    const ph = h.ping_history || {};
    const ret = ph.retention || {};
    const onlineNodes = nodes.filter(n => n.online).length;

    const queueRows = (q) => `
      <div class="health-row"><div class="health-k">Pending</div><div class="health-v">${Number(q.pending) || 0}</div></div>
      <div class="health-row"><div class="health-k">Running</div><div class="health-v">${Number(q.running) || 0}</div></div>
      <div class="health-row"><div class="health-k">Failed (last 24 h)</div><div class="health-v">${Number(q.failed_24h) || 0}</div></div>
      ${q.oldest_pending_at ? `<div class="health-row"><div class="health-k">Oldest pending</div><div class="health-v">${timeText(q.oldest_pending_at)}</div></div>` : ''}`;

    const nodeRows = nodes.length ? nodes.map(n => `<tr>
      <td style="font-weight:600">${esc(n.name)} ${n.is_local ? '<span class="badge badge-gray">local</span>' : ''}${n.is_shared && n.owned ? ' <span class="badge badge-cyan">shared</span>' : ''}</td>
      <td class="muted">${esc(n.kind || '')}</td>
      <td class="muted">${n.owned ? '<span class="muted">this organisation</span>' : esc(n.owner || 'shared')}</td>
      <td>${n.enabled === false ? '<span class="badge badge-red">Disabled</span>' : badge(n.online, 'Online', 'Offline')}</td>
      <td class="muted mono nowrap">${timeText(n.last_seen_at)}</td>
      <td class="mono muted">${n.version ? esc(n.version) : '-'}</td>
      <td class="mono">${Number(n.active_assignments) || 0}</td>
    </tr>`).join('') : '';

    document.getElementById('health-body').innerHTML = `
      <div class="stat-grid">
        <div class="stat ${warnings.length ? 'accent-amber' : 'accent-green'}">
          <div class="stat-label"><i class="fa-solid fa-heart-pulse"></i> Overall</div>
          <div class="stat-value sm">${warnings.length ? 'WARNINGS' : 'OK'}</div>
          <div class="stat-foot">checked ${esc(fmtRel(h.checked_at))}</div>
        </div>
        <div class="stat">
          <div class="stat-label"><i class="fa-solid fa-code-branch"></i> Version</div>
          <div class="stat-value sm">v${esc(app.version || '-')}</div>
          <div class="stat-foot">schema v${esc(String(app.schema_version ?? '-'))}${app.schema_db_version !== app.schema_version ? ' (DB v' + esc(String(app.schema_db_version ?? '-')) + ')' : ''} · PHP ${esc(app.php_version || '-')}</div>
        </div>
        <div class="stat accent-cyan">
          <div class="stat-label"><i class="fa-solid fa-clock"></i> Uptime</div>
          <div class="stat-value sm">${esc(app.uptime_human || '-')}</div>
          <div class="stat-foot">database server uptime</div>
        </div>
        <div class="stat ${db.connected ? 'accent-green' : 'accent-red'}">
          <div class="stat-label"><i class="fa-solid fa-database"></i> Database</div>
          <div class="stat-value sm">${db.connected ? 'Connected' : 'Down'}</div>
          <div class="stat-foot">${esc(db.size_human || '-')} · ${esc(String(db.latency_ms ?? '-'))} ms</div>
        </div>
      </div>

      <div class="grid-2">
        <div class="panel">
          <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-server"></i> Services</div></div>
          <div class="panel-body">
            <div class="health-rows">
              ${row('Scan worker', daemonBadge(worker),
                worker.last_run_at ? `last run ${timeText(worker.last_run_at)}${worker.details && worker.details.poll ? ' · poll ' + esc(String(worker.details.poll)) + 's' : ''} · stale after ${esc(String(worker.stale_after_seconds))}s` : `stale after ${esc(String(worker.stale_after_seconds))}s`)}
              ${row('Ping monitor', daemonBadge(ping),
                (ping.last_run_at ? `last run ${timeText(ping.last_run_at)}` : 'no run yet') + ` · stale after ${esc(String(ping.stale_after_seconds))}s` + ` · monitoring ${ping.enabled_for_tenant ? 'on' : 'off'} (${Number(ping.active_targets) || 0} targets)`)}
            </div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-hard-drive"></i> Storage &amp; Disk</div></div>
          <div class="panel-body">
            <div class="health-rows">
              ${row('Storage directory', esc(disk.storage_human || '-'), 'uploads, cache, branding and logs')}
              ${row('Logs', esc(disk.logs_human || '-'), 'storage/logs')}
              ${row('Database size', esc(disk.db_human || '-'), 'all tenants')}
              ${row('Free disk space', esc(disk.free_human || '-'), disk.total_human ? `of ${esc(disk.total_human)}${disk.free_percent != null ? ' · ' + esc(String(disk.free_percent)) + '% free' : ''}` : '')}
            </div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-list-check"></i> Queues</div></div>
          <div class="panel-body">
            <div class="health-sub" style="margin-bottom:8px">Scan queue (all scan jobs of this organisation)</div>
            <div class="health-rows">${queueRows(scan)}</div>
            <div class="health-sub" style="margin:14px 0 8px">Agent queue (remote scanner tasks)</div>
            <div class="health-rows">${queueRows(agent)}</div>
            <div class="health-sub" style="margin:14px 0 8px">Deploy queue</div>
            <div class="health-rows">
              <div class="health-row"><div class="health-k">Pending</div><div class="health-v">${Number(deploys.pending) || 0}</div></div>
              <div class="health-row"><div class="health-k">Running</div><div class="health-v">${Number(deploys.running) || 0}</div></div>
              <div class="health-row"><div class="health-k">Failed (last 24 h)</div><div class="health-v">${Number(deploys.failed_24h) || 0}</div></div>
              <div class="health-row"><div class="health-k">Oldest active</div><div class="health-v">${deploys.oldest_active_at ? timeText(deploys.oldest_active_at) : '<span class="muted">none</span>'}</div></div>
              ${deploys.last ? `<div class="health-row"><div class="health-k">Last deploy</div><div class="health-v">${esc(deploys.last.status)} · ${esc(deploys.last.node_name || '')} · ${timeText(deploys.last.at)}</div></div>` : ''}
            </div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-wave-square"></i> Ping History</div></div>
          <div class="panel-body">
            <div class="health-rows">
              ${row('Stored rows', `${Number(ph.rows) || 0}`, ph.oldest_at ? `oldest ${timeText(ph.oldest_at)} · newest ${timeText(ph.newest_at)}` : 'no ping history yet')}
              ${row('Automatic pruning', ret.enabled ? '<span class="badge badge-green">On</span>' : '<span class="badge badge-gray">Off</span>', 'runs in the scan worker every 5 minutes')}
              ${row('Keep days', `${esc(String(ret.keep_days ?? 30))} days`, 'rows older than this are deleted')}
              ${row('Max rows', Number(ret.max_rows) > 0 ? esc(String(ret.max_rows)) : '<span class="muted">no limit</span>', 'oldest rows beyond the cap are deleted')}
            </div>
          </div>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title"><i class="fa-solid fa-satellite-dish"></i> Scanner Nodes</div>
          <div class="muted mono" style="font-size:12px">${onlineNodes}/${nodes.length} online</div>
        </div>
        <div class="panel-body panel-flush">
          ${nodes.length ? `<div class="table-wrap"><table class="grid"><thead><tr><th>Name</th><th>Kind</th><th>Owner</th><th>Status</th><th>Last seen</th><th>Version</th><th>Active assignments</th></tr></thead><tbody>${nodeRows}</tbody></table></div>`
            : '<div class="empty"><i class="fa-solid fa-satellite-dish"></i>No scanner nodes available to this organisation</div>'}
        </div>
      </div>`;
  }

  async function load(manual) {
    if (loading) return;
    loading = true;
    const btn = document.getElementById('health-refresh');
    if (btn) btn.disabled = true;
    try {
      const h = await API.get('/api/health');
      render(h);
      if (manual) toast('Health refreshed', 'ok');
    } catch (e) {
      const box = document.getElementById('health-body');
      if (box) box.innerHTML = `<div class="empty"><i class="fa-solid fa-triangle-exclamation"></i>Could not load health status: ${esc(e.message)}</div>`;
      if (manual) toast(e.message, 'err');
    } finally {
      loading = false;
      if (btn) btn.disabled = false;
    }
  }

  document.getElementById('health-refresh').onclick = () => load(true);
  setInterval(() => { if (!document.hidden && !loading) load(false); }, 30000);
  load(false);
})();
