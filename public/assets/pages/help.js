'use strict';
(function () {
  const MERMAID_SRC = '/assets/vendor/mermaid/mermaid.min.js?v=11.17.2';
  const root = document.querySelector('.help');
  if (!root) return;

  const jump = document.getElementById('help-jump');
  if (jump) jump.addEventListener('change', () => { if (jump.value) window.location = jump.value; });

  const active = root.querySelector('.help-nav .help-link.active');
  if (active && active.scrollIntoView) active.scrollIntoView({ block: 'nearest' });

  // ----- search over page titles and headings -----
  const input = document.getElementById('help-search');
  const list = document.getElementById('help-search-results');
  let index = null;
  let loading = null;
  let hits = [];
  let cursor = -1;

  function loadIndex() {
    if (index) return Promise.resolve(index);
    if (!loading) {
      loading = fetch('/help/search-index.json', { credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
        .then(r => (r.ok ? r.json() : []))
        .then(d => { index = Array.isArray(d) ? d : []; return index; })
        .catch(() => { loading = null; return []; });
    }
    return loading;
  }

  function norm(s) { return String(s || '').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, ''); }

  function score(text, terms) {
    const t = norm(text);
    let total = 0;
    for (const term of terms) {
      const at = t.indexOf(term);
      if (at < 0) return 0;
      total += at === 0 ? 3 : (/[\s\-/(]/.test(t[at - 1]) ? 2 : 1);
    }
    return total;
  }

  function search(q) {
    const terms = norm(q).split(/\s+/).filter(Boolean);
    if (!terms.length || !index) return [];
    const out = [];
    for (const page of index) {
      const pageScore = score(page.t + ' ' + page.s, terms);
      if (pageScore) out.push({ url: page.u, title: page.t, where: page.s, rank: pageScore * 3 + 2 });
      for (const [text, id] of page.h || []) {
        const s = score(text, terms);
        if (s) out.push({ url: page.u + '#' + id, title: text, where: page.t, rank: s * 2 });
      }
    }
    out.sort((a, b) => b.rank - a.rank || a.title.localeCompare(b.title));
    return out.slice(0, 12);
  }

  function mark(text, q) {
    const terms = norm(q).split(/\s+/).filter(Boolean);
    let html = esc(text);
    for (const term of terms) {
      const re = new RegExp('(' + term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'ig');
      html = html.replace(re, '<mark>$1</mark>');
    }
    return html;
  }

  function setOpen(open) {
    list.hidden = !open;
    input.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (!open) { cursor = -1; input.removeAttribute('aria-activedescendant'); }
  }

  function paint() {
    const q = input.value.trim();
    if (!q) { list.innerHTML = ''; setOpen(false); return; }
    hits = search(q);
    cursor = hits.length ? 0 : -1;
    list.innerHTML = hits.length
      ? hits.map((h, i) => `<li role="option" id="help-hit-${i}" class="help-hit${i === cursor ? ' active' : ''}" aria-selected="${i === cursor}"><a href="${esc(h.url)}" tabindex="-1"><b>${mark(h.title, q)}</b><span>${esc(h.where)}</span></a></li>`).join('')
      : '<li class="help-hit-empty" role="presentation">No pages or headings match. Try a shorter word.</li>';
    if (cursor >= 0) input.setAttribute('aria-activedescendant', 'help-hit-' + cursor);
    setOpen(true);
  }

  function move(delta) {
    if (!hits.length) return;
    cursor = (cursor + delta + hits.length) % hits.length;
    list.querySelectorAll('.help-hit').forEach((li, i) => {
      li.classList.toggle('active', i === cursor);
      li.setAttribute('aria-selected', i === cursor ? 'true' : 'false');
      if (i === cursor) li.scrollIntoView({ block: 'nearest' });
    });
    input.setAttribute('aria-activedescendant', 'help-hit-' + cursor);
  }

  if (input && list) {
    input.addEventListener('focus', () => { loadIndex().then(() => { if (input.value.trim()) paint(); }); });
    input.addEventListener('input', () => { loadIndex().then(paint); });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); if (list.hidden) paint(); else move(1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); move(-1); }
      else if (e.key === 'Enter') {
        if (cursor >= 0 && hits[cursor]) { e.preventDefault(); window.location = hits[cursor].url; setOpen(false); }
      } else if (e.key === 'Escape') {
        if (!list.hidden) { e.stopPropagation(); setOpen(false); } else { input.value = ''; input.blur(); }
      }
    });
    list.addEventListener('mousedown', (e) => { if (e.target.closest('a')) e.preventDefault(); });
    list.addEventListener('click', (e) => {
      const a = e.target.closest('a');
      if (a) { window.location = a.getAttribute('href'); setOpen(false); }
    });
    input.addEventListener('blur', () => { setTimeout(() => setOpen(false), 120); });
    document.addEventListener('keydown', (e) => {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      const t = e.target;
      if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
      e.preventDefault();
      input.focus();
      input.select();
    });
  }

  // ----- mermaid diagrams, rendered client-side from ```mermaid blocks -----
  if (root.dataset.mermaid !== '1') return;
  const blocks = Array.from(root.querySelectorAll('.help-doc pre > code.language-mermaid'));
  if (!blocks.length) return;
  const nodes = blocks.map((code) => {
    const div = document.createElement('div');
    div.className = 'mermaid help-diagram';
    div.textContent = code.textContent;
    const pre = code.parentElement;
    const holder = document.createElement('figure');
    holder.className = 'help-figure is-loading';
    holder.appendChild(div);
    holder.dataset.source = code.textContent;
    pre.replaceWith(holder);
    return div;
  });

  function cssVar(name, fallback) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return /^#[0-9a-f]{3,8}$/i.test(v) ? v : fallback;
  }

  function fallback(div) {
    const fig = div.parentElement;
    const pre = document.createElement('pre');
    const code = document.createElement('code');
    code.textContent = fig.dataset.source || '';
    pre.appendChild(code);
    fig.classList.remove('is-loading');
    fig.replaceChildren(pre);
  }

  function fit(svg, fig) {
    const natural = parseFloat(svg.getAttribute('width')) || svg.getBBox().width;
    const avail = fig.clientWidth - 38;
    if (!natural || natural <= avail) return;
    svg.style.width = Math.round(Math.max(avail, natural * 0.62)) + 'px';
    svg.removeAttribute('height');
  }

  const script = document.createElement('script');
  script.src = MERMAID_SRC;
  script.async = true;
  script.onerror = () => nodes.forEach(fallback);
  script.onload = () => {
    const mm = window.mermaid;
    if (!mm) { nodes.forEach(fallback); return; }
    const primary = cssVar('--brand-primary', '#ff2bd6');
    const accent = cssVar('--brand-accent', '#ff8a55');
    const bg = cssVar('--void', '#0c0511');
    const surface = cssVar('--ink-2', '#1e1024');
    const surface2 = cssVar('--ink', '#170c1f');
    const text = cssVar('--paper', '#fbf1f8');
    const dim = cssVar('--paper-dim', '#b79dbb');
    const cyan = cssVar('--cyan', '#4de1ff');
    mm.initialize({
      startOnLoad: false,
      securityLevel: 'strict',
      flowchart: { useMaxWidth: false },
      sequence: { useMaxWidth: false },
      class: { useMaxWidth: false },
      state: { useMaxWidth: false },
      er: { useMaxWidth: false },
      gantt: { useMaxWidth: false },
      journey: { useMaxWidth: false },
      pie: { useMaxWidth: false },
      gitGraph: { useMaxWidth: false },
      theme: 'base',
      fontFamily: "'Titillium Web', system-ui, sans-serif",
      themeVariables: {
        darkMode: true,
        background: bg,
        fontFamily: "'Titillium Web', system-ui, sans-serif",
        fontSize: '15px',
        primaryColor: surface,
        primaryBorderColor: primary,
        primaryTextColor: text,
        secondaryColor: surface2,
        secondaryBorderColor: accent,
        secondaryTextColor: text,
        tertiaryColor: bg,
        tertiaryBorderColor: dim,
        tertiaryTextColor: text,
        lineColor: dim,
        textColor: text,
        mainBkg: surface,
        nodeBorder: primary,
        clusterBkg: surface2,
        clusterBorder: accent,
        titleColor: text,
        edgeLabelBackground: bg,
        actorBkg: surface,
        actorBorder: primary,
        actorTextColor: text,
        actorLineColor: dim,
        signalColor: text,
        signalTextColor: text,
        labelBoxBkgColor: surface,
        labelBoxBorderColor: accent,
        labelTextColor: text,
        loopTextColor: text,
        noteBkgColor: surface2,
        noteBorderColor: cyan,
        noteTextColor: text,
        activationBkgColor: surface2,
        activationBorderColor: accent,
        sequenceNumberColor: bg,
      },
    });
    mm.run({ nodes, suppressErrors: true })
      .catch(() => {})
      .finally(() => {
        nodes.forEach((div) => {
          const svg = div.querySelector('svg');
          if (!svg) { fallback(div); return; }
          fit(svg, div.parentElement);
          div.parentElement.classList.remove('is-loading');
        });
      });
  };
  document.head.appendChild(script);
})();
