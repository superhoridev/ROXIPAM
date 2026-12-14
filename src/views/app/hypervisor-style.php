<style>
.virt-group td { background: rgba(255,43,214,0.05); font-family: var(--font-display); font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: var(--paper); padding-top: 10px; padding-bottom: 10px; }
.virt-group td .muted { font-family: var(--font-mono); font-weight: 400; text-transform: none; letter-spacing: 0; margin-left: 10px; }
.virt-ips { display: flex; flex-direction: column; gap: 2px; font-family: var(--font-mono); font-size: 12px; }
.virt-ips .v4 { color: var(--cyan); }
.virt-ips .v6 { color: var(--paper-dimmer); font-size: 11px; }
.virt-res { font-family: var(--font-mono); font-size: 11px; white-space: nowrap; color: var(--paper-dim); min-width: 170px; }
.virt-res .head { font-size: 12px; color: var(--paper); }
.virt-res .head .cpu { margin-left: 10px; color: var(--cyan); }
.virt-meter { display: grid; grid-template-columns: 34px 1fr; gap: 6px; align-items: center; margin-top: 3px; }
.virt-meter .k { color: var(--paper-dimmer); text-transform: uppercase; font-size: 10px; letter-spacing: .05em; }
.virt-meter .bar { height: 4px; background: var(--void-2); border: 1px solid var(--line-2); margin-top: 2px; }
.virt-meter .bar i { display: block; height: 100%; background: var(--cyan); }
.virt-meter .bar i.hot { background: var(--amber); }
.virt-meter .bar i.over { background: var(--red); }
.virt-net { margin-top: 3px; color: var(--paper-dimmer); cursor: help; }
.virt-net span + span { margin-left: 10px; }
.virt-bw .badge { margin-top: 4px; font-size: 10px; }
.virt-bw { min-width: 110px; font-family: var(--font-mono); font-size: 11px; color: var(--paper-dim); }
.virt-bw .bar { height: 4px; background: var(--void-2); border: 1px solid var(--line-2); margin-top: 4px; }
.virt-bw .bar i { display: block; height: 100%; background: var(--cyan); }
.virt-bw .bar i.hot { background: var(--amber); }
.virt-bw .bar i.over { background: var(--red); }
.virt-sub { font-family: var(--font-mono); font-size: 11px; color: var(--paper-dimmer); margin-top: 2px; }
.virt-err { font-family: var(--font-mono); font-size: 11px; color: var(--red); margin-top: 4px; max-width: 360px; white-space: normal; }
.virt-toolbar { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.virt-toolbar .tabs { margin: 0; border: 0; }
.virt-toolbar .tab { padding: 6px 12px; }
.virt-toolbar .tab .n { font-family: var(--font-mono); font-weight: 400; color: var(--paper-dimmer); margin-left: 6px; }
.virt-notice { padding: 12px 20px; border-bottom: 1px solid var(--line-2); font-family: var(--font-mono); font-size: 12px; color: var(--amber); }
.virt-settings { display: flex; gap: 18px; align-items: flex-end; flex-wrap: wrap; padding: 16px 20px; }
.virt-settings .field { margin: 0; min-width: 200px; }
.virt-gone { text-decoration: line-through; color: var(--paper-dimmer); }
.stat.clickable { cursor: pointer; }
/* guest detail drawer (public/assets/hypervisor-guest.js) */
.gd-overlay { position: fixed; inset: 0; z-index: 90; background: rgba(6,3,10,0.6); backdrop-filter: blur(2px); display: flex; justify-content: flex-end; }
.gd-drawer { width: min(600px, 100vw); height: 100%; overflow-y: auto; background: var(--ink); border-left: 1px solid var(--line); box-shadow: -24px 0 60px rgba(0,0,0,0.45); animation: gd-in .28s cubic-bezier(.2,.7,.2,1) both; }
@keyframes gd-in { from { transform: translateX(32px); opacity: 0; } to { transform: none; opacity: 1; } }
@media (prefers-reduced-motion: reduce) { .gd-drawer { animation: none; } }
.gd-loading { padding: 40px 28px; font-family: var(--font-mono); color: var(--paper-dim); }
.gd-head { padding: 22px 26px 16px; border-bottom: 1px solid var(--line-2); background: linear-gradient(180deg, rgba(255,43,214,0.07), transparent); }
.gd-title-row { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.gd-title { font-family: var(--font-hero); font-size: 20px; line-height: 1.25; letter-spacing: .02em; word-break: break-word; }
.gd-close { background: none; border: 0; color: var(--paper-dim); font-size: 26px; line-height: 1; cursor: pointer; padding: 0 4px; }
.gd-close:hover, .gd-close:focus-visible { color: var(--magenta); outline: none; }
.gd-meta { font-size: 12px; color: var(--paper-dimmer); margin-top: 6px; word-break: break-word; }
.gd-state { display: flex; align-items: center; gap: 10px; margin-top: 10px; font-family: var(--font-display); font-weight: 600; font-size: 15px; flex-wrap: wrap; }
.gd-dot { width: 9px; height: 9px; border-radius: 50%; background: var(--paper-dimmer); }
.gd-dot.up { background: var(--green); box-shadow: 0 0 10px var(--green); }
.gd-dot.down { background: var(--paper-dimmer); }
.gd-dot.warn { background: var(--amber); }
.gd-src { font-family: var(--font-mono); font-size: 11px; font-weight: 400; color: var(--cyan); border: 1px solid rgba(77,225,255,0.3); padding: 0 6px; }
.gd-src.stale { color: var(--amber); border-color: rgba(255,138,85,0.4); }
.gd-body { padding: 18px 26px 30px; }
.gd-gauges { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
@media (max-width: 560px) { .gd-gauges { grid-template-columns: 1fr; } }
.gd-gauge-k { font-family: var(--font-display); font-size: 13px; color: var(--paper-dim); }
.gd-gauge-v { font-family: var(--font-mono); font-size: 17px; margin-top: 2px; white-space: nowrap; }
.gd-gauge-v .of { font-size: 11px; color: var(--paper-dimmer); }
.gd-gauge-v .pct { font-size: 11px; color: var(--cyan); margin-left: 6px; }
.gd-track { height: 3px; background: var(--void-2); margin-top: 6px; }
.gd-track i { display: block; height: 100%; background: var(--cyan); }
.gd-track i.hot { background: var(--amber); }
.gd-track i.over { background: var(--red); }
.gd-why { font-family: var(--font-mono); font-size: 11px; color: var(--amber); margin-top: 6px; line-height: 1.45; white-space: normal; }
.gd-sub { font-size: 11px; color: var(--paper-dimmer); margin-top: 6px; }
.gd-net { display: flex; gap: 26px; margin-top: 16px; flex-wrap: wrap; font-family: var(--font-mono); font-size: 15px; }
.gd-net .k { display: block; font-family: var(--font-display); font-size: 13px; color: var(--paper-dim); }
.gd-net small { display: block; font-size: 11px; color: var(--paper-dimmer); }
.gd-unavail { list-style: none; margin: 14px 0 0; padding: 10px 12px; border-left: 2px solid var(--amber); background: rgba(255,138,85,0.06); font-family: var(--font-mono); font-size: 11px; color: var(--amber); line-height: 1.5; }
.gd-unavail li + li { margin-top: 6px; }
.gd-section { margin-top: 22px; }
.gd-section-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-family: var(--font-display); font-weight: 700; font-size: 15px; margin-bottom: 8px; }
.gd-section-head small { font-family: var(--font-mono); font-weight: 400; font-size: 11px; color: var(--paper-dimmer); }
.gd-segs { display: inline-flex; border: 1px solid var(--line-2); }
.gd-segs:first-of-type { margin-left: auto; }
.gd-seg { background: none; border: 0; color: var(--paper-dim); font-family: var(--font-mono); font-size: 11px; padding: 3px 9px; cursor: pointer; }
.gd-seg.on { background: rgba(255,43,214,0.14); color: var(--magenta); }
.gd-seg:focus-visible { outline: 1px solid var(--magenta); }
.gd-chart { position: relative; border: 1px solid var(--line-2); background:
    repeating-linear-gradient(0deg, transparent 0 3px, rgba(255,255,255,0.012) 3px 4px), var(--void-2); padding: 8px 10px 6px; }
.gd-chart-top { display: flex; gap: 12px; align-items: center; font-size: 11px; color: var(--paper-dimmer); min-height: 16px; }
.gd-readout { margin-left: auto; color: var(--paper); }
.gd-chart svg { display: block; width: 100%; height: 150px; overflow: visible; }
.gd-grid { stroke: rgba(255,255,255,0.05); stroke-width: 1; vector-effect: non-scaling-stroke; }
.gd-line { fill: none; stroke-width: 1.6; vector-effect: non-scaling-stroke; stroke-linejoin: round; }
.gd-line.cpu { stroke: var(--magenta); filter: drop-shadow(0 0 4px rgba(255,43,214,0.6)); }
.gd-line.mem { stroke: var(--cyan); filter: drop-shadow(0 0 4px rgba(77,225,255,0.5)); }
.gd-line.in { stroke: var(--green); }
.gd-line.out { stroke: var(--amber); }
.gd-cursor { stroke: rgba(251,241,248,0.35); stroke-width: 1; vector-effect: non-scaling-stroke; }
.gd-key { font-family: var(--font-mono); }
.gd-key::before { content: ''; display: inline-block; width: 10px; height: 2px; margin-right: 5px; vertical-align: middle; }
.gd-key.in::before { background: var(--green); }
.gd-key.out::before { background: var(--amber); }
.gd-chart-axis { display: flex; justify-content: space-between; font-size: 10px; color: var(--paper-dimmer); margin-top: 2px; }
.gd-chart-empty { padding: 22px 14px; border: 1px dashed var(--line-2); font-family: var(--font-mono); font-size: 12px; color: var(--paper-dimmer); }
.gd-addrs { display: flex; flex-wrap: wrap; gap: 6px 14px; font-size: 12px; }
.gd-addrs a { color: var(--cyan); }
.gd-addrs .v6 { color: var(--paper-dimmer); }
.gd-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.gd-locked { font-family: var(--font-mono); font-size: 12px; color: var(--paper-dim); padding: 8px 12px; border: 1px solid var(--line-2); background: rgba(255,255,255,0.02); line-height: 1.45; }
.gd-locked i { color: var(--paper-dimmer); margin-right: 6px; }
.gd-tags { display: flex; flex-wrap: wrap; gap: 5px; }
.gd-tags span { font-family: var(--font-mono); font-size: 11px; padding: 1px 7px; background: rgba(255,43,214,0.08); color: var(--magenta); border: 1px solid rgba(255,43,214,0.25); }
.gd-tags span.none { background: none; border: 0; color: var(--paper-dimmer); padding: 0; }
.gd-notes { white-space: pre-wrap; word-break: break-word; font-size: 14px; color: var(--paper-dim); line-height: 1.55; max-height: 260px; overflow-y: auto; }
.gd-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 6px; }
.pve-actions { display: flex; gap: 4px; justify-content: flex-end; flex-wrap: wrap; }
.lbl-m, .row-why { display: none; }
@media (max-width: 960px) {
    table.grid.stack tr.virt-group { padding: 0; }
    table.grid.stack tr.virt-group td { padding: 10px 14px; }
    table.grid.stack .pve-actions { display: flex; flex-wrap: wrap; justify-content: flex-start; gap: 6px; margin-top: 10px; }
    table.grid.stack .pve-actions .btn { flex: 1 1 calc(50% - 6px); }
    table.grid.stack .pve-actions .btn, table.grid.stack .cell-actions .btn { width: auto; min-width: fit-content; height: auto; min-height: 40px; padding: 9px 10px; justify-content: center; white-space: nowrap; }
    table.grid.stack .lbl-m { display: inline; margin-left: 6px; }
    .panel-head:has(> .virt-toolbar) { flex-wrap: wrap; }
    .virt-toolbar { width: 100%; min-width: 0; }
    .virt-toolbar .input, .virt-toolbar .select { width: 100% !important; min-width: 0 !important; max-width: none !important; }
    .virt-toolbar .tabs { flex-wrap: wrap; }
    table.grid.stack .row-why { display: block; flex: 1 0 100%; font-size: 11px; line-height: 1.4; color: var(--paper-dim); }
}
.gd-out { display: inline-block; margin-top: 26px; font-family: var(--font-mono); font-size: 12px; color: var(--cyan); }
.gd-open { color: inherit; }
.gd-open:hover, .gd-open:focus-visible { color: var(--magenta); }
.gd-ctl { display: flex; gap: 6px; margin-top: 6px; }
.gd-ctl span { font-family: var(--font-mono); font-size: 10px; font-weight: 400; padding: 0 6px; border: 1px solid var(--line-2); color: var(--paper-dimmer); }
.gd-ctl span.on { color: var(--amber); border-color: rgba(255,138,85,0.45); }
.gd-switches { margin-top: 14px; padding: 12px 14px; border: 1px solid var(--line); background: rgba(255,43,214,0.04); display: flex; flex-direction: column; gap: 8px; }
.gd-switches-k { font-family: var(--font-display); font-weight: 700; font-size: 14px; }
.gd-switches small { font-size: 11px; }
.gd-perm { width: 100%; margin-top: 10px; border-collapse: collapse; font-size: 12px; }
.gd-perm th, .gd-perm td { text-align: left; padding: 4px 8px 4px 0; border-bottom: 1px solid var(--line-2); }
</style>
