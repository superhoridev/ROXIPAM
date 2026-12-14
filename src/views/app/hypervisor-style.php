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
</style>
