<div class="page-head">
    <div>
        <h1 class="page-title">Scan</h1>
        <div class="page-sub">Network Discovery</div>
    </div>
</div>

<?php if (\App\Support\Acl::can('scans', 'execute')): ?>
<div class="panel glow">
    <div class="panel-head"><div class="panel-title"><i class="fa-solid fa-terminal"></i> New Scan</div></div>
    <div class="panel-body">
        <div class="form-row">
            <div>
                <div class="field">
                    <label>Target</label>
                    <div class="radio-row">
                        <label class="radio-opt"><input type="radio" name="ttype" value="subnet" checked> Subnet</label>
                        <label class="radio-opt"><input type="radio" name="ttype" value="ip"> Single IP</label>
                    </div>
                </div>
                <div class="field" id="subnet-field">
                    <label>Select Subnet</label>
                    <select class="select" id="subnet-select"><option>Loading...</option></select>
                </div>
                <div class="field" id="ip-field" style="display:none">
                    <label>IP Address or CIDR</label>
                    <input class="input mono" id="ip-input" placeholder="192.168.1.10 or 10.0.0.0/24">
                </div>
            </div>
            <div>
                <div class="field">
                    <label>Scan Type</label>
                    <select class="select" id="scan-type">
                        <option value="quick">Quick Scan</option>
                        <option value="standard" selected>Standard Scan</option>
                        <option value="deep">Deep Scan</option>
                        <option value="custom">Custom Scan</option>
                    </select>
                    <small id="scan-type-hint">Standard: common + service ports with version detection.</small>
                </div>
                <?php if (\App\Support\Acl::can('scanners', 'execute')): ?>
                <div class="field" id="nodes-field" style="display:none">
                    <label>Scanner Nodes</label>
                    <div class="radio-row" id="node-picks" style="flex-wrap:wrap"></div>
                    <small>Pick more than one node to compare vantage points. Local only keeps the classic single-node scan.</small>
                </div>
                <?php endif; ?>
                <button class="btn btn-primary" id="start-scan" style="width:100%;margin-top:4px"><i class="fa-solid fa-play"></i> Start Scan</button>
            </div>
        </div>

        <div id="custom-builder" style="display:none;margin-top:8px;border-top:1px solid var(--line-2);padding-top:20px">
            <div class="flex-between" style="margin-bottom:16px">
                <div class="panel-title" style="font-size:14px"><i class="fa-solid fa-sliders"></i> Custom Parameters</div>
                <code class="mono" id="cmd-preview" style="font-size:11px;color:var(--cyan);background:var(--void-2);padding:6px 10px;border:1px solid var(--line-2);max-width:58%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"></code>
            </div>
            <div class="form-row">
                <div class="field">
                    <label>Scan Technique</label>
                    <select class="select cust" id="c-technique">
                        <option value="-sT">TCP Connect (-sT)</option>
                        <option value="-sS">SYN Stealth (-sS)</option>
                        <option value="-sA">ACK (-sA)</option>
                        <option value="-sF">FIN (-sF)</option>
                        <option value="-sN">Null (-sN)</option>
                        <option value="-sX">Xmas (-sX)</option>
                    </select>
                    <small>SYN/ACK/FIN/Null/Xmas need root (CAP_NET_RAW).</small>
                </div>
                <div class="field">
                    <label>Timing Template</label>
                    <select class="select cust" id="c-timing">
                        <option value="0">T0 - Paranoid</option>
                        <option value="1">T1 - Sneaky</option>
                        <option value="2">T2 - Polite</option>
                        <option value="3">T3 - Normal</option>
                        <option value="4" selected>T4 - Aggressive</option>
                        <option value="5">T5 - Insane</option>
                    </select>
                </div>
            </div>
            <div class="form-row">
                <div class="field">
                    <label>Host Discovery (Ping)</label>
                    <select class="select cust" id="c-ping">
                        <option value="none" selected>Skip discovery (-Pn)</option>
                        <option value="icmp">ICMP echo (-PE)</option>
                        <option value="tcp-syn">TCP SYN (-PS)</option>
                        <option value="tcp-ack">TCP ACK (-PA)</option>
                    </select>
                </div>
                <div class="field">
                    <label>Port Selection</label>
                    <select class="select cust" id="c-port-preset">
                        <option value="common" selected>Common services</option>
                        <option value="service">Service/infra ports</option>
                        <option value="web">Web ports</option>
                        <option value="db">Database ports</option>
                        <option value="game">Game server ports</option>
                        <option value="top100">Top 100 ports</option>
                        <option value="top1000">Top 1000 ports</option>
                        <option value="full">All 65535 ports</option>
                    </select>
                </div>
            </div>
            <div class="field">
                <label>Custom Ports <span class="muted">(optional, overrides selection above)</span></label>
                <input class="input mono cust" id="c-custom-ports" placeholder="22,80,443,8000-8100">
                <small>Comma-separated ports and ranges. Overrides the port selection dropdown when set.</small>
            </div>
            <div class="field">
                <label>Flags</label>
                <div style="display:flex;flex-wrap:wrap;gap:18px">
                    <label class="check-opt"><input type="checkbox" class="cust" id="c-service" checked> Service/version detection (-sV)</label>
                    <label class="check-opt"><input type="checkbox" class="cust" id="c-os"> OS detection (-O)</label>
                    <label class="check-opt"><input type="checkbox" class="cust" id="c-nodns"> No DNS resolution (-n)</label>
                </div>
            </div>
            <div class="form-row">
                <div class="field">
                    <label>Version Intensity <span class="muted mono" id="c-intensity-val">2</span></label>
                    <input type="range" class="cust" id="c-intensity" min="0" max="9" value="2" style="width:100%;accent-color:var(--magenta)">
                </div>
                <div class="field">
                    <label>Host Timeout (min) / Max Retries</label>
                    <div style="display:flex;gap:10px">
                        <input class="input mono cust" type="number" id="c-timeout" value="5" min="1" max="60" style="width:50%">
                        <input class="input mono cust" type="number" id="c-retries" value="2" min="0" max="5" style="width:50%">
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php endif; ?>

<div class="panel panel-flush">
    <div class="panel-head">
        <div class="panel-title"><i class="fa-solid fa-list-check"></i> Recent Scans</div>
        <button class="btn btn-sm btn-ghost" id="refresh-scans"><i class="fa-solid fa-rotate"></i> Refresh</button>
    </div>
    <div id="scans-table"><div class="loading"><span class="spinner"></span> Loading scans</div></div>
</div>
