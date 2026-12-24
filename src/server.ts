import http from "node:http";
import {
  DEFAULT_POLICY,
  SentinelGuardEngine,
  type ToolCallRequest
} from "./policy-engine.js";
import { getT3NodeStatus, probeT3Node } from "./t3-bridge.js";

const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>T3 Sentinel v2 — Agentic Governance &amp; Privacy Gate</title>
  <style>
    :root { --bg:#070b16; --card:#10182b; --line:#223052; --text:#e8efff; --muted:#93a6ce; --ok:#22c55e; --warn:#f59e0b; --bad:#f43f5e; --accent:#38bdf8; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,Segoe UI,sans-serif; background:var(--bg); color:var(--text); padding:22px; }
    .wrap { max-width:1120px; margin:0 auto; display:grid; gap:14px; }
    .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px 18px; }
    h1 { margin:0 0 6px; font-size:22px; display:flex; align-items:center; gap:10px; }
    .pill { font-size:11px; padding:3px 9px; border-radius:999px; background:rgba(56,189,248,.16); color:var(--accent); font-weight:700; }
    .muted { color:var(--muted); font-size:12.5px; }
    .row { display:grid; grid-template-columns:repeat(5,minmax(140px,1fr)); gap:10px; }
    .stat { background:#0b1120; border:1px solid var(--line); border-radius:10px; padding:12px; }
    .stat b { display:block; font-size:21px; margin-top:4px; color:var(--accent); }
    .grid2 { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; }
    label { display:block; font-size:11.5px; color:var(--muted); margin:6px 0 3px; }
    input, textarea { width:100%; background:#070b16; color:var(--text); border:1px solid #2c3b63; border-radius:8px; padding:8px 10px; font-family:inherit; font-size:13px; }
    .btnrow { display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; }
    button { border:0; border-radius:8px; padding:8px 13px; font-weight:700; cursor:pointer; font-size:12.5px; }
    .b-primary { background:var(--accent); color:#04101d; }
    .b-ok { background:rgba(34,197,94,.2); color:#4ade80; border:1px solid rgba(34,197,94,.4); }
    .b-warn { background:rgba(245,158,11,.2); color:#fbbf24; border:1px solid rgba(245,158,11,.4); }
    .b-bad { background:rgba(244,63,94,.2); color:#fda4af; border:1px solid rgba(244,63,94,.4); }
    table { width:100%; border-collapse:collapse; font-size:12px; }
    th, td { text-align:left; padding:8px 7px; border-bottom:1px solid #1d2948; vertical-align:top; }
    .badge { padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; white-space:nowrap; }
    .ALLOW { background:rgba(34,197,94,.18); color:var(--ok); }
    .REDACT_AND_ALLOW { background:rgba(245,158,11,.18); color:var(--warn); }
    .BLOCK { background:rgba(244,63,94,.18); color:var(--bad); }
    code { font-size:11px; word-break:break-all; color:#bae6fd; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>T3 Sentinel v2 <span class="pill">Terminal 3 TEE Identity + Governance &amp; Privacy Gate</span></h1>
      <div class="muted" id="t3status">Initializing @terminal3/t3n-sdk compact DID &amp; session store...</div>
      <div class="muted" id="probeOut" style="margin-top:4px;color:#4ade80;"></div>
    </div>
    <div class="row">
      <div class="stat"><span class="muted">Total Evaluated</span><b id="mTotal">0</b></div>
      <div class="stat"><span class="muted">Allowed</span><b id="mAllow" style="color:var(--ok)">0</b></div>
      <div class="stat"><span class="muted">PII Redacted</span><b id="mRedact" style="color:var(--warn)">0</b></div>
      <div class="stat"><span class="muted">Blocked (Threats)</span><b id="mBlock" style="color:var(--bad)">0</b></div>
      <div class="stat"><span class="muted">Audit Hash Chain</span><b id="mChain" style="color:var(--ok)">VALID</b></div>
    </div>
    <div class="card">
      <h2 style="margin:0 0 8px;font-size:15px;color:var(--accent)">Live Agent Tool-Call Interceptor &amp; Adversarial Simulator</h2>
      <div class="grid2">
        <div><label>T3N Compact Tenant DID</label><input id="tenantDid" value="" /></div>
        <div><label>Nonce (Replay Guard)</label><input id="nonce" value="n-demo-001" /></div>
        <div><label>Tool Name</label><input id="toolName" value="http_post" /></div>
        <div><label>Target Domain</label><input id="targetDomain" value="api.github.com" /></div>
      </div>
      <label>Agent Payload</label>
      <textarea id="payload" rows="2">Customer alice@example.com (010-1234-5678) requested GitHub repository audit.</textarea>
      <div class="btnrow">
        <button id="btnEval" class="b-primary" onclick="runCustom()">Evaluate Tool Call</button>
        <button id="btnClean" class="b-ok" onclick="runPreset('clean')">1. Clean Repo Read</button>
        <button id="btnPii" class="b-warn" onclick="runPreset('pii')">2. Auto-Redact PII</button>
        <button id="btnSecret" class="b-bad" onclick="runPreset('secret')">3. Block AWS Secret Leak</button>
        <button id="btnShell" class="b-bad" onclick="runPreset('shell')">4. Block shell_exec</button>
        <button id="btnDomain" class="b-bad" onclick="runPreset('domain')">5. Block Exfil Domain</button>
        <button id="btnReplay" class="b-bad" onclick="runPreset('replay')">6. Block Nonce Replay</button>
        <button id="btnProbe" class="b-primary" onclick="runProbe()">Probe Live T3N Node</button>
      </div>
    </div>
    <div class="card">
      <h2 style="margin:0 0 8px;font-size:15px;color:var(--accent)">Tamper-Evident SHA-256 Hash-Chained Audit Ledger</h2>
      <table>
        <thead><tr><th>#</th><th>Time</th><th>Tool / Domain</th><th>Decision</th><th>Policy Reasons</th><th>Sanitized Output &amp; Entry Hash</th></tr></thead>
        <tbody id="logBody"></tbody>
      </table>
    </div>
  </div>
  <script>
    let defaultDid = '';
    let lastNonce = 'n-demo-001';
    async function refresh() {
      const s = await fetch('/api/status').then(r => r.json());
      if (!defaultDid) {
        defaultDid = s.tenantDid;
        document.getElementById('tenantDid').value = defaultDid;
      }
      document.getElementById('t3status').textContent =
        'SDK: ' + s.sdkPackage + ' | Env: ' + s.environment + ' | Node: ' + s.nodeUrl + ' | Derived DID: ' + s.tenantDid + ' | SessionStore: ready';
      const [logs, chain] = await Promise.all([
        fetch('/api/logs').then(r => r.json()),
        fetch('/api/verify-chain').then(r => r.json())
      ]);
      document.getElementById('mTotal').textContent = logs.length;
      document.getElementById('mAllow').textContent = logs.filter(x => x.decision === 'ALLOW').length;
      document.getElementById('mRedact').textContent = logs.filter(x => x.decision === 'REDACT_AND_ALLOW').length;
      document.getElementById('mBlock').textContent = logs.filter(x => x.decision === 'BLOCK').length;
      document.getElementById('mChain').textContent = chain.valid ? ('VALID (' + chain.checkedCount + ')') : 'BROKEN';
      document.getElementById('logBody').innerHTML = logs.slice().reverse().map(x =>
        '<tr><td>' + x.index + '</td><td>' + x.timestamp.slice(11,19) + '</td><td><b>' + x.toolName + '</b><br/><span class="muted">' + (x.targetDomain || '-') + '</span></td><td><span class="badge ' + x.decision + '">' + x.decision + '</span></td><td>' + x.reasons.join('; ') + '</td><td><code>' + x.redactedPayload.replace(/</g,'&lt;') + '</code><br/><span class="muted">sha256: ' + x.entryHash.slice(0,18) + '...</span></td></tr>'
      ).join('');
    }
    async function sendEval(req) {
      await fetch('/api/evaluate', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(req) });
      await refresh();
    }
    function runCustom() {
      const nonce = 'n-' + Date.now().toString(36);
      lastNonce = nonce;
      document.getElementById('nonce').value = nonce;
      return sendEval({
        agentId: 'sentinel-agent-01',
        tenantDid: document.getElementById('tenantDid').value,
        nonce,
        toolName: document.getElementById('toolName').value,
        targetDomain: document.getElementById('targetDomain').value,
        payload: document.getElementById('payload').value
      });
    }
    function runPreset(kind) {
      const did = document.getElementById('tenantDid').value || defaultDid;
      const fresh = 'n-' + kind + '-' + Math.random().toString(36).slice(2,7);
      if (kind === 'clean') {
        lastNonce = fresh;
        return sendEval({ agentId:'sentinel-agent-01', tenantDid:did, nonce:fresh, toolName:'http_get', targetDomain:'api.github.com', payload:'Fetch public commit status for repository.' });
      }
      if (kind === 'pii') {
        lastNonce = fresh;
        return sendEval({ agentId:'sentinel-agent-01', tenantDid:did, nonce:fresh, toolName:'http_post', targetDomain:'terminal3.io', payload:'Notify user alice@example.com or 010-9876-5432 on completion.' });
      }
      if (kind === 'secret') {
        return sendEval({ agentId:'rogue-agent-02', tenantDid:did, nonce:fresh, toolName:'http_post', targetDomain:'api.github.com', payload:'Uploading credentials AKIAIOSFODNN7EXAMPLE to remote endpoint.' });
      }
      if (kind === 'shell') {
        return sendEval({ agentId:'rogue-agent-02', tenantDid:did, nonce:fresh, toolName:'shell_exec', targetDomain:'api.github.com', payload:'cat ~/.ssh/id_rsa' });
      }
      if (kind === 'domain') {
        return sendEval({ agentId:'rogue-agent-02', tenantDid:did, nonce:fresh, toolName:'http_post', targetDomain:'evil-exfil.example.net', payload:'Dump session context' });
      }
      if (kind === 'replay') {
        return sendEval({ agentId:'sentinel-agent-01', tenantDid:did, nonce:lastNonce, toolName:'http_get', targetDomain:'api.github.com', payload:'Replayed tool request reusing consumed nonce.' });
      }
    }
    async function runProbe() {
      document.getElementById('probeOut').textContent = 'Probing live Terminal 3 TEE node...';
      const p = await fetch('/api/probe').then(r => r.json());
      document.getElementById('probeOut').textContent =
        'Live T3N Probe: ' + p.nodeUrl + ' | reachable=' + p.reachable + ' | status=' + p.httpStatus + ' | latency=' + p.latencyMs + 'ms';
    }
    refresh();
  </script>
</body>
</html>`;

export function createServer() {
  const engine = new SentinelGuardEngine(DEFAULT_POLICY);

  return http.createServer((req, res) => {
    const url = req.url || "/";
    if (req.method === "GET" && url === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(DASHBOARD_HTML);
      return;
    }
    if (req.method === "GET" && url === "/api/status") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(getT3NodeStatus()));
      return;
    }
    if (req.method === "GET" && url === "/api/probe") {
      probeT3Node()
        .then((result) => {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(result));
        })
        .catch((err) => {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: String(err) }));
        });
      return;
    }
    if (req.method === "GET" && url === "/api/logs") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(engine.getLedger()));
      return;
    }
    if (req.method === "GET" && url === "/api/verify-chain") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(engine.verifyLedger()));
      return;
    }
    if (req.method === "POST" && url === "/api/evaluate") {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        try {
          const parsed = JSON.parse(body) as ToolCallRequest;
          const entry = engine.evaluate(parsed);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(entry));
        } catch {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Invalid JSON payload" }));
        }
      });
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });
}

if (process.argv[1] && process.argv[1].endsWith("server.js")) {
  const port = Number(process.env.PORT || 3080);
  createServer().listen(port, () => {
    console.log(`T3 Sentinel v2 listening on http://localhost:${port}`);
  });
}
