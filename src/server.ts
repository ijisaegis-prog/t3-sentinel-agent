import http from "node:http";
import { evaluateToolCall, DEFAULT_POLICY, type AuditEntry, type ToolCallRequest } from "./policy-engine.js";
import { getT3NodeStatus } from "./t3-bridge.js";

const auditLog: AuditEntry[] = [];

const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>T3 Sentinel — Agentic Governance &amp; Privacy Gate</title>
  <style>
    :root { --bg: #0b1020; --card: #131b31; --text: #e5ecff; --muted: #93a4cc; --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444; --accent: #38bdf8; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
    .wrap { max-width: 980px; margin: 0 auto; display: grid; gap: 16px; }
    .card { background: var(--card); border: 1px solid #243154; border-radius: 12px; padding: 18px; }
    h1 { margin: 0 0 6px; font-size: 22px; }
    .muted { color: var(--muted); font-size: 13px; }
    .row { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
    .stat { background: #0f1629; border-radius: 8px; padding: 12px; }
    .stat b { display: block; font-size: 20px; margin-top: 4px; color: var(--accent); }
    label { display: block; font-size: 12px; color: var(--muted); margin: 8px 0 4px; }
    input, textarea { width: 100%; box-sizing: border-box; background: #0b1020; color: var(--text); border: 1px solid #2c3b63; border-radius: 8px; padding: 8px 10px; font-family: inherit; }
    button { margin-top: 12px; background: var(--accent); color: #04101d; border: 0; border-radius: 8px; padding: 10px 16px; font-weight: 700; cursor: pointer; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #222e4f; }
    .badge { padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .ALLOW { background: rgba(34,197,94,.18); color: var(--ok); }
    .REDACT_AND_ALLOW { background: rgba(245,158,11,.18); color: var(--warn); }
    .BLOCK { background: rgba(239,68,68,.18); color: var(--bad); }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>T3 Sentinel — Agentic Governance &amp; Privacy Gate</h1>
      <div class="muted" id="t3status">Loading Terminal 3 SDK status...</div>
    </div>
    <div class="row">
      <div class="stat"><span class="muted">Total Evaluated</span><b id="mTotal">0</b></div>
      <div class="stat"><span class="muted">Allowed</span><b id="mAllow">0</b></div>
      <div class="stat"><span class="muted">PII Redacted</span><b id="mRedact">0</b></div>
      <div class="stat"><span class="muted">Blocked (Secrets/Policy)</span><b id="mBlock">0</b></div>
    </div>
    <div class="card">
      <h2 style="margin:0 0 8px;font-size:16px">Test Agent Tool Call</h2>
      <label>Tenant DID</label>
      <input id="tenantDid" value="did:t3:demo-sentinel-tenant" />
      <label>Tool Name</label>
      <input id="toolName" value="http_post" />
      <label>Target Domain</label>
      <input id="targetDomain" value="api.github.com" />
      <label>Payload</label>
      <textarea id="payload" rows="3">User contact alice@example.com requested repo summary.</textarea>
      <button onclick="runCheck()">Evaluate in T3 Sentinel</button>
    </div>
    <div class="card">
      <h2 style="margin:0 0 8px;font-size:16px">Audit Log</h2>
      <table>
        <thead><tr><th>Time</th><th>Tool</th><th>Decision</th><th>Reasons</th><th>Output</th></tr></thead>
        <tbody id="logBody"></tbody>
      </table>
    </div>
  </div>
  <script>
    async function refresh() {
      const s = await fetch('/api/status').then(r => r.json());
      document.getElementById('t3status').textContent =
        'SDK: ' + s.sdkPackage + ' | Env: ' + s.environment + ' | Node: ' + s.nodeUrl + ' | DID: ' + s.tenantDid;
      const logs = await fetch('/api/logs').then(r => r.json());
      document.getElementById('mTotal').textContent = logs.length;
      document.getElementById('mAllow').textContent = logs.filter(x => x.decision === 'ALLOW').length;
      document.getElementById('mRedact').textContent = logs.filter(x => x.decision === 'REDACT_AND_ALLOW').length;
      document.getElementById('mBlock').textContent = logs.filter(x => x.decision === 'BLOCK').length;
      document.getElementById('logBody').innerHTML = logs.slice().reverse().map(x =>
        '<tr><td>' + x.timestamp.slice(11,19) + '</td><td>' + x.toolName + '</td><td><span class="badge ' + x.decision + '">' + x.decision + '</span></td><td>' + x.reasons.join('; ') + '</td><td><code>' + x.redactedPayload.replace(/</g,'&lt;') + '</code></td></tr>'
      ).join('');
    }
    async function runCheck() {
      await fetch('/api/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          agentId: 'web-tester',
          tenantDid: document.getElementById('tenantDid').value,
          toolName: document.getElementById('toolName').value,
          targetDomain: document.getElementById('targetDomain').value,
          payload: document.getElementById('payload').value
        })
      });
      await refresh();
    }
    refresh();
  </script>
</body>
</html>`;

export function createServer() {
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
    if (req.method === "GET" && url === "/api/logs") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(auditLog));
      return;
    }
    if (req.method === "POST" && url === "/api/evaluate") {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        try {
          const parsed = JSON.parse(body) as ToolCallRequest;
          const entry = evaluateToolCall(parsed, DEFAULT_POLICY);
          auditLog.push(entry);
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
    console.log(`T3 Sentinel listening on http://localhost:${port}`);
  });
}
