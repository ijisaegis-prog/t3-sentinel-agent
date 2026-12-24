# T3 Sentinel v2 — Agentic Governance & Privacy Gate

Built for the **Terminal 3 Build+Scale Agent Micro Grant** using `@terminal3/t3n-sdk`.

## Live Demo Video & Dashboard
- **Direct MP4 Demo (v2.0.0 Release):** https://github.com/ijisaegis-prog/t3-sentinel-agent/releases/download/v2.0.0/t3-sentinel-demo.mp4
- **Derived T3N Compact DID (live SDK):** `did:t3n:0c683fd588ef283fe391c42ae814acab1f76ffce`

![T3 Sentinel v2 Live Dashboard](https://github.com/ijisaegis-prog/t3-sentinel-agent/releases/download/v2.0.0/t3-sentinel-dashboard.png)

## What It Does
- **Terminal 3 SDK Identity & Node Bridge (`src/t3-bridge.ts`)**:
  - Uses `@terminal3/t3n-sdk` (`compactDidFromBytes`, `b64uEncodeBytes`, `memoryStore`, `DEFAULT_ENVIRONMENT`, `NODE_URLS`) to derive a compact T3N DID (`did:t3n:...`, e.g., `did:t3n:0c683fd588ef283fe391c42ae814acab1f76ffce`) and bind every agent tool invocation to a verifiable tenant identity.
  - Provides live HTTPS connectivity probing (`/api/probe`) against the active Terminal 3 TEE node (`NODE_URLS[DEFAULT_ENVIRONMENT]`).
- **Stateful Governance & Privacy Policy Engine (`src/policy-engine.ts`)**:
  - Blocks disallowed tools (`shell_exec`, `raw_sql_drop`, `export_private_key`, `read_env_secrets`), oversized payloads, and unapproved outbound exfiltration domains.
  - Blocks secret leakage (AWS keys, PEM Private Keys, Bearer tokens, GitHub tokens, API secrets) and suppresses blocked payloads from audit logs.
  - Automatically redacts PII (emails, phone numbers, national IDs) before forwarding (`REDACT_AND_ALLOW`).
  - Enforces **monotonic nonce replay protection** and **per-agent sliding-window rate limiting**.
  - Records every decision in a **tamper-evident SHA-256 hash-chained audit ledger** (`verifyAuditChain()`).
- **Interactive Governance Dashboard & API (`src/server.ts`)**:
  - Live KPI counters, one-click adversarial presets (clean read, PII redaction, AWS secret block, shell_exec block, exfiltration domain block, nonce replay block, live T3N node probe), and real-time SHA-256 hash-chain verification at `http://localhost:3080`.

## Scope & Transparency
- Uses real `@terminal3/t3n-sdk` primitives (`compactDidFromBytes`, `b64uEncodeBytes`, `memoryStore`, `DEFAULT_ENVIRONMENT`, `NODE_URLS`) and live HTTPS node reachability checks.
- Policy evaluation, PII redaction, replay protection, rate limiting, and SHA-256 hash-chained audit logging execute locally in the Sentinel gateway without requiring paid API keys or custodial T3N enclave credentials.

## Quick Start
```bash
npm install
npm test
npm start
# Open http://localhost:3080
```
