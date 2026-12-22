# T3 Sentinel — Agentic Governance & Privacy Gate

Built for the **Terminal 3 Build+Scale Agent Micro Grant** using `@terminal3/t3n-sdk`.

## What It Does
- **TEE Identity & Session Bridge (`src/t3-bridge.ts`)**: Integrates `@terminal3/t3n-sdk` (`DEFAULT_ENVIRONMENT`, `NODE_URLS`, `memoryStore`) to bind agent tool calls to a verified `tenantDid`.
- **Governance & Privacy Policy Engine (`src/policy-engine.ts`)**:
  - Blocks disallowed tools (`shell_exec`, `raw_sql_drop`, `export_private_key`), oversized payloads, and unapproved domains.
  - Blocks secret leakage (AWS keys, private keys, Bearer tokens, GitHub tokens).
  - Automatically redacts PII (emails, phone numbers, national IDs) before forwarding.
- **Interactive Dashboard & API (`src/server.ts`)**: Real-time audit log, traction/decision metrics, and live tool-call evaluator.

## Quick Start
```bash
npm install
npm test
npm start
# Open http://localhost:3080
```
