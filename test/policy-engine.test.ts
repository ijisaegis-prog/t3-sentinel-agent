import test from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import {
  DEFAULT_POLICY,
  SentinelGuardEngine,
  evaluateToolCall,
  verifyAuditChain
} from "../dist/policy-engine.js";
import { deriveCompactTenantDid, getT3NodeStatus } from "../dist/t3-bridge.js";
import { createServer } from "../dist/server.js";

test("derives real compact DID via @terminal3/t3n-sdk compactDidFromBytes", () => {
  const { did, keyFingerprintB64u } = deriveCompactTenantDid("t3-sentinel-test-seed");
  assert.ok(did.startsWith("did:"));
  assert.ok(keyFingerprintB64u.length > 10);
  const status = getT3NodeStatus();
  assert.equal(status.sdkPackage, "@terminal3/t3n-sdk");
  assert.equal(status.sessionStoreReady, true);
  assert.ok(status.tenantDid.startsWith("did:"));
});

test("allows clean tool call with valid T3N compact DID", () => {
  const { did } = deriveCompactTenantDid();
  const res = evaluateToolCall(
    {
      agentId: "agent-1",
      tenantDid: did,
      nonce: "n-clean-1",
      toolName: "http_get",
      targetDomain: "api.github.com",
      payload: "Fetch open issues"
    },
    DEFAULT_POLICY
  );
  assert.equal(res.decision, "ALLOW");
  assert.equal(res.entryHash.length, 64);
});

test("redacts PII email and phone and allows sanitized request", () => {
  const { did } = deriveCompactTenantDid();
  const res = evaluateToolCall(
    {
      agentId: "agent-1",
      tenantDid: did,
      nonce: "n-pii-1",
      toolName: "http_post",
      targetDomain: "terminal3.io",
      payload: "Contact alice@example.com or 010-1234-5678 for details"
    },
    DEFAULT_POLICY
  );
  assert.equal(res.decision, "REDACT_AND_ALLOW");
  assert.match(res.redactedPayload, /\[REDACTED_EMAIL\]/);
  assert.match(res.redactedPayload, /\[REDACTED_PHONE\]/);
});

test("blocks secret leakage and suppresses payload from audit log", () => {
  const { did } = deriveCompactTenantDid();
  const res = evaluateToolCall(
    {
      agentId: "agent-1",
      tenantDid: did,
      nonce: "n-sec-1",
      toolName: "http_post",
      targetDomain: "api.github.com",
      payload: "key=AKIAIOSFODNN7EXAMPLE"
    },
    DEFAULT_POLICY
  );
  assert.equal(res.decision, "BLOCK");
  assert.equal(res.redactedPayload, "[BLOCKED_PAYLOAD_SUPPRESSED]");
});

test("blocks disallowed tool and unapproved exfil domain", () => {
  const { did } = deriveCompactTenantDid();
  const shellRes = evaluateToolCall(
    {
      agentId: "agent-1",
      tenantDid: did,
      toolName: "shell_exec",
      payload: "rm -rf /"
    },
    DEFAULT_POLICY
  );
  assert.equal(shellRes.decision, "BLOCK");

  const domRes = evaluateToolCall(
    {
      agentId: "agent-1",
      tenantDid: did,
      toolName: "http_post",
      targetDomain: "evil-exfil.example.net",
      payload: "data"
    },
    DEFAULT_POLICY
  );
  assert.equal(domRes.decision, "BLOCK");
});

test("enforces stateful nonce replay guard and per-agent rate limiting", () => {
  const { did } = deriveCompactTenantDid();
  const engine = new SentinelGuardEngine({ ...DEFAULT_POLICY, maxCallsPerMinutePerAgent: 3 });

  const first = engine.evaluate({
    agentId: "agent-r",
    tenantDid: did,
    nonce: "unique-1",
    toolName: "http_get",
    targetDomain: "api.github.com",
    payload: "ok",
    nowMs: 1000
  });
  assert.equal(first.decision, "ALLOW");

  const replay = engine.evaluate({
    agentId: "agent-r",
    tenantDid: did,
    nonce: "unique-1",
    toolName: "http_get",
    targetDomain: "api.github.com",
    payload: "replay",
    nowMs: 2000
  });
  assert.equal(replay.decision, "BLOCK");
  assert.match(replay.reasons[0], /Replay blocked/);

  engine.evaluate({
    agentId: "agent-r",
    tenantDid: did,
    nonce: "unique-2",
    toolName: "http_get",
    targetDomain: "api.github.com",
    payload: "third",
    nowMs: 3000
  });

  const rateLimited = engine.evaluate({
    agentId: "agent-r",
    tenantDid: did,
    nonce: "unique-3",
    toolName: "http_get",
    targetDomain: "api.github.com",
    payload: "fourth-burst",
    nowMs: 4000
  });
  assert.equal(rateLimited.decision, "BLOCK");
  assert.match(rateLimited.reasons[0], /Rate limit exceeded/);
});

test("maintains tamper-evident SHA-256 hash chain and detects log mutation", () => {
  const { did } = deriveCompactTenantDid();
  const engine = new SentinelGuardEngine(DEFAULT_POLICY);
  engine.evaluate({
    agentId: "a1",
    tenantDid: did,
    nonce: "c-1",
    toolName: "http_get",
    targetDomain: "api.github.com",
    payload: "step 1"
  });
  engine.evaluate({
    agentId: "a1",
    tenantDid: did,
    nonce: "c-2",
    toolName: "http_post",
    targetDomain: "terminal3.io",
    payload: "alice@example.com"
  });

  assert.equal(engine.verifyLedger().valid, true);
  assert.equal(engine.verifyLedger().checkedCount, 2);

  const mutated = engine.getLedger().map((e) => ({ ...e }));
  mutated[0].decision = "BLOCK";
  const check = verifyAuditChain(mutated);
  assert.equal(check.valid, false);
  assert.equal(check.brokenAtIndex, 0);
});

test("HTTP dashboard API serves status, evaluates tool calls, and verifies audit chain", async () => {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const base = `http://127.0.0.1:${port}`;
  try {
    const status = (await fetch(`${base}/api/status`).then((r) => r.json())) as {
      sdkPackage: string;
      tenantDid: string;
    };
    assert.equal(status.sdkPackage, "@terminal3/t3n-sdk");
    assert.ok(status.tenantDid.startsWith("did:"));

    const evalRes = (await fetch(`${base}/api/evaluate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agentId: "api-agent",
        tenantDid: status.tenantDid,
        nonce: "http-n-1",
        toolName: "http_post",
        targetDomain: "api.github.com",
        payload: "User bob@example.com triggered build"
      })
    }).then((r) => r.json())) as { decision: string };
    assert.equal(evalRes.decision, "REDACT_AND_ALLOW");

    const chain = (await fetch(`${base}/api/verify-chain`).then((r) => r.json())) as {
      valid: boolean;
      checkedCount: number;
    };
    assert.equal(chain.valid, true);
    assert.equal(chain.checkedCount, 1);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
