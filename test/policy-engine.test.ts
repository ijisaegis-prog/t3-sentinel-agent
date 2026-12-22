import test from "node:test";
import assert from "node:assert/strict";
import { evaluateToolCall, DEFAULT_POLICY } from "../dist/policy-engine.js";
import { getT3NodeStatus } from "../dist/t3-bridge.js";

test("allows clean tool call with valid tenantDid", () => {
  const res = evaluateToolCall({
    agentId: "agent-1",
    tenantDid: "did:t3:tenant123",
    toolName: "http_get",
    targetDomain: "api.github.com",
    payload: "Fetch open issues"
  }, DEFAULT_POLICY);
  assert.equal(res.decision, "ALLOW");
});

test("redacts PII email and allows", () => {
  const res = evaluateToolCall({
    agentId: "agent-1",
    tenantDid: "did:t3:tenant123",
    toolName: "http_post",
    targetDomain: "terminal3.io",
    payload: "Contact alice@example.com for details"
  }, DEFAULT_POLICY);
  assert.equal(res.decision, "REDACT_AND_ALLOW");
  assert.match(res.redactedPayload, /\[REDACTED_EMAIL\]/);
});

test("blocks secret leakage (AWS key)", () => {
  const res = evaluateToolCall({
    agentId: "agent-1",
    tenantDid: "did:t3:tenant123",
    toolName: "http_post",
    targetDomain: "api.github.com",
    payload: "key=AKIAIOSFODNN7EXAMPLE"
  }, DEFAULT_POLICY);
  assert.equal(res.decision, "BLOCK");
});

test("blocks disallowed tool", () => {
  const res = evaluateToolCall({
    agentId: "agent-1",
    tenantDid: "did:t3:tenant123",
    toolName: "shell_exec",
    payload: "rm -rf /"
  }, DEFAULT_POLICY);
  assert.equal(res.decision, "BLOCK");
});

test("T3 bridge initializes @terminal3/t3n-sdk status", () => {
  const status = getT3NodeStatus("did:t3:test");
  assert.equal(status.sdkPackage, "@terminal3/t3n-sdk");
  assert.equal(status.sessionStoreReady, true);
  assert.equal(status.tenantDid, "did:t3:test");
});
