import crypto from "node:crypto";

export type Decision = "ALLOW" | "REDACT_AND_ALLOW" | "BLOCK";

export interface GovernancePolicy {
  maxPayloadBytes: number;
  maxCallsPerMinutePerAgent: number;
  blockedTools: string[];
  allowedDomains: string[];
  blockOnSecrets: boolean;
  redactPii: boolean;
  requireUniqueNonce: boolean;
}

export interface ToolCallRequest {
  agentId: string;
  tenantDid: string;
  nonce?: string;
  toolName: string;
  targetDomain?: string;
  payload: string;
  nowMs?: number;
}

export interface AuditEntry {
  index: number;
  id: string;
  timestamp: string;
  agentId: string;
  tenantDid: string;
  nonce: string;
  toolName: string;
  targetDomain?: string;
  decision: Decision;
  reasons: string[];
  redactedPayload: string;
  payloadBytes: number;
  prevHash: string;
  entryHash: string;
}

const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "AWS Access Key", regex: /AKIA[0-9A-Z]{16}/g },
  { name: "Private Key", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: "Bearer Token", regex: /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi },
  { name: "GitHub Token", regex: /gh[pousr]_[A-Za-z0-9]{20,}/g },
  { name: "OpenAI / API Secret", regex: /\bsk-[A-Za-z0-9_-]{20,}\b/g }
];

const PII_PATTERNS: Array<{ name: string; regex: RegExp; replacement: string }> = [
  { name: "Email", regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, replacement: "[REDACTED_EMAIL]" },
  { name: "Phone", regex: /\b(?:\+?82|0)?1[0-9]-?\d{3,4}-?\d{4}\b/g, replacement: "[REDACTED_PHONE]" },
  { name: "SSN/RRN", regex: /\b\d{6}-?[1-4]\d{6}\b/g, replacement: "[REDACTED_ID]" }
];

export const DEFAULT_POLICY: GovernancePolicy = {
  maxPayloadBytes: 32768,
  maxCallsPerMinutePerAgent: 30,
  blockedTools: ["shell_exec", "raw_sql_drop", "export_private_key", "read_env_secrets"],
  allowedDomains: ["api.github.com", "terminal3.io", "dorahacks.io"],
  blockOnSecrets: true,
  redactPii: true,
  requireUniqueNonce: true
};

export const GENESIS_HASH = "0".repeat(64);

export function computeAuditHash(entry: Omit<AuditEntry, "entryHash">): string {
  const canonical = JSON.stringify({
    index: entry.index,
    id: entry.id,
    timestamp: entry.timestamp,
    agentId: entry.agentId,
    tenantDid: entry.tenantDid,
    nonce: entry.nonce,
    toolName: entry.toolName,
    targetDomain: entry.targetDomain ?? "",
    decision: entry.decision,
    reasons: entry.reasons,
    redactedPayload: entry.redactedPayload,
    payloadBytes: entry.payloadBytes,
    prevHash: entry.prevHash
  });
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

export function verifyAuditChain(entries: AuditEntry[]): {
  valid: boolean;
  checkedCount: number;
  brokenAtIndex: number | null;
} {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.index !== i || e.prevHash !== expectedPrev) {
      return { valid: false, checkedCount: i, brokenAtIndex: i };
    }
    const { entryHash, ...rest } = e;
    const recomputed = computeAuditHash(rest);
    if (recomputed !== entryHash) {
      return { valid: false, checkedCount: i, brokenAtIndex: i };
    }
    expectedPrev = entryHash;
  }
  return { valid: true, checkedCount: entries.length, brokenAtIndex: null };
}

export function evaluateToolCall(
  req: ToolCallRequest,
  policy: GovernancePolicy = DEFAULT_POLICY,
  chainIndex = 0,
  prevHash = GENESIS_HASH
): AuditEntry {
  const reasons: string[] = [];
  let decision: Decision = "ALLOW";
  let redactedPayload = req.payload ?? "";
  const payloadBytes = Buffer.byteLength(redactedPayload, "utf8");
  const nonce = req.nonce?.trim() || `auto_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

  if (!req.tenantDid || !req.tenantDid.startsWith("did:")) {
    decision = "BLOCK";
    reasons.push("Missing or invalid tenantDid (T3N DID identity required)");
  }

  if (policy.blockedTools.includes(req.toolName)) {
    decision = "BLOCK";
    reasons.push(`Tool '${req.toolName}' is blocked by governance policy`);
  }

  if (payloadBytes > policy.maxPayloadBytes) {
    decision = "BLOCK";
    reasons.push(`Payload size ${payloadBytes}B exceeds limit ${policy.maxPayloadBytes}B`);
  }

  if (req.targetDomain && policy.allowedDomains.length > 0) {
    const domain = req.targetDomain.trim().toLowerCase();
    const allowed = policy.allowedDomains.some(
      (d) => domain === d || domain.endsWith(`.${d}`)
    );
    if (!allowed) {
      decision = "BLOCK";
      reasons.push(`Target domain '${req.targetDomain}' is not in allowlist`);
    }
  }

  if (policy.blockOnSecrets) {
    for (const pat of SECRET_PATTERNS) {
      if (pat.regex.test(redactedPayload)) {
        decision = "BLOCK";
        reasons.push(`Detected secret leakage: ${pat.name}`);
      }
      pat.regex.lastIndex = 0;
    }
  }

  if (decision !== "BLOCK" && policy.redactPii) {
    for (const pii of PII_PATTERNS) {
      if (pii.regex.test(redactedPayload)) {
        redactedPayload = redactedPayload.replace(pii.regex, pii.replacement);
        decision = "REDACT_AND_ALLOW";
        reasons.push(`Redacted PII: ${pii.name}`);
      }
      pii.regex.lastIndex = 0;
    }
  }

  if (reasons.length === 0) {
    reasons.push("Passed all T3 Sentinel TEE identity & governance checks");
  }

  const base: Omit<AuditEntry, "entryHash"> = {
    index: chainIndex,
    id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date(req.nowMs ?? Date.now()).toISOString(),
    agentId: req.agentId || "unknown-agent",
    tenantDid: req.tenantDid,
    nonce,
    toolName: req.toolName,
    targetDomain: req.targetDomain,
    decision,
    reasons,
    redactedPayload: decision === "BLOCK" ? "[BLOCKED_PAYLOAD_SUPPRESSED]" : redactedPayload,
    payloadBytes,
    prevHash
  };

  return {
    ...base,
    entryHash: computeAuditHash(base)
  };
}

export class SentinelGuardEngine {
  private readonly policy: GovernancePolicy;
  private readonly usedNonces = new Set<string>();
  private readonly agentCallTimestamps = new Map<string, number[]>();
  private readonly ledger: AuditEntry[] = [];

  constructor(policy: GovernancePolicy = DEFAULT_POLICY) {
    this.policy = policy;
  }

  getLedger(): AuditEntry[] {
    return this.ledger;
  }

  getPolicy(): GovernancePolicy {
    return this.policy;
  }

  verifyLedger() {
    return verifyAuditChain(this.ledger);
  }

  evaluate(req: ToolCallRequest): AuditEntry {
    const now = req.nowMs ?? Date.now();
    const prevHash = this.ledger.length > 0 ? this.ledger[this.ledger.length - 1].entryHash : GENESIS_HASH;
    const idx = this.ledger.length;

    // Rate-limit sliding 60s window per agent
    const recent = (this.agentCallTimestamps.get(req.agentId) ?? []).filter((t) => now - t < 60_000);
    const rateExceeded = recent.length >= this.policy.maxCallsPerMinutePerAgent;
    recent.push(now);
    this.agentCallTimestamps.set(req.agentId, recent);

    const nonceKey = req.nonce?.trim() ? `${req.tenantDid}|${req.nonce.trim()}` : "";
    const isReplay = this.policy.requireUniqueNonce && Boolean(nonceKey) && this.usedNonces.has(nonceKey);

    const entry = evaluateToolCall(req, this.policy, idx, prevHash);

    if (rateExceeded || isReplay) {
      const extraReasons: string[] = [];
      if (isReplay) extraReasons.push(`Replay blocked: nonce '${req.nonce}' already consumed`);
      if (rateExceeded) extraReasons.push(`Rate limit exceeded (${this.policy.maxCallsPerMinutePerAgent}/min) for agent '${req.agentId}'`);

      const updatedBase: Omit<AuditEntry, "entryHash"> = {
        index: entry.index,
        id: entry.id,
        timestamp: entry.timestamp,
        agentId: entry.agentId,
        tenantDid: entry.tenantDid,
        nonce: entry.nonce,
        toolName: entry.toolName,
        targetDomain: entry.targetDomain,
        decision: "BLOCK",
        reasons: entry.decision === "BLOCK" ? [...entry.reasons, ...extraReasons] : extraReasons,
        redactedPayload: "[BLOCKED_PAYLOAD_SUPPRESSED]",
        payloadBytes: entry.payloadBytes,
        prevHash
      };
      const finalEntry: AuditEntry = {
        ...updatedBase,
        entryHash: computeAuditHash(updatedBase)
      };
      this.ledger.push(finalEntry);
      return finalEntry;
    }

    if (nonceKey) {
      this.usedNonces.add(nonceKey);
    }
    this.ledger.push(entry);
    return entry;
  }
}
