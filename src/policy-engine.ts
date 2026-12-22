export type Decision = "ALLOW" | "REDACT_AND_ALLOW" | "BLOCK";

export interface GovernancePolicy {
  maxPayloadBytes: number;
  blockedTools: string[];
  allowedDomains: string[];
  blockOnSecrets: boolean;
  redactPii: boolean;
}

export interface ToolCallRequest {
  agentId: string;
  tenantDid: string;
  toolName: string;
  targetDomain?: string;
  payload: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  agentId: string;
  tenantDid: string;
  toolName: string;
  decision: Decision;
  reasons: string[];
  redactedPayload: string;
  payloadBytes: number;
}

const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "AWS Access Key", regex: /AKIA[0-9A-Z]{16}/g },
  { name: "Private Key", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: "Bearer Token", regex: /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi },
  { name: "GitHub Token", regex: /gh[pousr]_[A-Za-z0-9]{20,}/g }
];

const PII_PATTERNS: Array<{ name: string; regex: RegExp; replacement: string }> = [
  { name: "Email", regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, replacement: "[REDACTED_EMAIL]" },
  { name: "Phone", regex: /\b(?:\+?82|0)?1[0-9]-?\d{3,4}-?\d{4}\b/g, replacement: "[REDACTED_PHONE]" },
  { name: "SSN/RRN", regex: /\b\d{6}-?[1-4]\d{6}\b/g, replacement: "[REDACTED_ID]" }
];

export const DEFAULT_POLICY: GovernancePolicy = {
  maxPayloadBytes: 32768,
  blockedTools: ["shell_exec", "raw_sql_drop", "export_private_key"],
  allowedDomains: ["api.github.com", "terminal3.io", "dorahacks.io"],
  blockOnSecrets: true,
  redactPii: true
};

export function evaluateToolCall(
  req: ToolCallRequest,
  policy: GovernancePolicy = DEFAULT_POLICY
): AuditEntry {
  const reasons: string[] = [];
  let decision: Decision = "ALLOW";
  let redactedPayload = req.payload;
  const payloadBytes = Buffer.byteLength(req.payload, "utf8");

  if (!req.tenantDid || !req.tenantDid.startsWith("did:")) {
    decision = "BLOCK";
    reasons.push("Missing or invalid tenantDid (TEE identity required)");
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
    const allowed = policy.allowedDomains.some(
      (d) => req.targetDomain === d || req.targetDomain!.endsWith(`.${d}`)
    );
    if (!allowed) {
      decision = "BLOCK";
      reasons.push(`Target domain '${req.targetDomain}' is not in allowlist`);
    }
  }

  if (policy.blockOnSecrets) {
    for (const pat of SECRET_PATTERNS) {
      if (pat.regex.test(req.payload)) {
        decision = "BLOCK";
        reasons.push(`Detected secret: ${pat.name}`);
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
    reasons.push("Passed all TEE governance checks");
  }

  return {
    id: `aud_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
    agentId: req.agentId,
    tenantDid: req.tenantDid,
    toolName: req.toolName,
    decision,
    reasons,
    redactedPayload,
    payloadBytes
  };
}
