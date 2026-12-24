import crypto from "node:crypto";
import {
  DEFAULT_ENVIRONMENT,
  NODE_URLS,
  b64uEncodeBytes,
  compactDidFromBytes,
  memoryStore,
  type Environment
} from "@terminal3/t3n-sdk";

export interface T3NodeStatus {
  environment: Environment;
  nodeUrl: string;
  sessionStoreReady: boolean;
  sdkPackage: string;
  tenantDid: string;
  agentKeyFingerprintB64u: string;
}

export interface T3NodeProbeResult {
  nodeUrl: string;
  environment: Environment;
  reachable: boolean;
  httpStatus: number | null;
  latencyMs: number;
  note: string;
}

export function deriveCompactTenantDid(seedLabel = "t3-sentinel-agent-v2"): {
  did: string;
  keyFingerprintB64u: string;
} {
  const bytes = new Uint8Array(crypto.createHash("sha256").update(seedLabel).digest());
  const did = compactDidFromBytes(bytes.slice(0, 20));
  const keyFingerprintB64u = b64uEncodeBytes(bytes.slice(0, 16));
  return { did, keyFingerprintB64u };
}

export function getT3NodeStatus(customTenantDid?: string): T3NodeStatus {
  const env: Environment = DEFAULT_ENVIRONMENT;
  const store = memoryStore();
  const nodeUrl = NODE_URLS[env] ?? "https://t3n.terminal3.io";
  const derived = deriveCompactTenantDid();

  return {
    environment: env,
    nodeUrl,
    sessionStoreReady: Boolean(store),
    sdkPackage: "@terminal3/t3n-sdk",
    tenantDid: customTenantDid || derived.did,
    agentKeyFingerprintB64u: derived.keyFingerprintB64u
  };
}

export async function probeT3Node(timeoutMs = 5000): Promise<T3NodeProbeResult> {
  const env: Environment = DEFAULT_ENVIRONMENT;
  const nodeUrl = NODE_URLS[env] ?? "https://t3n.terminal3.io";
  const started = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(nodeUrl, { method: "HEAD", signal: ctrl.signal });
    return {
      nodeUrl,
      environment: env,
      reachable: true,
      httpStatus: res.status,
      latencyMs: Date.now() - started,
      note: "Live T3N TEE node endpoint responded over HTTPS"
    };
  } catch (err) {
    return {
      nodeUrl,
      environment: env,
      reachable: false,
      httpStatus: null,
      latencyMs: Date.now() - started,
      note: `Probe failed: ${err instanceof Error ? err.message : String(err)}`
    };
  } finally {
    clearTimeout(timer);
  }
}
