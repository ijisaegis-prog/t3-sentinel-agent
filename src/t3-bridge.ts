import {
  DEFAULT_ENVIRONMENT,
  NODE_URLS,
  memoryStore,
  type Environment
} from "@terminal3/t3n-sdk";

export interface T3NodeStatus {
  environment: Environment;
  nodeUrl: string;
  sessionStoreReady: boolean;
  sdkPackage: string;
  tenantDid: string;
}

export function getT3NodeStatus(tenantDid?: string): T3NodeStatus {
  const env: Environment = DEFAULT_ENVIRONMENT;
  const store = memoryStore();
  const nodeUrl = NODE_URLS[env] ?? "https://t3n.terminal3.io";

  return {
    environment: env,
    nodeUrl,
    sessionStoreReady: Boolean(store),
    sdkPackage: "@terminal3/t3n-sdk",
    tenantDid: tenantDid || "did:t3:demo-sentinel-tenant"
  };
}
