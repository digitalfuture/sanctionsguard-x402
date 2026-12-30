import type { SanctionsStore } from "../storage/memory.js";
import type { ApiKeyRecord } from "../types.js";
import { sha256Hex } from "./usdc-keys.js";

export const POLAR_ORG_ID = "7b94deb2-f8f5-4248-a1f7-4692422053f1";
export const POLAR_CHECKOUT_URL =
  "https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6";
export const POLAR_VALIDATE_URL =
  "https://api.polar.sh/v1/customer-portal/license-keys/validate";

export const POLAR_BENEFIT_CREDITS: Record<string, number> = {
  "264ca6aa-96c5-4e1b-8a08-b2554665327d": 5_000_000, // $5 Starter
  "a9f6e073-4646-45cd-a264-b42a70c6fadd": 10_000_000, // $10 Builder
  "e37a7037-d592-46d7-84c3-110ea7c2eb12": 20_000_000, // $20 Pro
};

export function isPolarApiKey(key: string): boolean {
  return /^DF_LIVE_/i.test(key.trim());
}

export function buildPolarCardCheckoutInfo() {
  return {
    provider: "Polar.sh (Visa / Mastercard / Apple Pay)",
    checkoutUrl: POLAR_CHECKOUT_URL,
    packsUsd: [5, 10, 20],
    sharedAcrossAllServices: true,
    header: "X-API-Key: DF_LIVE_-...",
    description:
      "Pay by card ($5/$10/$20) and receive an instant DF_LIVE_ API key valid across all 11 DigitalFuture REST & Remote MCP services.",
  };
}

export interface PolarResolveResult {
  ok: boolean;
  reason?: string;
  keyHash?: string;
  record?: ApiKeyRecord;
  provisioned?: boolean;
}

export async function resolvePolarApiKey(
  apiKey: string,
  store: SanctionsStore,
  fetchFn: typeof fetch = fetch
): Promise<PolarResolveResult> {
  const normalizedKey = apiKey.trim();
  const keyHash = await sha256Hex(normalizedKey);

  const existing = await store.getApiKey(keyHash);
  if (existing) {
    return { ok: true, keyHash, record: existing, provisioned: false };
  }

  let res: Response;
  try {
    res = await fetchFn(POLAR_VALIDATE_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: normalizedKey, organization_id: POLAR_ORG_ID }),
    });
  } catch {
    return { ok: false, reason: "polar_validate_error" };
  }

  if (!res.ok) {
    return { ok: false, reason: res.status === 404 ? "api_key_invalid" : "polar_validate_error" };
  }

  let data: Record<string, unknown>;
  try {
    data = (await res.json()) as Record<string, unknown>;
  } catch {
    return { ok: false, reason: "polar_validate_error" };
  }

  if (String(data.status || "") !== "granted") {
    return { ok: false, reason: "api_key_revoked" };
  }
  if (data.expires_at) {
    const expMs = Date.parse(String(data.expires_at));
    if (Number.isFinite(expMs) && expMs <= Date.now()) {
      return { ok: false, reason: "api_key_expired" };
    }
  }

  const credits = POLAR_BENEFIT_CREDITS[String(data.benefit_id || "")];
  if (!credits) {
    return { ok: false, reason: "api_key_invalid_tier" };
  }

  const claimTx = `polar:${String(data.id || keyHash)}`.toLowerCase();
  const payer = `polar:${String(data.customer_id || "customer")}`;
  const keyPrefix = String(data.display_key || `${normalizedKey.slice(0, 14)}...`);

  await store.creditApiKeyFromClaim(
    {
      txHash: claimTx,
      keyHash,
      payerAddress: payer,
      amountMicroUsdc: credits,
      claimedAt: new Date().toISOString(),
    },
    keyPrefix
  );

  const record = await store.getApiKey(keyHash);
  if (!record) {
    return { ok: false, reason: "api_key_provision_failed" };
  }
  return { ok: true, keyHash, record, provisioned: true };
}
