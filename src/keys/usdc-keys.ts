import { createHash, randomBytes } from "node:crypto";
import type { ApiKeyRecord, Env } from "../types.js";
import type { SanctionsStore } from "../storage/memory.js";
import { isPolarApiKey } from "./polar-keys.js";

const BASE_USDC_CONTRACT = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const DEFAULT_BASE_RPC = "https://mainnet.base.org";
const MIN_CLAIM_MICRO_USDC = 100_000;
const KEY_PREFIX_TOKEN = "sg_live_";

export async function sha256Hex(input: string): Promise<string> {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

function generateApiKey(): string {
  return `${KEY_PREFIX_TOKEN}${randomBytes(18).toString("hex")}`;
}

export function extractApiKey(
  headers: Record<string, string | string[] | undefined>,
  rpcMeta?: Record<string, unknown>
): string | null {
  const getHeader = (name: string): string => {
    const val = headers[name.toLowerCase()];
    if (Array.isArray(val)) return (val[0] || "").trim();
    return (val || "").trim();
  };

  const xApiKey = getHeader("x-api-key");
  if (xApiKey && (xApiKey.startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(xApiKey))) {
    return xApiKey;
  }

  const auth = getHeader("authorization");
  if (auth && /^bearer\s+/i.test(auth)) {
    const token = auth.replace(/^bearer\s+/i, "").trim();
    if (token.startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(token)) return token;
  }

  if (rpcMeta && typeof rpcMeta === "object") {
    const metaKey = rpcMeta["x-api-key"] ?? rpcMeta["apiKey"] ?? rpcMeta["sanctionsguard/apiKey"];
    if (
      typeof metaKey === "string" &&
      (metaKey.trim().startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(metaKey.trim()))
    ) {
      return metaKey.trim();
    }
  }
  return null;
}

function normalizeTopicAddress(topic: string): string {
  const clean = topic.toLowerCase().replace(/^0x/, "");
  return clean.length < 40 ? "" : `0x${clean.slice(-40)}`;
}

export interface ClaimResult {
  ok: boolean;
  status: number;
  error?: string;
  apiKey?: string;
  toppedUpExistingKey?: boolean;
  keyPrefix?: string;
  txHash?: string;
  payer?: string;
  creditedMicroUsdc?: number;
  creditedUsd?: number;
  balanceMicroUsdc?: number;
  balanceUsd?: number;
  usage?: {
    header: string;
    balanceEndpoint: string;
  };
}

export async function claimUsdcApiKey(
  input: { txHash?: string; apiKey?: string },
  env: Env,
  store: SanctionsStore,
  fetchFn: typeof fetch = fetch
): Promise<ClaimResult> {
  const txHash = String(input.txHash || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(txHash)) {
    return { ok: false, status: 400, error: "Invalid Base Mainnet txHash (expected 0x + 64 hex chars)." };
  }

  const payTo = (env.PAY_TO_ADDRESS || "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4").trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(payTo) || payTo === "0x0000000000000000000000000000000000000000") {
    return { ok: false, status: 500, error: "Server PAY_TO_ADDRESS is not configured." };
  }

  if (await store.getUsdcClaim(txHash)) {
    return { ok: false, status: 409, error: "This Base USDC transaction hash has already been claimed." };
  }

  const rpcUrl = env.BASE_RPC_URL || DEFAULT_BASE_RPC;
  let receipt: { status?: string; logs?: Array<{ address?: string; topics?: string[]; data?: string }> } | null = null;
  try {
    const rpcRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash] }),
    });
    if (!rpcRes.ok) return { ok: false, status: 502, error: `Base RPC error: HTTP ${rpcRes.status}` };
    const rpcJson = (await rpcRes.json()) as { result?: typeof receipt; error?: { message?: string } };
    if (rpcJson.error) return { ok: false, status: 502, error: `Base RPC error: ${rpcJson.error.message || "unknown"}` };
    receipt = rpcJson.result ?? null;
  } catch (err) {
    return { ok: false, status: 502, error: err instanceof Error ? err.message : "Base RPC unreachable" };
  }

  if (!receipt) return { ok: false, status: 404, error: "Transaction receipt not found on Base Mainnet yet." };
  if (receipt.status !== "0x1") return { ok: false, status: 400, error: "Base transaction failed on-chain (status != 0x1)." };

  const usdcContract = (env.X402_ASSET || BASE_USDC_CONTRACT).trim().toLowerCase();
  let totalMicroUsdc = 0n;
  let payer = "";
  for (const log of receipt.logs || []) {
    if ((log.address || "").toLowerCase() !== usdcContract) continue;
    const topics = log.topics || [];
    if (topics.length < 3 || (topics[0] || "").toLowerCase() !== TRANSFER_TOPIC) continue;
    if (normalizeTopicAddress(topics[2]) !== payTo) continue;
    try {
      const value = BigInt(log.data || "0x0");
      if (value > 0n) {
        totalMicroUsdc += value;
        if (!payer) payer = normalizeTopicAddress(topics[1]);
      }
    } catch {
      continue;
    }
  }

  if (totalMicroUsdc <= 0n) {
    return { ok: false, status: 400, error: "No Base Mainnet USDC Transfer event to PAY_TO_ADDRESS found in this transaction." };
  }
  if (totalMicroUsdc < BigInt(MIN_CLAIM_MICRO_USDC)) {
    return { ok: false, status: 400, error: `Transfer amount ($${(Number(totalMicroUsdc) / 1e6).toFixed(6)}) is below minimum $0.10 USDC.` };
  }

  const creditedMicro = Number(totalMicroUsdc);
  const existingKeyArg = typeof input.apiKey === "string" ? input.apiKey.trim() : "";
  let issuedKey: string | undefined;
  let toppedUp = false;
  let keyHash: string;
  let keyPrefix: string;

  if (existingKeyArg && existingKeyArg.startsWith(KEY_PREFIX_TOKEN)) {
    keyHash = await sha256Hex(existingKeyArg);
    const existing = await store.getApiKey(keyHash);
    if (!existing) return { ok: false, status: 404, error: "Provided apiKey was not found. Omit apiKey to issue a new key." };
    toppedUp = true;
    keyPrefix = existing.keyPrefix;
  } else {
    issuedKey = generateApiKey();
    keyHash = await sha256Hex(issuedKey);
    keyPrefix = `${issuedKey.slice(0, 12)}...`;
  }

  const saved = await store.creditApiKeyFromClaim(
    { txHash, keyHash, payerAddress: payer || "unknown", amountMicroUsdc: creditedMicro, claimedAt: new Date().toISOString() },
    keyPrefix
  );
  if (!saved.credited || !saved.key) {
    return { ok: false, status: 409, error: "Transaction hash has already been claimed." };
  }

  return {
    ok: true,
    status: 200,
    ...(issuedKey ? { apiKey: issuedKey } : { toppedUpExistingKey: true }),
    keyPrefix: saved.key.keyPrefix,
    txHash,
    payer: payer || "unknown",
    creditedMicroUsdc: creditedMicro,
    creditedUsd: Number((creditedMicro / 1e6).toFixed(6)),
    balanceMicroUsdc: saved.key.balanceMicroUsdc,
    balanceUsd: Number((saved.key.balanceMicroUsdc / 1e6).toFixed(6)),
    usage: { header: "X-API-Key: sg_live_...", balanceEndpoint: "GET /v1/keys/balance" },
  };
}

export async function lookupApiKeyBalance(
  apiKey: string | null,
  store: SanctionsStore
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> }> {
  if (!apiKey) {
    return { ok: false, status: 401, data: { error: "Missing X-API-Key header (sg_live_... or DF_LIVE_-...)." } };
  }
  const keyHash = await sha256Hex(apiKey.trim());
  const rec: ApiKeyRecord | null = await store.getApiKey(keyHash);
  if (!rec) return { ok: false, status: 404, data: { error: "API key not found." } };
  return {
    ok: true,
    status: 200,
    data: {
      keyPrefix: rec.keyPrefix,
      balanceMicroUsdc: rec.balanceMicroUsdc,
      balanceUsd: Number((rec.balanceMicroUsdc / 1e6).toFixed(6)),
      totalDepositedMicroUsdc: rec.totalDepositedMicroUsdc,
      totalSpentMicroUsdc: rec.totalSpentMicroUsdc,
      callsCount: rec.callsCount,
      createdAt: rec.createdAt,
      lastUsedAt: rec.lastUsedAt,
    },
  };
}
