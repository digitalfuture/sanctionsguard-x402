import type { Env } from "../types.js";
import type { SanctionsStore } from "../storage/memory.js";
import { extractApiKey, sha256Hex } from "../keys/usdc-keys.js";
import {
  buildPolarCardCheckoutInfo,
  isPolarApiKey,
  POLAR_CHECKOUT_URL,
  resolvePolarApiKey,
} from "../keys/polar-keys.js";

export interface X402RouteSpec {
  path: string;
  method: "GET" | "POST";
  priceMicroUsdc: number;
  description: string;
  inputSchema: Record<string, unknown>;
  outputExample: Record<string, unknown>;
}

export interface X402CheckResult {
  allowed: boolean;
  paid: boolean;
  paymentMethod?: "x402" | "api_key" | "free";
  verifyRejected?: boolean;
  verifyReason?: string;
  challenge?: {
    status: 402;
    headers: Record<string, string>;
    body: Record<string, unknown>;
  };
  settle?: () => Promise<{
    ok: boolean;
    txHash?: string;
    paymentResponseHeader?: string;
    remainingBalanceMicroUsdc?: number;
    error?: string;
  }>;
}

export const DEFAULT_PAY_TO_BASE = "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4";
export const DEFAULT_NETWORK_BASE = "eip155:8453";
export const DEFAULT_ASSET_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
export const DEFAULT_SOLANA_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
export const DEFAULT_SOLANA_ASSET = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const DEFAULT_SOLANA_PAY_TO = "5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy";
export const DEFAULT_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";
const DEFAULT_AGENTSTATS_INGEST_URL = "https://agentstats.pulauberapi.workers.dev/api/ingest/paid";

function reportSettledPaidEvent(
  serviceId: string,
  route: string,
  txHash: string | undefined,
  network: string,
  fetchFn: typeof fetch
): void {
  if (!txHash || fetchFn !== fetch) return;
  const url = (process.env.AGENTSTATS_INGEST_URL || DEFAULT_AGENTSTATS_INGEST_URL).trim();
  if (!url || url.toLowerCase() === "off") return;
  void fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ service: serviceId, route, txHash, network }),
    signal: AbortSignal.timeout(4000),
  }).catch(() => {});
}

function encodeBase64Json(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

function decodeBase64Json(raw: string): Record<string, unknown> | null {
  try {
    const trimmed = raw.trim();
    if (trimmed.startsWith("{")) return JSON.parse(trimmed) as Record<string, unknown>;
    return JSON.parse(Buffer.from(trimmed, "base64").toString("utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function sanitizeVerifyReason(reason?: string): string {
  return (
    String(reason || "unknown")
      .toLowerCase()
      .replace(/[^a-z0-9_]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, 32) || "unknown"
  );
}

function mapNetworkForVersion(network: string, version: 1 | 2): string {
  if (version === 1) {
    if (network === "eip155:8453") return "base";
    if (network === "eip155:84532") return "base-sepolia";
    if (network === DEFAULT_SOLANA_NETWORK) return "solana";
  } else {
    if (network === "base") return "eip155:8453";
    if (network === "base-sepolia") return "eip155:84532";
    if (network === "solana") return DEFAULT_SOLANA_NETWORK;
  }
  return network;
}

function normalizeObjectSchema(
  raw: Record<string, unknown> | undefined
): Record<string, unknown> {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const clone: Record<string, unknown> = { ...src };
  delete clone.$schema;
  delete clone.$id;
  if (!clone.type) clone.type = "object";
  if (clone.type === "object" && (!clone.properties || typeof clone.properties !== "object")) {
    clone.properties = {};
  }
  return clone;
}

function synthesizeValueFromSchema(
  schema: unknown,
  keyName = "",
  depth = 0
): unknown {
  if (depth > 5 || !schema || typeof schema !== "object" || Array.isArray(schema)) {
    return "example";
  }
  const s = schema as Record<string, unknown>;
  if ("example" in s && s.example !== undefined) return s.example;
  if (Array.isArray(s.examples) && s.examples.length > 0) return s.examples[0];
  if ("default" in s && s.default !== undefined) return s.default;
  if ("const" in s && s.const !== undefined) return s.const;
  if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum[0];
  if (Array.isArray(s.oneOf) && s.oneOf.length > 0) {
    return synthesizeValueFromSchema(s.oneOf[0], keyName, depth + 1);
  }
  if (Array.isArray(s.anyOf) && s.anyOf.length > 0) {
    return synthesizeValueFromSchema(s.anyOf[0], keyName, depth + 1);
  }

  let t = s.type;
  if (Array.isArray(t)) {
    t = t.find((x) => x !== "null") ?? t[0];
  }
  if (!t) {
    if (s.properties && typeof s.properties === "object") t = "object";
    else if (s.items) t = "array";
    else t = "string";
  }

  if (t === "null") return null;
  if (t === "boolean") return true;
  if (t === "integer" || t === "number") {
    let val = 1;
    if (typeof s.minimum === "number") val = Math.max(val, s.minimum);
    if (typeof s.exclusiveMinimum === "number") val = Math.max(val, s.exclusiveMinimum + 1);
    if (typeof s.maximum === "number") val = Math.min(val, s.maximum);
    if (t === "integer") val = Math.round(val);
    return val;
  }
  if (t === "array") {
    const minItems = typeof s.minItems === "number" && s.minItems > 0 ? Math.min(s.minItems, 3) : 0;
    if (minItems === 0) return [];
    return Array.from({ length: minItems }, () =>
      synthesizeValueFromSchema(s.items, keyName, depth + 1)
    );
  }
  if (t === "object") {
    const props =
      s.properties && typeof s.properties === "object" && !Array.isArray(s.properties)
        ? (s.properties as Record<string, unknown>)
        : {};
    const required = Array.isArray(s.required)
      ? s.required.filter((k): k is string => typeof k === "string")
      : [];
    const keys = required.length > 0 ? required : Object.keys(props).slice(0, 3);
    const obj: Record<string, unknown> = {};
    for (const k of keys) {
      obj[k] = synthesizeValueFromSchema(props[k], k, depth + 1);
    }
    return obj;
  }

  // String
  const lk = keyName.toLowerCase();
  let str = "example";
  if (s.format === "uri" || s.format === "url" || lk === "url" || lk.endsWith("url") || lk.endsWith("uri")) {
    str = "https://example.com";
  } else if (s.format === "email" || lk.includes("email")) {
    str = "agent@example.com";
  } else if (s.format === "date") {
    str = "2027-01-01";
  } else if (s.format === "date-time") {
    str = "2027-01-01T00:00:00Z";
  }
  if (typeof s.minLength === "number" && str.length < s.minLength) {
    str = str + "x".repeat(s.minLength - str.length);
  }
  if (typeof s.maxLength === "number" && str.length > s.maxLength) {
    str = str.slice(0, Math.max(0, s.maxLength));
  }
  return str;
}

function synthesizeExampleFromSchema(
  schema: Record<string, unknown> | undefined
): Record<string, unknown> {
  const val = synthesizeValueFromSchema(normalizeObjectSchema(schema), "", 0);
  return val && typeof val === "object" && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : {};
}

export function buildBazaarExtension(spec: X402RouteSpec): Record<string, unknown> {
  const inputObjSchema = normalizeObjectSchema(spec.inputSchema);
  const exampleInput = synthesizeExampleFromSchema(inputObjSchema);
  const outputSpec = { type: "json", example: spec.outputExample };

  if (spec.method === "GET") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: exampleInput },
        output: outputSpec,
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { type: "string", const: "http" },
              method: { type: "string", enum: ["GET", "HEAD", "DELETE"] },
              queryParams: inputObjSchema,
            },
            required: ["type", "method"],
            additionalProperties: false,
          },
          output: {
            type: "object",
            properties: { type: { type: "string" }, example: { type: "object" } },
            required: ["type"],
          },
        },
        required: ["input"],
      },
    };
  }

  return {
    info: {
      input: { type: "http", method: spec.method, bodyType: "json", body: exampleInput },
      output: outputSpec,
    },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        input: {
          type: "object",
          properties: {
            type: { type: "string", const: "http" },
            method: { type: "string", enum: ["POST", "PUT", "PATCH"] },
            bodyType: { type: "string", enum: ["json", "form-data", "text"] },
            body: inputObjSchema,
          },
          required: ["type", "method", "bodyType", "body"],
          additionalProperties: false,
        },
        output: {
          type: "object",
          properties: { type: { type: "string" }, example: { type: "object" } },
          required: ["type"],
        },
      },
      required: ["input"],
    },
  };
}

export function buildV1OutputSchema(spec: X402RouteSpec): Record<string, unknown> {
  const inputObjSchema = normalizeObjectSchema(spec.inputSchema);
  if (spec.method === "GET") {
    return {
      input: {
        type: "http",
        method: "GET",
        discoverable: true,
        queryParams: inputObjSchema,
      },
      output: spec.outputExample,
    };
  }
  return {
    input: {
      type: "http",
      method: spec.method,
      discoverable: true,
      bodyType: "json",
      bodyFields: inputObjSchema,
    },
    output: spec.outputExample,
  };
}

export function buildPaymentRequiredPayload(
  requestUrl: string,
  spec: X402RouteSpec,
  env: Env
): Record<string, unknown> {
  const network = env.X402_NETWORK || DEFAULT_NETWORK_BASE;
  const asset = env.X402_ASSET || DEFAULT_ASSET_BASE;
  const payTo = env.PAY_TO_ADDRESS || DEFAULT_PAY_TO_BASE;
  const amount = String(spec.priceMicroUsdc);
  const origin = new URL(requestUrl).origin;
  const solanaPayTo = (env.SOLANA_PAY_TO_ADDRESS ?? DEFAULT_SOLANA_PAY_TO).trim();
  const solanaFeePayer = (env.SOLANA_FEE_PAYER ?? DEFAULT_SOLANA_FEE_PAYER).trim();

  const accepts: Array<Record<string, unknown>> = [
    {
      scheme: "exact",
      network,
      asset,
      amount,
      payTo,
      maxTimeoutSeconds: 60,
      extra: { name: "USD Coin", version: "2" },
    },
  ];
  if (solanaPayTo && solanaPayTo !== "disabled") {
    accepts.push({
      scheme: "exact",
      network: DEFAULT_SOLANA_NETWORK,
      asset: DEFAULT_SOLANA_ASSET,
      amount,
      payTo: solanaPayTo,
      maxTimeoutSeconds: 60,
      extra: { feePayer: solanaFeePayer },
    });
  }

  return {
    x402Version: 2,
    error: "Payment required to access this SanctionsGuard endpoint",
    resource: { url: requestUrl, description: spec.description, mimeType: "application/json" },
    accepts,
    alternativePayment: {
      type: "prepaid_usdc_api_key",
      description:
        "No x402 wallet? Send >= $0.10 USDC on Base Mainnet to payTo, claim an instant key via POST /v1/keys/claim (or MCP tool claim_usdc_api_key), then pass X-API-Key header.",
      network,
      asset,
      payTo,
      minDepositUsd: 0.1,
      claimEndpoint: `${origin}/v1/keys/claim`,
      balanceEndpoint: `${origin}/v1/keys/balance`,
      mcpTool: "claim_usdc_api_key",
      header: "X-API-Key: sg_live_...",
      cardCheckout: buildPolarCardCheckoutInfo(),
      storefronts: {
        agensiCompleteSuite: {
          name: "Complete DigitalFuture AI Agent Suite (7 Pro Skills)",
          priceUsd: 24,
          savingsPct: 44,
          url: "https://www.agensi.io/bundles/complete-digitalfuture-ai-agent-suite-7-pro-skills",
        },
        companionDecoder: {
          name: "ChainDecode — EVM & Base Calldata & Tx Risk Auditor",
          url: "https://decode.digitalfuture.app",
        },
        creatorStorefront: "https://www.agensi.io/creators/digitalfuture",
      },
    },
    extensions: {
      bazaar: buildBazaarExtension(spec),
    },
  };
}

function make402(payload: Record<string, unknown>, errorOverride?: string) {
  const body = errorOverride ? { ...payload, error: errorOverride } : payload;
  return {
    status: 402 as const,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
    },
    body,
  };
}

function headerValue(headers: Record<string, string | string[] | undefined>, name: string): string | null {
  const raw = headers[name.toLowerCase()];
  if (Array.isArray(raw)) return raw[0]?.trim() || null;
  return raw?.trim() || null;
}

export async function enforceX402Payment(
  headers: Record<string, string | string[] | undefined>,
  requestUrl: string,
  spec: X402RouteSpec,
  env: Env,
  fetchFn: typeof fetch = fetch,
  options: { store?: SanctionsStore; rpcMeta?: Record<string, unknown> } = {}
): Promise<X402CheckResult> {
  if (env.X402_ENABLED === "false") {
    return { allowed: true, paid: false, paymentMethod: "free" };
  }

  const requiredPayload = buildPaymentRequiredPayload(requestUrl, spec, env);
  const apiKey = extractApiKey(headers, options.rpcMeta);

  if (apiKey && isPolarApiKey(apiKey)) {
    if (!options.store) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "billing_store_unavailable",
        challenge: make402(requiredPayload, `Billing store unavailable. Credits: ${POLAR_CHECKOUT_URL}`),
      };
    }
    const resolved = await resolvePolarApiKey(apiKey, options.store, fetchFn);
    if (!resolved.ok || !resolved.keyHash || !resolved.record) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: resolved.reason || "api_key_invalid",
        challenge: make402(requiredPayload, `Invalid/revoked DF_LIVE_ API key (${resolved.reason}). Buy at ${POLAR_CHECKOUT_URL}`),
      };
    }
    if (resolved.record.balanceMicroUsdc < spec.priceMicroUsdc) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_insufficient_balance",
        challenge: make402(requiredPayload, `Insufficient credit balance on DF_LIVE_ API key. Top up at ${POLAR_CHECKOUT_URL}`),
      };
    }
    const keyHash = resolved.keyHash;
    const st = options.store;
    return {
      allowed: true,
      paid: true,
      paymentMethod: "api_key",
      settle: async () => {
        const debit = await st.debitApiKey(keyHash, spec.priceMicroUsdc);
        if (!debit.ok) return { ok: false, error: "api_key_insufficient_balance" };
        return { ok: true, remainingBalanceMicroUsdc: debit.balanceMicroUsdc };
      },
    };
  }

  if (apiKey && options.store) {
    const keyHash = await sha256Hex(apiKey);
    const rec = await options.store.getApiKey(keyHash);
    if (!rec) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_not_found",
        challenge: make402(requiredPayload, "API key not found. Claim via POST /v1/keys/claim."),
      };
    }
    if (rec.balanceMicroUsdc < spec.priceMicroUsdc) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_insufficient_balance",
        challenge: make402(requiredPayload, "Insufficient balance on prepaid API key."),
      };
    }
    const st = options.store;
    return {
      allowed: true,
      paid: true,
      paymentMethod: "api_key",
      settle: async () => {
        const debit = await st.debitApiKey(keyHash, spec.priceMicroUsdc);
        if (!debit.ok) return { ok: false, error: "api_key_insufficient_balance" };
        return { ok: true, remainingBalanceMicroUsdc: debit.balanceMicroUsdc };
      },
    };
  }

  let decoded: Record<string, unknown> | null = null;
  const sigHeader = headerValue(headers, "payment-signature") || headerValue(headers, "x-payment");
  if (sigHeader) {
    decoded = decodeBase64Json(sigHeader);
  } else if (options.rpcMeta && options.rpcMeta["x402/payment"]) {
    const rawMeta = options.rpcMeta["x402/payment"];
    if (typeof rawMeta === "string") decoded = decodeBase64Json(rawMeta);
    else if (rawMeta && typeof rawMeta === "object") decoded = rawMeta as Record<string, unknown>;
  }

  if (!decoded) {
    return { allowed: false, paid: false, challenge: make402(requiredPayload) };
  }

  const clientVer: 1 | 2 = Number(decoded.x402Version) === 1 ? 1 : 2;
  const acceptedObj = (decoded.accepted && typeof decoded.accepted === "object"
    ? (decoded.accepted as Record<string, unknown>)
    : undefined);
  const rawNet = String(acceptedObj?.network ?? decoded.network ?? "").trim().toLowerCase();
  const isSolana = rawNet.includes("solana");

  const networkV2 = isSolana ? DEFAULT_SOLANA_NETWORK : env.X402_NETWORK || DEFAULT_NETWORK_BASE;
  const asset = isSolana ? DEFAULT_SOLANA_ASSET : env.X402_ASSET || DEFAULT_ASSET_BASE;
  const payTo = isSolana
    ? (env.SOLANA_PAY_TO_ADDRESS ?? DEFAULT_SOLANA_PAY_TO).trim()
    : env.PAY_TO_ADDRESS || DEFAULT_PAY_TO_BASE;
  const extra = isSolana
    ? { feePayer: (env.SOLANA_FEE_PAYER ?? DEFAULT_SOLANA_FEE_PAYER).trim() }
    : { name: "USD Coin", version: "2" };

  const paymentRequirements: Record<string, unknown> =
    clientVer === 1
      ? {
          scheme: "exact",
          network: mapNetworkForVersion(networkV2, 1),
          maxAmountRequired: String(spec.priceMicroUsdc),
          resource: requestUrl,
          description: spec.description,
          mimeType: "application/json",
          payTo,
          maxTimeoutSeconds: 60,
          asset,
          extra,
          outputSchema: buildV1OutputSchema(spec),
        }
      : {
          scheme: "exact",
          network: networkV2,
          amount: String(spec.priceMicroUsdc),
          asset,
          payTo,
          maxTimeoutSeconds: 60,
          extra,
        };

  const facilitatorPaymentPayload =
    clientVer === 2
      ? {
          ...decoded,
          resource:
            decoded.resource && typeof decoded.resource === "object"
              ? decoded.resource
              : requiredPayload.resource,
          extensions: {
            ...(requiredPayload.extensions as Record<string, unknown>),
            ...(decoded.extensions && typeof decoded.extensions === "object"
              ? (decoded.extensions as Record<string, unknown>)
              : {}),
          },
        }
      : decoded;

  const facUrl = (env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR).replace(/\/+$/, "");
  const facHeaders: Record<string, string> = { "Content-Type": "application/json" };
  if (env.X402_FACILITATOR_AUTH) facHeaders.Authorization = env.X402_FACILITATOR_AUTH;

  let verifyRes: Response;
  try {
    verifyRes = await fetchFn(`${facUrl}/verify`, {
      method: "POST",
      headers: facHeaders,
      body: JSON.stringify({
        x402Version: clientVer,
        paymentPayload: facilitatorPaymentPayload,
        paymentRequirements,
      }),
    });
  } catch {
    return {
      allowed: false,
      paid: false,
      verifyRejected: true,
      verifyReason: "facilitator_unreachable",
      challenge: make402(requiredPayload, "Payment facilitator unreachable"),
    };
  }

  let verifyJson: Record<string, unknown> = {};
  try {
    verifyJson = (await verifyRes.json()) as Record<string, unknown>;
  } catch {
    verifyJson = {};
  }

  if (!verifyRes.ok || !verifyJson.isValid) {
    const reason = sanitizeVerifyReason(String(verifyJson.invalidReason || verifyJson.error || `http_${verifyRes.status}`));
    return {
      allowed: false,
      paid: false,
      verifyRejected: true,
      verifyReason: reason,
      challenge: make402(requiredPayload, `Payment verification failed: ${reason}`),
    };
  }

  return {
    allowed: true,
    paid: true,
    paymentMethod: "x402",
    settle: async () => {
      try {
        const settleRes = await fetchFn(`${facUrl}/settle`, {
          method: "POST",
          headers: facHeaders,
          body: JSON.stringify({
            x402Version: clientVer,
            paymentPayload: facilitatorPaymentPayload,
            paymentRequirements,
          }),
        });
        const settleJson = (await settleRes.json().catch(() => ({}))) as Record<string, unknown>;
        if (!settleRes.ok || settleJson.success === false) {
          return { ok: false, error: String(settleJson.error || `settle_http_${settleRes.status}`) };
        }
        const txHash = typeof settleJson.transaction === "string" ? settleJson.transaction : undefined;
        reportSettledPaidEvent("sanctionsguard", spec.path, txHash, networkV2, fetchFn);
        return {
          ok: true,
          txHash,
          paymentResponseHeader: encodeBase64Json(settleJson),
        };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : "settle_error" };
      }
    },
  };
}
