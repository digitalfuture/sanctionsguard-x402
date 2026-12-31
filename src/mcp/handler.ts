import type { Env, ScreenBatchInput, ScreenEntityInput, ScreenWalletInput, WalletRiskInput } from "../types.js";
import type { SanctionsStore } from "../storage/memory.js";
import type { SanctionsIndex } from "../engine/matcher.js";
import type { ThreatIntelIndex } from "../engine/threat-intel.js";
import { assessWalletRisk } from "../engine/onchain.js";
import { enforceX402Payment, sanitizeVerifyReason, type X402RouteSpec } from "../x402/middleware.js";
import { claimUsdcApiKey, lookupApiKeyBalance } from "../keys/usdc-keys.js";
import { isPolarApiKey, POLAR_CHECKOUT_URL, resolvePolarApiKey } from "../keys/polar-keys.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

/**
 * Strictly follows AGENTS.md Section 6 (TDQS 4.5+ / Grade A from Day 1):
 * - 100% snake_case verb_noun naming across all 7 tools
 * - Top-level title + full annotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint)
 * - Clear output format and error behavior descriptions
 * - Rich inputSchema property descriptions, constraints & examples
 */
export const MCP_TOOLS = [
  {
    name: "get_sanctionsguard_info",
    title: "Get SanctionsGuard Info & Pricing",
    description:
      "Free read-only discovery tool returning SanctionsGuard capabilities, covered official government sanctions lists (OFAC SDN, UN Consolidated, EU FSF, UK FCDO), dual-rail x402 USDC pricing, Polar.sh card checkout URL, and live index counts. Returns JSON object; never fails on valid empty input.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: {
      title: "Get SanctionsGuard Info & Pricing",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "get_sanctions_sources",
    title: "Get Live Sanctions Feed Status",
    description:
      "Free read-only tool returning entity counts, extracted crypto-wallet counts, dataset SHA-256 digest, refresh timestamps, and health status for all 4 official feeds (OFAC, UN, EU, UK). Returns JSON summary; never fails.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: {
      title: "Get Live Sanctions Feed Status",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "screen_sanctions_entity",
    title: "Screen Entity or Person Against Sanctions",
    description:
      "Paid ($0.01 USDC via x402 or X-API-Key). Fuzzy-screens a person, company, vessel, or aircraft name against OFAC SDN, UN Consolidated, EU FSF, and UK FCDO lists using Jaro-Winkler + token Jaccard matching. Returns JSON { query, verdict (MATCH|POSSIBLE_MATCH|CLEAR), riskScore (0-100), highestScore, matches[], receipt }. Returns HTTP 402 if unpaid or error JSON (never charged) on empty name.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        name: {
          type: "string",
          description: "Full name of individual, company, vessel, or alias to screen (e.g. 'Tornado Cash').",
        },
        lists: {
          type: "array",
          items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] },
          description: "Optional subset of lists to check. Defaults to all 4 lists.",
        },
        entityType: {
          type: "string",
          enum: ["any", "individual", "entity", "vessel", "aircraft"],
          description: "Optional filter by entity type (default 'any').",
        },
        threshold: {
          type: "number",
          minimum: 0.5,
          maximum: 1.0,
          description: "Fuzzy match score threshold between 0.50 and 1.00 (default 0.80).",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description: "Maximum number of matched records to return (default 10).",
        },
      },
    },
    annotations: {
      title: "Screen Entity or Person Against Sanctions",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "screen_crypto_wallet",
    title: "Screen Crypto Wallet Against OFAC/UN Sanctions",
    description:
      "Paid ($0.01 USDC via x402 or X-API-Key). Performs exact O(1) lookup of a cryptocurrency wallet address (EVM/ETH/Base, BTC, TRX, SOL, LTC, etc.) against extracted official OFAC/UN sanctioned digital currency addresses plus ScamSniffer phishing/drainer threat intel. Returns JSON { address, detectedChain, verdict (MATCH|CLEAR), riskScore (0|100), matches[], threatIntelHits?, receipt }. Returns HTTP 402 if unpaid or error JSON (never charged) on invalid address.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        address: {
          type: "string",
          description: "Cryptocurrency wallet address (>= 20 chars, e.g. '0x8589427373D6D84E98730D7795D8f6f8731FDA16').",
        },
        chain: {
          type: "string",
          description: "Optional chain hint (e.g. 'ETH', 'BASE', 'BTC', 'TRX', 'SOL'). Auto-detected if omitted.",
        },
        lists: {
          type: "array",
          items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] },
          description: "Optional subset of lists to check. Defaults to all 4 lists.",
        },
      },
    },
    annotations: {
      title: "Screen Crypto Wallet Against OFAC/UN Sanctions",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "assess_wallet_risk",
    title: "Assess Pre-Flight Crypto Wallet Risk (Level 1.5 AML)",
    description:
      "Paid ($0.02 USDC via x402 or X-API-Key). Level 1.5 pre-flight wallet AML & risk check combining OFAC/UN/EU/UK sanctions, ScamSniffer phishing/drainer blacklist, live public RPC telemetry (EOA vs contract vs EIP-7702 delegation, outgoing nonce, native balance), and Solana 1-hop counterparty screening. Returns JSON { address, detectedChain, verdict (BLOCK|REVIEW|CAUTION|ALLOW), riskLevel, riskScore (0-100), recommendation, sanctions, threatIntel, onchain, signals[], receipt }. Returns HTTP 402 if unpaid or error JSON (never charged) on invalid address.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        address: {
          type: "string",
          description: "Cryptocurrency wallet address to risk-score (>= 20 chars, e.g. '0x09E9519dC2b8492E5A272945e15d70199B8aF6B4' or Solana pubkey).",
        },
        chain: {
          type: "string",
          description: "Optional primary chain hint ('ETH', 'BASE', 'ARB', 'OPT', 'POLYGON', 'SOL'). Auto-detected if omitted.",
        },
        chains: {
          type: "array",
          items: { type: "string", enum: ["ETH", "BASE", "ARB", "OPT", "POLYGON", "SOL"] },
          description: "Optional list of EVM chains to inspect via public RPC (default ['ETH', 'BASE']).",
        },
        lists: {
          type: "array",
          items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] },
          description: "Optional subset of official sanctions lists to check. Defaults to all 4 lists.",
        },
        includeOnchain: {
          type: "boolean",
          description: "Set false for offline-only sanctions + ScamSniffer evaluation (default true).",
        },
        checkCounterparties: {
          type: "boolean",
          description: "Inspect recent Solana 1-hop counterparties against sanctions & threat intel (default true).",
        },
      },
    },
    annotations: {
      title: "Assess Pre-Flight Crypto Wallet Risk (Level 1.5 AML)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "screen_sanctions_batch",
    title: "Batch Screen Entities and Wallets (up to 50)",
    description:
      "Paid ($0.05 USDC via x402 or X-API-Key). Screens up to 50 mixed entities and cryptocurrency wallets in a single request and returns aggregate counts plus one audit receipt. Returns JSON { total, matchCount, possibleMatchCount, clearCount, results[], receipt }. Returns HTTP 402 if unpaid or error JSON (never charged) if items is empty or > 50.",
    inputSchema: {
      type: "object",
      required: ["items"],
      properties: {
        items: {
          type: "array",
          minItems: 1,
          maxItems: 50,
          description: "Array of 1 to 50 screening objects: { type: 'entity'|'wallet', query: string, chain?, entityType?, threshold?, lists? }.",
          items: {
            type: "object",
            required: ["type", "query"],
            properties: {
              type: { type: "string", enum: ["entity", "wallet"] },
              query: { type: "string" },
              chain: { type: "string" },
              entityType: { type: "string", enum: ["any", "individual", "entity", "vessel", "aircraft"] },
              threshold: { type: "number", minimum: 0.5, maximum: 1.0 },
              lists: { type: "array", items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] } },
            },
          },
        },
      },
    },
    annotations: {
      title: "Batch Screen Entities and Wallets (up to 50)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description:
      "Free tool to verify a Base Mainnet USDC transfer (>= $0.10) to SanctionsGuard PAY_TO_ADDRESS and issue or top up a prepaid X-API-Key (sg_live_...). Returns JSON with apiKey, balanceMicroUsdc, and balanceUsd; returns isError=true on invalid, missing, or already-claimed txHash.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: {
          type: "string",
          description: "Base Mainnet USDC Transfer transaction hash (0x + 64 hex chars, e.g. '0xabc...').",
        },
        apiKey: {
          type: "string",
          description: "Optional existing sg_live_... key to top up instead of generating a new key.",
        },
      },
    },
    annotations: {
      title: "Claim Prepaid Base USDC API Key",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "get_api_key_balance",
    title: "Get API Key Credit Balance",
    description:
      "Free read-only tool to inspect remaining micro-USD balance, total deposits, and call count for a prepaid sg_live_... (USDC) or DF_LIVE_-... (Polar.sh card) API key. Returns JSON balance summary; returns isError=true if the key is missing, invalid, or revoked.",
    inputSchema: {
      type: "object",
      required: ["apiKey"],
      properties: {
        apiKey: {
          type: "string",
          description: "Prepaid API key starting with 'sg_live_' or 'DF_LIVE_' (e.g. 'DF_LIVE_-XXXX-XXXX').",
        },
      },
    },
    annotations: {
      title: "Get API Key Credit Balance",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
];

export async function handleMcpJsonRpc(
  body: JsonRpcRequest,
  headers: Record<string, string | string[] | undefined>,
  origin: string,
  env: Env,
  store: SanctionsStore,
  index: SanctionsIndex,
  threatIntel: ThreatIntelIndex,
  routeSpecs: Record<string, X402RouteSpec>,
  fetchFn: typeof fetch = fetch
): Promise<{ status: number; body: Record<string, unknown> }> {
  const id = body.id ?? null;
  const method = body.method;

  if (method === "initialize") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "SanctionsGuard", version: env.APP_VERSION || "0.2.0" },
        },
      },
    };
  }

  if (method === "notifications/initialized" || method === "ping") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
  }

  if (method === "tools/list") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } } };
  }

  if (method !== "tools/call") {
    return {
      status: 200,
      body: { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } },
    };
  }

  const params = body.params || {};
  const toolName = String(params.name || "");
  const args = (params.arguments && typeof params.arguments === "object"
    ? (params.arguments as Record<string, unknown>)
    : {}) as Record<string, unknown>;
  const rpcMeta =
    params._meta && typeof params._meta === "object" ? (params._meta as Record<string, unknown>) : undefined;

  if (toolName === "get_sanctionsguard_info") {
    await store.recordMetric("/mcp:get_sanctionsguard_info", "free");
    const status = index.getSourcesStatus();
    const ti = threatIntel.getStatus();
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  service: "SanctionsGuard",
                  version: env.APP_VERSION || "0.2.0",
                  endpoint: origin,
                  brandPortal: "https://digitalfuture.cloud.run",
                  coveredLists: ["OFAC SDN", "UN Consolidated", "EU FSF", "UK FCDO"],
                  threatIntelSources: ti.sources.map((s) => `${s.name} (${s.count})`),
                  totalEntities: status.totalEntities,
                  totalWallets: status.totalWallets,
                  threatIntelAddresses: ti.totalAddresses,
                  datasetDigest: status.datasetDigest,
                  threatIntelDigest: ti.digest,
                  pricingUsd: {
                    screen_sanctions_entity: 0.01,
                    screen_crypto_wallet: 0.01,
                    assess_wallet_risk: 0.02,
                    screen_sanctions_batch: 0.05,
                  },
                  paymentRails: {
                    x402BaseUsdc: env.PAY_TO_ADDRESS || "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4",
                    x402SolanaUsdc: env.SOLANA_PAY_TO_ADDRESS || "5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy",
                    polarCardCheckout: POLAR_CHECKOUT_URL,
                  },
                  companionServices: {
                    chainDecode: "https://chaindecode.pulauberapi.workers.dev",
                    filingFeed: "https://filingfeed.pulauberapi.workers.dev",
                    agentGuard: "https://agentguard.pulauberapi.workers.dev",
                  },
                },
                null,
                2
              ),
            },
          ],
        },
      },
    };
  }

  if (toolName === "get_sanctions_sources") {
    await store.recordMetric("/mcp:get_sanctions_sources", "free");
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                { ...index.getSourcesStatus(), threatIntel: threatIntel.getStatus() },
                null,
                2
              ),
            },
          ],
        },
      },
    };
  }

  if (toolName === "claim_usdc_api_key") {
    const claim = await claimUsdcApiKey(
      { txHash: String(args.txHash || ""), apiKey: typeof args.apiKey === "string" ? args.apiKey : undefined },
      env,
      store,
      fetchFn
    );
    await store.recordMetric("/mcp:claim_usdc_api_key", claim.ok ? "free" : "error");
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: { isError: !claim.ok, content: [{ type: "text", text: JSON.stringify(claim, null, 2) }] },
      },
    };
  }

  if (toolName === "get_api_key_balance") {
    const key = String(args.apiKey || "").trim();
    if (key && isPolarApiKey(key)) await resolvePolarApiKey(key, store, fetchFn);
    const bal = await lookupApiKeyBalance(key || null, store);
    await store.recordMetric("/mcp:get_api_key_balance", bal.ok ? "free" : "error");
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: { isError: !bal.ok, content: [{ type: "text", text: JSON.stringify(bal.data, null, 2) }] },
      },
    };
  }

  const toolRouteMap: Record<string, { route: string; run: () => unknown | Promise<unknown> }> = {
    screen_sanctions_entity: {
      route: "/v1/screen/entity",
      run: () => index.screenEntity(args as unknown as ScreenEntityInput),
    },
    screen_crypto_wallet: {
      route: "/v1/screen/wallet",
      run: () => {
        const wInput = args as unknown as ScreenWalletInput;
        const wRes = index.screenWallet(wInput);
        const tiHits = threatIntel.checkAddress(wInput.address);
        return tiHits.length > 0 ? { ...wRes, threatIntelHits: tiHits } : wRes;
      },
    },
    assess_wallet_risk: {
      route: "/v1/screen/wallet/risk",
      run: () => assessWalletRisk(args as unknown as WalletRiskInput, index, threatIntel, env, fetchFn),
    },
    screen_sanctions_batch: {
      route: "/v1/screen/batch",
      run: () => index.screenBatch(args as unknown as ScreenBatchInput),
    },
  };

  const target = toolRouteMap[toolName];
  if (!target) {
    return {
      status: 200,
      body: { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown tool: ${toolName}` } },
    };
  }

  const spec = routeSpecs[target.route];
  const metricKey = `/mcp:${toolName}`;
  const pay = await enforceX402Payment(headers, `${origin}${target.route}`, spec, env, fetchFn, {
    store,
    rpcMeta,
  });

  if (!pay.allowed) {
    if (pay.verifyRejected) {
      await store.recordMetric(`${metricKey}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`, "error");
    } else {
      await store.recordMetric(metricKey, "challenge_402");
    }
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: JSON.stringify(pay.challenge?.body || { error: "Payment required" }, null, 2) }],
          _meta: { "x402/paymentRequired": pay.challenge?.body },
        },
      },
    };
  }

  let output: unknown;
  try {
    output = await target.run();
  } catch (err) {
    await store.recordMetric(metricKey, "error");
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({ error: err instanceof Error ? err.message : "Screening failed", charged: false }),
            },
          ],
        },
      },
    };
  }

  if (pay.paid && pay.settle) {
    const settled = await pay.settle();
    if (!settled.ok) {
      await store.recordMetric(metricKey, "error");
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: JSON.stringify({ error: settled.error || "Settlement failed" }) }] },
        },
      };
    }
    await store.recordMetric(metricKey, "paid", spec.priceMicroUsdc);
  } else {
    await store.recordMetric(metricKey, "free");
  }

  return {
    status: 200,
    body: {
      jsonrpc: "2.0",
      id,
      result: { content: [{ type: "text", text: JSON.stringify(output, null, 2) }] },
    },
  };
}
