import http, { type IncomingMessage, type ServerResponse } from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Env, ScreenBatchInput, ScreenEntityInput, ScreenWalletInput, WalletRiskInput } from "./types.js";
import { MemorySanctionsStore, type SanctionsStore } from "./storage/memory.js";
import { SanctionsIndex } from "./engine/matcher.js";
import { ThreatIntelIndex } from "./engine/threat-intel.js";
import { assessWalletRisk } from "./engine/onchain.js";
import { enforceX402Payment, sanitizeVerifyReason, type X402RouteSpec } from "./x402/middleware.js";
import { claimUsdcApiKey, extractApiKey, lookupApiKeyBalance } from "./keys/usdc-keys.js";
import { isPolarApiKey, resolvePolarApiKey } from "./keys/polar-keys.js";
import { handleMcpJsonRpc } from "./mcp/handler.js";
import {
  buildAgentCard,
  buildLlmsTxt,
  buildOpenApiJson,
  buildX402DiscoveryJson,
  renderLandingHtml,
} from "./web/landing.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB JSON body
const REFRESH_INTERVAL_MS = 6 * 60 * 60 * 1000; // 6 hours

export const ROUTE_SPECS: Record<string, X402RouteSpec> = {
  "/v1/screen/entity": {
    path: "/v1/screen/entity",
    method: "POST",
    priceMicroUsdc: 10_000, // $0.01 USDC
    description:
      "Fuzzy-screen an individual, company, vessel, or alias against live OFAC SDN, UN Consolidated, EU FSF & UK FCDO sanctions lists with SHA-256 receipt.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        name: { type: "string" },
        lists: { type: "array", items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] } },
        entityType: { type: "string", enum: ["any", "individual", "entity", "vessel", "aircraft"] },
        threshold: { type: "number", minimum: 0.5, maximum: 1.0 },
        limit: { type: "integer", minimum: 1, maximum: 50 },
      },
    },
    outputExample: { query: "Tornado Cash", verdict: "MATCH", riskScore: 100, highestScore: 1.0, matches: [] },
  },
  "/v1/screen/wallet": {
    path: "/v1/screen/wallet",
    method: "POST",
    priceMicroUsdc: 10_000, // $0.01 USDC
    description:
      "Exact O(1) cryptocurrency wallet screening (EVM/ETH/Base, BTC, TRX, SOL, LTC) against extracted OFAC & UN sanctioned addresses plus ScamSniffer phishing/drainer threat intel.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        address: { type: "string" },
        chain: { type: "string" },
        lists: { type: "array", items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] } },
      },
    },
    outputExample: {
      address: "0x8589427373D6D84E98730D7795D8f6f8731FDA16",
      detectedChain: "EVM",
      verdict: "MATCH",
      riskScore: 100,
    },
  },
  "/v1/screen/wallet/risk": {
    path: "/v1/screen/wallet/risk",
    method: "POST",
    priceMicroUsdc: 20_000, // $0.02 USDC
    description:
      "Level 1.5 pre-flight crypto wallet AML & risk check combining OFAC/UN/EU/UK sanctions, ScamSniffer phishing/drainer blacklist, live public RPC telemetry (EOA/contract/EIP-7702/nonce/balance), and Solana 1-hop counterparty screening.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        address: { type: "string" },
        chain: { type: "string" },
        chains: { type: "array", items: { type: "string", enum: ["ETH", "BASE", "ARB", "OPT", "POLYGON", "SOL"] } },
        lists: { type: "array", items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] } },
        includeOnchain: { type: "boolean" },
        checkCounterparties: { type: "boolean" },
      },
    },
    outputExample: {
      address: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4",
      detectedChain: "EVM",
      verdict: "CAUTION",
      riskLevel: "medium",
      riskScore: 25,
      signals: [],
    },
  },
  "/v1/screen/batch": {
    path: "/v1/screen/batch",
    method: "POST",
    priceMicroUsdc: 50_000, // $0.05 USDC
    description:
      "Batch screen up to 50 mixed entities and cryptocurrency wallets in a single request with aggregate risk summary and SHA-256 compliance receipt.",
    inputSchema: {
      type: "object",
      required: ["items"],
      properties: {
        items: {
          type: "array",
          minItems: 1,
          maxItems: 50,
          items: {
            type: "object",
            required: ["type", "query"],
            properties: {
              type: { type: "string", enum: ["entity", "wallet"] },
              query: { type: "string" },
            },
          },
        },
      },
    },
    outputExample: { total: 2, matchCount: 1, possibleMatchCount: 0, clearCount: 1, results: [] },
  },
};

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE, X-PAYMENT",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-SanctionsGuard-Balance-MicroUsdc",
};

function sendJson(res: ServerResponse, status: number, data: unknown, extraHeaders: Record<string, string> = {}) {
  res.writeHead(status, { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8", ...extraHeaders });
  res.end(JSON.stringify(data, null, 2));
}

function readRawBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("Request body exceeds 2 MB limit."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function getOrigin(req: IncomingMessage, env: Env): string {
  if (env.PUBLIC_ORIGIN) return env.PUBLIC_ORIGIN.replace(/\/+$/, "");
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "localhost:8080");
  const proto = String(req.headers["x-forwarded-proto"] || (host.startsWith("localhost") || host.startsWith("127.") ? "http" : "https"));
  return `${proto}://${host}`;
}

export interface ServerDeps {
  store?: SanctionsStore;
  index?: SanctionsIndex;
  threatIntel?: ThreatIntelIndex;
  fetchFn?: typeof fetch;
  env?: Env;
  autoRefresh?: boolean;
}

function computeStalenessHours(sources: Array<{ lastUpdatedAt: string | null }>): number | null {
  let oldestMs = Infinity;
  for (const s of sources) {
    if (!s.lastUpdatedAt) return null;
    const ms = Date.parse(s.lastUpdatedAt);
    if (!Number.isFinite(ms)) return null;
    if (ms < oldestMs) oldestMs = ms;
  }
  if (!Number.isFinite(oldestMs)) return null;
  return Number(Math.max(0, (Date.now() - oldestMs) / 3_600_000).toFixed(2));
}

export function createSanctionsGuardServer(deps: ServerDeps = {}) {
  const store = deps.store ?? new MemorySanctionsStore();
  const index = deps.index ?? new SanctionsIndex();
  const threatIntel = deps.threatIntel ?? new ThreatIntelIndex();
  const fetchFn = deps.fetchFn ?? fetch;
  const env: Env = deps.env ?? (process.env as unknown as Env);
  const autoRefreshEnabled = Boolean(deps.autoRefresh && env.DISABLE_LIVE_REFRESH !== "true");

  let faviconBuf: Buffer | null = null;
  for (const cand of [path.join(__dirname, "favicon.ico"), path.join(__dirname, "..", "favicon.ico")]) {
    if (fs.existsSync(cand)) {
      faviconBuf = fs.readFileSync(cand);
      break;
    }
  }

  return http.createServer(async (req, res) => {
    const method = (req.method || "GET").toUpperCase();
    const origin = getOrigin(req, env);
    const urlObj = new URL(`${origin}${req.url || "/"}`);
    const pathname = urlObj.pathname;

    if (method === "OPTIONS") {
      res.writeHead(204, CORS_HEADERS);
      res.end();
      return;
    }

    if (method === "GET" && pathname === "/favicon.ico") {
      if (faviconBuf) {
        res.writeHead(200, { ...CORS_HEADERS, "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400" });
        res.end(faviconBuf);
      } else {
        res.writeHead(204, CORS_HEADERS);
        res.end();
      }
      return;
    }

    if (autoRefreshEnabled) {
      index.maybeRefreshInBackground(fetchFn);
      threatIntel.maybeRefreshInBackground(fetchFn);
    }

    if (method === "GET" && pathname === "/") {
      const stats = index.getSourcesStatus();
      const tiStats = threatIntel.getStatus();
      res.writeHead(200, { ...CORS_HEADERS, "Content-Type": "text/html; charset=utf-8" });
      res.end(renderLandingHtml(origin, env, { ...stats, threatIntelCount: tiStats.totalAddresses }));
      return;
    }

    if (method === "GET" && pathname === "/health") {
      const status = index.getSourcesStatus();
      const ti = threatIntel.getStatus();
      sendJson(res, 200, {
        status: "ok",
        name: env.APP_NAME || "SanctionsGuard",
        version: env.APP_VERSION || "0.2.0",
        x402Enabled: env.X402_ENABLED !== "false",
        autoRefreshEnabled,
        stalenessHours: computeStalenessHours(status.sources),
        lists: ["OFAC", "UN", "EU", "UK"],
        totalEntities: status.totalEntities,
        totalWallets: status.totalWallets,
        threatIntelAddresses: ti.totalAddresses,
        datasetDigest: status.datasetDigest,
        threatIntelDigest: ti.digest,
        metrics: await store.getMetricsSummary(),
      });
      return;
    }

    if (method === "GET" && pathname === "/v1/sources/status") {
      await store.recordMetric("/v1/sources/status", "free");
      const status = index.getSourcesStatus();
      sendJson(res, 200, {
        ...status,
        autoRefreshEnabled,
        stalenessHours: computeStalenessHours(status.sources),
        threatIntel: threatIntel.getStatus(),
      });
      return;
    }

    if (method === "GET" && pathname === "/.well-known/agent.json") {
      sendJson(res, 200, buildAgentCard(origin, env));
      return;
    }
    if (method === "GET" && pathname === "/.well-known/x402.json") {
      sendJson(res, 200, buildX402DiscoveryJson(origin, Object.values(ROUTE_SPECS), env));
      return;
    }
    if (method === "GET" && pathname === "/.well-known/x402") {
      sendJson(res, 200, { version: 1, resources: Object.values(ROUTE_SPECS).map((r) => `${origin}${r.path}`) });
      return;
    }
    if (method === "GET" && pathname === "/.well-known/paidbybots-claim.txt") {
      res.writeHead(200, { ...CORS_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
      res.end("paidbybots-claim: 7311743dac779c289d32f330af148e07ba01484a20aeada2b35c77bb6bac27c9\n");
      return;
    }
    if (method === "GET" && (pathname === "/.well-known/glama.json" || pathname === "/mcp/.well-known/glama.json")) {
      sendJson(res, 200, {
        $schema: "https://glama.ai/mcp/schemas/connector.json",
        claim: "glama_claim_NRlLlGFXDK53uxJOhN-5QBigOwbXqXF9",
      });
      return;
    }
    if (method === "GET" && pathname === "/openapi.json") {
      sendJson(res, 200, buildOpenApiJson(origin, Object.values(ROUTE_SPECS), env));
      return;
    }
    if (method === "GET" && pathname === "/llms.txt") {
      res.writeHead(200, { ...CORS_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
      res.end(buildLlmsTxt(origin));
      return;
    }

    // Free single-item preview demo
    if (method === "POST" && pathname === "/demo/screen") {
      let body: Record<string, unknown>;
      try {
        body = JSON.parse(await readRawBody(req)) as Record<string, unknown>;
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON" });
        return;
      }
      try {
        const type = String(body.type || "entity").toLowerCase();
        const query = String(body.query ?? body.name ?? body.address ?? "").trim();
        let result: unknown;
        if (type === "wallet_risk") {
          result = await assessWalletRisk(
            {
              address: query,
              chain: typeof body.chain === "string" ? body.chain : undefined,
              includeOnchain: body.includeOnchain !== false,
              checkCounterparties: body.checkCounterparties !== false,
            },
            index,
            threatIntel,
            env,
            fetchFn
          );
        } else if (type === "wallet") {
          const wRes = index.screenWallet({ address: query, chain: typeof body.chain === "string" ? body.chain : undefined });
          const tiHits = threatIntel.checkAddress(query);
          result = tiHits.length > 0 ? { ...wRes, threatIntelHits: tiHits } : wRes;
        } else {
          result = index.screenEntity({ name: query, limit: 5 });
        }
        await store.recordMetric("/demo/screen", "free");
        sendJson(res, 200, result);
        return;
      } catch (err) {
        await store.recordMetric("/demo/screen", "error");
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Demo screening failed" });
        return;
      }
    }

    // Self-serve Base USDC API keys
    if (method === "POST" && pathname === "/v1/keys/claim") {
      let body: { txHash?: string; apiKey?: string };
      try {
        body = JSON.parse(await readRawBody(req)) as { txHash?: string; apiKey?: string };
      } catch {
        sendJson(res, 400, { error: "Invalid JSON body" });
        return;
      }
      const claim = await claimUsdcApiKey(body, env, store, fetchFn);
      await store.recordMetric("/v1/keys/claim", claim.ok ? "free" : "error");
      sendJson(res, claim.status, claim);
      return;
    }
    if (method === "GET" && pathname === "/v1/keys/balance") {
      const apiKey = extractApiKey(req.headers);
      if (apiKey && isPolarApiKey(apiKey)) {
        await resolvePolarApiKey(apiKey, store, fetchFn);
      }
      const bal = await lookupApiKeyBalance(apiKey, store);
      await store.recordMetric("/v1/keys/balance", bal.ok ? "free" : "error");
      sendJson(res, bal.status, bal.data);
      return;
    }

    // Remote Streamable HTTP MCP endpoint
    if (method === "POST" && pathname === "/mcp") {
      let rpcBody: { jsonrpc: "2.0"; id?: string | number | null; method: string; params?: Record<string, unknown> };
      try {
        rpcBody = JSON.parse(await readRawBody(req));
      } catch {
        sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
        return;
      }
      const resp = await handleMcpJsonRpc(rpcBody, req.headers, origin, env, store, index, threatIntel, ROUTE_SPECS, fetchFn);
      sendJson(res, resp.status, resp.body);
      return;
    }

    // Paid x402 / API-key routes
    const spec = ROUTE_SPECS[pathname];
    if (method === "POST" && spec) {
      const requestUrl = `${origin}${pathname}`;
      const pay = await enforceX402Payment(req.headers, requestUrl, spec, env, fetchFn, { store });
      if (!pay.allowed) {
        if (pay.verifyRejected) {
          await store.recordMetric(`${pathname}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`, "error");
        } else {
          await store.recordMetric(pathname, "challenge_402");
        }
        res.writeHead(402, { ...CORS_HEADERS, ...(pay.challenge?.headers || {}) });
        res.end(JSON.stringify(pay.challenge?.body || { error: "Payment required" }, null, 2));
        return;
      }

      let body: Record<string, unknown>;
      try {
        body = JSON.parse(await readRawBody(req)) as Record<string, unknown>;
      } catch (err) {
        await store.recordMetric(pathname, "error");
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON", charged: false });
        return;
      }

      let result: unknown;
      try {
        if (pathname === "/v1/screen/entity") {
          result = index.screenEntity(body as unknown as ScreenEntityInput);
        } else if (pathname === "/v1/screen/wallet") {
          const wInput = body as unknown as ScreenWalletInput;
          const wRes = index.screenWallet(wInput);
          const tiHits = threatIntel.checkAddress(wInput.address);
          result = tiHits.length > 0 ? { ...wRes, threatIntelHits: tiHits } : wRes;
        } else if (pathname === "/v1/screen/wallet/risk") {
          result = await assessWalletRisk(body as unknown as WalletRiskInput, index, threatIntel, env, fetchFn);
        } else {
          result = index.screenBatch(body as unknown as ScreenBatchInput);
        }
      } catch (err) {
        await store.recordMetric(pathname, "error");
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Screening failed", charged: false });
        return;
      }

      const extraHeaders: Record<string, string> = {};
      if (pay.paid && pay.settle) {
        const settled = await pay.settle();
        if (!settled.ok) {
          await store.recordMetric(pathname, "error");
          sendJson(res, 402, { error: settled.error || "Payment settlement failed", charged: false });
          return;
        }
        if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
        if (settled.remainingBalanceMicroUsdc !== undefined) {
          extraHeaders["X-SanctionsGuard-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
        }
        await store.recordMetric(pathname, "paid", spec.priceMicroUsdc);
      } else {
        await store.recordMetric(pathname, "free");
      }

      sendJson(res, 200, result, extraHeaders);
      return;
    }

    sendJson(res, 404, { error: "Not found", path: pathname });
  });
}

// Only bind port when executed directly as server entry (never during unit tests)
const argv1 = process.argv[1] || "";
const isMain = /(?:^|[\\/])server\.(?:mjs|js|ts)$/.test(argv1);
if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const env = process.env as unknown as Env;
  const index = new SanctionsIndex({ loadBundledSnapshot: true });
  const threatIntel = new ThreatIntelIndex({ loadBundledSnapshot: true });
  const initSt = index.getSourcesStatus();
  const tiSt = threatIntel.getStatus();
  const server = createSanctionsGuardServer({
    index,
    threatIntel,
    env,
    autoRefresh: env.DISABLE_LIVE_REFRESH !== "true",
  });
  server.listen(port, "0.0.0.0", () => {
    console.log(
      `SanctionsGuard v${env.APP_VERSION || "0.2.0"} listening on http://0.0.0.0:${port} (entities=${initSt.totalEntities}, wallets=${initSt.totalWallets}, threatIntel=${tiSt.totalAddresses})`
    );
  });

  // Only run background HTTP refreshes when explicitly opted in (Cloud Run throttles idle CPU)
  if ((process.env.ENABLE_BACKGROUND_REFRESH || "") === "true" && env.DISABLE_LIVE_REFRESH !== "true") {
    void Promise.all([index.refreshLiveSources(fetch), threatIntel.refreshLive(fetch)]).then(() => {
      const st = index.getSourcesStatus();
      const ti = threatIntel.getStatus();
      console.log(`Initial refresh complete: entities=${st.totalEntities} wallets=${st.totalWallets} threatIntel=${ti.totalAddresses}`);
    });
    const timer = setInterval(() => {
      void Promise.all([index.refreshLiveSources(fetch), threatIntel.refreshLive(fetch)]);
    }, REFRESH_INTERVAL_MS);
    timer.unref?.();
  }
}
