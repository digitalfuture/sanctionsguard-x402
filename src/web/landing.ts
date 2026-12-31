import type { Env } from "../types.js";
import type { X402RouteSpec } from "../x402/middleware.js";
import {
  DEFAULT_ASSET_BASE,
  DEFAULT_NETWORK_BASE,
  DEFAULT_PAY_TO_BASE,
  DEFAULT_SOLANA_NETWORK,
  DEFAULT_SOLANA_PAY_TO,
} from "../x402/middleware.js";
import { POLAR_CHECKOUT_URL } from "../keys/polar-keys.js";

export function buildAgentCard(origin: string, env: Env) {
  return {
    name: env.APP_NAME || "SanctionsGuard",
    description:
      "Real-time sanctions & crypto AML screening (Level 1.5) against official US OFAC SDN, UN Security Council, EU FSF, UK FCDO, ScamSniffer phishing/drainer intel, and live public RPC pre-flight wallet checks with SHA-256 receipts. Dual-rail x402 v2 USDC + Polar.sh + Remote MCP.",
    url: origin,
    version: env.APP_VERSION || "0.2.0",
    provider: { organization: "DigitalFuture", url: "https://digitalfuture.cloud.run" },
    capabilities: { streaming: false, pushNotifications: false },
    skills: [
      {
        id: "screen_sanctions_entity",
        name: "Screen Entity or Person Against Sanctions",
        description: "Fuzzy Jaro-Winkler + Jaccard screening across OFAC, UN, EU & UK lists ($0.01).",
      },
      {
        id: "screen_crypto_wallet",
        name: "Screen Crypto Wallet Against OFAC/UN & ScamSniffer",
        description: "Exact O(1) EVM/BTC/TRX/SOL wallet lookup against sanctioned & phishing addresses ($0.01).",
      },
      {
        id: "assess_wallet_risk",
        name: "Assess Pre-Flight Crypto Wallet Risk (Level 1.5)",
        description: "Composite 0-100 risk score combining sanctions, ScamSniffer, RPC telemetry & Solana 1-hop checks ($0.02).",
      },
      {
        id: "screen_sanctions_batch",
        name: "Batch Sanctions Screening (up to 50)",
        description: "Mixed entity & wallet compliance screening in one call ($0.05).",
      },
    ],
  };
}

export function buildX402DiscoveryJson(origin: string, specs: X402RouteSpec[], env: Env) {
  const payTo = env.PAY_TO_ADDRESS || DEFAULT_PAY_TO_BASE;
  const network = env.X402_NETWORK || DEFAULT_NETWORK_BASE;
  const asset = env.X402_ASSET || DEFAULT_ASSET_BASE;
  const solanaPayTo = env.SOLANA_PAY_TO_ADDRESS || DEFAULT_SOLANA_PAY_TO;

  return {
    x402Version: 2,
    service: env.APP_NAME || "SanctionsGuard",
    version: env.APP_VERSION || "0.2.0",
    resources: specs.map((s) => ({
      url: `${origin}${s.path}`,
      method: s.method,
      priceUsd: Number((s.priceMicroUsdc / 1e6).toFixed(6)),
      description: s.description,
      accepts: [
        { scheme: "exact", network, asset, amount: String(s.priceMicroUsdc), payTo },
        { scheme: "exact", network: DEFAULT_SOLANA_NETWORK, amount: String(s.priceMicroUsdc), payTo: solanaPayTo },
      ],
    })),
  };
}

export function buildOpenApiJson(origin: string, specs: X402RouteSpec[], env: Env) {
  const paths: Record<string, unknown> = {};
  for (const s of specs) {
    paths[s.path] = {
      [s.method.toLowerCase()]: {
        operationId: s.path.replace(/^\/+|\/+$/g, "").replace(/[^a-zA-Z0-9]+/g, "_"),
        summary: s.description.slice(0, 100),
        description: s.description,
        requestBody: {
          required: true,
          content: {
            "application/json": { schema: s.inputSchema },
          },
        },
        responses: {
          "200": {
            description: "Compliance screening result JSON with SHA-256 receipt",
            content: { "application/json": { schema: { type: "object" }, example: s.outputExample } },
          },
          "402": { description: "Payment Required (x402 v2 dual-rail Base + Solana USDC or X-API-Key)" },
        },
        "x-payment-info": {
          protocols: [{ x402: {} }],
          price: { mode: "fixed", currency: "USD", amount: (s.priceMicroUsdc / 1e6).toFixed(3) },
        },
      },
    };
  }

  return {
    openapi: "3.1.0",
    info: {
      title: "SanctionsGuard — OFAC, UN, EU & UK Sanctions & Level 1.5 Crypto AML API",
      version: env.APP_VERSION || "0.2.0",
      description:
        "Zero-dependency real-time sanctions and Level 1.5 crypto wallet AML screening against official government lists (US OFAC SDN, UN Consolidated, EU FSF, UK FCDO), ScamSniffer phishing/drainer threat intel, and live public RPC telemetry (EOA/contract/EIP-7702/Solana 1-hop). Supports x402 v2 (Base & Solana USDC), Polar.sh DF_LIVE_ prepaid keys, and Remote MCP.",
      contact: {
        name: "DigitalFuture",
        url: "https://digitalfuture.cloud.run",
        email: "contact@pulauberapi.workers.dev",
      },
    },
    servers: [{ url: origin }],
    paths,
  };
}

export function buildLlmsTxt(origin: string): string {
  return `# SanctionsGuard — OFAC, UN, EU & UK Sanctions & Crypto AML API
> Zero-dependency real-time compliance screening for AI agents, DeFi workflows, and fintech pipelines.

## Official & Open Threat-Intel Sources
- US Treasury OFAC SDN + ALT CSV (with extracted crypto wallet addresses)
- UN Security Council Consolidated XML
- EU Financial Sanctions CSV (FSF)
- UK FCDO Sanctions List CSV
- ScamSniffer Phishing & Wallet Drainer Address Blacklist (2,530+ EVM addresses)
- Live Public RPC Telemetry (ETH, Base, Arbitrum, Optimism, Polygon, Solana 1-hop)

## Endpoints
- GET  ${origin}/health — status & live dataset counts
- GET  ${origin}/v1/sources/status — per-list refresh status & SHA-256 dataset digests
- POST ${origin}/demo/screen — free single entity, wallet, or wallet_risk preview
- POST ${origin}/v1/screen/entity — $0.01 USDC (fuzzy Jaro-Winkler + Jaccard match)
- POST ${origin}/v1/screen/wallet — $0.01 USDC (exact O(1) sanctions + ScamSniffer match)
- POST ${origin}/v1/screen/wallet/risk — $0.02 USDC (Level 1.5 pre-flight AML risk, RPC telemetry & Solana 1-hop)
- POST ${origin}/v1/screen/batch — $0.05 USDC (up to 50 mixed entities & wallets)
- POST ${origin}/v1/keys/claim — free Base USDC (>= $0.10) prepaid sg_live_ key claim
- GET  ${origin}/v1/keys/balance — free balance check (sg_live_ or DF_LIVE_)
- POST ${origin}/mcp — Remote Streamable HTTP MCP (8 TDQS 4.5+ verb_noun tools)

## Card Checkout (No Crypto Wallet Required)
${POLAR_CHECKOUT_URL}
`;
}

export function renderLandingHtml(
  origin: string,
  env: Env,
  stats: { totalEntities: number; totalWallets: number; threatIntelCount?: number; datasetDigest: string }
): string {
  const version = env.APP_VERSION || "0.2.0";
  const threatIntelCount = stats.threatIntelCount ?? 0;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SanctionsGuard — OFAC, UN, EU & UK Sanctions & Crypto AML API</title>
  <link rel="icon" href="/favicon.ico" />
  <style>
    :root { --bg:#0b0f17; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --green:#22c55e; --red:#ef4444; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }
    .wrap { max-width:960px; margin:0 auto; padding:40px 20px 64px; }
    header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:28px; }
    .badge { display:inline-block; background:#0f293a; color:var(--accent); border:1px solid #1d4e6b; border-radius:999px; padding:4px 12px; font-size:12px; font-weight:600; }
    h1 { font-size:34px; margin:0 0 8px; letter-spacing:-0.02em; }
    p.lead { color:var(--muted); margin:0 0 24px; font-size:16px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-bottom:28px; }
    .stat { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }
    .stat .val { font-size:24px; font-weight:700; color:var(--accent); }
    .stat .lbl { font-size:12px; color:var(--muted); }
    .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:22px; margin-bottom:20px; }
    h2 { font-size:18px; margin:0 0 12px; }
    table { width:100%; border-collapse:collapse; font-size:14px; }
    th,td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); }
    th { color:var(--muted); font-weight:600; }
    code { background:#0d1421; border:1px solid var(--border); border-radius:6px; padding:2px 6px; font-size:12.5px; color:#93c5fd; }
    .btn { display:inline-block; background:linear-gradient(90deg,#0284c7,#16a34a); color:#fff; font-weight:600; text-decoration:none; border:none; border-radius:8px; padding:10px 16px; cursor:pointer; font-size:14px; }
    input,select { background:#0b1220; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:9px 12px; font-size:14px; }
    .demo-row { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px; }
    .demo-row input { flex:1; min-width:220px; }
    pre { background:#070b12; border:1px solid var(--border); border-radius:10px; padding:14px; overflow:auto; font-size:12.5px; max-height:320px; margin:10px 0 0; }
    footer { color:var(--muted); font-size:13px; margin-top:32px; display:flex; gap:16px; flex-wrap:wrap; }
    a { color:var(--accent); text-decoration:none; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <span class="badge">DigitalFuture · v${version} · x402 v2 + Remote MCP</span>
        <h1>SanctionsGuard</h1>
        <p class="lead">Real-time entity &amp; crypto-wallet sanctions screening against official <strong>US OFAC SDN</strong>, <strong>UN Consolidated</strong>, <strong>EU FSF</strong> &amp; <strong>UK FCDO</strong> lists — zero dependencies, sub-10ms lookups, cryptographic audit receipts.</p>
      </div>
      <a class="btn" href="${POLAR_CHECKOUT_URL}">Buy Prepaid Credits ($5–$20)</a>
    </header>

    <div class="grid">
      <div class="stat"><div class="val">${stats.totalEntities.toLocaleString()}</div><div class="lbl">Indexed Entities &amp; Aliases</div></div>
      <div class="stat"><div class="val">${stats.totalWallets.toLocaleString()}</div><div class="lbl">Sanctioned Crypto Wallets</div></div>
      <div class="stat"><div class="val">${threatIntelCount.toLocaleString()}</div><div class="lbl">ScamSniffer Phishing/Drainers</div></div>
      <div class="stat"><div class="val">$0.01–$0.02</div><div class="lbl">Per Screen / Level 1.5 Risk</div></div>
    </div>

    <div class="card">
      <h2>Free Live Demo Screening</h2>
      <div class="demo-row">
        <select id="mode">
          <option value="entity">Entity / Person Name</option>
          <option value="wallet">Crypto Wallet (O(1) Lookup)</option>
          <option value="wallet_risk">Pre-Flight Wallet Risk (Level 1.5)</option>
        </select>
        <input id="query" type="text" value="Lazarus Group" placeholder="Name or 0x... / BTC / TRX / SOL address" />
        <button class="btn" id="runBtn">Screen Now</button>
      </div>
      <pre id="out">Click "Screen Now" to test live fuzzy entity matching, exact wallet screening, or Level 1.5 pre-flight AML risk scoring.</pre>
    </div>

    <div class="card">
      <h2>Paid Endpoints &amp; Remote MCP Tools (TDQS 4.5+)</h2>
      <table>
        <thead><tr><th>HTTP Route</th><th>MCP Tool (verb_noun)</th><th>Price</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>POST /demo/screen</code></td><td>—</td><td><strong>Free</strong></td><td>Single entity, wallet, or Level 1.5 wallet risk preview</td></tr>
          <tr><td><code>GET /v1/sources/status</code></td><td><code>get_sanctions_sources</code></td><td><strong>Free</strong></td><td>Live list counts, threat intel &amp; SHA-256 digests</td></tr>
          <tr><td><code>POST /v1/screen/entity</code></td><td><code>screen_sanctions_entity</code></td><td><strong>$0.01</strong></td><td>Fuzzy Jaro-Winkler + Jaccard match across OFAC/UN/EU/UK</td></tr>
          <tr><td><code>POST /v1/screen/wallet</code></td><td><code>screen_crypto_wallet</code></td><td><strong>$0.01</strong></td><td>Exact O(1) lookup across sanctioned &amp; ScamSniffer addresses</td></tr>
          <tr><td><code>POST /v1/screen/wallet/risk</code></td><td><code>assess_wallet_risk</code></td><td><strong>$0.02</strong></td><td>Level 1.5 risk: sanctions + ScamSniffer + RPC + Solana 1-hop</td></tr>
          <tr><td><code>POST /v1/screen/batch</code></td><td><code>screen_sanctions_batch</code></td><td><strong>$0.05</strong></td><td>Batch screen up to 50 mixed entities &amp; wallets</td></tr>
          <tr><td><code>POST /v1/keys/claim</code></td><td><code>claim_usdc_api_key</code></td><td><strong>Free</strong></td><td>Claim prepaid <code>sg_live_</code> key from Base USDC transfer</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>Connect via Remote MCP (<code>streamable-http</code>)</h2>
      <pre>{
  "mcpServers": {
    "sanctionsguard": {
      "url": "${origin}/mcp",
      "headers": { "X-API-Key": "DF_LIVE_-YOUR_KEY" }
    }
  }
}</pre>
    </div>

    <footer>
      <a href="/openapi.json">OpenAPI 3.1</a>
      <a href="/.well-known/x402.json">x402.json</a>
      <a href="/.well-known/agent.json">agent.json</a>
      <a href="/llms.txt">llms.txt</a>
      <a href="https://digitalfuture.cloud.run">DigitalFuture Hub</a>
      <a href="https://github.com/digitalfuture/sanctionsguard-x402">GitHub</a>
    </footer>
  </div>
  <script>
    document.getElementById('runBtn').addEventListener('click', async () => {
      const mode = document.getElementById('mode').value;
      const query = document.getElementById('query').value;
      const out = document.getElementById('out');
      out.textContent = 'Screening...';
      try {
        const res = await fetch('/demo/screen', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ type: mode, query }),
        });
        out.textContent = JSON.stringify(await res.json(), null, 2);
      } catch (e) {
        out.textContent = 'Error: ' + e.message;
      }
    });
    document.getElementById('mode').addEventListener('change', (e) => {
      document.getElementById('query').value = (e.target.value === 'wallet' || e.target.value === 'wallet_risk')
        ? '0x098B716B8Aaf21512996dC57EB0615e2383E2f96'
        : 'Lazarus Group';
    });
  </script>
</body>
</html>`;
}
