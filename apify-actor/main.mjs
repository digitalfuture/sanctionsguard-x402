import { SanctionsIndex, ThreatIntelIndex, assessWalletRisk } from "./engine.mjs";

// Dynamically load Apify SDK when running in Apify Cloud; fallback gracefully for local smoke tests
let Actor;
try {
  ({ Actor } = await import("apify"));
} catch {
  Actor = null;
}

const isLocalSmoke = !Actor && process.env.SG_LOCAL_INPUT;

async function runCore(input) {
  const action = String(input.action || "wallet_risk");
  const index = new SanctionsIndex({ loadBundledSnapshot: true });
  const threatIntel = new ThreatIntelIndex({ loadBundledSnapshot: true });

  let result;
  if (action === "entity") {
    result = index.screenEntity({
      name: String(input.name || input.query || "").trim(),
      lists: Array.isArray(input.lists) ? input.lists : undefined,
      entityType: input.entityType || undefined,
      threshold: typeof input.threshold === "number" ? input.threshold : undefined,
      limit: typeof input.limit === "number" ? input.limit : undefined,
    });
  } else if (action === "wallet") {
    const address = String(input.address || input.query || "").trim();
    const wRes = index.screenWallet({
      address,
      chain: typeof input.chain === "string" ? input.chain : undefined,
      lists: Array.isArray(input.lists) ? input.lists : undefined,
    });
    const tiHits = threatIntel.checkAddress(address);
    result = tiHits.length > 0 ? { ...wRes, threatIntelHits: tiHits } : wRes;
  } else if (action === "wallet_risk") {
    result = await assessWalletRisk(
      {
        address: String(input.address || input.query || "").trim(),
        chain: typeof input.chain === "string" ? input.chain : undefined,
        chains: Array.isArray(input.chains) ? input.chains : undefined,
        lists: Array.isArray(input.lists) ? input.lists : undefined,
        includeOnchain: input.includeOnchain !== false,
        checkCounterparties: input.checkCounterparties !== false,
      },
      index,
      threatIntel,
      { APP_VERSION: "0.2.0" }
    );
  } else if (action === "batch") {
    result = index.screenBatch({
      items: Array.isArray(input.items) ? input.items : [],
    });
  } else {
    throw new Error(`Unsupported action '${action}'. Use: entity, wallet, wallet_risk, batch.`);
  }

  return {
    action,
    ...result,
    liveApi: {
      note: "Need real-time sub-50ms edge screening, Remote MCP (8 TDQS 4.5+ tools), or automated x402 pay-per-call? Use the live SanctionsGuard v0.2.0 API (Card/Apple Pay via Polar.sh DF_LIVE_ or dual-rail Base/Solana USDC).",
      baseUrl: "https://sanctionsguard.cloud.run",
      mcpEndpoint: "https://sanctionsguard.cloud.run/mcp",
      cardCheckout: "https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6",
      agensiSkill: "https://www.agensi.io/skills/offline-ofac-un-sanctions-crypto-wallet-aml-screener",
      agensiBundle: "https://www.agensi.io/bundles/document-compliance-pro-pack-pdf-docx-xlsx-sanctions-aml",
      paymentOptions: [
        "Card / Apple Pay via Polar.sh ($5 / $10 / $20 prepaid DF_LIVE_ key valid across all 11 DigitalFuture APIs)",
        "x402 v2 Dual-Rail Pay-Per-Call ($0.01 entity/wallet, $0.02 wallet_risk, $0.05 batch on Base or Solana USDC)",
      ],
      ecosystem: {
        agentGuard: "https://agentguard.pulauberapi.workers.dev",
        chainDecode: "https://chaindecode.pulauberapi.workers.dev",
        docParse: "https://docparse.cloud.run",
        docForge: "https://docforge.cloud.run",
      },
    },
  };
}

if (isLocalSmoke) {
  const output = await runCore(JSON.parse(process.env.SG_LOCAL_INPUT));
  console.log(JSON.stringify(output, null, 2));
} else {
  await Actor.init();
  try {
    const input = (await Actor.getInput()) || {};
    const output = await runCore(input);
    try {
      await Actor.charge({ eventName: "sanctions-screen", count: 1 });
    } catch {
      // Non-fatal during free/unmonetized test runs
    }
    await Actor.pushData(output);
    await Actor.setValue("OUTPUT", output);
    console.log(`SanctionsGuard completed action=${output.action} verdict=${output.verdict ?? output.matchCount}`);
  } finally {
    await Actor.exit();
  }
}
