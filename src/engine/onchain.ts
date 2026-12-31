import type {
  ChainTelemetry,
  Env,
  OnChainReport,
  RiskLevel,
  RiskSignal,
  WalletRiskInput,
  WalletRiskResult,
  WalletRiskVerdict,
} from "../types.js";
import type { SanctionsIndex } from "./matcher.js";
import type { ThreatIntelIndex } from "./threat-intel.js";

const DEFAULT_EVM_RPCS: Record<string, { urls: string[]; symbol: string }> = {
  ETH: { urls: ["https://eth.drpc.org", "https://ethereum-rpc.publicnode.com"], symbol: "ETH" },
  BASE: { urls: ["https://mainnet.base.org", "https://base.drpc.org"], symbol: "ETH" },
  ARB: { urls: ["https://arb1.arbitrum.io/rpc", "https://arbitrum.drpc.org"], symbol: "ETH" },
  OPT: { urls: ["https://mainnet.optimism.io", "https://optimism.drpc.org"], symbol: "ETH" },
  POLYGON: { urls: ["https://polygon-bor-rpc.publicnode.com", "https://polygon.drpc.org"], symbol: "POL" },
};

const DEFAULT_SOLANA_RPCS = [
  "https://api.mainnet-beta.solana.com",
  "https://solana-rpc.publicnode.com",
];

// Well-known benign Solana system/token program IDs excluded from 1-hop counterparty hits
const SOLANA_IGNORED_PROGRAMS = new Set([
  "11111111111111111111111111111111",
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
  "ComputeBudget111111111111111111111111111111",
  "SysvarRent111111111111111111111111111111111",
  "SysvarC1ock11111111111111111111111111111111",
  "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
  "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
  "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
]);

function formatUnits(rawWei: bigint, decimals: number): string {
  if (rawWei === 0n) return "0";
  const base = 10n ** BigInt(decimals);
  const whole = rawWei / base;
  const frac = (rawWei % base).toString().padStart(decimals, "0").slice(0, 6).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}

async function jsonRpc(
  url: string,
  method: string,
  params: unknown[],
  fetchFn: typeof fetch,
  timeoutMs: number
): Promise<Record<string, unknown>> {
  const res = await fetchFn(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "SanctionsGuard/0.2.0",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const data = (await res.json()) as Record<string, unknown>;
  if (data.error) {
    const msg =
      typeof data.error === "object" && data.error && "message" in data.error
        ? String((data.error as { message?: unknown }).message)
        : "RPC error";
    throw new Error(msg);
  }
  return data;
}

function resolveEvmChains(detectedChain: string, input: WalletRiskInput): string[] {
  const allowed = Object.keys(DEFAULT_EVM_RPCS);
  if (Array.isArray(input.chains) && input.chains.length > 0) {
    const filtered = input.chains
      .map((c) => c.trim().toUpperCase())
      .map((c) => (c === "ETHEREUM" ? "ETH" : c === "ARBITRUM" ? "ARB" : c === "OPTIMISM" ? "OPT" : c === "MATIC" ? "POLYGON" : c))
      .filter((c) => allowed.includes(c));
    if (filtered.length > 0) return Array.from(new Set(filtered)).slice(0, 4);
  }
  const hint = (input.chain || "").trim().toUpperCase();
  const mappedHint =
    hint === "ETHEREUM" ? "ETH" : hint === "ARBITRUM" ? "ARB" : hint === "OPTIMISM" ? "OPT" : hint === "MATIC" ? "POLYGON" : hint;
  if (allowed.includes(mappedHint)) return [mappedHint];
  if (detectedChain === "EVM") return ["ETH", "BASE"];
  return allowed.includes(detectedChain) ? [detectedChain] : ["ETH", "BASE"];
}

async function inspectEvmChain(
  address: string,
  chain: string,
  env: Env,
  fetchFn: typeof fetch,
  timeoutMs: number
): Promise<ChainTelemetry> {
  const cfg = DEFAULT_EVM_RPCS[chain];
  if (!cfg) return { chain, status: "unavailable", error: "Unsupported EVM chain" };
  const rpcUrls =
    chain === "BASE" && env.BASE_RPC_URL
      ? [env.BASE_RPC_URL, ...cfg.urls]
      : chain === "ETH" && env.ETH_RPC_URL
        ? [env.ETH_RPC_URL, ...cfg.urls]
        : cfg.urls;

  let lastErr = "rpc_error";
  for (const rpcUrl of rpcUrls) {
    try {
      const [txRes, balRes, codeRes] = await Promise.all([
        jsonRpc(rpcUrl, "eth_getTransactionCount", [address, "latest"], fetchFn, timeoutMs),
        jsonRpc(rpcUrl, "eth_getBalance", [address, "latest"], fetchFn, timeoutMs),
        jsonRpc(rpcUrl, "eth_getCode", [address, "latest"], fetchFn, timeoutMs),
      ]);
      const txCount = typeof txRes.result === "string" ? parseInt(txRes.result, 16) : 0;
      const balanceWei = typeof balRes.result === "string" && balRes.result.startsWith("0x") ? BigInt(balRes.result) : 0n;
      const code = typeof codeRes.result === "string" ? codeRes.result.toLowerCase() : "0x";
      let accountType: ChainTelemetry["accountType"] = "EOA";
      if (code.startsWith("0xef0100") && code.length > 8) {
        accountType = "eip7702_delegated";
      } else if (code !== "0x" && code.length > 2) {
        accountType = "contract";
      }
      return {
        chain,
        status: "ok",
        accountType,
        txCount: Number.isFinite(txCount) ? txCount : 0,
        nativeBalance: formatUnits(balanceWei, 18),
        nativeSymbol: cfg.symbol,
      };
    } catch (err) {
      lastErr = err instanceof Error ? err.message.slice(0, 120) : "rpc_error";
    }
  }
  return { chain, status: "unavailable", error: lastErr };
}

function extractSolanaAccountKeys(txResult: unknown): string[] {
  if (!txResult || typeof txResult !== "object") return [];
  const tx = (txResult as { transaction?: { message?: { accountKeys?: unknown[] } } }).transaction;
  const keys = tx?.message?.accountKeys;
  if (!Array.isArray(keys)) return [];
  const out: string[] = [];
  for (const k of keys) {
    if (typeof k === "string") out.push(k);
    else if (k && typeof k === "object" && "pubkey" in k && typeof (k as { pubkey?: unknown }).pubkey === "string") {
      out.push((k as { pubkey: string }).pubkey);
    }
  }
  return out;
}

async function inspectSolanaWallet(
  address: string,
  checkCounterparties: boolean,
  sanctionsIndex: SanctionsIndex,
  threatIntelIndex: ThreatIntelIndex,
  env: Env,
  fetchFn: typeof fetch,
  timeoutMs: number
): Promise<{ telemetry: ChainTelemetry; flaggedCounterparties: OnChainReport["flaggedCounterparties"] }> {
  const endpoints = env.SOLANA_RPC_URL ? [env.SOLANA_RPC_URL, ...DEFAULT_SOLANA_RPCS] : DEFAULT_SOLANA_RPCS;
  let lastErr = "rpc_error";

  for (const rpcUrl of endpoints) {
    try {
      const [acctRes, sigsRes] = await Promise.all([
        jsonRpc(rpcUrl, "getAccountInfo", [address, { encoding: "jsonParsed" }], fetchFn, timeoutMs),
        jsonRpc(rpcUrl, "getSignaturesForAddress", [address, { limit: 10 }], fetchFn, timeoutMs),
      ]);
      const val = (acctRes.result as { value?: { lamports?: number; executable?: boolean } | null } | undefined)?.value;
      const lamports = BigInt(val?.lamports ?? 0);
      const accountType: ChainTelemetry["accountType"] = val?.executable ? "program" : "EOA";
      const sigs = Array.isArray(sigsRes.result)
        ? (sigsRes.result as Array<{ signature?: string; blockTime?: number | null }>)
        : [];
      const times = sigs
        .map((s) => (typeof s.blockTime === "number" ? s.blockTime : null))
        .filter((t): t is number => t !== null);
      const latestTxAt = times.length > 0 ? new Date(Math.max(...times) * 1000).toISOString() : null;
      const oldestSampledTxAt = times.length > 0 ? new Date(Math.min(...times) * 1000).toISOString() : null;

      const flaggedCounterparties: OnChainReport["flaggedCounterparties"] = [];
      const checkedSet = new Set<string>();

      if (checkCounterparties && sigs.length > 0) {
        const sampleSigs = sigs
          .map((s) => s.signature)
          .filter((s): s is string => typeof s === "string" && s.length > 20)
          .slice(0, 3);
        const txResults = await Promise.allSettled(
          sampleSigs.map((sig) =>
            jsonRpc(
              rpcUrl,
              "getTransaction",
              [sig, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }],
              fetchFn,
              timeoutMs
            )
          )
        );
        const seenFlagged = new Set<string>();
        for (const r of txResults) {
          if (r.status !== "fulfilled") continue;
          const keys = extractSolanaAccountKeys(r.value.result);
          for (const cp of keys) {
            if (!cp || cp === address || SOLANA_IGNORED_PROGRAMS.has(cp)) continue;
            checkedSet.add(cp);
            if (seenFlagged.has(cp)) continue;

            try {
              const sRes = sanctionsIndex.screenWallet({ address: cp, chain: "SOL" });
              if (sRes.verdict === "MATCH" && sRes.matches[0]) {
                seenFlagged.add(cp);
                flaggedCounterparties.push({
                  address: cp,
                  chain: "SOL",
                  source: sRes.matches[0].list,
                  category: "sanctioned_entity",
                  label: sRes.matches[0].primaryName,
                });
                continue;
              }
            } catch {
              // ignore malformed non-wallet keys
            }
            const tHits = threatIntelIndex.checkAddress(cp);
            if (tHits[0]) {
              seenFlagged.add(cp);
              flaggedCounterparties.push({
                address: cp,
                chain: "SOL",
                source: tHits[0].source,
                category: tHits[0].category,
                label: tHits[0].label,
              });
            }
          }
        }
      }

      return {
        telemetry: {
          chain: "SOL",
          status: "ok",
          accountType,
          recentSignaturesCount: sigs.length,
          nativeBalance: formatUnits(lamports, 9),
          nativeSymbol: "SOL",
          latestTxAt,
          oldestSampledTxAt,
          counterpartiesChecked: checkedSet.size,
        },
        flaggedCounterparties,
      };
    } catch (err) {
      lastErr = err instanceof Error ? err.message.slice(0, 120) : "rpc_error";
    }
  }

  return {
    telemetry: { chain: "SOL", status: "unavailable", error: lastErr },
    flaggedCounterparties: [],
  };
}

export async function assessWalletRisk(
  input: WalletRiskInput,
  sanctionsIndex: SanctionsIndex,
  threatIntelIndex: ThreatIntelIndex,
  env: Env,
  fetchFn: typeof fetch = fetch,
  timeoutMs = 3500
): Promise<WalletRiskResult> {
  const sRes = sanctionsIndex.screenWallet({
    address: input.address,
    chain: input.chain,
    lists: input.lists,
  });
  const threatHits = threatIntelIndex.checkAddress(input.address);
  const signals: RiskSignal[] = [];

  // 1. Official Government Sanctions (OFAC / UN / EU / UK)
  if (sRes.verdict === "MATCH") {
    const primary = sRes.matches[0];
    signals.push({
      code: "SANCTIONS_EXACT_MATCH",
      severity: "critical",
      weight: 100,
      description: `Exact match on ${primary.list} sanctions list: ${primary.primaryName} (${primary.referenceId}).`,
    });
  }

  // 2. Open-Source Phishing / Drainer Threat Intel (ScamSniffer)
  if (threatHits.length > 0) {
    signals.push({
      code: "PHISHING_DRAINER_HIT",
      severity: "critical",
      weight: 95,
      description: `Address appears in ${threatHits[0].source}: ${threatHits[0].label}.`,
    });
  }

  // 3. Fast On-Chain Pre-Flight Telemetry & 1-hop Counterparties
  const includeOnchain = input.includeOnchain !== false;
  const checkCounterparties = input.checkCounterparties !== false;
  let onchain: OnChainReport;

  if (!includeOnchain) {
    onchain = {
      status: "skipped",
      chainsChecked: [],
      flaggedCounterparties: [],
      note: "On-chain RPC telemetry skipped (includeOnchain=false).",
    };
  } else if (sRes.detectedChain === "SOL") {
    const sol = await inspectSolanaWallet(
      input.address,
      checkCounterparties,
      sanctionsIndex,
      threatIntelIndex,
      env,
      fetchFn,
      timeoutMs
    );
    onchain = {
      status: sol.telemetry.status === "ok" ? "ok" : "unavailable",
      chainsChecked: [sol.telemetry],
      flaggedCounterparties: sol.flaggedCounterparties,
      note:
        sol.telemetry.status === "ok"
          ? "Checked Solana RPC account state, recent signatures, and 1-hop counterparties."
          : "Solana public RPC unavailable; offline sanctions and threat-intel verdicts remain valid.",
    };
    if (sol.telemetry.status === "ok") {
      if ((sol.telemetry.recentSignaturesCount ?? 0) === 0 && sol.telemetry.nativeBalance === "0") {
        signals.push({
          code: "EMPTY_DORMANT_WALLET",
          severity: "medium",
          weight: 30,
          chain: "SOL",
          description: "Zero balance and zero observed transaction history on Solana.",
        });
      } else if ((sol.telemetry.recentSignaturesCount ?? 0) <= 2) {
        signals.push({
          code: "LOW_HISTORY_WALLET",
          severity: "low",
          weight: 15,
          chain: "SOL",
          description: `Very low observed activity (${sol.telemetry.recentSignaturesCount} recent signature(s)) on Solana.`,
        });
      }
      if (sol.telemetry.accountType === "program") {
        signals.push({
          code: "SMART_CONTRACT_ADDRESS",
          severity: "info",
          weight: 5,
          chain: "SOL",
          description: "Target address is an executable Solana program rather than a user wallet.",
        });
      }
    }
    for (const cp of sol.flaggedCounterparties) {
      signals.push({
        code: cp.category === "sanctioned_entity" ? "DIRECT_1HOP_SANCTIONS_HIT" : "DIRECT_1HOP_SCAM_HIT",
        severity: cp.category === "sanctioned_entity" ? "critical" : "high",
        weight: cp.category === "sanctioned_entity" ? 85 : 70,
        chain: "SOL",
        description: `Direct 1-hop Solana transaction counterparty ${cp.address} flagged by ${cp.source} (${cp.label}).`,
      });
    }
  } else if (
    sRes.detectedChain === "EVM" ||
    Object.keys(DEFAULT_EVM_RPCS).includes(sRes.detectedChain)
  ) {
    const evmChains = resolveEvmChains(sRes.detectedChain, input);
    const reports = await Promise.all(
      evmChains.map((c) => inspectEvmChain(input.address, c, env, fetchFn, timeoutMs))
    );
    const okReports = reports.filter((r) => r.status === "ok");
    onchain = {
      status:
        okReports.length === reports.length
          ? "ok"
          : okReports.length > 0
            ? "partial"
            : "unavailable",
      chainsChecked: reports,
      flaggedCounterparties: [],
      note:
        okReports.length > 0
          ? "Checked public EVM RPCs for nonce, native balance, contract bytecode, and EIP-7702 delegation."
          : "EVM public RPCs unavailable; offline sanctions and threat-intel verdicts remain valid.",
    };

    if (okReports.length > 0) {
      const totalTxCount = okReports.reduce((sum, r) => sum + (r.txCount ?? 0), 0);
      const anyBalance = okReports.some((r) => r.nativeBalance && r.nativeBalance !== "0");
      if (totalTxCount === 0 && !anyBalance) {
        signals.push({
          code: "EMPTY_DORMANT_WALLET",
          severity: "medium",
          weight: 25,
          description: `Zero nonce and zero native balance across checked EVM chains (${okReports.map((r) => r.chain).join(", ")}).`,
        });
      } else if (totalTxCount <= 2) {
        signals.push({
          code: "LOW_HISTORY_WALLET",
          severity: "low",
          weight: 15,
          description: `Low observed outgoing nonce (${totalTxCount} tx) across checked EVM chains.`,
        });
      }
      for (const r of okReports) {
        if (r.accountType === "eip7702_delegated") {
          signals.push({
            code: "EIP7702_DELEGATED_EOA",
            severity: "medium",
            weight: 35,
            chain: r.chain,
            description: `Address has EIP-7702 code delegation on ${r.chain}; verify delegated contract before signing or sending.`,
          });
        } else if (r.accountType === "contract") {
          signals.push({
            code: "SMART_CONTRACT_ADDRESS",
            severity: "info",
            weight: 5,
            chain: r.chain,
            description: `Address is a deployed smart contract on ${r.chain}.`,
          });
        }
      }
    }
  } else {
    onchain = {
      status: "skipped",
      chainsChecked: [],
      flaggedCounterparties: [],
      note: `Live RPC telemetry not configured for chain '${sRes.detectedChain}'; offline sanctions and threat-intel checks completed.`,
    };
  }

  // Compute deterministic composite risk score (capped 0..100)
  // Dominant severe signal sets floor; minor additive signals stack safely.
  const maxWeight = signals.reduce((m, s) => Math.max(m, s.weight), 0);
  const additive = signals
    .filter((s) => s.weight < 80)
    .reduce((acc, s) => acc + s.weight, 0);
  const riskScore = Math.min(100, Math.max(maxWeight, additive));

  let verdict: WalletRiskVerdict;
  let riskLevel: RiskLevel;
  let recommendation: string;
  if (riskScore >= 80) {
    verdict = "BLOCK";
    riskLevel = "critical";
    recommendation = "Do NOT transact. Address matches an official sanctions list, verified phishing/drainer database, or sanctioned 1-hop counterparty.";
  } else if (riskScore >= 50) {
    verdict = "REVIEW";
    riskLevel = "high";
    recommendation = "Hold transaction for manual compliance review before sending or accepting funds.";
  } else if (riskScore >= 20) {
    verdict = "CAUTION";
    riskLevel = "medium";
    recommendation = "No sanctions or phishing hits, but on-chain heuristics indicate limited history, delegation, or an empty wallet. Verify counterparty identity.";
  } else {
    verdict = "ALLOW";
    riskLevel = "low";
    recommendation = "Clear across official sanctions lists, ScamSniffer threat intel, and checked on-chain signals.";
  }

  const tiStatus = threatIntelIndex.getStatus();
  return {
    address: sRes.address,
    detectedChain: sRes.detectedChain,
    verdict,
    riskLevel,
    riskScore,
    recommendation,
    sanctions: {
      verdict: sRes.verdict,
      matches: sRes.matches,
    },
    threatIntel: {
      flagged: threatHits.length > 0,
      hits: threatHits,
    },
    onchain,
    signals,
    receipt: {
      ...sRes.receipt,
      threatIntelDigest: tiStatus.digest,
      engineVersion: env.APP_VERSION || "0.2.0",
    },
  };
}
