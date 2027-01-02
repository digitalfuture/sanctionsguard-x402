import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import type {
  ComplianceReceipt,
  EntityMatch,
  SanctionEntity,
  SanctionList,
  ScreenBatchInput,
  ScreenBatchResult,
  ScreenEntityInput,
  ScreenEntityResult,
  ScreenWalletInput,
  ScreenWalletResult,
  SourceStatus,
  WalletEntry,
} from "../types.js";
import {
  normalizeWalletAddress,
  OFFICIAL_FEED_URLS,
  parseEuCsv,
  parseOfacCsv,
  parseUkCsv,
  parseUnXml,
} from "./parsers.js";
import { SEED_ENTITIES } from "./seed.js";

const ALL_LISTS: SanctionList[] = ["OFAC", "UN", "EU", "UK"];
const STOPWORDS = new Set(["THE", "OF", "AND", "CO", "LTD", "LLC", "INC", "CORP", "SA", "OU", "GMBH", "AG", "PLC"]);

export function normalizeName(input: string): string {
  return String(input || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function tokenize(norm: string): string[] {
  const toks = norm.split(" ").filter((t) => t.length >= 2);
  const filtered = toks.filter((t) => !STOPWORDS.has(t));
  return filtered.length > 0 ? filtered : toks;
}

export function jaroWinkler(a: string, b: string): number {
  if (a === b) return 1;
  const lenA = a.length;
  const lenB = b.length;
  if (lenA === 0 || lenB === 0) return 0;

  const matchDist = Math.max(0, Math.floor(Math.max(lenA, lenB) / 2) - 1);
  const aMatches = new Uint8Array(lenA);
  const bMatches = new Uint8Array(lenB);

  let matches = 0;
  for (let i = 0; i < lenA; i++) {
    const start = Math.max(0, i - matchDist);
    const end = Math.min(i + matchDist + 1, lenB);
    for (let j = start; j < end; j++) {
      if (bMatches[j] || a[i] !== b[j]) continue;
      aMatches[i] = 1;
      bMatches[j] = 1;
      matches += 1;
      break;
    }
  }
  if (matches === 0) return 0;

  let k = 0;
  let transpositions = 0;
  for (let i = 0; i < lenA; i++) {
    if (!aMatches[i]) continue;
    while (!bMatches[k]) k += 1;
    if (a[i] !== b[k]) transpositions += 1;
    k += 1;
  }

  const jaro = (matches / lenA + matches / lenB + (matches - transpositions / 2) / matches) / 3;
  let prefix = 0;
  const maxPrefix = Math.min(4, lenA, lenB);
  for (let i = 0; i < maxPrefix; i++) {
    if (a[i] === b[i]) prefix += 1;
    else break;
  }
  return jaro + prefix * 0.1 * (1 - jaro);
}

export function hybridNameScore(queryNorm: string, candNorm: string): number {
  if (!queryNorm || !candNorm) return 0;
  if (queryNorm === candNorm) return 1;

  const qToks = new Set(tokenize(queryNorm));
  const cToks = new Set(tokenize(candNorm));
  let overlap = 0;
  for (const t of qToks) {
    if (cToks.has(t)) overlap += 1;
  }
  const union = qToks.size + cToks.size - overlap;
  const jaccard = union > 0 ? overlap / union : 0;
  const jw = jaroWinkler(queryNorm, candNorm);

  // Bonus when every meaningful query token matches a candidate token
  const containment = qToks.size > 0 && overlap === qToks.size ? 0.9 : 0;
  return Number(Math.min(1, Math.max(jw, jaccard * 0.45 + jw * 0.55, containment)).toFixed(4));
}

interface IndexedName {
  entityIdx: number;
  raw: string;
  norm: string;
}

export class SanctionsIndex {
  private byList = new Map<SanctionList, SanctionEntity[]>();
  private entities: SanctionEntity[] = [];
  private names: IndexedName[] = [];
  private tokenIndex = new Map<string, number[]>();
  private walletIndex = new Map<string, WalletEntry[]>();
  private datasetDigest = "";
  private statuses = new Map<SanctionList, SourceStatus>();
  private refreshPromise: Promise<void> | null = null;
  private lastRefreshAttemptMs = 0;
  private lastRefreshErrorMs = 0;

  constructor(opts: { loadBundledSnapshot?: boolean } = {}) {
    if (opts.loadBundledSnapshot && this.tryLoadSnapshot()) {
      return;
    }
    this.loadSeed();
  }

  tryLoadSnapshot(): boolean {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.join(dir, "..", "data", "snapshot.json.gz"),
      path.join(dir, "..", "..", "data", "snapshot.json.gz"),
      path.join(process.cwd(), "data", "snapshot.json.gz"),
    ];
    const snapPath = candidates.find((p) => fs.existsSync(p));
    if (!snapPath) return false;
    try {
      const parsed = JSON.parse(zlib.gunzipSync(fs.readFileSync(snapPath)).toString("utf8")) as {
        generatedAt?: string;
        entities?: Array<[string, SanctionList, string, string, string[], SanctionEntity["entityType"], string[], Array<[string, string, string]>]>;
      };
      if (!Array.isArray(parsed.entities) || parsed.entities.length < 100) return false;
      this.byList.clear();
      for (const l of ALL_LISTS) this.byList.set(l, []);
      for (const row of parsed.entities) {
        const [id, list, referenceId, primaryName, aliases, entityType, programs, wallets] = row;
        if (!ALL_LISTS.includes(list)) continue;
        this.byList.get(list)!.push({
          id,
          list,
          referenceId,
          primaryName,
          aliases: aliases || [],
          entityType: entityType || "unknown",
          programs: programs || [],
          wallets: (wallets || []).map(([chain, address, normalized]) => ({ chain, address, normalized })),
        });
      }
      const ts = parsed.generatedAt || new Date().toISOString();
      for (const l of ALL_LISTS) {
        const ents = this.byList.get(l) || [];
        this.statuses.set(l, {
          list: l,
          sourceUrl:
            l === "OFAC"
              ? OFFICIAL_FEED_URLS.OFAC_SDN
              : l === "UN"
                ? OFFICIAL_FEED_URLS.UN_CONSOLIDATED
                : l === "EU"
                  ? OFFICIAL_FEED_URLS.EU_FSF_CSV
                  : OFFICIAL_FEED_URLS.UK_FCDO_CSV,
          entityCount: ents.length,
          walletCount: ents.reduce((acc, e) => acc + e.wallets.length, 0),
          lastUpdatedAt: ents.length > 0 ? ts : null,
          lastStatus: ents.length > 0 ? "ok" : "seed",
        });
      }
      this.rebuildIndexes();
      return true;
    } catch {
      return false;
    }
  }

  loadSeed(seed: SanctionEntity[] = SEED_ENTITIES): void {
    this.byList.clear();
    for (const l of ALL_LISTS) {
      this.byList.set(l, []);
    }
    for (const ent of seed) {
      this.byList.get(ent.list)?.push(ent);
    }
    for (const l of ALL_LISTS) {
      const ents = this.byList.get(l) || [];
      this.statuses.set(l, {
        list: l,
        sourceUrl:
          l === "OFAC"
            ? OFFICIAL_FEED_URLS.OFAC_SDN
            : l === "UN"
              ? OFFICIAL_FEED_URLS.UN_CONSOLIDATED
              : l === "EU"
                ? OFFICIAL_FEED_URLS.EU_FSF_CSV
                : OFFICIAL_FEED_URLS.UK_FCDO_CSV,
        entityCount: ents.length,
        walletCount: ents.reduce((acc, e) => acc + e.wallets.length, 0),
        lastUpdatedAt: new Date().toISOString(),
        lastStatus: "seed",
      });
    }
    this.rebuildIndexes();
  }

  replaceList(list: SanctionList, entities: SanctionEntity[], status: "ok" | "error", errorMsg?: string): void {
    if (status === "ok" && entities.length > 0) {
      this.byList.set(list, entities);
    }
    const current = this.byList.get(list) || [];
    const prev = this.statuses.get(list);
    this.statuses.set(list, {
      list,
      sourceUrl: prev?.sourceUrl || "",
      entityCount: current.length,
      walletCount: current.reduce((acc, e) => acc + e.wallets.length, 0),
      lastUpdatedAt: status === "ok" ? new Date().toISOString() : prev?.lastUpdatedAt ?? null,
      lastStatus: status,
      ...(errorMsg ? { lastError: errorMsg.slice(0, 200) } : {}),
    });
    if (status === "ok" && entities.length > 0) {
      this.rebuildIndexes();
    }
  }

  private rebuildIndexes(): void {
    const ents: SanctionEntity[] = [];
    const names: IndexedName[] = [];
    const tokIdx = new Map<string, number[]>();
    const wIdx = new Map<string, WalletEntry[]>();

    for (const l of ALL_LISTS) {
      for (const e of this.byList.get(l) || []) {
        const eIdx = ents.length;
        ents.push(e);

        const allNames = [e.primaryName, ...e.aliases];
        const seenNorm = new Set<string>();
        for (const raw of allNames) {
          const norm = normalizeName(raw);
          if (!norm || seenNorm.has(norm)) continue;
          seenNorm.add(norm);
          const nIdx = names.length;
          names.push({ entityIdx: eIdx, raw, norm });
          for (const tok of new Set(tokenize(norm))) {
            let arr = tokIdx.get(tok);
            if (!arr) {
              arr = [];
              tokIdx.set(tok, arr);
            }
            arr.push(nIdx);
            // Also index 3-char prefix for mild typo recall
            if (tok.length >= 4) {
              const pfx = `#${tok.slice(0, 3)}`;
              let pArr = tokIdx.get(pfx);
              if (!pArr) {
                pArr = [];
                tokIdx.set(pfx, pArr);
              }
              pArr.push(nIdx);
            }
          }
        }

        for (const w of e.wallets) {
          const entry: WalletEntry = {
            chain: w.chain,
            address: w.address,
            normalized: w.normalized,
            entityId: e.id,
            list: e.list,
            referenceId: e.referenceId,
            primaryName: e.primaryName,
            programs: e.programs,
          };
          const existing = wIdx.get(w.normalized);
          if (existing) existing.push(entry);
          else wIdx.set(w.normalized, [entry]);
        }
      }
    }

    this.entities = ents;
    this.names = names;
    this.tokenIndex = tokIdx;
    this.walletIndex = wIdx;

    const digestInput = ALL_LISTS.map((l) => {
      const st = this.statuses.get(l);
      return `${l}:${st?.entityCount || 0}:${st?.walletCount || 0}`;
    }).join("|");
    this.datasetDigest = createHash("sha256").update(digestInput).digest("hex").slice(0, 16);
  }

  getSourcesStatus(): { totalEntities: number; totalWallets: number; datasetDigest: string; sources: SourceStatus[] } {
    return {
      totalEntities: this.entities.length,
      totalWallets: Array.from(this.walletIndex.values()).reduce((a, b) => a + b.length, 0),
      datasetDigest: this.datasetDigest,
      sources: ALL_LISTS.map((l) => this.statuses.get(l)!),
    };
  }

  private makeReceipt(listsChecked: SanctionList[]): ComplianceReceipt {
    return {
      receiptId: `sg_${randomBytes(8).toString("hex")}`,
      screenedAt: new Date().toISOString(),
      datasetDigest: this.datasetDigest,
      listsChecked,
    };
  }

  isStale(ttlMs = 6 * 60 * 60 * 1000, nowMs = Date.now()): boolean {
    for (const l of ALL_LISTS) {
      const st = this.statuses.get(l);
      if (!st || st.entityCount === 0 || st.lastStatus === "seed" || !st.lastUpdatedAt) return true;
      const parsed = Date.parse(st.lastUpdatedAt);
      if (!Number.isFinite(parsed) || nowMs - parsed >= ttlMs) return true;
    }
    return false;
  }

  maybeRefreshInBackground(
    fetchFn: typeof fetch = fetch,
    opts: { ttlMs?: number; errorCooldownMs?: number; nowMs?: number } = {}
  ): boolean {
    const ttlMs = opts.ttlMs ?? 6 * 60 * 60 * 1000;
    const errorCooldownMs = opts.errorCooldownMs ?? 30 * 60 * 1000;
    const nowMs = opts.nowMs ?? Date.now();
    if (this.refreshPromise) return false;
    if (!this.isStale(ttlMs, nowMs)) return false;
    if (this.lastRefreshAttemptMs > 0 && nowMs - this.lastRefreshAttemptMs < errorCooldownMs) {
      return false;
    }
    void this.refreshLiveSources(fetchFn);
    return true;
  }

  async refreshLiveSources(fetchFn: typeof fetch = fetch, timeoutMs = 90_000): Promise<void> {
    if (this.refreshPromise) return this.refreshPromise;
    this.lastRefreshAttemptMs = Date.now();
    this.refreshPromise = (async () => {
      const fetchText = async (url: string) => {
        const res = await fetchFn(url, {
          signal: AbortSignal.timeout(timeoutMs),
          headers: { "User-Agent": "SanctionsGuard/0.2.1 (+https://sanctionsguard.cloud.run)" },
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.text();
      };

      // Run feeds sequentially to keep peak RAM low on 512 MiB Cloud Run instances
      try {
        const sdn = await fetchText(OFFICIAL_FEED_URLS.OFAC_SDN);
        const alt = await fetchText(OFFICIAL_FEED_URLS.OFAC_ALT).catch(() => "");
        const parsed = parseOfacCsv(sdn, alt);
        if (parsed.length < 100) throw new Error(`Unexpected OFAC count: ${parsed.length}`);
        this.replaceList("OFAC", parsed, "ok");
      } catch (err) {
        this.lastRefreshErrorMs = Date.now();
        this.replaceList("OFAC", [], "error", err instanceof Error ? err.message : "ofac_error");
      }

      try {
        const xml = await fetchText(OFFICIAL_FEED_URLS.UN_CONSOLIDATED);
        const parsed = parseUnXml(xml);
        if (parsed.length < 50) throw new Error(`Unexpected UN count: ${parsed.length}`);
        this.replaceList("UN", parsed, "ok");
      } catch (err) {
        this.lastRefreshErrorMs = Date.now();
        this.replaceList("UN", [], "error", err instanceof Error ? err.message : "un_error");
      }

      try {
        const csv = await fetchText(OFFICIAL_FEED_URLS.EU_FSF_CSV);
        const parsed = parseEuCsv(csv);
        if (parsed.length < 50) throw new Error(`Unexpected EU count: ${parsed.length}`);
        this.replaceList("EU", parsed, "ok");
      } catch (err) {
        this.lastRefreshErrorMs = Date.now();
        this.replaceList("EU", [], "error", err instanceof Error ? err.message : "eu_error");
      }

      try {
        const csv = await fetchText(OFFICIAL_FEED_URLS.UK_FCDO_CSV);
        const parsed = parseUkCsv(csv);
        if (parsed.length < 50) throw new Error(`Unexpected UK count: ${parsed.length}`);
        this.replaceList("UK", parsed, "ok");
      } catch (err) {
        this.lastRefreshErrorMs = Date.now();
        this.replaceList("UK", [], "error", err instanceof Error ? err.message : "uk_error");
      }
    })().finally(() => {
      this.refreshPromise = null;
    });
    return this.refreshPromise;
  }

  screenEntity(input: ScreenEntityInput): ScreenEntityResult {
    const query = String(input.name || "").trim();
    if (!query) throw new Error("Field 'name' is required and cannot be empty.");

    const listsChecked: SanctionList[] =
      Array.isArray(input.lists) && input.lists.length > 0
        ? (input.lists.filter((l) => ALL_LISTS.includes(l)) as SanctionList[])
        : [...ALL_LISTS];
    const allowedLists = new Set(listsChecked);
    const threshold = Math.min(1, Math.max(0.5, Number.isFinite(input.threshold) ? Number(input.threshold) : 0.8));
    const limit = Math.min(50, Math.max(1, Number.isFinite(input.limit) ? Math.floor(Number(input.limit)) : 10));
    const wantedType = input.entityType && input.entityType !== "any" ? input.entityType : null;

    const qNorm = normalizeName(query);
    const qToks = tokenize(qNorm);

    // Gather candidate name indices from inverted token index + 3-char prefix index
    const candSet = new Set<number>();
    for (const tok of qToks) {
      for (const nIdx of this.tokenIndex.get(tok) || []) candSet.add(nIdx);
      if (tok.length >= 4 && candSet.size < 300) {
        for (const nIdx of this.tokenIndex.get(`#${tok.slice(0, 3)}`) || []) candSet.add(nIdx);
      }
    }
    // Small-index safety fallback (e.g. cold seed or heavily misspelled short string)
    if (candSet.size === 0 && this.names.length <= 2000) {
      for (let i = 0; i < this.names.length; i++) candSet.add(i);
    }

    const bestByEntity = new Map<number, { score: number; matchedName: string }>();
    for (const nIdx of candSet) {
      const entry = this.names[nIdx];
      const ent = this.entities[entry.entityIdx];
      if (!allowedLists.has(ent.list)) continue;
      if (wantedType && ent.entityType !== wantedType && ent.entityType !== "unknown") continue;

      const score = hybridNameScore(qNorm, entry.norm);
      if (score < threshold) continue;
      const prev = bestByEntity.get(entry.entityIdx);
      if (!prev || score > prev.score) {
        bestByEntity.set(entry.entityIdx, { score, matchedName: entry.raw });
      }
    }

    const matches: EntityMatch[] = Array.from(bestByEntity.entries())
      .map(([eIdx, m]) => {
        const ent = this.entities[eIdx];
        return {
          id: ent.id,
          list: ent.list,
          referenceId: ent.referenceId,
          primaryName: ent.primaryName,
          matchedName: m.matchedName,
          entityType: ent.entityType,
          programs: ent.programs,
          score: m.score,
          walletsCount: ent.wallets.length,
          ...(ent.remarks ? { remarks: ent.remarks } : {}),
        };
      })
      .sort((a, b) => b.score - a.score || a.primaryName.localeCompare(b.primaryName))
      .slice(0, limit);

    const highestScore = matches[0]?.score ?? 0;
    const verdict =
      highestScore >= 0.92 ? "MATCH" : highestScore >= threshold ? "POSSIBLE_MATCH" : "CLEAR";
    const riskScore =
      verdict === "MATCH" ? Math.round(highestScore * 100) : verdict === "POSSIBLE_MATCH" ? Math.round(highestScore * 80) : 0;

    return {
      query,
      verdict,
      riskScore,
      highestScore,
      threshold,
      matches,
      receipt: this.makeReceipt(listsChecked),
    };
  }

  screenWallet(input: ScreenWalletInput): ScreenWalletResult {
    const rawAddr = String(input.address || "").trim();
    if (!rawAddr || rawAddr.length < 20) {
      throw new Error("Field 'address' must be a valid cryptocurrency wallet address (>= 20 chars).");
    }

    const listsChecked: SanctionList[] =
      Array.isArray(input.lists) && input.lists.length > 0
        ? (input.lists.filter((l) => ALL_LISTS.includes(l)) as SanctionList[])
        : [...ALL_LISTS];
    const allowedLists = new Set(listsChecked);

    const { normalized, detectedChain } = normalizeWalletAddress(rawAddr, input.chain);
    const hits = (this.walletIndex.get(normalized) || []).filter((w) => allowedLists.has(w.list));

    return {
      address: rawAddr,
      detectedChain,
      verdict: hits.length > 0 ? "MATCH" : "CLEAR",
      riskScore: hits.length > 0 ? 100 : 0,
      matches: hits.map((h) => ({
        entityId: h.entityId,
        list: h.list,
        referenceId: h.referenceId,
        primaryName: h.primaryName,
        chain: h.chain,
        address: h.address,
        programs: h.programs,
      })),
      receipt: this.makeReceipt(listsChecked),
    };
  }

  screenBatch(input: ScreenBatchInput): ScreenBatchResult {
    if (!Array.isArray(input.items) || input.items.length === 0) {
      throw new Error("Field 'items' must be a non-empty array of { type, query } entries.");
    }
    if (input.items.length > 50) {
      throw new Error("Batch limit exceeded: maximum 50 items per request.");
    }

    let matchCount = 0;
    let possibleMatchCount = 0;
    let clearCount = 0;
    const allListsSet = new Set<SanctionList>();
    const results: ScreenBatchResult["results"] = [];

    for (let idx = 0; idx < input.items.length; idx++) {
      const item = input.items[idx];
      const itemType = item.type === "wallet" ? "wallet" : "entity";
      if (itemType === "wallet") {
        const res = this.screenWallet({ address: item.query, chain: item.chain, lists: item.lists });
        res.receipt.listsChecked.forEach((l) => allListsSet.add(l));
        if (res.verdict === "MATCH") matchCount += 1;
        else clearCount += 1;
        results.push({ index: idx, type: "wallet", query: item.query, result: res });
      } else {
        const res = this.screenEntity({
          name: item.query,
          entityType: item.entityType,
          threshold: item.threshold,
          lists: item.lists,
        });
        res.receipt.listsChecked.forEach((l) => allListsSet.add(l));
        if (res.verdict === "MATCH") matchCount += 1;
        else if (res.verdict === "POSSIBLE_MATCH") possibleMatchCount += 1;
        else clearCount += 1;
        results.push({ index: idx, type: "entity", query: item.query, result: res });
      }
    }

    return {
      total: results.length,
      matchCount,
      possibleMatchCount,
      clearCount,
      results,
      receipt: this.makeReceipt(Array.from(allListsSet)),
    };
  }
}
