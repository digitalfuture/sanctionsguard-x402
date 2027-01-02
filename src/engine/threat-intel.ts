import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import type { ThreatCategory, ThreatIntelHit, ThreatIntelStatus } from "../types.js";

export const SCAMSNIFFER_ADDRESS_URL =
  "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json";

/**
 * Verified sample entries from ScamSniffer's public phishing/drainer blacklist
 * used as a deterministic fallback when running without data/threat-intel.json.gz.
 */
export const SEED_PHISHING_ADDRESSES = [
  "0x101ce0cedd142f199c9ef61739ae59b6611a0fc0",
  "0x43412801d29861ecc4c4d86e5becfd16af86a67b",
  "0x51d07e2899c0ac6058b52c6f8f352f73d3f0e2e9",
  "0x66efc9f2604dc771d0081111b296a1e98d4f0a57",
  "0xc3e6157dfe1bfc2bd93cf74cde85b0ca7ba77aa8",
];

interface ThreatIntelSnapshot {
  generatedAt?: string;
  digest?: string;
  sources?: Array<{
    id: string;
    name: string;
    url: string;
    category: ThreatCategory;
    count: number;
  }>;
  addresses?: string[];
}

export class ThreatIntelIndex {
  private map = new Map<string, ThreatIntelHit>();
  private digest = "";
  private lastUpdatedAt: string | null = null;
  private lastStatus: "seed" | "ok" | "error" = "seed";
  private sources: ThreatIntelStatus["sources"] = [];
  private refreshPromise: Promise<void> | null = null;
  private lastRefreshAttemptMs = 0;

  constructor(opts: { loadBundledSnapshot?: boolean } = {}) {
    if (opts.loadBundledSnapshot && this.tryLoadSnapshot()) {
      return;
    }
    this.loadSeed();
  }

  tryLoadSnapshot(): boolean {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.join(dir, "..", "data", "threat-intel.json.gz"),
      path.join(dir, "..", "..", "data", "threat-intel.json.gz"),
      path.join(process.cwd(), "data", "threat-intel.json.gz"),
    ];
    const snapPath = candidates.find((p) => fs.existsSync(p));
    if (!snapPath) return false;
    try {
      const parsed = JSON.parse(zlib.gunzipSync(fs.readFileSync(snapPath)).toString("utf8")) as ThreatIntelSnapshot;
      if (!Array.isArray(parsed.addresses) || parsed.addresses.length < 10) return false;
      this.setAddresses(parsed.addresses, "ok", parsed.generatedAt || new Date().toISOString(), parsed.digest);
      return true;
    } catch {
      return false;
    }
  }

  loadSeed(addresses: string[] = SEED_PHISHING_ADDRESSES): void {
    this.setAddresses(addresses, "seed", new Date().toISOString());
  }

  private setAddresses(addresses: string[], status: "seed" | "ok", ts: string, providedDigest?: string): void {
    const next = new Map<string, ThreatIntelHit>();
    const cleanSorted: string[] = [];
    for (const raw of addresses) {
      const addr = String(raw || "").trim();
      if (!addr) continue;
      const norm = /^0x[0-9a-fA-F]{40}$/.test(addr) ? addr.toLowerCase() : addr;
      if (next.has(norm)) continue;
      next.set(norm, {
        source: "scamsniffer",
        category: "phishing_drainer",
        label: "ScamSniffer Verified Phishing / Wallet Drainer",
        address: addr,
      });
      cleanSorted.push(norm);
    }
    cleanSorted.sort();
    this.map = next;
    this.digest =
      providedDigest ||
      createHash("sha256").update(cleanSorted.join("\n")).digest("hex").slice(0, 16);
    this.lastUpdatedAt = ts;
    this.lastStatus = status;
    this.sources = [
      {
        id: "scamsniffer",
        name: "ScamSniffer Phishing & Drainer Blacklist",
        url: SCAMSNIFFER_ADDRESS_URL,
        category: "phishing_drainer",
        count: this.map.size,
      },
    ];
  }

  isStale(ttlMs = 6 * 60 * 60 * 1000, nowMs = Date.now()): boolean {
    if (this.map.size < 100 || this.lastStatus === "seed" || !this.lastUpdatedAt) return true;
    const parsed = Date.parse(this.lastUpdatedAt);
    return !Number.isFinite(parsed) || nowMs - parsed >= ttlMs;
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
    void this.refreshLive(fetchFn);
    return true;
  }

  async refreshLive(fetchFn: typeof fetch = fetch, timeoutMs = 20_000): Promise<void> {
    if (this.refreshPromise) return this.refreshPromise;
    this.lastRefreshAttemptMs = Date.now();
    this.refreshPromise = (async () => {
      try {
        const res = await fetchFn(SCAMSNIFFER_ADDRESS_URL, { signal: AbortSignal.timeout(timeoutMs) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const raw = (await res.json()) as unknown;
        if (!Array.isArray(raw)) throw new Error("Invalid ScamSniffer JSON");
        const valid = raw
          .map((x) => String(x || "").trim().toLowerCase())
          .filter((x) => /^0x[0-9a-f]{40}$/.test(x));
        if (valid.length < 500) throw new Error(`Unexpected ScamSniffer count: ${valid.length}`);
        this.setAddresses(valid, "ok", new Date().toISOString());
      } catch {
        this.lastStatus = "error";
      }
    })().finally(() => {
      this.refreshPromise = null;
    });
    return this.refreshPromise;
  }

  checkAddress(rawAddress: string): ThreatIntelHit[] {
    const addr = String(rawAddress || "").trim();
    if (!addr) return [];
    const norm = /^0x[0-9a-fA-F]{40}$/.test(addr) ? addr.toLowerCase() : addr;
    const hit = this.map.get(norm);
    return hit ? [hit] : [];
  }

  getStatus(): ThreatIntelStatus {
    return {
      totalAddresses: this.map.size,
      digest: this.digest,
      lastUpdatedAt: this.lastUpdatedAt,
      lastStatus: this.lastStatus,
      sources: this.sources,
    };
  }
}
