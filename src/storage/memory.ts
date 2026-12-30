import type { ApiKeyRecord, MetricEntry, UsdcClaimRecord } from "../types.js";

export interface SanctionsStore {
  getApiKey(keyHash: string): Promise<ApiKeyRecord | null>;
  getUsdcClaim(txHash: string): Promise<UsdcClaimRecord | null>;
  creditApiKeyFromClaim(
    claim: UsdcClaimRecord,
    keyPrefix: string
  ): Promise<{ credited: boolean; key: ApiKeyRecord | null }>;
  debitApiKey(
    keyHash: string,
    amountMicroUsdc: number
  ): Promise<{ ok: boolean; balanceMicroUsdc: number }>;
  recordMetric(
    route: string,
    kind: "paid" | "free" | "challenge_402" | "error",
    revenueMicroUsdc?: number
  ): Promise<void>;
  getMetricsSummary(): Promise<MetricEntry[]>;
}

export class MemorySanctionsStore implements SanctionsStore {
  private readonly keys = new Map<string, ApiKeyRecord>();
  private readonly claims = new Map<string, UsdcClaimRecord>();
  private readonly metrics = new Map<string, MetricEntry>();

  async getApiKey(keyHash: string): Promise<ApiKeyRecord | null> {
    return this.keys.get(keyHash) ?? null;
  }

  async getUsdcClaim(txHash: string): Promise<UsdcClaimRecord | null> {
    return this.claims.get(txHash.toLowerCase()) ?? null;
  }

  async creditApiKeyFromClaim(
    claim: UsdcClaimRecord,
    keyPrefix: string
  ): Promise<{ credited: boolean; key: ApiKeyRecord | null }> {
    const normTx = claim.txHash.toLowerCase();
    if (this.claims.has(normTx)) {
      return { credited: false, key: this.keys.get(claim.keyHash) ?? null };
    }
    this.claims.set(normTx, { ...claim, txHash: normTx });
    const existing = this.keys.get(claim.keyHash);
    if (existing) {
      const updated: ApiKeyRecord = {
        ...existing,
        balanceMicroUsdc: existing.balanceMicroUsdc + claim.amountMicroUsdc,
        totalDepositedMicroUsdc: existing.totalDepositedMicroUsdc + claim.amountMicroUsdc,
      };
      this.keys.set(claim.keyHash, updated);
      return { credited: true, key: updated };
    }
    const created: ApiKeyRecord = {
      keyHash: claim.keyHash,
      keyPrefix,
      balanceMicroUsdc: claim.amountMicroUsdc,
      totalDepositedMicroUsdc: claim.amountMicroUsdc,
      totalSpentMicroUsdc: 0,
      callsCount: 0,
      createdAt: claim.claimedAt,
      lastUsedAt: null,
    };
    this.keys.set(claim.keyHash, created);
    return { credited: true, key: created };
  }

  async debitApiKey(
    keyHash: string,
    amountMicroUsdc: number
  ): Promise<{ ok: boolean; balanceMicroUsdc: number }> {
    const existing = this.keys.get(keyHash);
    if (!existing || existing.balanceMicroUsdc < amountMicroUsdc) {
      return { ok: false, balanceMicroUsdc: existing?.balanceMicroUsdc ?? 0 };
    }
    const updated: ApiKeyRecord = {
      ...existing,
      balanceMicroUsdc: existing.balanceMicroUsdc - amountMicroUsdc,
      totalSpentMicroUsdc: existing.totalSpentMicroUsdc + amountMicroUsdc,
      callsCount: existing.callsCount + 1,
      lastUsedAt: new Date().toISOString(),
    };
    this.keys.set(keyHash, updated);
    return { ok: true, balanceMicroUsdc: updated.balanceMicroUsdc };
  }

  async recordMetric(
    route: string,
    kind: "paid" | "free" | "challenge_402" | "error",
    revenueMicroUsdc = 0
  ): Promise<void> {
    const day = new Date().toISOString().slice(0, 10);
    const id = `${day}::${route}`;
    const entry =
      this.metrics.get(id) ??
      {
        day,
        route,
        paid_calls: 0,
        free_calls: 0,
        challenges_402: 0,
        errors: 0,
        revenue_micro_usdc: 0,
      };
    if (kind === "paid") entry.paid_calls += 1;
    else if (kind === "free") entry.free_calls += 1;
    else if (kind === "challenge_402") entry.challenges_402 += 1;
    else entry.errors += 1;
    entry.revenue_micro_usdc += revenueMicroUsdc;
    this.metrics.set(id, entry);
  }

  async getMetricsSummary(): Promise<MetricEntry[]> {
    return Array.from(this.metrics.values()).sort(
      (a, b) => b.day.localeCompare(a.day) || a.route.localeCompare(b.route)
    );
  }
}
