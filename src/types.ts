export type SanctionList = "OFAC" | "UN" | "EU" | "UK";
export type EntityType = "individual" | "entity" | "vessel" | "aircraft" | "unknown";

export interface SanctionEntity {
  id: string;
  list: SanctionList;
  referenceId: string;
  primaryName: string;
  aliases: string[];
  entityType: EntityType;
  programs: string[];
  remarks?: string;
  wallets: WalletRef[];
}

export interface WalletRef {
  chain: string;
  address: string;
  normalized: string;
}

export interface WalletEntry {
  chain: string;
  address: string;
  normalized: string;
  entityId: string;
  list: SanctionList;
  referenceId: string;
  primaryName: string;
  programs: string[];
}

export interface SourceStatus {
  list: SanctionList;
  sourceUrl: string;
  entityCount: number;
  walletCount: number;
  lastUpdatedAt: string | null;
  lastStatus: "seed" | "ok" | "error";
  lastError?: string;
}

export interface ComplianceReceipt {
  receiptId: string;
  screenedAt: string;
  datasetDigest: string;
  listsChecked: SanctionList[];
}

export interface ScreenEntityInput {
  name: string;
  lists?: SanctionList[];
  entityType?: EntityType | "any";
  threshold?: number;
  limit?: number;
}

export interface ScreenWalletInput {
  address: string;
  chain?: string;
  lists?: SanctionList[];
}

export interface BatchItemInput {
  type: "entity" | "wallet";
  query: string;
  chain?: string;
  entityType?: EntityType | "any";
  threshold?: number;
  lists?: SanctionList[];
}

export interface ScreenBatchInput {
  items: BatchItemInput[];
}

export interface EntityMatch {
  id: string;
  list: SanctionList;
  referenceId: string;
  primaryName: string;
  matchedName: string;
  entityType: EntityType;
  programs: string[];
  score: number;
  walletsCount: number;
  remarks?: string;
}

export interface ScreenEntityResult {
  query: string;
  verdict: "MATCH" | "POSSIBLE_MATCH" | "CLEAR";
  riskScore: number;
  highestScore: number;
  threshold: number;
  matches: EntityMatch[];
  receipt: ComplianceReceipt;
}

export interface ScreenWalletResult {
  address: string;
  detectedChain: string;
  verdict: "MATCH" | "CLEAR";
  riskScore: number;
  matches: Array<{
    entityId: string;
    list: SanctionList;
    referenceId: string;
    primaryName: string;
    chain: string;
    address: string;
    programs: string[];
  }>;
  receipt: ComplianceReceipt;
}

export interface ScreenBatchResult {
  total: number;
  matchCount: number;
  possibleMatchCount: number;
  clearCount: number;
  results: Array<
    | { index: number; type: "entity"; query: string; result: ScreenEntityResult }
    | { index: number; type: "wallet"; query: string; result: ScreenWalletResult }
  >;
  receipt: ComplianceReceipt;
}

export interface Env {
  APP_NAME?: string;
  APP_VERSION?: string;
  PUBLIC_ORIGIN?: string;
  X402_ENABLED?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_AUTH?: string;
  PAY_TO_ADDRESS?: string;
  SOLANA_PAY_TO_ADDRESS?: string;
  SOLANA_FEE_PAYER?: string;
  BASE_RPC_URL?: string;
  DISABLE_LIVE_REFRESH?: string;
  PORT?: string;
}

export interface ApiKeyRecord {
  keyHash: string;
  keyPrefix: string;
  balanceMicroUsdc: number;
  totalDepositedMicroUsdc: number;
  totalSpentMicroUsdc: number;
  callsCount: number;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface UsdcClaimRecord {
  txHash: string;
  keyHash: string;
  payerAddress: string;
  amountMicroUsdc: number;
  claimedAt: string;
}

export interface MetricEntry {
  day: string;
  route: string;
  paid_calls: number;
  free_calls: number;
  challenges_402: number;
  errors: number;
  revenue_micro_usdc: number;
}
