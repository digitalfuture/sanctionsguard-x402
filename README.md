# SanctionsGuard `v0.2.0` — OFAC, UN, EU & UK Sanctions & Level 1.5 Crypto AML (`x402 v2` + Remote MCP)

[![Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.digitalfuture/sanctionsguard-x402/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.digitalfuture/sanctionsguard-x402)
[![SanctionsGuard — Serverdex Report Card](https://serverdex.io/server/io-github-digitalfuture-sanctionsguard-x402/report-badge.svg)](https://serverdex.io/server/io-github-digitalfuture-sanctionsguard-x402?utm_source=report-badge)

Zero-dependency Node.js real-time sanctions and **Level 1.5 pre-flight crypto-wallet AML & risk screener** engineered for **Google Cloud Run Starter Tier** (`--no-build`), DeFi agents, compliance workflows, and Remote MCP clients. Follows the **DigitalFuture TDQS 4.5+ standard** (`8/8` `verb_noun` annotated MCP tools).

## Official & Open Threat-Intel Data Sources
- **US Treasury OFAC SDN + ALT CSV** (`18,544` entities + extracted `Digital Currency Address` crypto wallets)
- **UN Security Council Consolidated XML** (`281` entities)
- **EU Financial Sanctions CSV** (`FSF`) & **UK FCDO Sanctions List CSV**
- **ScamSniffer Phishing & Drainer Blacklist** (`2,530` verified EVM phishing/drainer addresses in `data/threat-intel.json.gz`)
- **Live Public RPC Pre-Flight Telemetry** (`ETH`, `Base`, `Arbitrum`, `Optimism`, `Polygon` nonce/balance/contract/EIP-7702 + `Solana` 1-hop counterparty screening)

Every screening response includes a deterministic SHA-256 `datasetDigest`, `threatIntelDigest`, `receiptId`, timestamp, and `listsChecked` audit receipt.

## Payment Options
- **Card / Apple Pay (`$5 / $10 / $20`, shared across all 11 DigitalFuture APIs):** [Polar.sh Checkout](https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6) → `X-API-Key: DF_LIVE_-...`
- **Dual-Rail `x402 v2` USDC (Pay-Per-Call, Zero API Key):**
  - Base Mainnet (`eip155:8453`): `0x09E9519dC2b8492E5A272945e15d70199B8aF6B4`
  - Solana Mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`): `5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy`
- **Offline Standalone Skill (`$7` on Agensi.io):** [Offline OFAC & UN Sanctions & Crypto-Wallet AML Screener](https://www.agensi.io/skills/offline-ofac-un-sanctions-crypto-wallet-aml-screener)
- **Document & Compliance Pro Pack (`$12`, save 37% — DocParse + DocForge + SanctionsGuard):** [Agensi.io Bundle](https://www.agensi.io/bundles/document-compliance-pro-pack-pdf-docx-xlsx-sanctions-aml)
- **All 7 Pro Offline Agent Skills (`$24`, save 44%):** [Agensi.io Suite](https://www.agensi.io/bundles/complete-digitalfuture-ai-agent-suite-7-pro-skills)
- **30-Second Quickstart (Claude Code, Cursor, LangGraph, OpenAI Agents):** https://github.com/digitalfuture/mcp-x402-quickstart
- **Agents Index (Verified + Partner):** [io.github.digitalfuture/sanctionsguard-x402](https://agentsindex.org/agents/io-github-digitalfuture-sanctionsguard-x402/) · [Leave a Review](https://agentsindex.org/review/?agent=io-github-digitalfuture-sanctionsguard-x402&invite=a0da8b46764ec549)

## Endpoints & MCP Tools
| Endpoint | MCP Tool (`verb_noun`) | Price (USDC) | Description |
| :--- | :--- | :---: | :--- |
| `POST /demo/screen` | — | **Free** | Preview single entity or wallet screening |
| `GET /v1/sources/status` | `get_sanctions_sources` | **Free** | Per-list entity/wallet counts, digest & refresh status |
| `POST /v1/screen/entity` | `screen_sanctions_entity` | **$0.01** | Fuzzy Jaro-Winkler + Jaccard match across OFAC, UN, EU & UK |
| `POST /v1/screen/wallet` | `screen_crypto_wallet` | **$0.01** | Exact O(1) lookup of sanctioned + ScamSniffer phishing/drainer wallets |
| `POST /v1/screen/wallet/risk` | `assess_wallet_risk` | **$0.02** | Level 1.5 pre-flight AML risk: sanctions + ScamSniffer + RPC + Solana 1-hop |
| `POST /v1/screen/batch` | `screen_sanctions_batch` | **$0.05** | Batch screen up to 50 mixed entities & wallets |
| `POST /v1/keys/claim` | `claim_usdc_api_key` | **Free** | Claim prepaid `sg_live_...` key from Base USDC transfer |
| `GET /v1/keys/balance` | `get_api_key_balance` | **Free** | Check remaining balance (`sg_live_` or `DF_LIVE_`) |

## Run Locally / Deploy to Cloud Run
```bash
npm start   # runs node dist/server.mjs on $PORT (default 8080)
npm test    # runs unit & HTTP integration tests
```

## Disclaimer
Informational screening tool using public government sanctions lists. Always verify final compliance determinations against official government notices.

## License
MIT
