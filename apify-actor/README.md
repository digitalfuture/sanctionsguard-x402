# SanctionsGuard Apify Actor (`v0.2.0` — Staged for `2027-01-12`)

Standalone `PAY_PER_EVENT` Apify Actor bundling:
- **US OFAC SDN (`18,544`) + UN Consolidated (`281`) + `443` crypto wallets** (`data/snapshot.json.gz`)
- **ScamSniffer phishing & drainer blacklist (`2,530` EVM addresses)** (`data/threat-intel.json.gz`)
- **Level 1.5 Pre-Flight Wallet Risk** (`ETH/BASE/ARB/OPT/POLYGON` nonce/balance/contract/EIP-7702 + `Solana` 1-hop counterparty screening)

Funnel points to the live **SanctionsGuard `v0.2.0` Remote MCP & x402 v2 API** (`https://sanctionsguard.cloud.run`), Polar.sh card keys (`DF_LIVE_`), and the Agensi.io standalone skill (`$7`) / bundle (`$12`).

Local smoke test (zero deps):
```bash
SG_LOCAL_INPUT='{"action":"wallet_risk","address":"0x101ce0cedd142f199c9ef61739ae59b6611a0fc0","includeOnchain":false}' node main.mjs
```
