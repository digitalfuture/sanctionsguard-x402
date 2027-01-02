import test from "node:test";
import assert from "node:assert/strict";
import { parseEuCsv, parseOfacCsv, parseUkCsv, parseUnXml } from "../src/engine/parsers.js";
import { SanctionsIndex } from "../src/engine/matcher.js";
import { ThreatIntelIndex } from "../src/engine/threat-intel.js";
import { assessWalletRisk } from "../src/engine/onchain.js";
import { createSanctionsGuardServer } from "../src/server.js";
import { MemorySanctionsStore } from "../src/storage/memory.js";
import { sha256Hex } from "../src/keys/usdc-keys.js";

test("1. OFAC SDN + ALT CSV parser extracts entities, aliases, and crypto wallets", () => {
  const sdn = [
    '36052,"TORNADO CASH","entity","CYBER2",-0-,-0-,-0-,-0-,-0-,-0-,-0-,"Digital Currency Address - ETH 0x8589427373D6D84E98730D7795D8f6f8731FDA16; Digital Currency Address - XBT 3E6ZCKRrsdPc35bA9re33hH3j7h46S5qW2"',
    '173,"ANGLO-CARIBBEAN CO., LTD.",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-',
  ].join("\n");
  const alt = '36052,1,"aka","Tornado.cash",-0-\n173,2,"aka","AVIA IMPORT",-0-';

  const parsed = parseOfacCsv(sdn, alt);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].primaryName, "TORNADO CASH");
  assert.deepEqual(parsed[0].aliases, ["Tornado.cash"]);
  assert.equal(parsed[0].wallets.length, 2);
  assert.equal(parsed[0].wallets[0].chain, "ETH");
  assert.equal(parsed[0].wallets[0].normalized, "0x8589427373d6d84e98730d7795d8f6f8731fda16");
  assert.equal(parsed[0].wallets[1].chain, "XBT");
  assert.equal(parsed[1].aliases[0], "AVIA IMPORT");
});

test("2. UN XML, EU semicolon CSV, and UK FCDO CSV parsers work cleanly", () => {
  const unXml = `<CONSOLIDATED_LIST>
    <ENTITIES><ENTITY>
      <DATAID>6908474</DATAID>
      <FIRST_NAME>AL-QAIDA</FIRST_NAME>
      <UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>
      <REFERENCE_NUMBER>QDe.004</REFERENCE_NUMBER>
      <ENTITY_ALIAS><ALIAS_NAME>THE BASE</ALIAS_NAME></ENTITY_ALIAS>
    </ENTITY></ENTITIES>
  </CONSOLIDATED_LIST>`;
  const un = parseUnXml(unXml);
  assert.equal(un.length, 1);
  assert.equal(un[0].list, "UN");
  assert.equal(un[0].referenceId, "QDe.004");
  assert.deepEqual(un[0].aliases, ["THE BASE"]);

  const euCsv = [
    "Entity_LogicalId;Entity_SubjectType;Entity_Regulation_Programme;NameAlias_WholeName;NameAlias_FirstName;NameAlias_LastName;Entity_Remark",
    "99;person;UKR;IVANOV PETR;PETR;IVANOV;",
    "99;person;UKR;PETR IVANOV;PETR;IVANOV;",
  ].join("\n");
  const eu = parseEuCsv(euCsv);
  assert.equal(eu.length, 1);
  assert.equal(eu[0].primaryName, "IVANOV PETR");
  assert.deepEqual(eu[0].aliases, ["PETR IVANOV"]);

  const ukCsv = [
    "Last Updated,30/12/2026",
    "Unique ID,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5,Group Type,Regime Name,Other Information",
    "RUS0100,TEST GROUP,LTD,,,,,,Entity,Russia,",
    "RUS0100,TEST GROUP,LIMITED,,,,,,Entity,Russia,",
  ].join("\n");
  const uk = parseUkCsv(ukCsv);
  assert.equal(uk.length, 1);
  assert.equal(uk[0].primaryName, "TEST GROUP LTD");
  assert.deepEqual(uk[0].aliases, ["TEST GROUP LIMITED"]);
});

test("3. Fuzzy entity matching catches exact/typos/aliases and clears benign names", () => {
  const index = new SanctionsIndex();

  const exact = index.screenEntity({ name: "Tornado Cash" });
  assert.equal(exact.verdict, "MATCH");
  assert.equal(exact.riskScore, 100);
  assert.equal(exact.matches[0].list, "OFAC");

  const typo = index.screenEntity({ name: "Lazarus Grup", threshold: 0.8 });
  assert.ok(typo.verdict === "MATCH" || typo.verdict === "POSSIBLE_MATCH");
  assert.equal(typo.matches[0].primaryName, "LAZARUS GROUP");

  const alias = index.screenEntity({ name: "APT38" });
  assert.equal(alias.verdict, "MATCH");
  assert.equal(alias.matches[0].primaryName, "LAZARUS GROUP");

  const clean = index.screenEntity({ name: "Acme Bakery Portland Oregon" });
  assert.equal(clean.verdict, "CLEAR");
  assert.equal(clean.riskScore, 0);
  assert.equal(clean.matches.length, 0);
  assert.match(clean.receipt.receiptId, /^sg_[0-9a-f]{16}$/);
});

test("4. Exact O(1) crypto wallet screening is case-insensitive for EVM and clears safe addresses", () => {
  const index = new SanctionsIndex();

  const hitLower = index.screenWallet({ address: "0x8589427373d6d84e98730d7795d8f6f8731fda16" });
  assert.equal(hitLower.verdict, "MATCH");
  assert.equal(hitLower.riskScore, 100);
  assert.equal(hitLower.detectedChain, "EVM");
  assert.equal(hitLower.matches[0].primaryName, "TORNADO CASH");

  const hitMixed = index.screenWallet({ address: "0x098B716B8Aaf21512996dC57EB0615e2383E2f96" });
  assert.equal(hitMixed.verdict, "MATCH");
  assert.equal(hitMixed.matches[0].primaryName, "LAZARUS GROUP");

  const clear = index.screenWallet({ address: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4" });
  assert.equal(clear.verdict, "CLEAR");
  assert.equal(clear.riskScore, 0);
});

test("5. Batch screening processes mixed entities & wallets and generates audit receipt", () => {
  const index = new SanctionsIndex();
  const batch = index.screenBatch({
    items: [
      { type: "entity", query: "Garantex" },
      { type: "wallet", query: "0x8589427373D6D84E98730D7795D8f6f8731FDA16" },
      { type: "entity", query: "Northwind Coffee Roasters" },
    ],
  });
  assert.equal(batch.total, 3);
  assert.equal(batch.matchCount, 2);
  assert.equal(batch.clearCount, 1);
  assert.equal(batch.results.length, 3);
  assert.ok(batch.receipt.datasetDigest.length === 16);
});

test("6. HTTP server serves discovery, glama.json, pure dual-rail x402 v2 402, sg_live_ key, and 7/7 TDQS MCP tools", async () => {
  const store = new MemorySanctionsStore();
  const index = new SanctionsIndex();
  const server = createSanctionsGuardServer({
    store,
    index,
    env: { DISABLE_LIVE_REFRESH: "true", APP_VERSION: "0.1.0" },
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address() as { port: number };
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    // Public discovery + glama.json routes
    for (const p of [
      "/",
      "/health",
      "/v1/sources/status",
      "/openapi.json",
      "/.well-known/x402",
      "/.well-known/x402.json",
      "/.well-known/agent.json",
      "/.well-known/glama.json",
      "/mcp/.well-known/glama.json",
      "/llms.txt",
    ]) {
      const res = await fetch(`${base}${p}`);
      assert.equal(res.status, 200, `Expected 200 for ${p}`);
    }

    const glama = (await (await fetch(`${base}/.well-known/glama.json`)).json()) as Record<string, string>;
    assert.equal(glama.claim, "glama_claim_NRlLlGFXDK53uxJOhN-5QBigOwbXqXF9");

    // Free demo
    const demo = (await (
      await fetch(`${base}/demo/screen`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "wallet", query: "0x8589427373D6D84E98730D7795D8f6f8731FDA16" }),
      })
    ).json()) as { verdict: string };
    assert.equal(demo.verdict, "MATCH");

    // Pure dual-rail x402 v2 402 (NO maxAmountRequired!)
    const unpaidRes = await fetch(`${base}/v1/screen/wallet`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: "0x8589427373D6D84E98730D7795D8f6f8731FDA16" }),
    });
    assert.equal(unpaidRes.status, 402);
    assert.ok(unpaidRes.headers.get("payment-required"));
    const unpaidJson = (await unpaidRes.json()) as { x402Version: number; accepts: Array<Record<string, unknown>> };
    assert.equal(unpaidJson.x402Version, 2);
    assert.equal(unpaidJson.accepts.length, 2);
    assert.equal("maxAmountRequired" in unpaidJson.accepts[0], false);
    assert.equal("maxAmountRequired" in unpaidJson.accepts[1], false);
    assert.equal(unpaidJson.accepts[0].amount, "10000");

    // Prepaid sg_live_ key debit & balance
    const testKey = "sg_live_testkey000000000000000000000000";
    const keyHash = await sha256Hex(testKey);
    await store.creditApiKeyFromClaim(
      { txHash: "0x" + "a".repeat(64), keyHash, payerAddress: "0x1", amountMicroUsdc: 100_000, claimedAt: new Date().toISOString() },
      "sg_live_test..."
    );
    const paidRes = await fetch(`${base}/v1/screen/entity`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": testKey },
      body: JSON.stringify({ name: "Tornado Cash" }),
    });
    assert.equal(paidRes.status, 200);
    assert.equal(paidRes.headers.get("x-sanctionsguard-balance-microusdc"), "90000");
    const paidJson = (await paidRes.json()) as { verdict: string };
    assert.equal(paidJson.verdict, "MATCH");

    // Remote MCP tools/list (8/8 verb_noun + annotations)
    const mcpList = (await (
      await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      })
    ).json()) as { result: { tools: Array<{ name: string; title: string; annotations: Record<string, unknown> }> } };
    assert.equal(mcpList.result.tools.length, 8);
    for (const t of mcpList.result.tools) {
      assert.match(t.name, /^(get|screen|assess|claim)_/);
      assert.ok(t.title);
      assert.equal(typeof t.annotations.readOnlyHint, "boolean");
    }

    // Paid MCP tool via X-API-Key debits $0.05 on batch
    const mcpCall = (await (
      await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": testKey },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "screen_sanctions_batch",
            arguments: { items: [{ type: "entity", query: "Garantex" }] },
          },
        }),
      })
    ).json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
    assert.ok(!mcpCall.result.isError);
    assert.equal(JSON.parse(mcpCall.result.content[0].text).matchCount, 1);

    const bal = await store.getApiKey(keyHash);
    assert.equal(bal?.balanceMicroUsdc, 40_000);
  } finally {
    server.close();
  }
});

test("7. ScamSniffer threat-intel snapshot loads 2,500+ phishing/drainer addresses and enriches /v1/screen/wallet", async () => {
  const ti = new ThreatIntelIndex({ loadBundledSnapshot: true });
  const st = ti.getStatus();
  assert.ok(st.totalAddresses >= 2500, `Expected >=2500 ScamSniffer addresses, got ${st.totalAddresses}`);
  assert.equal(st.lastStatus, "ok");

  const hit = ti.checkAddress("0x101CE0CEDD142F199C9EF61739AE59B6611A0FC0");
  assert.equal(hit.length, 1);
  assert.equal(hit[0].source, "scamsniffer");
  assert.equal(hit[0].category, "phishing_drainer");

  const store = new MemorySanctionsStore();
  const index = new SanctionsIndex();
  const server = createSanctionsGuardServer({
    store,
    index,
    threatIntel: ti,
    env: { DISABLE_LIVE_REFRESH: "true", APP_VERSION: "0.2.0", X402_ENABLED: "false" },
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/v1/screen/wallet`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: "0x101ce0cedd142f199c9ef61739ae59b6611a0fc0" }),
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as { verdict: string; matches: unknown[]; threatIntelHits?: Array<{ source: string }> };
    // Official government sanctions list remains separate from community phishing intel
    assert.equal(body.verdict, "CLEAR");
    assert.equal(body.matches.length, 0);
    assert.equal(body.threatIntelHits?.[0]?.source, "scamsniffer");
  } finally {
    server.close();
  }
});

test("8. Level 1.5 assessWalletRisk handles EIP-7702, burner wallets, ScamSniffer BLOCK, active ALLOW, RPC failure & $0.02 x402", async () => {
  const index = new SanctionsIndex();
  const ti = new ThreatIntelIndex(); // seed includes 0x101ce0...

  // 8a. ScamSniffer phishing address => BLOCK (95+)
  const scam = await assessWalletRisk(
    { address: "0x101ce0cedd142f199c9ef61739ae59b6611a0fc0", includeOnchain: false },
    index,
    ti,
    { APP_VERSION: "0.2.0" }
  );
  assert.equal(scam.verdict, "BLOCK");
  assert.equal(scam.riskLevel, "critical");
  assert.ok(scam.riskScore >= 95);
  assert.equal(scam.threatIntel.flagged, true);
  assert.equal(scam.onchain.status, "skipped");

  // 8b. Mocked EVM RPC: EIP-7702 delegated active wallet => CAUTION (35)
  const mockEip7702Fetch: typeof fetch = async (_url, init) => {
    const req = JSON.parse(String(init?.body || "{}")) as { method: string };
    if (req.method === "eth_getTransactionCount") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x14" }));
    if (req.method === "eth_getBalance") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0xde0b6b3a7640000" }));
    if (req.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0xef01001111111111111111111111111111111111111111" }));
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }));
  };
  const delegated = await assessWalletRisk(
    { address: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4", chain: "BASE" },
    index,
    ti,
    { APP_VERSION: "0.2.0" },
    mockEip7702Fetch
  );
  assert.equal(delegated.verdict, "CAUTION");
  assert.equal(delegated.onchain.chainsChecked[0].accountType, "eip7702_delegated");
  assert.equal(delegated.onchain.chainsChecked[0].txCount, 20);
  assert.equal(delegated.onchain.chainsChecked[0].nativeBalance, "1");
  assert.ok(delegated.signals.some((s) => s.code === "EIP7702_DELEGATED_EOA"));

  // 8c. Mocked EVM RPC: healthy active EOA => ALLOW
  const mockActiveFetch: typeof fetch = async (_url, init) => {
    const req = JSON.parse(String(init?.body || "{}")) as { method: string };
    if (req.method === "eth_getTransactionCount") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x64" }));
    if (req.method === "eth_getBalance") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x2386f26fc10000" }));
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }));
  };
  const healthy = await assessWalletRisk(
    { address: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4", chains: ["ETH", "BASE"] },
    index,
    ti,
    { APP_VERSION: "0.2.0" },
    mockActiveFetch
  );
  assert.equal(healthy.verdict, "ALLOW");
  assert.equal(healthy.riskScore, 0);
  assert.equal(healthy.onchain.status, "ok");

  // 8d. RPC outage degrades gracefully without false positive BLOCK
  const failFetch: typeof fetch = async () => {
    throw new Error("RPC down");
  };
  const degraded = await assessWalletRisk(
    { address: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4", chain: "BASE" },
    index,
    ti,
    { APP_VERSION: "0.2.0" },
    failFetch
  );
  assert.equal(degraded.verdict, "ALLOW");
  assert.equal(degraded.onchain.status, "unavailable");

  // 8e. HTTP /v1/screen/wallet/risk enforces $0.02 (20000 micro-USDC) x402 v2
  const store = new MemorySanctionsStore();
  const server = createSanctionsGuardServer({ store, index, threatIntel: ti, fetchFn: mockActiveFetch });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;
  try {
    const unpaid = await fetch(`http://127.0.0.1:${port}/v1/screen/wallet/risk`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4" }),
    });
    assert.equal(unpaid.status, 402);
    const json = (await unpaid.json()) as { accepts: Array<{ amount: string }> };
    assert.equal(json.accepts[0].amount, "20000");
    assert.equal(json.accepts[1].amount, "20000");
  } finally {
    server.close();
  }
});

test("9. Solana 1-hop counterparty screening detects sanctioned counterparty via RPC", async () => {
  const sanctionedSol = "SanctionedSo1Wallet1111111111111111111111111";
  const targetSol = "5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy";

  const index = new SanctionsIndex();
  index.replaceList(
    "OFAC",
    [
      {
        id: "OFAC:99999",
        list: "OFAC",
        referenceId: "99999",
        primaryName: "TEST SANCTIONED SOL ACTOR",
        aliases: [],
        entityType: "entity",
        programs: ["CYBER2"],
        wallets: [{ chain: "SOL", address: sanctionedSol, normalized: sanctionedSol }],
      },
    ],
    "ok"
  );
  const ti = new ThreatIntelIndex();

  const mockSolFetch: typeof fetch = async (_url, init) => {
    const req = JSON.parse(String(init?.body || "{}")) as { method: string };
    if (req.method === "getAccountInfo") {
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { lamports: 500_000_000, executable: false } } }));
    }
    if (req.method === "getSignaturesForAddress") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: [
            { signature: "5".repeat(64), blockTime: 1798700000 },
            { signature: "4".repeat(64), blockTime: 1798690000 },
            { signature: "3".repeat(64), blockTime: 1798680000 },
          ],
        })
      );
    }
    if (req.method === "getTransaction") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            transaction: {
              message: {
                accountKeys: [
                  { pubkey: targetSol },
                  { pubkey: sanctionedSol },
                  { pubkey: "11111111111111111111111111111111" },
                ],
              },
            },
          },
        })
      );
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: null }));
  };

  const res = await assessWalletRisk(
    { address: targetSol, chain: "SOL" },
    index,
    ti,
    { APP_VERSION: "0.2.0" },
    mockSolFetch
  );
  assert.equal(res.verdict, "BLOCK");
  assert.equal(res.riskLevel, "critical");
  assert.ok(res.riskScore >= 85);
  assert.equal(res.onchain.flaggedCounterparties.length, 1);
  assert.equal(res.onchain.flaggedCounterparties[0].address, sanctionedSol);
  assert.ok(res.signals.some((s) => s.code === "DIRECT_1HOP_SANCTIONS_HIT"));
});

test("10. Real EU FSF and UK FCDO CSV schemas parse cleanly and promote Primary Name", () => {
  const euReal = [
    "Date_file;Entity_logical_id;Subject_type;Leba_numtitle;Leba_publication_date;Leba_url;Programme;Entity_remark;Naal_logical_id;Entity_logical_id;Naal_leba_numtitle;Naal_leba_publication_date;Naal_leba_url;Naal_programme;Naal_lastname;Naal_firstname;Naal_middlename;Naal_wholename;EU_ref_num",
    "16/12/2026;13;P;1210/2003;2003-07-08;http://eur-lex;IRQ;(UNSC);17;13;1210/2003;2003-07-08;http://eur-lex;IRQ;Hussein;Saddam;;;EU.27.28",
    "16/12/2026;13;P;1210/2003;2003-07-08;http://eur-lex;IRQ;(UNSC);19;13;1210/2003;2003-07-08;http://eur-lex;IRQ;;;;Abu Ali;EU.27.28",
    "16/12/2026;99;E;1210/2003;2003-07-08;http://eur-lex;IRQ;;20;99;1210/2003;2003-07-08;http://eur-lex;IRQ;;;;;EU.99.1",
    "16/12/2026;99;E;1210/2003;2003-07-08;http://eur-lex;IRQ;;21;99;1210/2003;2003-07-08;http://eur-lex;IRQ;;;;ACME SANCTIONED CORP;EU.99.1",
  ].join("\n");
  const eu = parseEuCsv(euReal);
  assert.equal(eu.length, 2);
  assert.equal(eu[0].referenceId, "EU.27.28");
  assert.equal(eu[0].primaryName, "Saddam Hussein");
  assert.deepEqual(eu[0].aliases, ["Abu Ali"]);
  assert.equal(eu[1].primaryName, "ACME SANCTIONED CORP");

  const ukReal = [
    "Report Date: 30-Dec-2026",
    "Last Updated,Unique ID,OFSI Group ID,UN Reference Number,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5,Name type,Regime Name,Designation Type,Other Information",
    "04/08/2026,RUS0200,12703,,OLD ALIAS CORP,,,,,,AKA,The Russia Regulations,Entity,",
    "04/08/2026,RUS0200,12703,,PRIMARY OFFICIAL CORP,,,,,,Primary Name,The Russia Regulations,Entity,",
  ].join("\n");
  const uk = parseUkCsv(ukReal);
  assert.equal(uk.length, 1);
  assert.equal(uk[0].primaryName, "PRIMARY OFFICIAL CORP");
  assert.deepEqual(uk[0].aliases, ["OLD ALIAS CORP"]);
  assert.equal(uk[0].entityType, "entity");
});

test("11. Lazy stale-while-revalidate autoRefresh deduplicates calls and respects cooldown", async () => {
  const index = new SanctionsIndex();
  const ti = new ThreatIntelIndex();
  let fetchCalls = 0;

  const mockFetch: typeof fetch = async (url) => {
    fetchCalls += 1;
    const u = String(url);
    if (u.includes("sdn.csv")) {
      const rows = Array.from({ length: 120 }, (_, i) => `${i + 1},"OFAC TEST ${i}","entity","CYBER2",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-`).join("\n");
      return new Response(rows, { status: 200 });
    }
    if (u.includes("alt.csv")) return new Response("", { status: 200 });
    if (u.includes("consolidated.xml")) {
      const items = Array.from({ length: 60 }, (_, i) => `<ENTITY><DATAID>${i + 1}</DATAID><FIRST_NAME>UN TEST ${i}</FIRST_NAME></ENTITY>`).join("");
      return new Response(`<CONSOLIDATED_LIST><ENTITIES>${items}</ENTITIES></CONSOLIDATED_LIST>`, { status: 200 });
    }
    if (u.includes("csvFullSanctionsList")) {
      const header = "Date_file;Entity_logical_id;Subject_type;Programme;Entity_remark;Naal_wholename;EU_ref_num";
      const rows = Array.from({ length: 60 }, (_, i) => `01/01/2027;${i + 1};E;UKR;;EU TEST ${i};EU.${i}`).join("\n");
      return new Response(`${header}\n${rows}`, { status: 200 });
    }
    if (u.includes("UK-Sanctions-List.csv")) {
      const header = "Report Date: 02-Jan-2027\nUnique ID,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5,Name type,Regime Name,Designation Type,Other Information";
      const rows = Array.from({ length: 60 }, (_, i) => `UK${i},UK TEST ${i},,,,,,Primary Name,Russia,Entity,`).join("\n");
      return new Response(`${header}\n${rows}`, { status: 200 });
    }
    if (u.includes("scamsniffer")) {
      const addrs = Array.from({ length: 550 }, (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}`);
      return new Response(JSON.stringify(addrs), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  // Disabled autoRefresh never hits network
  const offServer = createSanctionsGuardServer({ index, threatIntel: ti, fetchFn: mockFetch, autoRefresh: false });
  await new Promise<void>((r) => offServer.listen(0, "127.0.0.1", r));
  const offPort = (offServer.address() as { port: number }).port;
  try {
    const h = (await (await fetch(`http://127.0.0.1:${offPort}/health`)).json()) as { autoRefreshEnabled: boolean };
    assert.equal(h.autoRefreshEnabled, false);
    assert.equal(fetchCalls, 0);
  } finally {
    offServer.close();
  }

  // Enabled autoRefresh triggers exactly 1 background cycle on stale index
  const onServer = createSanctionsGuardServer({ index, threatIntel: ti, fetchFn: mockFetch, autoRefresh: true });
  await new Promise<void>((r) => onServer.listen(0, "127.0.0.1", r));
  const onPort = (onServer.address() as { port: number }).port;
  try {
    const h1 = (await (await fetch(`http://127.0.0.1:${onPort}/health`)).json()) as { autoRefreshEnabled: boolean };
    assert.equal(h1.autoRefreshEnabled, true);
    await new Promise((r) => setTimeout(r, 80));
    const st = (await (await fetch(`http://127.0.0.1:${onPort}/v1/sources/status`)).json()) as {
      sources: Array<{ list: string; entityCount: number }>;
      stalenessHours: number | null;
      threatIntel: { totalAddresses: number };
    };
    assert.equal(st.sources.find((s) => s.list === "EU")?.entityCount, 60);
    assert.equal(st.sources.find((s) => s.list === "UK")?.entityCount, 60);
    assert.equal(st.threatIntel.totalAddresses, 550);
    assert.ok(st.stalenessHours !== null && st.stalenessHours < 0.1);
    const callsAfterFirst = fetchCalls;
    // Subsequent call within cooldown must not trigger another refresh
    await fetch(`http://127.0.0.1:${onPort}/health`);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(fetchCalls, callsAfterFirst);
  } finally {
    onServer.close();
  }
});

test("12. Bundled snapshot loads all 4 lists (OFAC, UN, EU, UK) cleanly", () => {
  const start = Date.now();
  const index = new SanctionsIndex({ loadBundledSnapshot: true });
  const elapsedMs = Date.now() - start;
  const st = index.getSourcesStatus();
  for (const list of ["OFAC", "UN", "EU", "UK"]) {
    const s = st.sources.find((x) => x.list === list);
    assert.ok(s && s.entityCount > 0, `Expected ${list} entities > 0, got ${s?.entityCount}`);
  }
  assert.ok(st.totalWallets > 300, `Expected wallets > 300, got ${st.totalWallets}`);
  assert.ok(elapsedMs < 2000, `Snapshot load too slow: ${elapsedMs}ms`);
});
