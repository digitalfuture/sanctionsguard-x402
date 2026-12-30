import test from "node:test";
import assert from "node:assert/strict";
import { parseEuCsv, parseOfacCsv, parseUkCsv, parseUnXml } from "../src/engine/parsers.js";
import { SanctionsIndex } from "../src/engine/matcher.js";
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

    // Remote MCP tools/list (7/7 verb_noun + annotations)
    const mcpList = (await (
      await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      })
    ).json()) as { result: { tools: Array<{ name: string; title: string; annotations: Record<string, unknown> }> } };
    assert.equal(mcpList.result.tools.length, 7);
    for (const t of mcpList.result.tools) {
      assert.match(t.name, /^(get|screen|claim)_/);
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
