import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  OFFICIAL_FEED_URLS,
  parseOfacCsv,
  parseUnXml,
  parseEuCsv,
  parseUkCsv,
} from "../apify-actor/engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.join(__dirname, "..", "data", "snapshot.json.gz");
const APIFY_OUT_PATH = path.join(__dirname, "..", "apify-actor", "data", "snapshot.json.gz");
const UA = "SanctionsGuard/0.2.1 (+https://sanctionsguard.cloud.run)";

async function fetchTextWithFallback(label, url, timeoutMs = 120_000) {
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    try {
      const res = await fetch(url, {
        signal: AbortSignal.timeout(timeoutMs),
        headers: { "User-Agent": UA },
      });
      if (!res.ok) throw new Error(`${label} HTTP ${res.status}`);
      const text = await res.text();
      console.log(`Fetched ${label}: ${text.length} chars (attempt ${attempt})`);
      return text;
    } catch (err) {
      console.warn(`Fetch ${label} attempt ${attempt} failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  console.log(`Trying curl.exe fallback for ${label}...`);
  const tmpFile = path.join(__dirname, "..", "data", `.tmp-${label.toLowerCase()}.dat`);
  try {
    execFileSync("curl.exe", ["-fSL", "--max-time", "180", "-A", UA, "-o", tmpFile, url], {
      stdio: "inherit",
    });
    const text = fs.readFileSync(tmpFile, "utf8");
    console.log(`Fetched ${label} via curl.exe: ${text.length} chars`);
    return text;
  } finally {
    if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
  }
}

function toTuple(e) {
  return [
    e.id,
    e.list,
    e.referenceId,
    e.primaryName,
    e.aliases || [],
    e.entityType || "unknown",
    e.programs || [],
    (e.wallets || []).map((w) => [w.chain, w.address, w.normalized]),
  ];
}

async function main() {
  const sdn = await fetchTextWithFallback("OFAC_SDN", OFFICIAL_FEED_URLS.OFAC_SDN);
  const alt = await fetchTextWithFallback("OFAC_ALT", OFFICIAL_FEED_URLS.OFAC_ALT);
  const ofac = parseOfacCsv(sdn, alt);
  if (ofac.length < 10_000) throw new Error(`Unexpected OFAC count: ${ofac.length}`);

  const unXml = await fetchTextWithFallback("UN_CONSOLIDATED", OFFICIAL_FEED_URLS.UN_CONSOLIDATED);
  const un = parseUnXml(unXml);
  if (un.length < 200) throw new Error(`Unexpected UN count: ${un.length}`);

  const euCsv = await fetchTextWithFallback("EU_FSF_CSV", OFFICIAL_FEED_URLS.EU_FSF_CSV);
  const eu = parseEuCsv(euCsv);
  if (eu.length < 500) throw new Error(`Unexpected EU count: ${eu.length}`);

  const ukCsv = await fetchTextWithFallback("UK_FCDO_CSV", OFFICIAL_FEED_URLS.UK_FCDO_CSV, 150_000);
  const uk = parseUkCsv(ukCsv);
  if (uk.length < 500) throw new Error(`Unexpected UK count: ${uk.length}`);

  const all = [...ofac, ...un, ...eu, ...uk];
  const wallets = all.reduce((acc, e) => acc + (e.wallets ? e.wallets.length : 0), 0);
  const payload = {
    generatedAt: new Date().toISOString(),
    counts: {
      OFAC: ofac.length,
      UN: un.length,
      EU: eu.length,
      UK: uk.length,
      total: all.length,
      wallets,
    },
    entities: all.map(toTuple),
  };

  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  fs.mkdirSync(path.dirname(APIFY_OUT_PATH), { recursive: true });
  const gz = zlib.gzipSync(JSON.stringify(payload), { level: 9 });
  fs.writeFileSync(OUT_PATH, gz);
  fs.writeFileSync(APIFY_OUT_PATH, gz);

  console.log(
    `Wrote ${OUT_PATH} and ${APIFY_OUT_PATH}: OFAC=${ofac.length} UN=${un.length} EU=${eu.length} UK=${uk.length} total=${all.length} wallets=${wallets} gzBytes=${gz.length}`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
