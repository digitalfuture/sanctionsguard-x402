import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.join(__dirname, "..", "data", "threat-intel.json.gz");

const SCAMSNIFFER_URL =
  "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json";

async function main() {
  console.log(`Fetching ScamSniffer address blacklist: ${SCAMSNIFFER_URL}`);
  const res = await fetch(SCAMSNIFFER_URL, { signal: AbortSignal.timeout(20_000) });
  if (!res.ok) throw new Error(`ScamSniffer HTTP ${res.status}`);
  const raw = await res.json();
  if (!Array.isArray(raw)) throw new Error("Unexpected ScamSniffer JSON format");

  const validSet = new Set();
  for (const item of raw) {
    const addr = String(item || "").trim().toLowerCase();
    if (/^0x[0-9a-f]{40}$/.test(addr)) validSet.add(addr);
  }
  const addresses = Array.from(validSet).sort();
  if (addresses.length < 500) {
    throw new Error(`Unexpectedly small ScamSniffer list: ${addresses.length}`);
  }

  const digest = createHash("sha256").update(addresses.join("\n")).digest("hex").slice(0, 16);
  const payload = {
    generatedAt: new Date().toISOString(),
    digest,
    sources: [
      {
        id: "scamsniffer",
        name: "ScamSniffer Phishing & Drainer Blacklist",
        url: SCAMSNIFFER_URL,
        category: "phishing_drainer",
        count: addresses.length,
      },
    ],
    addresses,
  };

  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  const gz = zlib.gzipSync(JSON.stringify(payload), { level: 9 });
  fs.writeFileSync(OUT_PATH, gz);
  console.log(
    `Wrote ${OUT_PATH}: ${addresses.length} valid EVM phishing/drainer addresses, ${gz.length} bytes gzipped (digest=${digest})`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
