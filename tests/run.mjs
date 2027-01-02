// sanctionsguard/tests/sanctionsguard.test.ts
import test from "node:test";
import assert from "node:assert/strict";

// sanctionsguard/src/engine/parsers.ts
var OFFICIAL_FEED_URLS = {
  OFAC_SDN: "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/sdn.csv",
  OFAC_ALT: "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/alt.csv",
  UN_CONSOLIDATED: "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
  EU_FSF_CSV: "https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList/content?token=dG9rZW4tMjAxNw",
  UK_FCDO_CSV: "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv"
};
var MAX_EU_ENTITIES = 25e3;
var MAX_UK_ENTITIES = 25e3;
function normalizeWalletAddress(address, chainHint = "") {
  const clean = String(address || "").trim();
  const hint = chainHint.trim().toUpperCase();
  if (/^0x[0-9a-fA-F]{40}$/.test(clean)) {
    return { normalized: clean.toLowerCase(), detectedChain: hint || "EVM" };
  }
  if (/^(bc1[0-9a-zA-Z]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(clean)) {
    return { normalized: clean, detectedChain: hint || "BTC" };
  }
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(clean)) {
    return { normalized: clean, detectedChain: hint || "TRX" };
  }
  if (/^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$/.test(clean) || /^ltc1[0-9a-z]{25,62}$/i.test(clean)) {
    return { normalized: clean, detectedChain: hint || "LTC" };
  }
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(clean)) {
    return { normalized: clean, detectedChain: hint || "SOL" };
  }
  return { normalized: clean, detectedChain: hint || "UNKNOWN" };
}
function extractCryptoWalletsFromRemarks(remarks) {
  if (!remarks) return [];
  const found = [];
  const seen = /* @__PURE__ */ new Set();
  const re = /Digital Currency Address\s*-\s*([A-Z0-9]+)\s+([A-Za-z0-9:_-]{20,120})/gi;
  let m;
  while ((m = re.exec(remarks)) !== null) {
    const rawChain = m[1].toUpperCase();
    const rawAddr = m[2].replace(/[;,.)]+$/, "");
    if (!rawAddr || rawAddr.length < 20) continue;
    const { normalized } = normalizeWalletAddress(rawAddr, rawChain);
    const key = `${rawChain}:${normalized}`;
    if (seen.has(key)) continue;
    seen.add(key);
    found.push({ chain: rawChain, address: rawAddr, normalized });
  }
  return found;
}
function forEachCsvRow(text, delimiter = ",", maxRows = 12e4, onRow = () => {
}) {
  let emitted = 0;
  let row = [];
  let field = "";
  let inQuotes = false;
  const src = text.charCodeAt(0) === 65279 ? text.slice(1) : text;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQuotes) {
      if (ch === '"') {
        if (src[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && src[i + 1] === "\n") i += 1;
      row.push(field);
      field = "";
      if (row.length > 1 || row.length === 1 && row[0].trim() !== "") {
        onRow(row);
        emitted += 1;
        if (emitted >= maxRows) return emitted;
      }
      row = [];
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.length > 1 || row.length === 1 && row[0].trim() !== "") {
      onRow(row);
      emitted += 1;
    }
  }
  return emitted;
}
function cleanOfacVal(val) {
  const t = String(val || "").trim();
  return t === "-0-" ? "" : t;
}
function mapEntityType(raw) {
  const s = raw.trim().toLowerCase();
  if (!s) return "unknown";
  if (s.includes("individual") || s === "person" || s === "p") return "individual";
  if (s.includes("vessel") || s.includes("ship")) return "vessel";
  if (s.includes("aircraft") || s.includes("plane")) return "aircraft";
  if (s.includes("entity") || s.includes("enterprise") || s.includes("org") || s === "e") return "entity";
  return "unknown";
}
function parseOfacCsv(sdnCsv, altCsv = "") {
  const byEnt = /* @__PURE__ */ new Map();
  forEachCsvRow(sdnCsv, ",", 1e5, (r) => {
    if (r.length < 4) return;
    const entNum = cleanOfacVal(r[0]);
    const name = cleanOfacVal(r[1]);
    if (!entNum || !name) return;
    const rawType = cleanOfacVal(r[2]);
    const programRaw = cleanOfacVal(r[3]);
    const remarks = cleanOfacVal(r[11]);
    const programs = programRaw ? programRaw.split(";").map((p) => p.replace(/^\]\s*\[?/, "").trim()).filter(Boolean) : [];
    const wallets = extractCryptoWalletsFromRemarks(remarks);
    byEnt.set(entNum, {
      id: `OFAC:${entNum}`,
      list: "OFAC",
      referenceId: entNum,
      primaryName: name,
      aliases: [],
      entityType: mapEntityType(rawType),
      programs,
      ...remarks ? { remarks: remarks.slice(0, 600) } : {},
      wallets
    });
  });
  if (altCsv) {
    forEachCsvRow(altCsv, ",", 15e4, (r) => {
      if (r.length < 4) return;
      const entNum = cleanOfacVal(r[0]);
      const altName = cleanOfacVal(r[3]);
      if (!entNum || !altName) return;
      const ent = byEnt.get(entNum);
      if (ent && ent.aliases.length < 25 && altName !== ent.primaryName && !ent.aliases.includes(altName)) {
        ent.aliases.push(altName);
      }
    });
  }
  return Array.from(byEnt.values());
}
function decodeXmlEntities(s) {
  return s.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
}
function extractXmlTag(block, tag) {
  const m = block.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "i"));
  return m ? decodeXmlEntities(m[1].replace(/<[^>]+>/g, "").trim()) : "";
}
function extractXmlTagsAll(block, tag) {
  const out = [];
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "gi");
  let m;
  while ((m = re.exec(block)) !== null) {
    const val = decodeXmlEntities(m[1].replace(/<[^>]+>/g, "").trim());
    if (val) out.push(val);
  }
  return out;
}
function parseUnXml(xml) {
  const entities = [];
  const parseBlock = (block, kind) => {
    const dataId = extractXmlTag(block, "DATAID");
    if (!dataId) return;
    const refNum = extractXmlTag(block, "REFERENCE_NUMBER") || dataId;
    const listType = extractXmlTag(block, "UN_LIST_TYPE") || "UN";
    const first = extractXmlTag(block, "FIRST_NAME");
    const second = extractXmlTag(block, "SECOND_NAME");
    const third = extractXmlTag(block, "THIRD_NAME");
    const fourth = extractXmlTag(block, "FOURTH_NAME");
    const primaryName = [first, second, third, fourth].filter(Boolean).join(" ").trim();
    if (!primaryName) return;
    const comments = extractXmlTag(block, "COMMENTS1");
    const aliasBlocks = block.match(/<(?:INDIVIDUAL_ALIAS|ENTITY_ALIAS)>[\s\S]*?<\/(?:INDIVIDUAL_ALIAS|ENTITY_ALIAS)>/gi) || [];
    const aliases = [];
    for (const ab of aliasBlocks) {
      for (const a of extractXmlTagsAll(ab, "ALIAS_NAME")) {
        if (a !== primaryName && !aliases.includes(a) && aliases.length < 25) {
          aliases.push(a);
        }
      }
    }
    entities.push({
      id: `UN:${dataId}`,
      list: "UN",
      referenceId: refNum,
      primaryName,
      aliases,
      entityType: kind,
      programs: [listType],
      ...comments ? { remarks: comments.slice(0, 400) } : {},
      wallets: extractCryptoWalletsFromRemarks(comments)
    });
  };
  for (const m of xml.matchAll(/<INDIVIDUAL>([\s\S]*?)<\/INDIVIDUAL>/gi)) {
    parseBlock(m[1], "individual");
  }
  for (const m of xml.matchAll(/<ENTITY>([\s\S]*?)<\/ENTITY>/gi)) {
    parseBlock(m[1], "entity");
  }
  return entities;
}
function parseEuCsv(csvText, maxEntities = MAX_EU_ENTITIES) {
  let headerParsed = false;
  let idIdx = -1;
  let refIdx = -1;
  let typeIdx = -1;
  let progIdx = -1;
  let wholeNameIdx = -1;
  let firstNameIdx = -1;
  let middleNameIdx = -1;
  let lastNameIdx = -1;
  let remarkIdx = -1;
  const byId = /* @__PURE__ */ new Map();
  forEachCsvRow(csvText, ";", 5e5, (r) => {
    if (!headerParsed) {
      headerParsed = true;
      const header = r.map((h) => h.trim().toLowerCase());
      const col = (...names) => {
        for (const name2 of names) {
          const idx = header.findIndex((h) => h === name2.toLowerCase());
          if (idx >= 0) return idx;
        }
        return -1;
      };
      idIdx = col("entity_logical_id", "entity_logicalid");
      refIdx = col("eu_ref_num");
      typeIdx = col("subject_type", "entity_subjecttype");
      progIdx = col("programme", "entity_regulation_programme");
      wholeNameIdx = col("naal_wholename", "namealias_wholename");
      firstNameIdx = col("naal_firstname", "namealias_firstname");
      middleNameIdx = col("naal_middlename", "namealias_middlename");
      lastNameIdx = col("naal_lastname", "namealias_lastname");
      remarkIdx = col("entity_remark");
      return;
    }
    if (idIdx < 0) return;
    const id = String(r[idIdx] || "").trim();
    if (!id) return;
    const refId = refIdx >= 0 ? String(r[refIdx] || "").trim() : "";
    let name = wholeNameIdx >= 0 ? String(r[wholeNameIdx] || "").trim() : "";
    if (!name && (firstNameIdx >= 0 || middleNameIdx >= 0 || lastNameIdx >= 0)) {
      name = [
        firstNameIdx >= 0 ? r[firstNameIdx] || "" : "",
        middleNameIdx >= 0 ? r[middleNameIdx] || "" : "",
        lastNameIdx >= 0 ? r[lastNameIdx] || "" : ""
      ].map((x) => x.trim()).filter(Boolean).join(" ");
    }
    const prog = progIdx >= 0 ? String(r[progIdx] || "").trim() : "";
    const remark = remarkIdx >= 0 ? String(r[remarkIdx] || "").trim() : "";
    let ent = byId.get(id);
    if (!ent) {
      if (byId.size >= maxEntities) return;
      if (!name) return;
      ent = {
        id: `EU:${id}`,
        list: "EU",
        referenceId: refId || id,
        primaryName: name,
        aliases: [],
        entityType: typeIdx >= 0 ? mapEntityType(r[typeIdx] || "") : "unknown",
        programs: prog ? [prog] : [],
        ...remark ? { remarks: remark.slice(0, 400) } : {},
        wallets: extractCryptoWalletsFromRemarks(remark)
      };
      byId.set(id, ent);
    } else {
      if (name && name !== ent.primaryName && !ent.aliases.includes(name) && ent.aliases.length < 20) {
        ent.aliases.push(name);
      }
      if (prog && !ent.programs.includes(prog) && ent.programs.length < 8) {
        ent.programs.push(prog);
      }
    }
  });
  return Array.from(byId.values());
}
function parseUkCsv(csvText, maxEntities = MAX_UK_ENTITIES) {
  let rowIndex = -1;
  let headerReady = false;
  let idIdx = -1;
  let nameIdxs = [];
  let nameTypeIdx = -1;
  let typeIdx = -1;
  let regimeIdx = -1;
  let otherInfoIdx = -1;
  const byId = /* @__PURE__ */ new Map();
  forEachCsvRow(csvText, ",", 5e5, (r) => {
    rowIndex += 1;
    if (!headerReady) {
      if (rowIndex < 5 && r.some((c) => c.trim().toLowerCase() === "unique id")) {
        const header = r.map((h) => h.trim().toLowerCase());
        const col = (name2) => header.findIndex((h) => h === name2.toLowerCase());
        idIdx = col("unique id");
        nameIdxs = ["name 6", "name 1", "name 2", "name 3", "name 4", "name 5"].map((n) => col(n)).filter((i) => i >= 0);
        nameTypeIdx = col("name type");
        typeIdx = col("designation type") >= 0 ? col("designation type") : col("group type") >= 0 ? col("group type") : col("entity type");
        regimeIdx = col("regime name");
        otherInfoIdx = col("other information");
        headerReady = true;
      }
      return;
    }
    if (idIdx < 0) return;
    const id = String(r[idIdx] || "").trim();
    if (!id) return;
    const nameParts = nameIdxs.map((idx) => String(r[idx] || "").trim()).filter(Boolean);
    const name = nameParts.join(" ").trim();
    const isPrimary = nameTypeIdx >= 0 && String(r[nameTypeIdx] || "").trim().toLowerCase() === "primary name";
    const regime = regimeIdx >= 0 ? String(r[regimeIdx] || "").trim() : "";
    const other = otherInfoIdx >= 0 ? String(r[otherInfoIdx] || "").trim() : "";
    let ent = byId.get(id);
    if (!ent) {
      if (byId.size >= maxEntities) return;
      if (!name) return;
      ent = {
        id: `UK:${id}`,
        list: "UK",
        referenceId: id,
        primaryName: name,
        aliases: [],
        entityType: typeIdx >= 0 ? mapEntityType(r[typeIdx] || "") : "unknown",
        programs: regime ? [regime] : [],
        ...other ? { remarks: other.slice(0, 400) } : {},
        wallets: extractCryptoWalletsFromRemarks(other)
      };
      byId.set(id, ent);
    } else {
      if (name && name !== ent.primaryName) {
        if (isPrimary) {
          const prevPrimary = ent.primaryName;
          ent.primaryName = name;
          ent.aliases = ent.aliases.filter((a) => a !== name);
          if (prevPrimary && !ent.aliases.includes(prevPrimary) && ent.aliases.length < 20) {
            ent.aliases.unshift(prevPrimary);
          }
        } else if (!ent.aliases.includes(name) && ent.aliases.length < 20) {
          ent.aliases.push(name);
        }
      }
      if (regime && !ent.programs.includes(regime) && ent.programs.length < 8) {
        ent.programs.push(regime);
      }
    }
  });
  return Array.from(byId.values());
}

// sanctionsguard/src/engine/matcher.ts
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

// sanctionsguard/src/engine/seed.ts
var SEED_ENTITIES = [
  {
    id: "OFAC:36052",
    list: "OFAC",
    referenceId: "36052",
    primaryName: "TORNADO CASH",
    aliases: ["Tornado.cash", "Tornado Cash Protocol"],
    entityType: "entity",
    programs: ["CYBER2"],
    remarks: "Virtual currency mixer designated under E.O. 13694.",
    wallets: [
      {
        chain: "ETH",
        address: "0x8589427373D6D84E98730D7795D8f6f8731FDA16",
        normalized: "0x8589427373d6d84e98730d7795d8f6f8731fda16"
      },
      {
        chain: "ETH",
        address: "0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b",
        normalized: "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
      },
      {
        chain: "ETH",
        address: "0x722122dF12D4e14e13Ac3b6895a86e84145b6967",
        normalized: "0x722122df12d4e14e13ac3b6895a86e84145b6967"
      },
      {
        chain: "ETH",
        address: "0x12D66f87A04A9E220743712cE6d9bB1B5616B8Fc",
        normalized: "0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc"
      },
      {
        chain: "ETH",
        address: "0x47CE0C6eD5B0Ce3d3A51fdb1C52DC66a7c3c2936",
        normalized: "0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936"
      }
    ]
  },
  {
    id: "OFAC:27307",
    list: "OFAC",
    referenceId: "27307",
    primaryName: "LAZARUS GROUP",
    aliases: ["APT38", "HIDDEN COBRA", "Guardians of Peace", "ZINC"],
    entityType: "entity",
    programs: ["DPRK3", "CYBER2"],
    remarks: "DPRK state-sponsored cyber group.",
    wallets: [
      {
        chain: "ETH",
        address: "0x098B716B8Aaf21512996dC57EB0615e2383E2f96",
        normalized: "0x098b716b8aaf21512996dc57eb0615e2383e2f96"
      },
      {
        chain: "ETH",
        address: "0xa0e1c89Ef1a489c9C7dE96311eD5Ce5D32c20E4B",
        normalized: "0xa0e1c89ef1a489c9c7de96311ed5ce5d32c20e4b"
      },
      {
        chain: "ETH",
        address: "0x3Cffd56B47B7b41c56258D9C7731ABaDc360E073",
        normalized: "0x3cffd56b47b7b41c56258d9c7731abadc360e073"
      }
    ]
  },
  {
    id: "OFAC:35947",
    list: "OFAC",
    referenceId: "35947",
    primaryName: "GARANTEX EUROPE OU",
    aliases: ["Garantex"],
    entityType: "entity",
    programs: ["RUSSIA-EO14024", "CYBER2"],
    remarks: "Designated virtual currency exchange.",
    wallets: [
      {
        chain: "XBT",
        address: "3E6ZCKRrsdPc35bA9re33hH3j7h46S5qW2",
        normalized: "3E6ZCKRrsdPc35bA9re33hH3j7h46S5qW2"
      },
      {
        chain: "ETH",
        address: "0x6F1cA141A28907F78Ebaa64fb83A9088b02A8352",
        normalized: "0x6f1ca141a28907f78ebaa64fb83a9088b02a8352"
      }
    ]
  },
  {
    id: "OFAC:35709",
    list: "OFAC",
    referenceId: "35709",
    primaryName: "BLENDER.IO",
    aliases: ["Blender IO", "Blenderio"],
    entityType: "entity",
    programs: ["DPRK4", "CYBER2"],
    remarks: "Designated virtual currency mixer.",
    wallets: []
  },
  {
    id: "UN:6908474",
    list: "UN",
    referenceId: "QDe.004",
    primaryName: "AL-QAIDA",
    aliases: ["AL-QA'IDA", "AL-QAEDA", "THE BASE"],
    entityType: "entity",
    programs: ["Al-Qaida"],
    remarks: "UN Security Council Consolidated List.",
    wallets: []
  },
  {
    id: "OFAC:173",
    list: "OFAC",
    referenceId: "173",
    primaryName: "ANGLO-CARIBBEAN CO., LTD.",
    aliases: ["AVIA IMPORT"],
    entityType: "entity",
    programs: ["CUBA"],
    wallets: []
  },
  {
    id: "EU:1",
    list: "EU",
    referenceId: "1",
    primaryName: "SADDAM HUSSEIN AL-TIKRITI",
    aliases: ["Abu Ali"],
    entityType: "individual",
    programs: ["IRQ"],
    wallets: []
  },
  {
    id: "UK:RUS0001",
    list: "UK",
    referenceId: "RUS0001",
    primaryName: "SAMPLE DESIGNATED HOLDING LIMITED",
    aliases: ["SDH Ltd"],
    entityType: "entity",
    programs: ["Russia"],
    wallets: []
  }
];

// sanctionsguard/src/engine/matcher.ts
var ALL_LISTS = ["OFAC", "UN", "EU", "UK"];
var STOPWORDS = /* @__PURE__ */ new Set(["THE", "OF", "AND", "CO", "LTD", "LLC", "INC", "CORP", "SA", "OU", "GMBH", "AG", "PLC"]);
function normalizeName(input) {
  return String(input || "").normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toUpperCase().replace(/[^A-Z0-9]+/g, " ").replace(/\s+/g, " ").trim();
}
function tokenize(norm) {
  const toks = norm.split(" ").filter((t) => t.length >= 2);
  const filtered = toks.filter((t) => !STOPWORDS.has(t));
  return filtered.length > 0 ? filtered : toks;
}
function jaroWinkler(a, b) {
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
function hybridNameScore(queryNorm, candNorm) {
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
  const containment = qToks.size > 0 && overlap === qToks.size ? 0.9 : 0;
  return Number(Math.min(1, Math.max(jw, jaccard * 0.45 + jw * 0.55, containment)).toFixed(4));
}
var SanctionsIndex = class {
  byList = /* @__PURE__ */ new Map();
  entities = [];
  names = [];
  tokenIndex = /* @__PURE__ */ new Map();
  walletIndex = /* @__PURE__ */ new Map();
  datasetDigest = "";
  statuses = /* @__PURE__ */ new Map();
  refreshPromise = null;
  lastRefreshAttemptMs = 0;
  lastRefreshErrorMs = 0;
  constructor(opts = {}) {
    if (opts.loadBundledSnapshot && this.tryLoadSnapshot()) {
      return;
    }
    this.loadSeed();
  }
  tryLoadSnapshot() {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.join(dir, "..", "data", "snapshot.json.gz"),
      path.join(dir, "..", "..", "data", "snapshot.json.gz"),
      path.join(process.cwd(), "data", "snapshot.json.gz")
    ];
    const snapPath = candidates.find((p) => fs.existsSync(p));
    if (!snapPath) return false;
    try {
      const parsed = JSON.parse(zlib.gunzipSync(fs.readFileSync(snapPath)).toString("utf8"));
      if (!Array.isArray(parsed.entities) || parsed.entities.length < 100) return false;
      this.byList.clear();
      for (const l of ALL_LISTS) this.byList.set(l, []);
      for (const row of parsed.entities) {
        const [id, list, referenceId, primaryName, aliases, entityType, programs, wallets] = row;
        if (!ALL_LISTS.includes(list)) continue;
        this.byList.get(list).push({
          id,
          list,
          referenceId,
          primaryName,
          aliases: aliases || [],
          entityType: entityType || "unknown",
          programs: programs || [],
          wallets: (wallets || []).map(([chain, address, normalized]) => ({ chain, address, normalized }))
        });
      }
      const ts = parsed.generatedAt || (/* @__PURE__ */ new Date()).toISOString();
      for (const l of ALL_LISTS) {
        const ents = this.byList.get(l) || [];
        this.statuses.set(l, {
          list: l,
          sourceUrl: l === "OFAC" ? OFFICIAL_FEED_URLS.OFAC_SDN : l === "UN" ? OFFICIAL_FEED_URLS.UN_CONSOLIDATED : l === "EU" ? OFFICIAL_FEED_URLS.EU_FSF_CSV : OFFICIAL_FEED_URLS.UK_FCDO_CSV,
          entityCount: ents.length,
          walletCount: ents.reduce((acc, e) => acc + e.wallets.length, 0),
          lastUpdatedAt: ents.length > 0 ? ts : null,
          lastStatus: ents.length > 0 ? "ok" : "seed"
        });
      }
      this.rebuildIndexes();
      return true;
    } catch {
      return false;
    }
  }
  loadSeed(seed = SEED_ENTITIES) {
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
        sourceUrl: l === "OFAC" ? OFFICIAL_FEED_URLS.OFAC_SDN : l === "UN" ? OFFICIAL_FEED_URLS.UN_CONSOLIDATED : l === "EU" ? OFFICIAL_FEED_URLS.EU_FSF_CSV : OFFICIAL_FEED_URLS.UK_FCDO_CSV,
        entityCount: ents.length,
        walletCount: ents.reduce((acc, e) => acc + e.wallets.length, 0),
        lastUpdatedAt: (/* @__PURE__ */ new Date()).toISOString(),
        lastStatus: "seed"
      });
    }
    this.rebuildIndexes();
  }
  replaceList(list, entities, status, errorMsg) {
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
      lastUpdatedAt: status === "ok" ? (/* @__PURE__ */ new Date()).toISOString() : prev?.lastUpdatedAt ?? null,
      lastStatus: status,
      ...errorMsg ? { lastError: errorMsg.slice(0, 200) } : {}
    });
    if (status === "ok" && entities.length > 0) {
      this.rebuildIndexes();
    }
  }
  rebuildIndexes() {
    const ents = [];
    const names = [];
    const tokIdx = /* @__PURE__ */ new Map();
    const wIdx = /* @__PURE__ */ new Map();
    for (const l of ALL_LISTS) {
      for (const e of this.byList.get(l) || []) {
        const eIdx = ents.length;
        ents.push(e);
        const allNames = [e.primaryName, ...e.aliases];
        const seenNorm = /* @__PURE__ */ new Set();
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
          const entry = {
            chain: w.chain,
            address: w.address,
            normalized: w.normalized,
            entityId: e.id,
            list: e.list,
            referenceId: e.referenceId,
            primaryName: e.primaryName,
            programs: e.programs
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
  getSourcesStatus() {
    return {
      totalEntities: this.entities.length,
      totalWallets: Array.from(this.walletIndex.values()).reduce((a, b) => a + b.length, 0),
      datasetDigest: this.datasetDigest,
      sources: ALL_LISTS.map((l) => this.statuses.get(l))
    };
  }
  makeReceipt(listsChecked) {
    return {
      receiptId: `sg_${randomBytes(8).toString("hex")}`,
      screenedAt: (/* @__PURE__ */ new Date()).toISOString(),
      datasetDigest: this.datasetDigest,
      listsChecked
    };
  }
  isStale(ttlMs = 6 * 60 * 60 * 1e3, nowMs = Date.now()) {
    for (const l of ALL_LISTS) {
      const st = this.statuses.get(l);
      if (!st || st.entityCount === 0 || st.lastStatus === "seed" || !st.lastUpdatedAt) return true;
      const parsed = Date.parse(st.lastUpdatedAt);
      if (!Number.isFinite(parsed) || nowMs - parsed >= ttlMs) return true;
    }
    return false;
  }
  maybeRefreshInBackground(fetchFn = fetch, opts = {}) {
    const ttlMs = opts.ttlMs ?? 6 * 60 * 60 * 1e3;
    const errorCooldownMs = opts.errorCooldownMs ?? 30 * 60 * 1e3;
    const nowMs = opts.nowMs ?? Date.now();
    if (this.refreshPromise) return false;
    if (!this.isStale(ttlMs, nowMs)) return false;
    if (this.lastRefreshAttemptMs > 0 && nowMs - this.lastRefreshAttemptMs < errorCooldownMs) {
      return false;
    }
    void this.refreshLiveSources(fetchFn);
    return true;
  }
  async refreshLiveSources(fetchFn = fetch, timeoutMs = 9e4) {
    if (this.refreshPromise) return this.refreshPromise;
    this.lastRefreshAttemptMs = Date.now();
    this.refreshPromise = (async () => {
      const fetchText = async (url) => {
        const res = await fetchFn(url, {
          signal: AbortSignal.timeout(timeoutMs),
          headers: { "User-Agent": "SanctionsGuard/0.2.1 (+https://sanctionsguard.cloud.run)" }
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.text();
      };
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
  screenEntity(input) {
    const query = String(input.name || "").trim();
    if (!query) throw new Error("Field 'name' is required and cannot be empty.");
    const listsChecked = Array.isArray(input.lists) && input.lists.length > 0 ? input.lists.filter((l) => ALL_LISTS.includes(l)) : [...ALL_LISTS];
    const allowedLists = new Set(listsChecked);
    const threshold = Math.min(1, Math.max(0.5, Number.isFinite(input.threshold) ? Number(input.threshold) : 0.8));
    const limit = Math.min(50, Math.max(1, Number.isFinite(input.limit) ? Math.floor(Number(input.limit)) : 10));
    const wantedType = input.entityType && input.entityType !== "any" ? input.entityType : null;
    const qNorm = normalizeName(query);
    const qToks = tokenize(qNorm);
    const candSet = /* @__PURE__ */ new Set();
    for (const tok of qToks) {
      for (const nIdx of this.tokenIndex.get(tok) || []) candSet.add(nIdx);
      if (tok.length >= 4 && candSet.size < 300) {
        for (const nIdx of this.tokenIndex.get(`#${tok.slice(0, 3)}`) || []) candSet.add(nIdx);
      }
    }
    if (candSet.size === 0 && this.names.length <= 2e3) {
      for (let i = 0; i < this.names.length; i++) candSet.add(i);
    }
    const bestByEntity = /* @__PURE__ */ new Map();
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
    const matches = Array.from(bestByEntity.entries()).map(([eIdx, m]) => {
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
        ...ent.remarks ? { remarks: ent.remarks } : {}
      };
    }).sort((a, b) => b.score - a.score || a.primaryName.localeCompare(b.primaryName)).slice(0, limit);
    const highestScore = matches[0]?.score ?? 0;
    const verdict = highestScore >= 0.92 ? "MATCH" : highestScore >= threshold ? "POSSIBLE_MATCH" : "CLEAR";
    const riskScore = verdict === "MATCH" ? Math.round(highestScore * 100) : verdict === "POSSIBLE_MATCH" ? Math.round(highestScore * 80) : 0;
    return {
      query,
      verdict,
      riskScore,
      highestScore,
      threshold,
      matches,
      receipt: this.makeReceipt(listsChecked)
    };
  }
  screenWallet(input) {
    const rawAddr = String(input.address || "").trim();
    if (!rawAddr || rawAddr.length < 20) {
      throw new Error("Field 'address' must be a valid cryptocurrency wallet address (>= 20 chars).");
    }
    const listsChecked = Array.isArray(input.lists) && input.lists.length > 0 ? input.lists.filter((l) => ALL_LISTS.includes(l)) : [...ALL_LISTS];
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
        programs: h.programs
      })),
      receipt: this.makeReceipt(listsChecked)
    };
  }
  screenBatch(input) {
    if (!Array.isArray(input.items) || input.items.length === 0) {
      throw new Error("Field 'items' must be a non-empty array of { type, query } entries.");
    }
    if (input.items.length > 50) {
      throw new Error("Batch limit exceeded: maximum 50 items per request.");
    }
    let matchCount = 0;
    let possibleMatchCount = 0;
    let clearCount = 0;
    const allListsSet = /* @__PURE__ */ new Set();
    const results = [];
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
          lists: item.lists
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
      receipt: this.makeReceipt(Array.from(allListsSet))
    };
  }
};

// sanctionsguard/src/engine/threat-intel.ts
import { createHash as createHash2 } from "node:crypto";
import fs2 from "node:fs";
import path2 from "node:path";
import zlib2 from "node:zlib";
import { fileURLToPath as fileURLToPath2 } from "node:url";
var SCAMSNIFFER_ADDRESS_URL = "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/address.json";
var SEED_PHISHING_ADDRESSES = [
  "0x101ce0cedd142f199c9ef61739ae59b6611a0fc0",
  "0x43412801d29861ecc4c4d86e5becfd16af86a67b",
  "0x51d07e2899c0ac6058b52c6f8f352f73d3f0e2e9",
  "0x66efc9f2604dc771d0081111b296a1e98d4f0a57",
  "0xc3e6157dfe1bfc2bd93cf74cde85b0ca7ba77aa8"
];
var ThreatIntelIndex = class {
  map = /* @__PURE__ */ new Map();
  digest = "";
  lastUpdatedAt = null;
  lastStatus = "seed";
  sources = [];
  refreshPromise = null;
  lastRefreshAttemptMs = 0;
  constructor(opts = {}) {
    if (opts.loadBundledSnapshot && this.tryLoadSnapshot()) {
      return;
    }
    this.loadSeed();
  }
  tryLoadSnapshot() {
    const dir = path2.dirname(fileURLToPath2(import.meta.url));
    const candidates = [
      path2.join(dir, "..", "data", "threat-intel.json.gz"),
      path2.join(dir, "..", "..", "data", "threat-intel.json.gz"),
      path2.join(process.cwd(), "data", "threat-intel.json.gz")
    ];
    const snapPath = candidates.find((p) => fs2.existsSync(p));
    if (!snapPath) return false;
    try {
      const parsed = JSON.parse(zlib2.gunzipSync(fs2.readFileSync(snapPath)).toString("utf8"));
      if (!Array.isArray(parsed.addresses) || parsed.addresses.length < 10) return false;
      this.setAddresses(parsed.addresses, "ok", parsed.generatedAt || (/* @__PURE__ */ new Date()).toISOString(), parsed.digest);
      return true;
    } catch {
      return false;
    }
  }
  loadSeed(addresses = SEED_PHISHING_ADDRESSES) {
    this.setAddresses(addresses, "seed", (/* @__PURE__ */ new Date()).toISOString());
  }
  setAddresses(addresses, status, ts, providedDigest) {
    const next = /* @__PURE__ */ new Map();
    const cleanSorted = [];
    for (const raw of addresses) {
      const addr = String(raw || "").trim();
      if (!addr) continue;
      const norm = /^0x[0-9a-fA-F]{40}$/.test(addr) ? addr.toLowerCase() : addr;
      if (next.has(norm)) continue;
      next.set(norm, {
        source: "scamsniffer",
        category: "phishing_drainer",
        label: "ScamSniffer Verified Phishing / Wallet Drainer",
        address: addr
      });
      cleanSorted.push(norm);
    }
    cleanSorted.sort();
    this.map = next;
    this.digest = providedDigest || createHash2("sha256").update(cleanSorted.join("\n")).digest("hex").slice(0, 16);
    this.lastUpdatedAt = ts;
    this.lastStatus = status;
    this.sources = [
      {
        id: "scamsniffer",
        name: "ScamSniffer Phishing & Drainer Blacklist",
        url: SCAMSNIFFER_ADDRESS_URL,
        category: "phishing_drainer",
        count: this.map.size
      }
    ];
  }
  isStale(ttlMs = 6 * 60 * 60 * 1e3, nowMs = Date.now()) {
    if (this.map.size < 100 || this.lastStatus === "seed" || !this.lastUpdatedAt) return true;
    const parsed = Date.parse(this.lastUpdatedAt);
    return !Number.isFinite(parsed) || nowMs - parsed >= ttlMs;
  }
  maybeRefreshInBackground(fetchFn = fetch, opts = {}) {
    const ttlMs = opts.ttlMs ?? 6 * 60 * 60 * 1e3;
    const errorCooldownMs = opts.errorCooldownMs ?? 30 * 60 * 1e3;
    const nowMs = opts.nowMs ?? Date.now();
    if (this.refreshPromise) return false;
    if (!this.isStale(ttlMs, nowMs)) return false;
    if (this.lastRefreshAttemptMs > 0 && nowMs - this.lastRefreshAttemptMs < errorCooldownMs) {
      return false;
    }
    void this.refreshLive(fetchFn);
    return true;
  }
  async refreshLive(fetchFn = fetch, timeoutMs = 2e4) {
    if (this.refreshPromise) return this.refreshPromise;
    this.lastRefreshAttemptMs = Date.now();
    this.refreshPromise = (async () => {
      try {
        const res = await fetchFn(SCAMSNIFFER_ADDRESS_URL, { signal: AbortSignal.timeout(timeoutMs) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const raw = await res.json();
        if (!Array.isArray(raw)) throw new Error("Invalid ScamSniffer JSON");
        const valid = raw.map((x) => String(x || "").trim().toLowerCase()).filter((x) => /^0x[0-9a-f]{40}$/.test(x));
        if (valid.length < 500) throw new Error(`Unexpected ScamSniffer count: ${valid.length}`);
        this.setAddresses(valid, "ok", (/* @__PURE__ */ new Date()).toISOString());
      } catch {
        this.lastStatus = "error";
      }
    })().finally(() => {
      this.refreshPromise = null;
    });
    return this.refreshPromise;
  }
  checkAddress(rawAddress) {
    const addr = String(rawAddress || "").trim();
    if (!addr) return [];
    const norm = /^0x[0-9a-fA-F]{40}$/.test(addr) ? addr.toLowerCase() : addr;
    const hit = this.map.get(norm);
    return hit ? [hit] : [];
  }
  getStatus() {
    return {
      totalAddresses: this.map.size,
      digest: this.digest,
      lastUpdatedAt: this.lastUpdatedAt,
      lastStatus: this.lastStatus,
      sources: this.sources
    };
  }
};

// sanctionsguard/src/engine/onchain.ts
var DEFAULT_EVM_RPCS = {
  ETH: { urls: ["https://eth.drpc.org", "https://ethereum-rpc.publicnode.com"], symbol: "ETH" },
  BASE: { urls: ["https://mainnet.base.org", "https://base.drpc.org"], symbol: "ETH" },
  ARB: { urls: ["https://arb1.arbitrum.io/rpc", "https://arbitrum.drpc.org"], symbol: "ETH" },
  OPT: { urls: ["https://mainnet.optimism.io", "https://optimism.drpc.org"], symbol: "ETH" },
  POLYGON: { urls: ["https://polygon-bor-rpc.publicnode.com", "https://polygon.drpc.org"], symbol: "POL" }
};
var DEFAULT_SOLANA_RPCS = [
  "https://api.mainnet-beta.solana.com",
  "https://solana-rpc.publicnode.com"
];
var SOLANA_IGNORED_PROGRAMS = /* @__PURE__ */ new Set([
  "11111111111111111111111111111111",
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
  "ComputeBudget111111111111111111111111111111",
  "SysvarRent111111111111111111111111111111111",
  "SysvarC1ock11111111111111111111111111111111",
  "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
  "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
  "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
]);
function formatUnits(rawWei, decimals) {
  if (rawWei === 0n) return "0";
  const base = 10n ** BigInt(decimals);
  const whole = rawWei / base;
  const frac = (rawWei % base).toString().padStart(decimals, "0").slice(0, 6).replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}
async function jsonRpc(url, method, params, fetchFn, timeoutMs) {
  const res = await fetchFn(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "SanctionsGuard/0.2.0"
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) {
    const msg = typeof data.error === "object" && data.error && "message" in data.error ? String(data.error.message) : "RPC error";
    throw new Error(msg);
  }
  return data;
}
function resolveEvmChains(detectedChain, input) {
  const allowed = Object.keys(DEFAULT_EVM_RPCS);
  if (Array.isArray(input.chains) && input.chains.length > 0) {
    const filtered = input.chains.map((c) => c.trim().toUpperCase()).map((c) => c === "ETHEREUM" ? "ETH" : c === "ARBITRUM" ? "ARB" : c === "OPTIMISM" ? "OPT" : c === "MATIC" ? "POLYGON" : c).filter((c) => allowed.includes(c));
    if (filtered.length > 0) return Array.from(new Set(filtered)).slice(0, 4);
  }
  const hint = (input.chain || "").trim().toUpperCase();
  const mappedHint = hint === "ETHEREUM" ? "ETH" : hint === "ARBITRUM" ? "ARB" : hint === "OPTIMISM" ? "OPT" : hint === "MATIC" ? "POLYGON" : hint;
  if (allowed.includes(mappedHint)) return [mappedHint];
  if (detectedChain === "EVM") return ["ETH", "BASE"];
  return allowed.includes(detectedChain) ? [detectedChain] : ["ETH", "BASE"];
}
async function inspectEvmChain(address, chain, env, fetchFn, timeoutMs) {
  const cfg = DEFAULT_EVM_RPCS[chain];
  if (!cfg) return { chain, status: "unavailable", error: "Unsupported EVM chain" };
  const rpcUrls = chain === "BASE" && env.BASE_RPC_URL ? [env.BASE_RPC_URL, ...cfg.urls] : chain === "ETH" && env.ETH_RPC_URL ? [env.ETH_RPC_URL, ...cfg.urls] : cfg.urls;
  let lastErr = "rpc_error";
  for (const rpcUrl of rpcUrls) {
    try {
      const [txRes, balRes, codeRes] = await Promise.all([
        jsonRpc(rpcUrl, "eth_getTransactionCount", [address, "latest"], fetchFn, timeoutMs),
        jsonRpc(rpcUrl, "eth_getBalance", [address, "latest"], fetchFn, timeoutMs),
        jsonRpc(rpcUrl, "eth_getCode", [address, "latest"], fetchFn, timeoutMs)
      ]);
      const txCount = typeof txRes.result === "string" ? parseInt(txRes.result, 16) : 0;
      const balanceWei = typeof balRes.result === "string" && balRes.result.startsWith("0x") ? BigInt(balRes.result) : 0n;
      const code = typeof codeRes.result === "string" ? codeRes.result.toLowerCase() : "0x";
      let accountType = "EOA";
      if (code.startsWith("0xef0100") && code.length > 8) {
        accountType = "eip7702_delegated";
      } else if (code !== "0x" && code.length > 2) {
        accountType = "contract";
      }
      return {
        chain,
        status: "ok",
        accountType,
        txCount: Number.isFinite(txCount) ? txCount : 0,
        nativeBalance: formatUnits(balanceWei, 18),
        nativeSymbol: cfg.symbol
      };
    } catch (err) {
      lastErr = err instanceof Error ? err.message.slice(0, 120) : "rpc_error";
    }
  }
  return { chain, status: "unavailable", error: lastErr };
}
function extractSolanaAccountKeys(txResult) {
  if (!txResult || typeof txResult !== "object") return [];
  const tx = txResult.transaction;
  const keys = tx?.message?.accountKeys;
  if (!Array.isArray(keys)) return [];
  const out = [];
  for (const k of keys) {
    if (typeof k === "string") out.push(k);
    else if (k && typeof k === "object" && "pubkey" in k && typeof k.pubkey === "string") {
      out.push(k.pubkey);
    }
  }
  return out;
}
async function inspectSolanaWallet(address, checkCounterparties, sanctionsIndex, threatIntelIndex, env, fetchFn, timeoutMs) {
  const endpoints = env.SOLANA_RPC_URL ? [env.SOLANA_RPC_URL, ...DEFAULT_SOLANA_RPCS] : DEFAULT_SOLANA_RPCS;
  let lastErr = "rpc_error";
  for (const rpcUrl of endpoints) {
    try {
      const [acctRes, sigsRes] = await Promise.all([
        jsonRpc(rpcUrl, "getAccountInfo", [address, { encoding: "jsonParsed" }], fetchFn, timeoutMs),
        jsonRpc(rpcUrl, "getSignaturesForAddress", [address, { limit: 10 }], fetchFn, timeoutMs)
      ]);
      const val = acctRes.result?.value;
      const lamports = BigInt(val?.lamports ?? 0);
      const accountType = val?.executable ? "program" : "EOA";
      const sigs = Array.isArray(sigsRes.result) ? sigsRes.result : [];
      const times = sigs.map((s) => typeof s.blockTime === "number" ? s.blockTime : null).filter((t) => t !== null);
      const latestTxAt = times.length > 0 ? new Date(Math.max(...times) * 1e3).toISOString() : null;
      const oldestSampledTxAt = times.length > 0 ? new Date(Math.min(...times) * 1e3).toISOString() : null;
      const flaggedCounterparties = [];
      const checkedSet = /* @__PURE__ */ new Set();
      if (checkCounterparties && sigs.length > 0) {
        const sampleSigs = sigs.map((s) => s.signature).filter((s) => typeof s === "string" && s.length > 20).slice(0, 3);
        const txResults = await Promise.allSettled(
          sampleSigs.map(
            (sig) => jsonRpc(
              rpcUrl,
              "getTransaction",
              [sig, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }],
              fetchFn,
              timeoutMs
            )
          )
        );
        const seenFlagged = /* @__PURE__ */ new Set();
        for (const r of txResults) {
          if (r.status !== "fulfilled") continue;
          const keys = extractSolanaAccountKeys(r.value.result);
          for (const cp of keys) {
            if (!cp || cp === address || SOLANA_IGNORED_PROGRAMS.has(cp)) continue;
            checkedSet.add(cp);
            if (seenFlagged.has(cp)) continue;
            try {
              const sRes = sanctionsIndex.screenWallet({ address: cp, chain: "SOL" });
              if (sRes.verdict === "MATCH" && sRes.matches[0]) {
                seenFlagged.add(cp);
                flaggedCounterparties.push({
                  address: cp,
                  chain: "SOL",
                  source: sRes.matches[0].list,
                  category: "sanctioned_entity",
                  label: sRes.matches[0].primaryName
                });
                continue;
              }
            } catch {
            }
            const tHits = threatIntelIndex.checkAddress(cp);
            if (tHits[0]) {
              seenFlagged.add(cp);
              flaggedCounterparties.push({
                address: cp,
                chain: "SOL",
                source: tHits[0].source,
                category: tHits[0].category,
                label: tHits[0].label
              });
            }
          }
        }
      }
      return {
        telemetry: {
          chain: "SOL",
          status: "ok",
          accountType,
          recentSignaturesCount: sigs.length,
          nativeBalance: formatUnits(lamports, 9),
          nativeSymbol: "SOL",
          latestTxAt,
          oldestSampledTxAt,
          counterpartiesChecked: checkedSet.size
        },
        flaggedCounterparties
      };
    } catch (err) {
      lastErr = err instanceof Error ? err.message.slice(0, 120) : "rpc_error";
    }
  }
  return {
    telemetry: { chain: "SOL", status: "unavailable", error: lastErr },
    flaggedCounterparties: []
  };
}
async function assessWalletRisk(input, sanctionsIndex, threatIntelIndex, env, fetchFn = fetch, timeoutMs = 3500) {
  const sRes = sanctionsIndex.screenWallet({
    address: input.address,
    chain: input.chain,
    lists: input.lists
  });
  const threatHits = threatIntelIndex.checkAddress(input.address);
  const signals = [];
  if (sRes.verdict === "MATCH") {
    const primary = sRes.matches[0];
    signals.push({
      code: "SANCTIONS_EXACT_MATCH",
      severity: "critical",
      weight: 100,
      description: `Exact match on ${primary.list} sanctions list: ${primary.primaryName} (${primary.referenceId}).`
    });
  }
  if (threatHits.length > 0) {
    signals.push({
      code: "PHISHING_DRAINER_HIT",
      severity: "critical",
      weight: 95,
      description: `Address appears in ${threatHits[0].source}: ${threatHits[0].label}.`
    });
  }
  const includeOnchain = input.includeOnchain !== false;
  const checkCounterparties = input.checkCounterparties !== false;
  let onchain;
  if (!includeOnchain) {
    onchain = {
      status: "skipped",
      chainsChecked: [],
      flaggedCounterparties: [],
      note: "On-chain RPC telemetry skipped (includeOnchain=false)."
    };
  } else if (sRes.detectedChain === "SOL") {
    const sol = await inspectSolanaWallet(
      input.address,
      checkCounterparties,
      sanctionsIndex,
      threatIntelIndex,
      env,
      fetchFn,
      timeoutMs
    );
    onchain = {
      status: sol.telemetry.status === "ok" ? "ok" : "unavailable",
      chainsChecked: [sol.telemetry],
      flaggedCounterparties: sol.flaggedCounterparties,
      note: sol.telemetry.status === "ok" ? "Checked Solana RPC account state, recent signatures, and 1-hop counterparties." : "Solana public RPC unavailable; offline sanctions and threat-intel verdicts remain valid."
    };
    if (sol.telemetry.status === "ok") {
      if ((sol.telemetry.recentSignaturesCount ?? 0) === 0 && sol.telemetry.nativeBalance === "0") {
        signals.push({
          code: "EMPTY_DORMANT_WALLET",
          severity: "medium",
          weight: 30,
          chain: "SOL",
          description: "Zero balance and zero observed transaction history on Solana."
        });
      } else if ((sol.telemetry.recentSignaturesCount ?? 0) <= 2) {
        signals.push({
          code: "LOW_HISTORY_WALLET",
          severity: "low",
          weight: 15,
          chain: "SOL",
          description: `Very low observed activity (${sol.telemetry.recentSignaturesCount} recent signature(s)) on Solana.`
        });
      }
      if (sol.telemetry.accountType === "program") {
        signals.push({
          code: "SMART_CONTRACT_ADDRESS",
          severity: "info",
          weight: 5,
          chain: "SOL",
          description: "Target address is an executable Solana program rather than a user wallet."
        });
      }
    }
    for (const cp of sol.flaggedCounterparties) {
      signals.push({
        code: cp.category === "sanctioned_entity" ? "DIRECT_1HOP_SANCTIONS_HIT" : "DIRECT_1HOP_SCAM_HIT",
        severity: cp.category === "sanctioned_entity" ? "critical" : "high",
        weight: cp.category === "sanctioned_entity" ? 85 : 70,
        chain: "SOL",
        description: `Direct 1-hop Solana transaction counterparty ${cp.address} flagged by ${cp.source} (${cp.label}).`
      });
    }
  } else if (sRes.detectedChain === "EVM" || Object.keys(DEFAULT_EVM_RPCS).includes(sRes.detectedChain)) {
    const evmChains = resolveEvmChains(sRes.detectedChain, input);
    const reports = await Promise.all(
      evmChains.map((c) => inspectEvmChain(input.address, c, env, fetchFn, timeoutMs))
    );
    const okReports = reports.filter((r) => r.status === "ok");
    onchain = {
      status: okReports.length === reports.length ? "ok" : okReports.length > 0 ? "partial" : "unavailable",
      chainsChecked: reports,
      flaggedCounterparties: [],
      note: okReports.length > 0 ? "Checked public EVM RPCs for nonce, native balance, contract bytecode, and EIP-7702 delegation." : "EVM public RPCs unavailable; offline sanctions and threat-intel verdicts remain valid."
    };
    if (okReports.length > 0) {
      const totalTxCount = okReports.reduce((sum, r) => sum + (r.txCount ?? 0), 0);
      const anyBalance = okReports.some((r) => r.nativeBalance && r.nativeBalance !== "0");
      if (totalTxCount === 0 && !anyBalance) {
        signals.push({
          code: "EMPTY_DORMANT_WALLET",
          severity: "medium",
          weight: 25,
          description: `Zero nonce and zero native balance across checked EVM chains (${okReports.map((r) => r.chain).join(", ")}).`
        });
      } else if (totalTxCount <= 2) {
        signals.push({
          code: "LOW_HISTORY_WALLET",
          severity: "low",
          weight: 15,
          description: `Low observed outgoing nonce (${totalTxCount} tx) across checked EVM chains.`
        });
      }
      for (const r of okReports) {
        if (r.accountType === "eip7702_delegated") {
          signals.push({
            code: "EIP7702_DELEGATED_EOA",
            severity: "medium",
            weight: 35,
            chain: r.chain,
            description: `Address has EIP-7702 code delegation on ${r.chain}; verify delegated contract before signing or sending.`
          });
        } else if (r.accountType === "contract") {
          signals.push({
            code: "SMART_CONTRACT_ADDRESS",
            severity: "info",
            weight: 5,
            chain: r.chain,
            description: `Address is a deployed smart contract on ${r.chain}.`
          });
        }
      }
    }
  } else {
    onchain = {
      status: "skipped",
      chainsChecked: [],
      flaggedCounterparties: [],
      note: `Live RPC telemetry not configured for chain '${sRes.detectedChain}'; offline sanctions and threat-intel checks completed.`
    };
  }
  const maxWeight = signals.reduce((m, s) => Math.max(m, s.weight), 0);
  const additive = signals.filter((s) => s.weight < 80).reduce((acc, s) => acc + s.weight, 0);
  const riskScore = Math.min(100, Math.max(maxWeight, additive));
  let verdict;
  let riskLevel;
  let recommendation;
  if (riskScore >= 80) {
    verdict = "BLOCK";
    riskLevel = "critical";
    recommendation = "Do NOT transact. Address matches an official sanctions list, verified phishing/drainer database, or sanctioned 1-hop counterparty.";
  } else if (riskScore >= 50) {
    verdict = "REVIEW";
    riskLevel = "high";
    recommendation = "Hold transaction for manual compliance review before sending or accepting funds.";
  } else if (riskScore >= 20) {
    verdict = "CAUTION";
    riskLevel = "medium";
    recommendation = "No sanctions or phishing hits, but on-chain heuristics indicate limited history, delegation, or an empty wallet. Verify counterparty identity.";
  } else {
    verdict = "ALLOW";
    riskLevel = "low";
    recommendation = "Clear across official sanctions lists, ScamSniffer threat intel, and checked on-chain signals.";
  }
  const tiStatus = threatIntelIndex.getStatus();
  return {
    address: sRes.address,
    detectedChain: sRes.detectedChain,
    verdict,
    riskLevel,
    riskScore,
    recommendation,
    sanctions: {
      verdict: sRes.verdict,
      matches: sRes.matches
    },
    threatIntel: {
      flagged: threatHits.length > 0,
      hits: threatHits
    },
    onchain,
    signals,
    receipt: {
      ...sRes.receipt,
      threatIntelDigest: tiStatus.digest,
      engineVersion: env.APP_VERSION || "0.2.0"
    }
  };
}

// sanctionsguard/src/server.ts
import http from "node:http";
import fs3 from "node:fs";
import path3 from "node:path";
import { fileURLToPath as fileURLToPath3 } from "node:url";

// sanctionsguard/src/storage/memory.ts
var MemorySanctionsStore = class {
  keys = /* @__PURE__ */ new Map();
  claims = /* @__PURE__ */ new Map();
  metrics = /* @__PURE__ */ new Map();
  async getApiKey(keyHash) {
    return this.keys.get(keyHash) ?? null;
  }
  async getUsdcClaim(txHash) {
    return this.claims.get(txHash.toLowerCase()) ?? null;
  }
  async creditApiKeyFromClaim(claim, keyPrefix) {
    const normTx = claim.txHash.toLowerCase();
    if (this.claims.has(normTx)) {
      return { credited: false, key: this.keys.get(claim.keyHash) ?? null };
    }
    this.claims.set(normTx, { ...claim, txHash: normTx });
    const existing = this.keys.get(claim.keyHash);
    if (existing) {
      const updated = {
        ...existing,
        balanceMicroUsdc: existing.balanceMicroUsdc + claim.amountMicroUsdc,
        totalDepositedMicroUsdc: existing.totalDepositedMicroUsdc + claim.amountMicroUsdc
      };
      this.keys.set(claim.keyHash, updated);
      return { credited: true, key: updated };
    }
    const created = {
      keyHash: claim.keyHash,
      keyPrefix,
      balanceMicroUsdc: claim.amountMicroUsdc,
      totalDepositedMicroUsdc: claim.amountMicroUsdc,
      totalSpentMicroUsdc: 0,
      callsCount: 0,
      createdAt: claim.claimedAt,
      lastUsedAt: null
    };
    this.keys.set(claim.keyHash, created);
    return { credited: true, key: created };
  }
  async debitApiKey(keyHash, amountMicroUsdc) {
    const existing = this.keys.get(keyHash);
    if (!existing || existing.balanceMicroUsdc < amountMicroUsdc) {
      return { ok: false, balanceMicroUsdc: existing?.balanceMicroUsdc ?? 0 };
    }
    const updated = {
      ...existing,
      balanceMicroUsdc: existing.balanceMicroUsdc - amountMicroUsdc,
      totalSpentMicroUsdc: existing.totalSpentMicroUsdc + amountMicroUsdc,
      callsCount: existing.callsCount + 1,
      lastUsedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    this.keys.set(keyHash, updated);
    return { ok: true, balanceMicroUsdc: updated.balanceMicroUsdc };
  }
  async recordMetric(route, kind, revenueMicroUsdc = 0) {
    const day = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
    const id = `${day}::${route}`;
    const entry = this.metrics.get(id) ?? {
      day,
      route,
      paid_calls: 0,
      free_calls: 0,
      challenges_402: 0,
      errors: 0,
      revenue_micro_usdc: 0
    };
    if (kind === "paid") entry.paid_calls += 1;
    else if (kind === "free") entry.free_calls += 1;
    else if (kind === "challenge_402") entry.challenges_402 += 1;
    else entry.errors += 1;
    entry.revenue_micro_usdc += revenueMicroUsdc;
    this.metrics.set(id, entry);
  }
  async getMetricsSummary() {
    return Array.from(this.metrics.values()).sort(
      (a, b) => b.day.localeCompare(a.day) || a.route.localeCompare(b.route)
    );
  }
};

// sanctionsguard/src/keys/usdc-keys.ts
import { createHash as createHash3, randomBytes as randomBytes2 } from "node:crypto";

// sanctionsguard/src/keys/polar-keys.ts
var POLAR_ORG_ID = "7b94deb2-f8f5-4248-a1f7-4692422053f1";
var POLAR_CHECKOUT_URL = "https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6";
var POLAR_VALIDATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/validate";
var POLAR_BENEFIT_CREDITS = {
  "264ca6aa-96c5-4e1b-8a08-b2554665327d": 5e6,
  // $5 Starter
  "a9f6e073-4646-45cd-a264-b42a70c6fadd": 1e7,
  // $10 Builder
  "e37a7037-d592-46d7-84c3-110ea7c2eb12": 2e7
  // $20 Pro
};
function isPolarApiKey(key) {
  return /^DF_LIVE_/i.test(key.trim());
}
function buildPolarCardCheckoutInfo() {
  return {
    provider: "Polar.sh (Visa / Mastercard / Apple Pay)",
    checkoutUrl: POLAR_CHECKOUT_URL,
    packsUsd: [5, 10, 20],
    sharedAcrossAllServices: true,
    header: "X-API-Key: DF_LIVE_-...",
    description: "Pay by card ($5/$10/$20) and receive an instant DF_LIVE_ API key valid across all 11 DigitalFuture REST & Remote MCP services."
  };
}
async function resolvePolarApiKey(apiKey, store, fetchFn = fetch) {
  const normalizedKey = apiKey.trim();
  const keyHash = await sha256Hex(normalizedKey);
  const existing = await store.getApiKey(keyHash);
  if (existing) {
    return { ok: true, keyHash, record: existing, provisioned: false };
  }
  let res;
  try {
    res = await fetchFn(POLAR_VALIDATE_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: normalizedKey, organization_id: POLAR_ORG_ID })
    });
  } catch {
    return { ok: false, reason: "polar_validate_error" };
  }
  if (!res.ok) {
    return { ok: false, reason: res.status === 404 ? "api_key_invalid" : "polar_validate_error" };
  }
  let data;
  try {
    data = await res.json();
  } catch {
    return { ok: false, reason: "polar_validate_error" };
  }
  if (String(data.status || "") !== "granted") {
    return { ok: false, reason: "api_key_revoked" };
  }
  if (data.expires_at) {
    const expMs = Date.parse(String(data.expires_at));
    if (Number.isFinite(expMs) && expMs <= Date.now()) {
      return { ok: false, reason: "api_key_expired" };
    }
  }
  const credits = POLAR_BENEFIT_CREDITS[String(data.benefit_id || "")];
  if (!credits) {
    return { ok: false, reason: "api_key_invalid_tier" };
  }
  const claimTx = `polar:${String(data.id || keyHash)}`.toLowerCase();
  const payer = `polar:${String(data.customer_id || "customer")}`;
  const keyPrefix = String(data.display_key || `${normalizedKey.slice(0, 14)}...`);
  await store.creditApiKeyFromClaim(
    {
      txHash: claimTx,
      keyHash,
      payerAddress: payer,
      amountMicroUsdc: credits,
      claimedAt: (/* @__PURE__ */ new Date()).toISOString()
    },
    keyPrefix
  );
  const record = await store.getApiKey(keyHash);
  if (!record) {
    return { ok: false, reason: "api_key_provision_failed" };
  }
  return { ok: true, keyHash, record, provisioned: true };
}

// sanctionsguard/src/keys/usdc-keys.ts
var BASE_USDC_CONTRACT = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
var TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
var DEFAULT_BASE_RPC = "https://mainnet.base.org";
var MIN_CLAIM_MICRO_USDC = 1e5;
var KEY_PREFIX_TOKEN = "sg_live_";
async function sha256Hex(input) {
  return createHash3("sha256").update(input, "utf8").digest("hex");
}
function generateApiKey() {
  return `${KEY_PREFIX_TOKEN}${randomBytes2(18).toString("hex")}`;
}
function extractApiKey(headers, rpcMeta) {
  const getHeader = (name) => {
    const val = headers[name.toLowerCase()];
    if (Array.isArray(val)) return (val[0] || "").trim();
    return (val || "").trim();
  };
  const xApiKey = getHeader("x-api-key");
  if (xApiKey && (xApiKey.startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(xApiKey))) {
    return xApiKey;
  }
  const auth = getHeader("authorization");
  if (auth && /^bearer\s+/i.test(auth)) {
    const token = auth.replace(/^bearer\s+/i, "").trim();
    if (token.startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(token)) return token;
  }
  if (rpcMeta && typeof rpcMeta === "object") {
    const metaKey = rpcMeta["x-api-key"] ?? rpcMeta["apiKey"] ?? rpcMeta["sanctionsguard/apiKey"];
    if (typeof metaKey === "string" && (metaKey.trim().startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(metaKey.trim()))) {
      return metaKey.trim();
    }
  }
  return null;
}
function normalizeTopicAddress(topic) {
  const clean = topic.toLowerCase().replace(/^0x/, "");
  return clean.length < 40 ? "" : `0x${clean.slice(-40)}`;
}
async function claimUsdcApiKey(input, env, store, fetchFn = fetch) {
  const txHash = String(input.txHash || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(txHash)) {
    return { ok: false, status: 400, error: "Invalid Base Mainnet txHash (expected 0x + 64 hex chars)." };
  }
  const payTo = (env.PAY_TO_ADDRESS || "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4").trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(payTo) || payTo === "0x0000000000000000000000000000000000000000") {
    return { ok: false, status: 500, error: "Server PAY_TO_ADDRESS is not configured." };
  }
  if (await store.getUsdcClaim(txHash)) {
    return { ok: false, status: 409, error: "This Base USDC transaction hash has already been claimed." };
  }
  const rpcUrl = env.BASE_RPC_URL || DEFAULT_BASE_RPC;
  let receipt = null;
  try {
    const rpcRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash] })
    });
    if (!rpcRes.ok) return { ok: false, status: 502, error: `Base RPC error: HTTP ${rpcRes.status}` };
    const rpcJson = await rpcRes.json();
    if (rpcJson.error) return { ok: false, status: 502, error: `Base RPC error: ${rpcJson.error.message || "unknown"}` };
    receipt = rpcJson.result ?? null;
  } catch (err) {
    return { ok: false, status: 502, error: err instanceof Error ? err.message : "Base RPC unreachable" };
  }
  if (!receipt) return { ok: false, status: 404, error: "Transaction receipt not found on Base Mainnet yet." };
  if (receipt.status !== "0x1") return { ok: false, status: 400, error: "Base transaction failed on-chain (status != 0x1)." };
  const usdcContract = (env.X402_ASSET || BASE_USDC_CONTRACT).trim().toLowerCase();
  let totalMicroUsdc = 0n;
  let payer = "";
  for (const log of receipt.logs || []) {
    if ((log.address || "").toLowerCase() !== usdcContract) continue;
    const topics = log.topics || [];
    if (topics.length < 3 || (topics[0] || "").toLowerCase() !== TRANSFER_TOPIC) continue;
    if (normalizeTopicAddress(topics[2]) !== payTo) continue;
    try {
      const value = BigInt(log.data || "0x0");
      if (value > 0n) {
        totalMicroUsdc += value;
        if (!payer) payer = normalizeTopicAddress(topics[1]);
      }
    } catch {
      continue;
    }
  }
  if (totalMicroUsdc <= 0n) {
    return { ok: false, status: 400, error: "No Base Mainnet USDC Transfer event to PAY_TO_ADDRESS found in this transaction." };
  }
  if (totalMicroUsdc < BigInt(MIN_CLAIM_MICRO_USDC)) {
    return { ok: false, status: 400, error: `Transfer amount ($${(Number(totalMicroUsdc) / 1e6).toFixed(6)}) is below minimum $0.10 USDC.` };
  }
  const creditedMicro = Number(totalMicroUsdc);
  const existingKeyArg = typeof input.apiKey === "string" ? input.apiKey.trim() : "";
  let issuedKey;
  let toppedUp = false;
  let keyHash;
  let keyPrefix;
  if (existingKeyArg && existingKeyArg.startsWith(KEY_PREFIX_TOKEN)) {
    keyHash = await sha256Hex(existingKeyArg);
    const existing = await store.getApiKey(keyHash);
    if (!existing) return { ok: false, status: 404, error: "Provided apiKey was not found. Omit apiKey to issue a new key." };
    toppedUp = true;
    keyPrefix = existing.keyPrefix;
  } else {
    issuedKey = generateApiKey();
    keyHash = await sha256Hex(issuedKey);
    keyPrefix = `${issuedKey.slice(0, 12)}...`;
  }
  const saved = await store.creditApiKeyFromClaim(
    { txHash, keyHash, payerAddress: payer || "unknown", amountMicroUsdc: creditedMicro, claimedAt: (/* @__PURE__ */ new Date()).toISOString() },
    keyPrefix
  );
  if (!saved.credited || !saved.key) {
    return { ok: false, status: 409, error: "Transaction hash has already been claimed." };
  }
  return {
    ok: true,
    status: 200,
    ...issuedKey ? { apiKey: issuedKey } : { toppedUpExistingKey: true },
    keyPrefix: saved.key.keyPrefix,
    txHash,
    payer: payer || "unknown",
    creditedMicroUsdc: creditedMicro,
    creditedUsd: Number((creditedMicro / 1e6).toFixed(6)),
    balanceMicroUsdc: saved.key.balanceMicroUsdc,
    balanceUsd: Number((saved.key.balanceMicroUsdc / 1e6).toFixed(6)),
    usage: { header: "X-API-Key: sg_live_...", balanceEndpoint: "GET /v1/keys/balance" }
  };
}
async function lookupApiKeyBalance(apiKey, store) {
  if (!apiKey) {
    return { ok: false, status: 401, data: { error: "Missing X-API-Key header (sg_live_... or DF_LIVE_-...)." } };
  }
  const keyHash = await sha256Hex(apiKey.trim());
  const rec = await store.getApiKey(keyHash);
  if (!rec) return { ok: false, status: 404, data: { error: "API key not found." } };
  return {
    ok: true,
    status: 200,
    data: {
      keyPrefix: rec.keyPrefix,
      balanceMicroUsdc: rec.balanceMicroUsdc,
      balanceUsd: Number((rec.balanceMicroUsdc / 1e6).toFixed(6)),
      totalDepositedMicroUsdc: rec.totalDepositedMicroUsdc,
      totalSpentMicroUsdc: rec.totalSpentMicroUsdc,
      callsCount: rec.callsCount,
      createdAt: rec.createdAt,
      lastUsedAt: rec.lastUsedAt
    }
  };
}

// sanctionsguard/src/x402/middleware.ts
var DEFAULT_PAY_TO_BASE = "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4";
var DEFAULT_NETWORK_BASE = "eip155:8453";
var DEFAULT_ASSET_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
var DEFAULT_FACILITATOR = "https://facilitator.payai.network";
var DEFAULT_SOLANA_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
var DEFAULT_SOLANA_ASSET = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
var DEFAULT_SOLANA_PAY_TO = "5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy";
var DEFAULT_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";
var DEFAULT_AGENTSTATS_INGEST_URL = "https://agentstats.pulauberapi.workers.dev/api/ingest/paid";
function reportSettledPaidEvent(serviceId, route, txHash, network, fetchFn) {
  if (!txHash || fetchFn !== fetch) return;
  const url = (process.env.AGENTSTATS_INGEST_URL || DEFAULT_AGENTSTATS_INGEST_URL).trim();
  if (!url || url.toLowerCase() === "off") return;
  void fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ service: serviceId, route, txHash, network }),
    signal: AbortSignal.timeout(4e3)
  }).catch(() => {
  });
}
function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}
function decodeBase64Json(raw) {
  try {
    const trimmed = raw.trim();
    if (trimmed.startsWith("{")) return JSON.parse(trimmed);
    return JSON.parse(Buffer.from(trimmed, "base64").toString("utf8"));
  } catch {
    return null;
  }
}
function sanitizeVerifyReason(reason) {
  return String(reason || "unknown").toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 32) || "unknown";
}
function mapNetworkForVersion(network, version) {
  if (version === 1) {
    if (network === "eip155:8453") return "base";
    if (network === "eip155:84532") return "base-sepolia";
    if (network === DEFAULT_SOLANA_NETWORK) return "solana";
  } else {
    if (network === "base") return "eip155:8453";
    if (network === "base-sepolia") return "eip155:84532";
    if (network === "solana") return DEFAULT_SOLANA_NETWORK;
  }
  return network;
}
function normalizeObjectSchema(raw) {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const clone = { ...src };
  delete clone.$schema;
  delete clone.$id;
  if (!clone.type) clone.type = "object";
  if (clone.type === "object" && (!clone.properties || typeof clone.properties !== "object")) {
    clone.properties = {};
  }
  return clone;
}
function synthesizeValueFromSchema(schema, keyName = "", depth = 0) {
  if (depth > 5 || !schema || typeof schema !== "object" || Array.isArray(schema)) {
    return "example";
  }
  const s = schema;
  if ("example" in s && s.example !== void 0) return s.example;
  if (Array.isArray(s.examples) && s.examples.length > 0) return s.examples[0];
  if ("default" in s && s.default !== void 0) return s.default;
  if ("const" in s && s.const !== void 0) return s.const;
  if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum[0];
  if (Array.isArray(s.oneOf) && s.oneOf.length > 0) {
    return synthesizeValueFromSchema(s.oneOf[0], keyName, depth + 1);
  }
  if (Array.isArray(s.anyOf) && s.anyOf.length > 0) {
    return synthesizeValueFromSchema(s.anyOf[0], keyName, depth + 1);
  }
  let t = s.type;
  if (Array.isArray(t)) {
    t = t.find((x) => x !== "null") ?? t[0];
  }
  if (!t) {
    if (s.properties && typeof s.properties === "object") t = "object";
    else if (s.items) t = "array";
    else t = "string";
  }
  if (t === "null") return null;
  if (t === "boolean") return true;
  if (t === "integer" || t === "number") {
    let val = 1;
    if (typeof s.minimum === "number") val = Math.max(val, s.minimum);
    if (typeof s.exclusiveMinimum === "number") val = Math.max(val, s.exclusiveMinimum + 1);
    if (typeof s.maximum === "number") val = Math.min(val, s.maximum);
    if (t === "integer") val = Math.round(val);
    return val;
  }
  if (t === "array") {
    const minItems = typeof s.minItems === "number" && s.minItems > 0 ? Math.min(s.minItems, 3) : 0;
    if (minItems === 0) return [];
    return Array.from(
      { length: minItems },
      () => synthesizeValueFromSchema(s.items, keyName, depth + 1)
    );
  }
  if (t === "object") {
    const props = s.properties && typeof s.properties === "object" && !Array.isArray(s.properties) ? s.properties : {};
    const required = Array.isArray(s.required) ? s.required.filter((k) => typeof k === "string") : [];
    const keys = required.length > 0 ? required : Object.keys(props).slice(0, 3);
    const obj = {};
    for (const k of keys) {
      obj[k] = synthesizeValueFromSchema(props[k], k, depth + 1);
    }
    return obj;
  }
  const lk = keyName.toLowerCase();
  let str = "example";
  if (s.format === "uri" || s.format === "url" || lk === "url" || lk.endsWith("url") || lk.endsWith("uri")) {
    str = "https://example.com";
  } else if (s.format === "email" || lk.includes("email")) {
    str = "agent@example.com";
  } else if (s.format === "date") {
    str = "2027-01-01";
  } else if (s.format === "date-time") {
    str = "2027-01-01T00:00:00Z";
  }
  if (typeof s.minLength === "number" && str.length < s.minLength) {
    str = str + "x".repeat(s.minLength - str.length);
  }
  if (typeof s.maxLength === "number" && str.length > s.maxLength) {
    str = str.slice(0, Math.max(0, s.maxLength));
  }
  return str;
}
function synthesizeExampleFromSchema(schema) {
  const val = synthesizeValueFromSchema(normalizeObjectSchema(schema), "", 0);
  return val && typeof val === "object" && !Array.isArray(val) ? val : {};
}
function buildBazaarExtension(spec) {
  const inputObjSchema = normalizeObjectSchema(spec.inputSchema);
  const exampleInput = synthesizeExampleFromSchema(inputObjSchema);
  const outputSpec = { type: "json", example: spec.outputExample };
  if (spec.method === "GET") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: exampleInput },
        output: outputSpec
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { type: "string", const: "http" },
              method: { type: "string", enum: ["GET", "HEAD", "DELETE"] },
              queryParams: inputObjSchema
            },
            required: ["type", "method"],
            additionalProperties: false
          },
          output: {
            type: "object",
            properties: { type: { type: "string" }, example: { type: "object" } },
            required: ["type"]
          }
        },
        required: ["input"]
      }
    };
  }
  return {
    info: {
      input: { type: "http", method: spec.method, bodyType: "json", body: exampleInput },
      output: outputSpec
    },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        input: {
          type: "object",
          properties: {
            type: { type: "string", const: "http" },
            method: { type: "string", enum: ["POST", "PUT", "PATCH"] },
            bodyType: { type: "string", enum: ["json", "form-data", "text"] },
            body: inputObjSchema
          },
          required: ["type", "method", "bodyType", "body"],
          additionalProperties: false
        },
        output: {
          type: "object",
          properties: { type: { type: "string" }, example: { type: "object" } },
          required: ["type"]
        }
      },
      required: ["input"]
    }
  };
}
function buildV1OutputSchema(spec) {
  const inputObjSchema = normalizeObjectSchema(spec.inputSchema);
  if (spec.method === "GET") {
    return {
      input: {
        type: "http",
        method: "GET",
        discoverable: true,
        queryParams: inputObjSchema
      },
      output: spec.outputExample
    };
  }
  return {
    input: {
      type: "http",
      method: spec.method,
      discoverable: true,
      bodyType: "json",
      bodyFields: inputObjSchema
    },
    output: spec.outputExample
  };
}
function buildPaymentRequiredPayload(requestUrl, spec, env) {
  const network = env.X402_NETWORK || DEFAULT_NETWORK_BASE;
  const asset = env.X402_ASSET || DEFAULT_ASSET_BASE;
  const payTo = env.PAY_TO_ADDRESS || DEFAULT_PAY_TO_BASE;
  const amount = String(spec.priceMicroUsdc);
  const origin = new URL(requestUrl).origin;
  const solanaPayTo = (env.SOLANA_PAY_TO_ADDRESS ?? DEFAULT_SOLANA_PAY_TO).trim();
  const solanaFeePayer = (env.SOLANA_FEE_PAYER ?? DEFAULT_SOLANA_FEE_PAYER).trim();
  const accepts = [
    {
      scheme: "exact",
      network,
      asset,
      amount,
      payTo,
      maxTimeoutSeconds: 60,
      extra: { name: "USD Coin", version: "2" }
    }
  ];
  if (solanaPayTo && solanaPayTo !== "disabled") {
    accepts.push({
      scheme: "exact",
      network: DEFAULT_SOLANA_NETWORK,
      asset: DEFAULT_SOLANA_ASSET,
      amount,
      payTo: solanaPayTo,
      maxTimeoutSeconds: 60,
      extra: { feePayer: solanaFeePayer }
    });
  }
  return {
    x402Version: 2,
    error: "Payment required to access this SanctionsGuard endpoint",
    resource: { url: requestUrl, description: spec.description, mimeType: "application/json" },
    accepts,
    alternativePayment: {
      type: "prepaid_usdc_api_key",
      description: "No x402 wallet? Send >= $0.10 USDC on Base Mainnet to payTo, claim an instant key via POST /v1/keys/claim (or MCP tool claim_usdc_api_key), then pass X-API-Key header.",
      network,
      asset,
      payTo,
      minDepositUsd: 0.1,
      claimEndpoint: `${origin}/v1/keys/claim`,
      balanceEndpoint: `${origin}/v1/keys/balance`,
      mcpTool: "claim_usdc_api_key",
      header: "X-API-Key: sg_live_...",
      cardCheckout: buildPolarCardCheckoutInfo(),
      storefronts: {
        agensiCompleteSuite: {
          name: "Complete DigitalFuture AI Agent Suite (7 Pro Skills)",
          priceUsd: 24,
          savingsPct: 44,
          url: "https://www.agensi.io/bundles/complete-digitalfuture-ai-agent-suite-7-pro-skills"
        },
        companionDecoder: {
          name: "ChainDecode \u2014 EVM & Base Calldata & Tx Risk Auditor",
          url: "https://decode.digitalfuture.app"
        },
        creatorStorefront: "https://www.agensi.io/creators/digitalfuture"
      }
    },
    extensions: {
      bazaar: buildBazaarExtension(spec)
    }
  };
}
function make402(payload, errorOverride) {
  const body = errorOverride ? { ...payload, error: errorOverride } : payload;
  return {
    status: 402,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "PAYMENT-REQUIRED": encodeBase64Json(payload)
    },
    body
  };
}
function headerValue(headers, name) {
  const raw = headers[name.toLowerCase()];
  if (Array.isArray(raw)) return raw[0]?.trim() || null;
  return raw?.trim() || null;
}
async function enforceX402Payment(headers, requestUrl, spec, env, fetchFn = fetch, options = {}) {
  if (env.X402_ENABLED === "false") {
    return { allowed: true, paid: false, paymentMethod: "free" };
  }
  const requiredPayload = buildPaymentRequiredPayload(requestUrl, spec, env);
  const apiKey = extractApiKey(headers, options.rpcMeta);
  if (apiKey && isPolarApiKey(apiKey)) {
    if (!options.store) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "billing_store_unavailable",
        challenge: make402(requiredPayload, `Billing store unavailable. Credits: ${POLAR_CHECKOUT_URL}`)
      };
    }
    const resolved = await resolvePolarApiKey(apiKey, options.store, fetchFn);
    if (!resolved.ok || !resolved.keyHash || !resolved.record) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: resolved.reason || "api_key_invalid",
        challenge: make402(requiredPayload, `Invalid/revoked DF_LIVE_ API key (${resolved.reason}). Buy at ${POLAR_CHECKOUT_URL}`)
      };
    }
    if (resolved.record.balanceMicroUsdc < spec.priceMicroUsdc) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_insufficient_balance",
        challenge: make402(requiredPayload, `Insufficient credit balance on DF_LIVE_ API key. Top up at ${POLAR_CHECKOUT_URL}`)
      };
    }
    const keyHash = resolved.keyHash;
    const st = options.store;
    return {
      allowed: true,
      paid: true,
      paymentMethod: "api_key",
      settle: async () => {
        const debit = await st.debitApiKey(keyHash, spec.priceMicroUsdc);
        if (!debit.ok) return { ok: false, error: "api_key_insufficient_balance" };
        return { ok: true, remainingBalanceMicroUsdc: debit.balanceMicroUsdc };
      }
    };
  }
  if (apiKey && options.store) {
    const keyHash = await sha256Hex(apiKey);
    const rec = await options.store.getApiKey(keyHash);
    if (!rec) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_not_found",
        challenge: make402(requiredPayload, "API key not found. Claim via POST /v1/keys/claim.")
      };
    }
    if (rec.balanceMicroUsdc < spec.priceMicroUsdc) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_insufficient_balance",
        challenge: make402(requiredPayload, "Insufficient balance on prepaid API key.")
      };
    }
    const st = options.store;
    return {
      allowed: true,
      paid: true,
      paymentMethod: "api_key",
      settle: async () => {
        const debit = await st.debitApiKey(keyHash, spec.priceMicroUsdc);
        if (!debit.ok) return { ok: false, error: "api_key_insufficient_balance" };
        return { ok: true, remainingBalanceMicroUsdc: debit.balanceMicroUsdc };
      }
    };
  }
  let decoded = null;
  const sigHeader = headerValue(headers, "payment-signature") || headerValue(headers, "x-payment");
  if (sigHeader) {
    decoded = decodeBase64Json(sigHeader);
  } else if (options.rpcMeta && options.rpcMeta["x402/payment"]) {
    const rawMeta = options.rpcMeta["x402/payment"];
    if (typeof rawMeta === "string") decoded = decodeBase64Json(rawMeta);
    else if (rawMeta && typeof rawMeta === "object") decoded = rawMeta;
  }
  if (!decoded) {
    return { allowed: false, paid: false, challenge: make402(requiredPayload) };
  }
  const clientVer = Number(decoded.x402Version) === 1 ? 1 : 2;
  const acceptedObj = decoded.accepted && typeof decoded.accepted === "object" ? decoded.accepted : void 0;
  const rawNet = String(acceptedObj?.network ?? decoded.network ?? "").trim().toLowerCase();
  const isSolana = rawNet.includes("solana");
  const networkV2 = isSolana ? DEFAULT_SOLANA_NETWORK : env.X402_NETWORK || DEFAULT_NETWORK_BASE;
  const asset = isSolana ? DEFAULT_SOLANA_ASSET : env.X402_ASSET || DEFAULT_ASSET_BASE;
  const payTo = isSolana ? (env.SOLANA_PAY_TO_ADDRESS ?? DEFAULT_SOLANA_PAY_TO).trim() : env.PAY_TO_ADDRESS || DEFAULT_PAY_TO_BASE;
  const extra = isSolana ? { feePayer: (env.SOLANA_FEE_PAYER ?? DEFAULT_SOLANA_FEE_PAYER).trim() } : { name: "USD Coin", version: "2" };
  const paymentRequirements = clientVer === 1 ? {
    scheme: "exact",
    network: mapNetworkForVersion(networkV2, 1),
    maxAmountRequired: String(spec.priceMicroUsdc),
    resource: requestUrl,
    description: spec.description,
    mimeType: "application/json",
    payTo,
    maxTimeoutSeconds: 60,
    asset,
    extra,
    outputSchema: buildV1OutputSchema(spec)
  } : {
    scheme: "exact",
    network: networkV2,
    amount: String(spec.priceMicroUsdc),
    asset,
    payTo,
    maxTimeoutSeconds: 60,
    extra
  };
  const facilitatorPaymentPayload = clientVer === 2 ? {
    ...decoded,
    resource: decoded.resource && typeof decoded.resource === "object" ? decoded.resource : requiredPayload.resource,
    extensions: {
      ...requiredPayload.extensions,
      ...decoded.extensions && typeof decoded.extensions === "object" ? decoded.extensions : {}
    }
  } : decoded;
  const facUrl = (env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR).replace(/\/+$/, "");
  const facHeaders = { "Content-Type": "application/json" };
  if (env.X402_FACILITATOR_AUTH) facHeaders.Authorization = env.X402_FACILITATOR_AUTH;
  let verifyRes;
  try {
    verifyRes = await fetchFn(`${facUrl}/verify`, {
      method: "POST",
      headers: facHeaders,
      body: JSON.stringify({
        x402Version: clientVer,
        paymentPayload: facilitatorPaymentPayload,
        paymentRequirements
      })
    });
  } catch {
    return {
      allowed: false,
      paid: false,
      verifyRejected: true,
      verifyReason: "facilitator_unreachable",
      challenge: make402(requiredPayload, "Payment facilitator unreachable")
    };
  }
  let verifyJson = {};
  try {
    verifyJson = await verifyRes.json();
  } catch {
    verifyJson = {};
  }
  if (!verifyRes.ok || !verifyJson.isValid) {
    const reason = sanitizeVerifyReason(String(verifyJson.invalidReason || verifyJson.error || `http_${verifyRes.status}`));
    return {
      allowed: false,
      paid: false,
      verifyRejected: true,
      verifyReason: reason,
      challenge: make402(requiredPayload, `Payment verification failed: ${reason}`)
    };
  }
  return {
    allowed: true,
    paid: true,
    paymentMethod: "x402",
    settle: async () => {
      try {
        const settleRes = await fetchFn(`${facUrl}/settle`, {
          method: "POST",
          headers: facHeaders,
          body: JSON.stringify({
            x402Version: clientVer,
            paymentPayload: facilitatorPaymentPayload,
            paymentRequirements
          })
        });
        const settleJson = await settleRes.json().catch(() => ({}));
        if (!settleRes.ok || settleJson.success === false) {
          return { ok: false, error: String(settleJson.error || `settle_http_${settleRes.status}`) };
        }
        const txHash = typeof settleJson.transaction === "string" ? settleJson.transaction : void 0;
        reportSettledPaidEvent("sanctionsguard", spec.path, txHash, networkV2, fetchFn);
        return {
          ok: true,
          txHash,
          paymentResponseHeader: encodeBase64Json(settleJson)
        };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : "settle_error" };
      }
    }
  };
}

// sanctionsguard/src/mcp/handler.ts
var MCP_TOOLS = [
  {
    name: "get_sanctionsguard_info",
    title: "Get SanctionsGuard Info & Pricing",
    description: "Free read-only discovery tool returning SanctionsGuard capabilities, covered official government sanctions lists (OFAC SDN, UN Consolidated, EU FSF, UK FCDO), dual-rail x402 USDC pricing, Polar.sh card checkout URL, and live index counts. Returns JSON object; never fails on valid empty input.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: {
      title: "Get SanctionsGuard Info & Pricing",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: "get_sanctions_sources",
    title: "Get Live Sanctions Feed Status",
    description: "Free read-only tool returning entity counts, extracted crypto-wallet counts, dataset SHA-256 digest, refresh timestamps, and health status for all 4 official feeds (OFAC, UN, EU, UK). Returns JSON summary; never fails.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: {
      title: "Get Live Sanctions Feed Status",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: "screen_sanctions_entity",
    title: "Screen Entity or Person Against Sanctions",
    description: "Paid ($0.01 USDC via x402 or X-API-Key). Fuzzy-screens a person, company, vessel, or aircraft name against OFAC SDN, UN Consolidated, EU FSF, and UK FCDO lists using Jaro-Winkler + token Jaccard matching. Returns JSON { query, verdict (MATCH|POSSIBLE_MATCH|CLEAR), riskScore (0-100), highestScore, matches[], receipt }. Returns HTTP 402 if unpaid or error JSON (never charged) on empty name.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        name: {
          type: "string",
          description: "Full name of individual, company, vessel, or alias to screen (e.g. 'Tornado Cash')."
        },
        lists: {
          type: "array",
          items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] },
          description: "Optional subset of lists to check. Defaults to all 4 lists."
        },
        entityType: {
          type: "string",
          enum: ["any", "individual", "entity", "vessel", "aircraft"],
          description: "Optional filter by entity type (default 'any')."
        },
        threshold: {
          type: "number",
          minimum: 0.5,
          maximum: 1,
          description: "Fuzzy match score threshold between 0.50 and 1.00 (default 0.80)."
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description: "Maximum number of matched records to return (default 10)."
        }
      }
    },
    annotations: {
      title: "Screen Entity or Person Against Sanctions",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: "screen_crypto_wallet",
    title: "Screen Crypto Wallet Against OFAC/UN Sanctions",
    description: "Paid ($0.01 USDC via x402 or X-API-Key). Performs exact O(1) lookup of a cryptocurrency wallet address (EVM/ETH/Base, BTC, TRX, SOL, LTC, etc.) against extracted official OFAC/UN sanctioned digital currency addresses plus ScamSniffer phishing/drainer threat intel. Returns JSON { address, detectedChain, verdict (MATCH|CLEAR), riskScore (0|100), matches[], threatIntelHits?, receipt }. Returns HTTP 402 if unpaid or error JSON (never charged) on invalid address.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        address: {
          type: "string",
          description: "Cryptocurrency wallet address (>= 20 chars, e.g. '0x8589427373D6D84E98730D7795D8f6f8731FDA16')."
        },
        chain: {
          type: "string",
          description: "Optional chain hint (e.g. 'ETH', 'BASE', 'BTC', 'TRX', 'SOL'). Auto-detected if omitted."
        },
        lists: {
          type: "array",
          items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] },
          description: "Optional subset of lists to check. Defaults to all 4 lists."
        }
      }
    },
    annotations: {
      title: "Screen Crypto Wallet Against OFAC/UN Sanctions",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: "assess_wallet_risk",
    title: "Assess Pre-Flight Crypto Wallet Risk (Level 1.5 AML)",
    description: "Paid ($0.02 USDC via x402 or X-API-Key). Level 1.5 pre-flight wallet AML & risk check combining OFAC/UN/EU/UK sanctions, ScamSniffer phishing/drainer blacklist, live public RPC telemetry (EOA vs contract vs EIP-7702 delegation, outgoing nonce, native balance), and Solana 1-hop counterparty screening. Returns JSON { address, detectedChain, verdict (BLOCK|REVIEW|CAUTION|ALLOW), riskLevel, riskScore (0-100), recommendation, sanctions, threatIntel, onchain, signals[], receipt }. Returns HTTP 402 if unpaid or error JSON (never charged) on invalid address.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        address: {
          type: "string",
          description: "Cryptocurrency wallet address to risk-score (>= 20 chars, e.g. '0x09E9519dC2b8492E5A272945e15d70199B8aF6B4' or Solana pubkey)."
        },
        chain: {
          type: "string",
          description: "Optional primary chain hint ('ETH', 'BASE', 'ARB', 'OPT', 'POLYGON', 'SOL'). Auto-detected if omitted."
        },
        chains: {
          type: "array",
          items: { type: "string", enum: ["ETH", "BASE", "ARB", "OPT", "POLYGON", "SOL"] },
          description: "Optional list of EVM chains to inspect via public RPC (default ['ETH', 'BASE'])."
        },
        lists: {
          type: "array",
          items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] },
          description: "Optional subset of official sanctions lists to check. Defaults to all 4 lists."
        },
        includeOnchain: {
          type: "boolean",
          description: "Set false for offline-only sanctions + ScamSniffer evaluation (default true)."
        },
        checkCounterparties: {
          type: "boolean",
          description: "Inspect recent Solana 1-hop counterparties against sanctions & threat intel (default true)."
        }
      }
    },
    annotations: {
      title: "Assess Pre-Flight Crypto Wallet Risk (Level 1.5 AML)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    }
  },
  {
    name: "screen_sanctions_batch",
    title: "Batch Screen Entities and Wallets (up to 50)",
    description: "Paid ($0.05 USDC via x402 or X-API-Key). Screens up to 50 mixed entities and cryptocurrency wallets in a single request and returns aggregate counts plus one audit receipt. Returns JSON { total, matchCount, possibleMatchCount, clearCount, results[], receipt }. Returns HTTP 402 if unpaid or error JSON (never charged) if items is empty or > 50.",
    inputSchema: {
      type: "object",
      required: ["items"],
      properties: {
        items: {
          type: "array",
          minItems: 1,
          maxItems: 50,
          description: "Array of 1 to 50 screening objects: { type: 'entity'|'wallet', query: string, chain?, entityType?, threshold?, lists? }.",
          items: {
            type: "object",
            required: ["type", "query"],
            properties: {
              type: { type: "string", enum: ["entity", "wallet"] },
              query: { type: "string" },
              chain: { type: "string" },
              entityType: { type: "string", enum: ["any", "individual", "entity", "vessel", "aircraft"] },
              threshold: { type: "number", minimum: 0.5, maximum: 1 },
              lists: { type: "array", items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] } }
            }
          }
        }
      }
    },
    annotations: {
      title: "Batch Screen Entities and Wallets (up to 50)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description: "Free tool to verify a Base Mainnet USDC transfer (>= $0.10) to SanctionsGuard PAY_TO_ADDRESS and issue or top up a prepaid X-API-Key (sg_live_...). Returns JSON with apiKey, balanceMicroUsdc, and balanceUsd; returns isError=true on invalid, missing, or already-claimed txHash.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: {
          type: "string",
          description: "Base Mainnet USDC Transfer transaction hash (0x + 64 hex chars, e.g. '0xabc...')."
        },
        apiKey: {
          type: "string",
          description: "Optional existing sg_live_... key to top up instead of generating a new key."
        }
      }
    },
    annotations: {
      title: "Claim Prepaid Base USDC API Key",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    }
  },
  {
    name: "get_api_key_balance",
    title: "Get API Key Credit Balance",
    description: "Free read-only tool to inspect remaining micro-USD balance, total deposits, and call count for a prepaid sg_live_... (USDC) or DF_LIVE_-... (Polar.sh card) API key. Returns JSON balance summary; returns isError=true if the key is missing, invalid, or revoked.",
    inputSchema: {
      type: "object",
      required: ["apiKey"],
      properties: {
        apiKey: {
          type: "string",
          description: "Prepaid API key starting with 'sg_live_' or 'DF_LIVE_' (e.g. 'DF_LIVE_-XXXX-XXXX')."
        }
      }
    },
    annotations: {
      title: "Get API Key Credit Balance",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    }
  }
];
async function handleMcpJsonRpc(body, headers, origin, env, store, index, threatIntel, routeSpecs, fetchFn = fetch) {
  const id = body.id ?? null;
  const method = body.method;
  if (method === "initialize") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "SanctionsGuard", version: env.APP_VERSION || "0.2.0" }
        }
      }
    };
  }
  if (method === "notifications/initialized" || method === "ping") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
  }
  if (method === "tools/list") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } } };
  }
  if (method !== "tools/call") {
    return {
      status: 200,
      body: { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }
    };
  }
  const params = body.params || {};
  const toolName = String(params.name || "");
  const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
  const rpcMeta = params._meta && typeof params._meta === "object" ? params._meta : void 0;
  if (toolName === "get_sanctionsguard_info") {
    await store.recordMetric("/mcp:get_sanctionsguard_info", "free");
    const status = index.getSourcesStatus();
    const ti = threatIntel.getStatus();
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  service: "SanctionsGuard",
                  version: env.APP_VERSION || "0.2.0",
                  endpoint: origin,
                  brandPortal: "https://digitalfuture.app",
                  coveredLists: ["OFAC SDN", "UN Consolidated", "EU FSF", "UK FCDO"],
                  threatIntelSources: ti.sources.map((s) => `${s.name} (${s.count})`),
                  totalEntities: status.totalEntities,
                  totalWallets: status.totalWallets,
                  threatIntelAddresses: ti.totalAddresses,
                  datasetDigest: status.datasetDigest,
                  threatIntelDigest: ti.digest,
                  pricingUsd: {
                    screen_sanctions_entity: 0.01,
                    screen_crypto_wallet: 0.01,
                    assess_wallet_risk: 0.02,
                    screen_sanctions_batch: 0.05
                  },
                  paymentRails: {
                    x402BaseUsdc: env.PAY_TO_ADDRESS || "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4",
                    x402SolanaUsdc: env.SOLANA_PAY_TO_ADDRESS || "5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy",
                    polarCardCheckout: POLAR_CHECKOUT_URL
                  },
                  companionServices: {
                    chainDecode: "https://chaindecode.pulauberapi.workers.dev",
                    filingFeed: "https://filingfeed.pulauberapi.workers.dev",
                    agentGuard: "https://agentguard.pulauberapi.workers.dev"
                  }
                },
                null,
                2
              )
            }
          ]
        }
      }
    };
  }
  if (toolName === "get_sanctions_sources") {
    await store.recordMetric("/mcp:get_sanctions_sources", "free");
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                { ...index.getSourcesStatus(), threatIntel: threatIntel.getStatus() },
                null,
                2
              )
            }
          ]
        }
      }
    };
  }
  if (toolName === "claim_usdc_api_key") {
    const claim = await claimUsdcApiKey(
      { txHash: String(args.txHash || ""), apiKey: typeof args.apiKey === "string" ? args.apiKey : void 0 },
      env,
      store,
      fetchFn
    );
    await store.recordMetric("/mcp:claim_usdc_api_key", claim.ok ? "free" : "error");
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: { isError: !claim.ok, content: [{ type: "text", text: JSON.stringify(claim, null, 2) }] }
      }
    };
  }
  if (toolName === "get_api_key_balance") {
    const key = String(args.apiKey || "").trim();
    if (key && isPolarApiKey(key)) await resolvePolarApiKey(key, store, fetchFn);
    const bal = await lookupApiKeyBalance(key || null, store);
    await store.recordMetric("/mcp:get_api_key_balance", bal.ok ? "free" : "error");
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: { isError: !bal.ok, content: [{ type: "text", text: JSON.stringify(bal.data, null, 2) }] }
      }
    };
  }
  const toolRouteMap = {
    screen_sanctions_entity: {
      route: "/v1/screen/entity",
      run: () => index.screenEntity(args)
    },
    screen_crypto_wallet: {
      route: "/v1/screen/wallet",
      run: () => {
        const wInput = args;
        const wRes = index.screenWallet(wInput);
        const tiHits = threatIntel.checkAddress(wInput.address);
        return tiHits.length > 0 ? { ...wRes, threatIntelHits: tiHits } : wRes;
      }
    },
    assess_wallet_risk: {
      route: "/v1/screen/wallet/risk",
      run: () => assessWalletRisk(args, index, threatIntel, env, fetchFn)
    },
    screen_sanctions_batch: {
      route: "/v1/screen/batch",
      run: () => index.screenBatch(args)
    }
  };
  const target = toolRouteMap[toolName];
  if (!target) {
    return {
      status: 200,
      body: { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown tool: ${toolName}` } }
    };
  }
  const spec = routeSpecs[target.route];
  const metricKey = `/mcp:${toolName}`;
  const pay = await enforceX402Payment(headers, `${origin}${target.route}`, spec, env, fetchFn, {
    store,
    rpcMeta
  });
  if (!pay.allowed) {
    if (pay.verifyRejected) {
      await store.recordMetric(`${metricKey}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`, "error");
    } else {
      await store.recordMetric(metricKey, "challenge_402");
    }
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: JSON.stringify(pay.challenge?.body || { error: "Payment required" }, null, 2) }],
          _meta: { "x402/paymentRequired": pay.challenge?.body }
        }
      }
    };
  }
  let output;
  try {
    output = await target.run();
  } catch (err) {
    await store.recordMetric(metricKey, "error");
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({ error: err instanceof Error ? err.message : "Screening failed", charged: false })
            }
          ]
        }
      }
    };
  }
  if (pay.paid && pay.settle) {
    const settled = await pay.settle();
    if (!settled.ok) {
      await store.recordMetric(metricKey, "error");
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: JSON.stringify({ error: settled.error || "Settlement failed" }) }] }
        }
      };
    }
    await store.recordMetric(metricKey, "paid", spec.priceMicroUsdc);
  } else {
    await store.recordMetric(metricKey, "free");
  }
  return {
    status: 200,
    body: {
      jsonrpc: "2.0",
      id,
      result: { content: [{ type: "text", text: JSON.stringify(output, null, 2) }] }
    }
  };
}

// sanctionsguard/src/web/landing.ts
function buildAgentCard(origin, env) {
  return {
    name: env.APP_NAME || "SanctionsGuard",
    description: "Real-time sanctions & crypto AML screening (Level 1.5) against official US OFAC SDN, UN Security Council, EU FSF, UK FCDO, ScamSniffer phishing/drainer intel, and live public RPC pre-flight wallet checks with SHA-256 receipts. Dual-rail x402 v2 USDC + Polar.sh + Remote MCP.",
    url: origin,
    version: env.APP_VERSION || "0.2.0",
    provider: { organization: "DigitalFuture", url: "https://digitalfuture.app" },
    capabilities: { streaming: false, pushNotifications: false },
    skills: [
      {
        id: "screen_sanctions_entity",
        name: "Screen Entity or Person Against Sanctions",
        description: "Fuzzy Jaro-Winkler + Jaccard screening across OFAC, UN, EU & UK lists ($0.01)."
      },
      {
        id: "screen_crypto_wallet",
        name: "Screen Crypto Wallet Against OFAC/UN & ScamSniffer",
        description: "Exact O(1) EVM/BTC/TRX/SOL wallet lookup against sanctioned & phishing addresses ($0.01)."
      },
      {
        id: "assess_wallet_risk",
        name: "Assess Pre-Flight Crypto Wallet Risk (Level 1.5)",
        description: "Composite 0-100 risk score combining sanctions, ScamSniffer, RPC telemetry & Solana 1-hop checks ($0.02)."
      },
      {
        id: "screen_sanctions_batch",
        name: "Batch Sanctions Screening (up to 50)",
        description: "Mixed entity & wallet compliance screening in one call ($0.05)."
      }
    ]
  };
}
function buildX402DiscoveryJson(origin, specs, env) {
  const payTo = env.PAY_TO_ADDRESS || DEFAULT_PAY_TO_BASE;
  const network = env.X402_NETWORK || DEFAULT_NETWORK_BASE;
  const asset = env.X402_ASSET || DEFAULT_ASSET_BASE;
  const solanaPayTo = env.SOLANA_PAY_TO_ADDRESS || DEFAULT_SOLANA_PAY_TO;
  return {
    x402Version: 2,
    service: env.APP_NAME || "SanctionsGuard",
    version: env.APP_VERSION || "0.2.0",
    resources: specs.map((s) => ({
      url: `${origin}${s.path}`,
      method: s.method,
      priceUsd: Number((s.priceMicroUsdc / 1e6).toFixed(6)),
      description: s.description,
      accepts: [
        { scheme: "exact", network, asset, amount: String(s.priceMicroUsdc), payTo },
        { scheme: "exact", network: DEFAULT_SOLANA_NETWORK, amount: String(s.priceMicroUsdc), payTo: solanaPayTo }
      ]
    }))
  };
}
function buildOpenApiJson(origin, specs, env) {
  const paths = {};
  for (const s of specs) {
    paths[s.path] = {
      [s.method.toLowerCase()]: {
        operationId: s.path.replace(/^\/+|\/+$/g, "").replace(/[^a-zA-Z0-9]+/g, "_"),
        summary: s.description.slice(0, 100),
        description: s.description,
        requestBody: {
          required: true,
          content: {
            "application/json": { schema: s.inputSchema }
          }
        },
        responses: {
          "200": {
            description: "Compliance screening result JSON with SHA-256 receipt",
            content: { "application/json": { schema: { type: "object" }, example: s.outputExample } }
          },
          "402": { description: "Payment Required (x402 v2 dual-rail Base + Solana USDC or X-API-Key)" }
        },
        "x-payment-info": {
          protocols: [{ x402: {} }],
          price: { mode: "fixed", currency: "USD", amount: (s.priceMicroUsdc / 1e6).toFixed(3) }
        }
      }
    };
  }
  return {
    openapi: "3.1.0",
    info: {
      title: "SanctionsGuard \u2014 OFAC, UN, EU & UK Sanctions & Level 1.5 Crypto AML API",
      version: env.APP_VERSION || "0.2.0",
      description: "Zero-dependency real-time sanctions and Level 1.5 crypto wallet AML screening against official government lists (US OFAC SDN, UN Consolidated, EU FSF, UK FCDO), ScamSniffer phishing/drainer threat intel, and live public RPC telemetry (EOA/contract/EIP-7702/Solana 1-hop). Supports x402 v2 (Base & Solana USDC), Polar.sh DF_LIVE_ prepaid keys, and Remote MCP.",
      contact: {
        name: "DigitalFuture",
        url: "https://digitalfuture.app",
        email: "contact@pulauberapi.workers.dev"
      }
    },
    servers: [{ url: origin }],
    paths
  };
}
function buildLlmsTxt(origin) {
  return `# SanctionsGuard \u2014 OFAC, UN, EU & UK Sanctions & Crypto AML API
> Zero-dependency real-time compliance screening for AI agents, DeFi workflows, and fintech pipelines.

## Official & Open Threat-Intel Sources
- US Treasury OFAC SDN + ALT CSV (with extracted crypto wallet addresses)
- UN Security Council Consolidated XML
- EU Financial Sanctions CSV (FSF)
- UK FCDO Sanctions List CSV
- ScamSniffer Phishing & Wallet Drainer Address Blacklist (2,530+ EVM addresses)
- Live Public RPC Telemetry (ETH, Base, Arbitrum, Optimism, Polygon, Solana 1-hop)

## Endpoints
- GET  ${origin}/health \u2014 status & live dataset counts
- GET  ${origin}/v1/sources/status \u2014 per-list refresh status & SHA-256 dataset digests
- POST ${origin}/demo/screen \u2014 free single entity, wallet, or wallet_risk preview
- POST ${origin}/v1/screen/entity \u2014 $0.01 USDC (fuzzy Jaro-Winkler + Jaccard match)
- POST ${origin}/v1/screen/wallet \u2014 $0.01 USDC (exact O(1) sanctions + ScamSniffer match)
- POST ${origin}/v1/screen/wallet/risk \u2014 $0.02 USDC (Level 1.5 pre-flight AML risk, RPC telemetry & Solana 1-hop)
- POST ${origin}/v1/screen/batch \u2014 $0.05 USDC (up to 50 mixed entities & wallets)
- POST ${origin}/v1/keys/claim \u2014 free Base USDC (>= $0.10) prepaid sg_live_ key claim
- GET  ${origin}/v1/keys/balance \u2014 free balance check (sg_live_ or DF_LIVE_)
- POST ${origin}/mcp \u2014 Remote Streamable HTTP MCP (8 TDQS 4.5+ verb_noun tools)

## Card Checkout (No Crypto Wallet Required)
${POLAR_CHECKOUT_URL}
`;
}
function renderLandingHtml(origin, env, stats) {
  const version = env.APP_VERSION || "0.2.0";
  const threatIntelCount = stats.threatIntelCount ?? 0;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SanctionsGuard \u2014 OFAC, UN, EU & UK Sanctions & Crypto AML API</title>
  <link rel="icon" href="/favicon.ico" />
  <style>
    :root { --bg:#0b0f17; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; --green:#22c55e; --red:#ef4444; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.55; }
    .wrap { max-width:960px; margin:0 auto; padding:40px 20px 64px; }
    header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:28px; }
    .badge { display:inline-block; background:#0f293a; color:var(--accent); border:1px solid #1d4e6b; border-radius:999px; padding:4px 12px; font-size:12px; font-weight:600; }
    h1 { font-size:34px; margin:0 0 8px; letter-spacing:-0.02em; }
    p.lead { color:var(--muted); margin:0 0 24px; font-size:16px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-bottom:28px; }
    .stat { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }
    .stat .val { font-size:24px; font-weight:700; color:var(--accent); }
    .stat .lbl { font-size:12px; color:var(--muted); }
    .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:22px; margin-bottom:20px; }
    h2 { font-size:18px; margin:0 0 12px; }
    table { width:100%; border-collapse:collapse; font-size:14px; }
    th,td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); }
    th { color:var(--muted); font-weight:600; }
    code { background:#0d1421; border:1px solid var(--border); border-radius:6px; padding:2px 6px; font-size:12.5px; color:#93c5fd; }
    .btn { display:inline-block; background:linear-gradient(90deg,#0284c7,#16a34a); color:#fff; font-weight:600; text-decoration:none; border:none; border-radius:8px; padding:10px 16px; cursor:pointer; font-size:14px; }
    input,select { background:#0b1220; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:9px 12px; font-size:14px; }
    .demo-row { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px; }
    .demo-row input { flex:1; min-width:220px; }
    pre { background:#070b12; border:1px solid var(--border); border-radius:10px; padding:14px; overflow:auto; font-size:12.5px; max-height:320px; margin:10px 0 0; }
    footer { color:var(--muted); font-size:13px; margin-top:32px; display:flex; gap:16px; flex-wrap:wrap; }
    a { color:var(--accent); text-decoration:none; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <span class="badge">DigitalFuture \xB7 v${version} \xB7 x402 v2 + Remote MCP</span>
        <h1>SanctionsGuard</h1>
        <p class="lead">Real-time entity &amp; crypto-wallet sanctions screening against official <strong>US OFAC SDN</strong>, <strong>UN Consolidated</strong>, <strong>EU FSF</strong> &amp; <strong>UK FCDO</strong> lists \u2014 zero dependencies, sub-10ms lookups, cryptographic audit receipts.</p>
      </div>
      <a class="btn" href="${POLAR_CHECKOUT_URL}">Buy Prepaid Credits ($5\u2013$20)</a>
    </header>

    <div class="grid">
      <div class="stat"><div class="val">${stats.totalEntities.toLocaleString()}</div><div class="lbl">Indexed Entities &amp; Aliases</div></div>
      <div class="stat"><div class="val">${stats.totalWallets.toLocaleString()}</div><div class="lbl">Sanctioned Crypto Wallets</div></div>
      <div class="stat"><div class="val">${threatIntelCount.toLocaleString()}</div><div class="lbl">ScamSniffer Phishing/Drainers</div></div>
      <div class="stat"><div class="val">$0.01\u2013$0.02</div><div class="lbl">Per Screen / Level 1.5 Risk</div></div>
    </div>

    <div class="card">
      <h2>Free Live Demo Screening</h2>
      <div class="demo-row">
        <select id="mode">
          <option value="entity">Entity / Person Name</option>
          <option value="wallet">Crypto Wallet (O(1) Lookup)</option>
          <option value="wallet_risk">Pre-Flight Wallet Risk (Level 1.5)</option>
        </select>
        <input id="query" type="text" value="Lazarus Group" placeholder="Name or 0x... / BTC / TRX / SOL address" />
        <button class="btn" id="runBtn">Screen Now</button>
      </div>
      <pre id="out">Click "Screen Now" to test live fuzzy entity matching, exact wallet screening, or Level 1.5 pre-flight AML risk scoring.</pre>
    </div>

    <div class="card">
      <h2>Paid Endpoints &amp; Remote MCP Tools (TDQS 4.5+)</h2>
      <table>
        <thead><tr><th>HTTP Route</th><th>MCP Tool (verb_noun)</th><th>Price</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>POST /demo/screen</code></td><td>\u2014</td><td><strong>Free</strong></td><td>Single entity, wallet, or Level 1.5 wallet risk preview</td></tr>
          <tr><td><code>GET /v1/sources/status</code></td><td><code>get_sanctions_sources</code></td><td><strong>Free</strong></td><td>Live list counts, threat intel &amp; SHA-256 digests</td></tr>
          <tr><td><code>POST /v1/screen/entity</code></td><td><code>screen_sanctions_entity</code></td><td><strong>$0.01</strong></td><td>Fuzzy Jaro-Winkler + Jaccard match across OFAC/UN/EU/UK</td></tr>
          <tr><td><code>POST /v1/screen/wallet</code></td><td><code>screen_crypto_wallet</code></td><td><strong>$0.01</strong></td><td>Exact O(1) lookup across sanctioned &amp; ScamSniffer addresses</td></tr>
          <tr><td><code>POST /v1/screen/wallet/risk</code></td><td><code>assess_wallet_risk</code></td><td><strong>$0.02</strong></td><td>Level 1.5 risk: sanctions + ScamSniffer + RPC + Solana 1-hop</td></tr>
          <tr><td><code>POST /v1/screen/batch</code></td><td><code>screen_sanctions_batch</code></td><td><strong>$0.05</strong></td><td>Batch screen up to 50 mixed entities &amp; wallets</td></tr>
          <tr><td><code>POST /v1/keys/claim</code></td><td><code>claim_usdc_api_key</code></td><td><strong>Free</strong></td><td>Claim prepaid <code>sg_live_</code> key from Base USDC transfer</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>Connect via Remote MCP (<code>streamable-http</code>)</h2>
      <pre>{
  "mcpServers": {
    "sanctionsguard": {
      "url": "${origin}/mcp",
      "headers": { "X-API-Key": "DF_LIVE_-YOUR_KEY" }
    }
  }
}</pre>
    </div>

    <footer>
      <a href="/openapi.json">OpenAPI 3.1</a>
      <a href="/.well-known/x402.json">x402.json</a>
      <a href="/.well-known/agent.json">agent.json</a>
      <a href="/llms.txt">llms.txt</a>
      <a href="https://digitalfuture.app">DigitalFuture Hub</a>
      <a href="https://github.com/digitalfuture/sanctionsguard-x402">GitHub</a>
    </footer>
  </div>
  <script>
    document.getElementById('runBtn').addEventListener('click', async () => {
      const mode = document.getElementById('mode').value;
      const query = document.getElementById('query').value;
      const out = document.getElementById('out');
      out.textContent = 'Screening...';
      try {
        const res = await fetch('/demo/screen', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ type: mode, query }),
        });
        out.textContent = JSON.stringify(await res.json(), null, 2);
      } catch (e) {
        out.textContent = 'Error: ' + e.message;
      }
    });
    document.getElementById('mode').addEventListener('change', (e) => {
      document.getElementById('query').value = (e.target.value === 'wallet' || e.target.value === 'wallet_risk')
        ? '0x098B716B8Aaf21512996dC57EB0615e2383E2f96'
        : 'Lazarus Group';
    });
  </script>
</body>
</html>`;
}

// sanctionsguard/src/server.ts
var __dirname = path3.dirname(fileURLToPath3(import.meta.url));
var MAX_BODY_BYTES = 2 * 1024 * 1024;
var REFRESH_INTERVAL_MS = 6 * 60 * 60 * 1e3;
var ROUTE_SPECS = {
  "/v1/screen/entity": {
    path: "/v1/screen/entity",
    method: "POST",
    priceMicroUsdc: 1e4,
    // $0.01 USDC
    description: "Fuzzy-screen an individual, company, vessel, or alias against live OFAC SDN, UN Consolidated, EU FSF & UK FCDO sanctions lists with SHA-256 receipt.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        name: { type: "string" },
        lists: { type: "array", items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] } },
        entityType: { type: "string", enum: ["any", "individual", "entity", "vessel", "aircraft"] },
        threshold: { type: "number", minimum: 0.5, maximum: 1 },
        limit: { type: "integer", minimum: 1, maximum: 50 }
      }
    },
    outputExample: { query: "Tornado Cash", verdict: "MATCH", riskScore: 100, highestScore: 1, matches: [] }
  },
  "/v1/screen/wallet": {
    path: "/v1/screen/wallet",
    method: "POST",
    priceMicroUsdc: 1e4,
    // $0.01 USDC
    description: "Exact O(1) cryptocurrency wallet screening (EVM/ETH/Base, BTC, TRX, SOL, LTC) against extracted OFAC & UN sanctioned addresses plus ScamSniffer phishing/drainer threat intel.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        address: { type: "string" },
        chain: { type: "string" },
        lists: { type: "array", items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] } }
      }
    },
    outputExample: {
      address: "0x8589427373D6D84E98730D7795D8f6f8731FDA16",
      detectedChain: "EVM",
      verdict: "MATCH",
      riskScore: 100
    }
  },
  "/v1/screen/wallet/risk": {
    path: "/v1/screen/wallet/risk",
    method: "POST",
    priceMicroUsdc: 2e4,
    // $0.02 USDC
    description: "Level 1.5 pre-flight crypto wallet AML & risk check combining OFAC/UN/EU/UK sanctions, ScamSniffer phishing/drainer blacklist, live public RPC telemetry (EOA/contract/EIP-7702/nonce/balance), and Solana 1-hop counterparty screening.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        address: { type: "string" },
        chain: { type: "string" },
        chains: { type: "array", items: { type: "string", enum: ["ETH", "BASE", "ARB", "OPT", "POLYGON", "SOL"] } },
        lists: { type: "array", items: { type: "string", enum: ["OFAC", "UN", "EU", "UK"] } },
        includeOnchain: { type: "boolean" },
        checkCounterparties: { type: "boolean" }
      }
    },
    outputExample: {
      address: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4",
      detectedChain: "EVM",
      verdict: "CAUTION",
      riskLevel: "medium",
      riskScore: 25,
      signals: []
    }
  },
  "/v1/screen/batch": {
    path: "/v1/screen/batch",
    method: "POST",
    priceMicroUsdc: 5e4,
    // $0.05 USDC
    description: "Batch screen up to 50 mixed entities and cryptocurrency wallets in a single request with aggregate risk summary and SHA-256 compliance receipt.",
    inputSchema: {
      type: "object",
      required: ["items"],
      properties: {
        items: {
          type: "array",
          minItems: 1,
          maxItems: 50,
          items: {
            type: "object",
            required: ["type", "query"],
            properties: {
              type: { type: "string", enum: ["entity", "wallet"] },
              query: { type: "string" }
            }
          }
        }
      }
    },
    outputExample: { total: 2, matchCount: 1, possibleMatchCount: 0, clearCount: 1, results: [] }
  }
};
var CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE, X-PAYMENT",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-SanctionsGuard-Balance-MicroUsdc"
};
function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8", ...extraHeaders });
  res.end(JSON.stringify(data, null, 2));
}
function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("Request body exceeds 2 MB limit."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}
function getOrigin(req, env) {
  if (env.PUBLIC_ORIGIN) return env.PUBLIC_ORIGIN.replace(/\/+$/, "");
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "localhost:8080");
  const proto = String(req.headers["x-forwarded-proto"] || (host.startsWith("localhost") || host.startsWith("127.") ? "http" : "https"));
  return `${proto}://${host}`;
}
function computeStalenessHours(sources) {
  let oldestMs = Infinity;
  for (const s of sources) {
    if (!s.lastUpdatedAt) return null;
    const ms = Date.parse(s.lastUpdatedAt);
    if (!Number.isFinite(ms)) return null;
    if (ms < oldestMs) oldestMs = ms;
  }
  if (!Number.isFinite(oldestMs)) return null;
  return Number(Math.max(0, (Date.now() - oldestMs) / 36e5).toFixed(2));
}
function createSanctionsGuardServer(deps = {}) {
  const store = deps.store ?? new MemorySanctionsStore();
  const index = deps.index ?? new SanctionsIndex();
  const threatIntel = deps.threatIntel ?? new ThreatIntelIndex();
  const fetchFn = deps.fetchFn ?? fetch;
  const env = deps.env ?? process.env;
  const autoRefreshEnabled = Boolean(deps.autoRefresh && env.DISABLE_LIVE_REFRESH !== "true");
  let faviconBuf = null;
  for (const cand of [path3.join(__dirname, "favicon.ico"), path3.join(__dirname, "..", "favicon.ico")]) {
    if (fs3.existsSync(cand)) {
      faviconBuf = fs3.readFileSync(cand);
      break;
    }
  }
  return http.createServer(async (req, res) => {
    const method = (req.method || "GET").toUpperCase();
    const origin = getOrigin(req, env);
    const urlObj = new URL(`${origin}${req.url || "/"}`);
    const pathname = urlObj.pathname;
    if (method === "OPTIONS") {
      res.writeHead(204, CORS_HEADERS);
      res.end();
      return;
    }
    if (method === "GET" && pathname === "/favicon.ico") {
      if (faviconBuf) {
        res.writeHead(200, { ...CORS_HEADERS, "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400" });
        res.end(faviconBuf);
      } else {
        res.writeHead(204, CORS_HEADERS);
        res.end();
      }
      return;
    }
    if (autoRefreshEnabled) {
      index.maybeRefreshInBackground(fetchFn);
      threatIntel.maybeRefreshInBackground(fetchFn);
    }
    if (method === "GET" && pathname === "/") {
      const stats = index.getSourcesStatus();
      const tiStats = threatIntel.getStatus();
      res.writeHead(200, { ...CORS_HEADERS, "Content-Type": "text/html; charset=utf-8" });
      res.end(renderLandingHtml(origin, env, { ...stats, threatIntelCount: tiStats.totalAddresses }));
      return;
    }
    if (method === "GET" && pathname === "/health") {
      const status = index.getSourcesStatus();
      const ti = threatIntel.getStatus();
      sendJson(res, 200, {
        status: "ok",
        name: env.APP_NAME || "SanctionsGuard",
        version: env.APP_VERSION || "0.2.0",
        x402Enabled: env.X402_ENABLED !== "false",
        autoRefreshEnabled,
        stalenessHours: computeStalenessHours(status.sources),
        lists: ["OFAC", "UN", "EU", "UK"],
        totalEntities: status.totalEntities,
        totalWallets: status.totalWallets,
        threatIntelAddresses: ti.totalAddresses,
        datasetDigest: status.datasetDigest,
        threatIntelDigest: ti.digest,
        metrics: await store.getMetricsSummary()
      });
      return;
    }
    if (method === "GET" && pathname === "/v1/sources/status") {
      await store.recordMetric("/v1/sources/status", "free");
      const status = index.getSourcesStatus();
      sendJson(res, 200, {
        ...status,
        autoRefreshEnabled,
        stalenessHours: computeStalenessHours(status.sources),
        threatIntel: threatIntel.getStatus()
      });
      return;
    }
    if (method === "GET" && pathname === "/.well-known/agent.json") {
      sendJson(res, 200, buildAgentCard(origin, env));
      return;
    }
    if (method === "GET" && pathname === "/.well-known/x402.json") {
      sendJson(res, 200, buildX402DiscoveryJson(origin, Object.values(ROUTE_SPECS), env));
      return;
    }
    if (method === "GET" && pathname === "/.well-known/x402") {
      sendJson(res, 200, { version: 1, resources: Object.values(ROUTE_SPECS).map((r) => `${origin}${r.path}`) });
      return;
    }
    if (method === "GET" && pathname === "/.well-known/paidbybots-claim.txt") {
      res.writeHead(200, { ...CORS_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
      res.end("paidbybots-claim: 7311743dac779c289d32f330af148e07ba01484a20aeada2b35c77bb6bac27c9\n");
      return;
    }
    if (method === "GET" && (pathname === "/.well-known/glama.json" || pathname === "/mcp/.well-known/glama.json")) {
      sendJson(res, 200, {
        $schema: "https://glama.ai/mcp/schemas/connector.json",
        claim: "glama_claim_NRlLlGFXDK53uxJOhN-5QBigOwbXqXF9"
      });
      return;
    }
    if (method === "GET" && pathname === "/openapi.json") {
      sendJson(res, 200, buildOpenApiJson(origin, Object.values(ROUTE_SPECS), env));
      return;
    }
    if (method === "GET" && pathname === "/llms.txt") {
      res.writeHead(200, { ...CORS_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
      res.end(buildLlmsTxt(origin));
      return;
    }
    if (method === "POST" && pathname === "/demo/screen") {
      let body;
      try {
        body = JSON.parse(await readRawBody(req));
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON" });
        return;
      }
      try {
        const type = String(body.type || "entity").toLowerCase();
        const query = String(body.query ?? body.name ?? body.address ?? "").trim();
        let result;
        if (type === "wallet_risk") {
          result = await assessWalletRisk(
            {
              address: query,
              chain: typeof body.chain === "string" ? body.chain : void 0,
              includeOnchain: body.includeOnchain !== false,
              checkCounterparties: body.checkCounterparties !== false
            },
            index,
            threatIntel,
            env,
            fetchFn
          );
        } else if (type === "wallet") {
          const wRes = index.screenWallet({ address: query, chain: typeof body.chain === "string" ? body.chain : void 0 });
          const tiHits = threatIntel.checkAddress(query);
          result = tiHits.length > 0 ? { ...wRes, threatIntelHits: tiHits } : wRes;
        } else {
          result = index.screenEntity({ name: query, limit: 5 });
        }
        await store.recordMetric("/demo/screen", "free");
        sendJson(res, 200, result);
        return;
      } catch (err) {
        await store.recordMetric("/demo/screen", "error");
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Demo screening failed" });
        return;
      }
    }
    if (method === "POST" && pathname === "/v1/keys/claim") {
      let body;
      try {
        body = JSON.parse(await readRawBody(req));
      } catch {
        sendJson(res, 400, { error: "Invalid JSON body" });
        return;
      }
      const claim = await claimUsdcApiKey(body, env, store, fetchFn);
      await store.recordMetric("/v1/keys/claim", claim.ok ? "free" : "error");
      sendJson(res, claim.status, claim);
      return;
    }
    if (method === "GET" && pathname === "/v1/keys/balance") {
      const apiKey = extractApiKey(req.headers);
      if (apiKey && isPolarApiKey(apiKey)) {
        await resolvePolarApiKey(apiKey, store, fetchFn);
      }
      const bal = await lookupApiKeyBalance(apiKey, store);
      await store.recordMetric("/v1/keys/balance", bal.ok ? "free" : "error");
      sendJson(res, bal.status, bal.data);
      return;
    }
    if (method === "POST" && pathname === "/mcp") {
      let rpcBody;
      try {
        rpcBody = JSON.parse(await readRawBody(req));
      } catch {
        sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
        return;
      }
      const resp = await handleMcpJsonRpc(rpcBody, req.headers, origin, env, store, index, threatIntel, ROUTE_SPECS, fetchFn);
      sendJson(res, resp.status, resp.body);
      return;
    }
    const spec = ROUTE_SPECS[pathname];
    if (method === "POST" && spec) {
      const requestUrl = `${origin}${pathname}`;
      const pay = await enforceX402Payment(req.headers, requestUrl, spec, env, fetchFn, { store });
      if (!pay.allowed) {
        if (pay.verifyRejected) {
          await store.recordMetric(`${pathname}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`, "error");
        } else {
          await store.recordMetric(pathname, "challenge_402");
        }
        res.writeHead(402, { ...CORS_HEADERS, ...pay.challenge?.headers || {} });
        res.end(JSON.stringify(pay.challenge?.body || { error: "Payment required" }, null, 2));
        return;
      }
      let body;
      try {
        body = JSON.parse(await readRawBody(req));
      } catch (err) {
        await store.recordMetric(pathname, "error");
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON", charged: false });
        return;
      }
      let result;
      try {
        if (pathname === "/v1/screen/entity") {
          result = index.screenEntity(body);
        } else if (pathname === "/v1/screen/wallet") {
          const wInput = body;
          const wRes = index.screenWallet(wInput);
          const tiHits = threatIntel.checkAddress(wInput.address);
          result = tiHits.length > 0 ? { ...wRes, threatIntelHits: tiHits } : wRes;
        } else if (pathname === "/v1/screen/wallet/risk") {
          result = await assessWalletRisk(body, index, threatIntel, env, fetchFn);
        } else {
          result = index.screenBatch(body);
        }
      } catch (err) {
        await store.recordMetric(pathname, "error");
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Screening failed", charged: false });
        return;
      }
      const extraHeaders = {};
      if (pay.paid && pay.settle) {
        const settled = await pay.settle();
        if (!settled.ok) {
          await store.recordMetric(pathname, "error");
          sendJson(res, 402, { error: settled.error || "Payment settlement failed", charged: false });
          return;
        }
        if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
        if (settled.remainingBalanceMicroUsdc !== void 0) {
          extraHeaders["X-SanctionsGuard-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
        }
        await store.recordMetric(pathname, "paid", spec.priceMicroUsdc);
      } else {
        await store.recordMetric(pathname, "free");
      }
      sendJson(res, 200, result, extraHeaders);
      return;
    }
    sendJson(res, 404, { error: "Not found", path: pathname });
  });
}
var argv1 = process.argv[1] || "";
var isMain = /(?:^|[\\/])server\.(?:mjs|js|ts)$/.test(argv1);
if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const env = process.env;
  const index = new SanctionsIndex({ loadBundledSnapshot: true });
  const threatIntel = new ThreatIntelIndex({ loadBundledSnapshot: true });
  const initSt = index.getSourcesStatus();
  const tiSt = threatIntel.getStatus();
  const server = createSanctionsGuardServer({
    index,
    threatIntel,
    env,
    autoRefresh: env.DISABLE_LIVE_REFRESH !== "true"
  });
  server.listen(port, "0.0.0.0", () => {
    console.log(
      `SanctionsGuard v${env.APP_VERSION || "0.2.0"} listening on http://0.0.0.0:${port} (entities=${initSt.totalEntities}, wallets=${initSt.totalWallets}, threatIntel=${tiSt.totalAddresses})`
    );
  });
  if ((process.env.ENABLE_BACKGROUND_REFRESH || "") === "true" && env.DISABLE_LIVE_REFRESH !== "true") {
    void Promise.all([index.refreshLiveSources(fetch), threatIntel.refreshLive(fetch)]).then(() => {
      const st = index.getSourcesStatus();
      const ti = threatIntel.getStatus();
      console.log(`Initial refresh complete: entities=${st.totalEntities} wallets=${st.totalWallets} threatIntel=${ti.totalAddresses}`);
    });
    const timer = setInterval(() => {
      void Promise.all([index.refreshLiveSources(fetch), threatIntel.refreshLive(fetch)]);
    }, REFRESH_INTERVAL_MS);
    timer.unref?.();
  }
}

// sanctionsguard/tests/sanctionsguard.test.ts
test("1. OFAC SDN + ALT CSV parser extracts entities, aliases, and crypto wallets", () => {
  const sdn = [
    '36052,"TORNADO CASH","entity","CYBER2",-0-,-0-,-0-,-0-,-0-,-0-,-0-,"Digital Currency Address - ETH 0x8589427373D6D84E98730D7795D8f6f8731FDA16; Digital Currency Address - XBT 3E6ZCKRrsdPc35bA9re33hH3j7h46S5qW2"',
    '173,"ANGLO-CARIBBEAN CO., LTD.",-0-,"CUBA",-0-,-0-,-0-,-0-,-0-,-0-,-0-,-0-'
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
    "99;person;UKR;PETR IVANOV;PETR;IVANOV;"
  ].join("\n");
  const eu = parseEuCsv(euCsv);
  assert.equal(eu.length, 1);
  assert.equal(eu[0].primaryName, "IVANOV PETR");
  assert.deepEqual(eu[0].aliases, ["PETR IVANOV"]);
  const ukCsv = [
    "Last Updated,30/12/2026",
    "Unique ID,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5,Group Type,Regime Name,Other Information",
    "RUS0100,TEST GROUP,LTD,,,,,,Entity,Russia,",
    "RUS0100,TEST GROUP,LIMITED,,,,,,Entity,Russia,"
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
      { type: "entity", query: "Northwind Coffee Roasters" }
    ]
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
    env: { DISABLE_LIVE_REFRESH: "true", APP_VERSION: "0.1.0" }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  const base = `http://127.0.0.1:${addr.port}`;
  try {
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
      "/llms.txt"
    ]) {
      const res = await fetch(`${base}${p}`);
      assert.equal(res.status, 200, `Expected 200 for ${p}`);
    }
    const glama = await (await fetch(`${base}/.well-known/glama.json`)).json();
    assert.equal(glama.claim, "glama_claim_NRlLlGFXDK53uxJOhN-5QBigOwbXqXF9");
    const demo = await (await fetch(`${base}/demo/screen`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "wallet", query: "0x8589427373D6D84E98730D7795D8f6f8731FDA16" })
    })).json();
    assert.equal(demo.verdict, "MATCH");
    const unpaidRes = await fetch(`${base}/v1/screen/wallet`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: "0x8589427373D6D84E98730D7795D8f6f8731FDA16" })
    });
    assert.equal(unpaidRes.status, 402);
    assert.ok(unpaidRes.headers.get("payment-required"));
    const unpaidJson = await unpaidRes.json();
    assert.equal(unpaidJson.x402Version, 2);
    assert.equal(unpaidJson.accepts.length, 2);
    assert.equal("maxAmountRequired" in unpaidJson.accepts[0], false);
    assert.equal("maxAmountRequired" in unpaidJson.accepts[1], false);
    assert.equal(unpaidJson.accepts[0].amount, "10000");
    const testKey = "sg_live_testkey000000000000000000000000";
    const keyHash = await sha256Hex(testKey);
    await store.creditApiKeyFromClaim(
      { txHash: "0x" + "a".repeat(64), keyHash, payerAddress: "0x1", amountMicroUsdc: 1e5, claimedAt: (/* @__PURE__ */ new Date()).toISOString() },
      "sg_live_test..."
    );
    const paidRes = await fetch(`${base}/v1/screen/entity`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": testKey },
      body: JSON.stringify({ name: "Tornado Cash" })
    });
    assert.equal(paidRes.status, 200);
    assert.equal(paidRes.headers.get("x-sanctionsguard-balance-microusdc"), "90000");
    const paidJson = await paidRes.json();
    assert.equal(paidJson.verdict, "MATCH");
    const mcpList = await (await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })
    })).json();
    assert.equal(mcpList.result.tools.length, 8);
    for (const t of mcpList.result.tools) {
      assert.match(t.name, /^(get|screen|assess|claim)_/);
      assert.ok(t.title);
      assert.equal(typeof t.annotations.readOnlyHint, "boolean");
    }
    const mcpCall = await (await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": testKey },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "screen_sanctions_batch",
          arguments: { items: [{ type: "entity", query: "Garantex" }] }
        }
      })
    })).json();
    assert.ok(!mcpCall.result.isError);
    assert.equal(JSON.parse(mcpCall.result.content[0].text).matchCount, 1);
    const bal = await store.getApiKey(keyHash);
    assert.equal(bal?.balanceMicroUsdc, 4e4);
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
    env: { DISABLE_LIVE_REFRESH: "true", APP_VERSION: "0.2.0", X402_ENABLED: "false" }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const res = await fetch(`http://127.0.0.1:${port}/v1/screen/wallet`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: "0x101ce0cedd142f199c9ef61739ae59b6611a0fc0" })
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.verdict, "CLEAR");
    assert.equal(body.matches.length, 0);
    assert.equal(body.threatIntelHits?.[0]?.source, "scamsniffer");
  } finally {
    server.close();
  }
});
test("8. Level 1.5 assessWalletRisk handles EIP-7702, burner wallets, ScamSniffer BLOCK, active ALLOW, RPC failure & $0.02 x402", async () => {
  const index = new SanctionsIndex();
  const ti = new ThreatIntelIndex();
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
  const mockEip7702Fetch = async (_url, init) => {
    const req = JSON.parse(String(init?.body || "{}"));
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
  const mockActiveFetch = async (_url, init) => {
    const req = JSON.parse(String(init?.body || "{}"));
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
  const failFetch = async () => {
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
  const store = new MemorySanctionsStore();
  const server = createSanctionsGuardServer({ store, index, threatIntel: ti, fetchFn: mockActiveFetch });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const unpaid = await fetch(`http://127.0.0.1:${port}/v1/screen/wallet/risk`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4" })
    });
    assert.equal(unpaid.status, 402);
    const json = await unpaid.json();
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
        wallets: [{ chain: "SOL", address: sanctionedSol, normalized: sanctionedSol }]
      }
    ],
    "ok"
  );
  const ti = new ThreatIntelIndex();
  const mockSolFetch = async (_url, init) => {
    const req = JSON.parse(String(init?.body || "{}"));
    if (req.method === "getAccountInfo") {
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { lamports: 5e8, executable: false } } }));
    }
    if (req.method === "getSignaturesForAddress") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: [
            { signature: "5".repeat(64), blockTime: 17987e5 },
            { signature: "4".repeat(64), blockTime: 179869e4 },
            { signature: "3".repeat(64), blockTime: 179868e4 }
          ]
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
                  { pubkey: "11111111111111111111111111111111" }
                ]
              }
            }
          }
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
    "16/12/2026;99;E;1210/2003;2003-07-08;http://eur-lex;IRQ;;21;99;1210/2003;2003-07-08;http://eur-lex;IRQ;;;;ACME SANCTIONED CORP;EU.99.1"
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
    "04/08/2026,RUS0200,12703,,PRIMARY OFFICIAL CORP,,,,,,Primary Name,The Russia Regulations,Entity,"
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
  const mockFetch = async (url) => {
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
      return new Response(`${header}
${rows}`, { status: 200 });
    }
    if (u.includes("UK-Sanctions-List.csv")) {
      const header = "Report Date: 02-Jan-2027\nUnique ID,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5,Name type,Regime Name,Designation Type,Other Information";
      const rows = Array.from({ length: 60 }, (_, i) => `UK${i},UK TEST ${i},,,,,,Primary Name,Russia,Entity,`).join("\n");
      return new Response(`${header}
${rows}`, { status: 200 });
    }
    if (u.includes("scamsniffer")) {
      const addrs = Array.from({ length: 550 }, (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}`);
      return new Response(JSON.stringify(addrs), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };
  const offServer = createSanctionsGuardServer({ index, threatIntel: ti, fetchFn: mockFetch, autoRefresh: false });
  await new Promise((r) => offServer.listen(0, "127.0.0.1", r));
  const offPort = offServer.address().port;
  try {
    const h = await (await fetch(`http://127.0.0.1:${offPort}/health`)).json();
    assert.equal(h.autoRefreshEnabled, false);
    assert.equal(fetchCalls, 0);
  } finally {
    offServer.close();
  }
  const onServer = createSanctionsGuardServer({ index, threatIntel: ti, fetchFn: mockFetch, autoRefresh: true });
  await new Promise((r) => onServer.listen(0, "127.0.0.1", r));
  const onPort = onServer.address().port;
  try {
    const h1 = await (await fetch(`http://127.0.0.1:${onPort}/health`)).json();
    assert.equal(h1.autoRefreshEnabled, true);
    await new Promise((r) => setTimeout(r, 80));
    const st = await (await fetch(`http://127.0.0.1:${onPort}/v1/sources/status`)).json();
    assert.equal(st.sources.find((s) => s.list === "EU")?.entityCount, 60);
    assert.equal(st.sources.find((s) => s.list === "UK")?.entityCount, 60);
    assert.equal(st.threatIntel.totalAddresses, 550);
    assert.ok(st.stalenessHours !== null && st.stalenessHours < 0.1);
    const callsAfterFirst = fetchCalls;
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
  assert.ok(elapsedMs < 2e3, `Snapshot load too slow: ${elapsedMs}ms`);
});
