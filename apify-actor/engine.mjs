// sanctionsguard/src/engine/matcher.ts
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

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
export {
  OFFICIAL_FEED_URLS,
  SanctionsIndex,
  ThreatIntelIndex,
  assessWalletRisk,
  parseEuCsv,
  parseOfacCsv,
  parseUkCsv,
  parseUnXml
};
