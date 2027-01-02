import type { EntityType, SanctionEntity, WalletRef } from "../types.js";

export const OFFICIAL_FEED_URLS = {
  OFAC_SDN: "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/sdn.csv",
  OFAC_ALT: "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/alt.csv",
  UN_CONSOLIDATED: "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
  EU_FSF_CSV:
    "https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList/content?token=dG9rZW4tMjAxNw",
  UK_FCDO_CSV: "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv",
} as const;

export const MAX_EU_ENTITIES = 25_000;
export const MAX_UK_ENTITIES = 25_000;

export function normalizeWalletAddress(address: string, chainHint = ""): {
  normalized: string;
  detectedChain: string;
} {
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

export function extractCryptoWalletsFromRemarks(remarks: string): WalletRef[] {
  if (!remarks) return [];
  const found: WalletRef[] = [];
  const seen = new Set<string>();
  const re = /Digital Currency Address\s*-\s*([A-Z0-9]+)\s+([A-Za-z0-9:_-]{20,120})/gi;
  let m: RegExpExecArray | null;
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

/**
 * RFC-4180 CSV parser supporting quoted fields, escaped quotes, and custom delimiter.
 */
export function forEachCsvRow(
  text: string,
  delimiter = ",",
  maxRows = 120_000,
  onRow: (row: string[]) => void = () => {}
): number {
  let emitted = 0;
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;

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
      if (row.length > 1 || (row.length === 1 && row[0].trim() !== "")) {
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
    if (row.length > 1 || (row.length === 1 && row[0].trim() !== "")) {
      onRow(row);
      emitted += 1;
    }
  }
  return emitted;
}

export function parseCsvRows(text: string, delimiter = ",", maxRows = 120_000): string[][] {
  const rows: string[][] = [];
  forEachCsvRow(text, delimiter, maxRows, (row) => {
    rows.push(row);
  });
  return rows;
}

function cleanOfacVal(val: string | undefined): string {
  const t = String(val || "").trim();
  return t === "-0-" ? "" : t;
}

function mapEntityType(raw: string): EntityType {
  const s = raw.trim().toLowerCase();
  if (!s) return "unknown";
  if (s.includes("individual") || s === "person" || s === "p") return "individual";
  if (s.includes("vessel") || s.includes("ship")) return "vessel";
  if (s.includes("aircraft") || s.includes("plane")) return "aircraft";
  if (s.includes("entity") || s.includes("enterprise") || s.includes("org") || s === "e") return "entity";
  return "unknown";
}

/**
 * Parses US Treasury OFAC SDN.CSV (12 columns) + optional ALT.CSV (5 columns).
 */
export function parseOfacCsv(sdnCsv: string, altCsv = ""): SanctionEntity[] {
  const byEnt = new Map<string, SanctionEntity>();

  forEachCsvRow(sdnCsv, ",", 100_000, (r) => {
    if (r.length < 4) return;
    const entNum = cleanOfacVal(r[0]);
    const name = cleanOfacVal(r[1]);
    if (!entNum || !name) return;
    const rawType = cleanOfacVal(r[2]);
    const programRaw = cleanOfacVal(r[3]);
    const remarks = cleanOfacVal(r[11]);
    const programs = programRaw
      ? programRaw
          .split(";")
          .map((p) => p.replace(/^\]\s*\[?/, "").trim())
          .filter(Boolean)
      : [];
    const wallets = extractCryptoWalletsFromRemarks(remarks);

    byEnt.set(entNum, {
      id: `OFAC:${entNum}`,
      list: "OFAC",
      referenceId: entNum,
      primaryName: name,
      aliases: [],
      entityType: mapEntityType(rawType),
      programs,
      ...(remarks ? { remarks: remarks.slice(0, 600) } : {}),
      wallets,
    });
  });

  if (altCsv) {
    forEachCsvRow(altCsv, ",", 150_000, (r) => {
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

function decodeXmlEntities(s: string): string {
  return s
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
}

function extractXmlTag(block: string, tag: string): string {
  const m = block.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "i"));
  return m ? decodeXmlEntities(m[1].replace(/<[^>]+>/g, "").trim()) : "";
}

function extractXmlTagsAll(block: string, tag: string): string[] {
  const out: string[] = [];
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "gi");
  let m: RegExpExecArray | null;
  while ((m = re.exec(block)) !== null) {
    const val = decodeXmlEntities(m[1].replace(/<[^>]+>/g, "").trim());
    if (val) out.push(val);
  }
  return out;
}

/**
 * Parses UN Security Council Consolidated XML (<INDIVIDUAL> & <ENTITY> records).
 */
export function parseUnXml(xml: string): SanctionEntity[] {
  const entities: SanctionEntity[] = [];
  const parseBlock = (block: string, kind: EntityType) => {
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
    const aliases: string[] = [];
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
      ...(comments ? { remarks: comments.slice(0, 400) } : {}),
      wallets: extractCryptoWalletsFromRemarks(comments),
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

/**
 * Parses EU Financial Sanctions CSV (semicolon-delimited, grouped by Entity_LogicalId).
 */
export function parseEuCsv(csvText: string, maxEntities = MAX_EU_ENTITIES): SanctionEntity[] {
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

  const byId = new Map<string, SanctionEntity>();
  forEachCsvRow(csvText, ";", 500_000, (r) => {
    if (!headerParsed) {
      headerParsed = true;
      const header = r.map((h) => h.trim().toLowerCase());
      const col = (...names: string[]) => {
        for (const name of names) {
          const idx = header.findIndex((h) => h === name.toLowerCase());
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
        lastNameIdx >= 0 ? r[lastNameIdx] || "" : "",
      ]
        .map((x) => x.trim())
        .filter(Boolean)
        .join(" ");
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
        ...(remark ? { remarks: remark.slice(0, 400) } : {}),
        wallets: extractCryptoWalletsFromRemarks(remark),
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

/**
 * Parses UK FCDO Sanctions List CSV (grouped by Unique ID).
 */
export function parseUkCsv(csvText: string, maxEntities = MAX_UK_ENTITIES): SanctionEntity[] {
  let rowIndex = -1;
  let headerReady = false;
  let idIdx = -1;
  let nameIdxs: number[] = [];
  let nameTypeIdx = -1;
  let typeIdx = -1;
  let regimeIdx = -1;
  let otherInfoIdx = -1;

  const byId = new Map<string, SanctionEntity>();
  forEachCsvRow(csvText, ",", 500_000, (r) => {
    rowIndex += 1;
    if (!headerReady) {
      // UK CSV starts with a "Report Date" / "Last Updated" banner row before the actual header row
      if (rowIndex < 5 && r.some((c) => c.trim().toLowerCase() === "unique id")) {
        const header = r.map((h) => h.trim().toLowerCase());
        const col = (name: string) => header.findIndex((h) => h === name.toLowerCase());
        idIdx = col("unique id");
        nameIdxs = ["name 6", "name 1", "name 2", "name 3", "name 4", "name 5"]
          .map((n) => col(n))
          .filter((i) => i >= 0);
        nameTypeIdx = col("name type");
        typeIdx =
          col("designation type") >= 0
            ? col("designation type")
            : col("group type") >= 0
              ? col("group type")
              : col("entity type");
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
    const isPrimary =
      nameTypeIdx >= 0 && String(r[nameTypeIdx] || "").trim().toLowerCase() === "primary name";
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
        ...(other ? { remarks: other.slice(0, 400) } : {}),
        wallets: extractCryptoWalletsFromRemarks(other),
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
