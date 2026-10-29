/**
 * Lists of software from files, read in the browser: the API takes rows, never files.
 *
 * CSV as spreadsheets write it: comma, semicolon (German Excel) or tab between fields, quotes
 * around fields that hold them, a byte order mark; UTF-8, else Windows-1252 (Excel's "CSV" in
 * Germany). Columns are found by their header (English or German) and can be chosen by hand.
 */

import type { Schemas } from "../api/client";

export type ListRow = Schemas["ListRowIn"];
type Exposure = NonNullable<ListRow["exposure"]>;

/** The most rows a list takes, and the largest file read (the API's limits). */
export const MAX_ROWS = 5000;
export const MAX_FILE_BYTES = 5 * 1024 * 1024;

export const FIELDS = ["vendor", "product", "version", "platform", "exposure", "installations"] as const;
export type Field = (typeof FIELDS)[number];
/** The column of each field, by index. */
export type Mapping = Partial<Record<Field, number>>;

export const FIELD_LABELS: Record<Field, string> = {
  vendor: "Vendor",
  product: "Product",
  version: "Version",
  platform: "Platform",
  exposure: "Exposure",
  installations: "Installations",
};

const HEADERS: Record<Field, string[]> = {
  vendor: ["vendor", "hersteller", "manufacturer", "publisher", "anbieter"],
  product: ["product", "produkt", "name", "software", "program", "programm", "model", "modell", "device", "gerät"],
  version: ["version", "firmware", "firmware version", "release", "build", "stand"],
  platform: ["platform", "plattform", "os", "operating system", "betriebssystem", "system"],
  exposure: ["exposure", "exponierung", "zone", "network zone", "netzzone"],
  installations: [
    "installations",
    "installationen",
    "count",
    "anzahl",
    "instances",
    "instanzen",
    "asset count",
    "devices",
    "geräte",
    "quantity",
    "menge",
  ],
};

const EXPOSURES: Record<string, Exposure> = {
  "internet-facing": "internet-facing",
  "internet facing": "internet-facing",
  internet: "internet-facing",
  dmz: "dmz",
  internal: "internal",
  intern: "internal",
  unknown: "unknown",
  unbekannt: "unknown",
};

/** The text of a file: UTF-8 where it is, Windows-1252 otherwise. A byte order mark is dropped. */
export function decode(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return new TextDecoder("windows-1252").decode(bytes);
  }
}

/** The delimiter of the first line: the most frequent of semicolon, tab and comma outside quotes. */
export function sniffDelimiter(text: string): string {
  const counts = new Map([
    [";", 0],
    ["\t", 0],
    [",", 0],
  ]);
  let quoted = false;
  for (const char of text) {
    if (char === "\n" && !quoted) break;
    if (char === '"') quoted = !quoted;
    else if (!quoted && counts.has(char)) counts.set(char, (counts.get(char) ?? 0) + 1);
  }
  let best = ",";
  let most = 0;
  for (const [delimiter, count] of counts) {
    if (count > most) {
      best = delimiter;
      most = count;
    }
  }
  return best;
}

/** Rows of fields; a quoted field may hold delimiters, line breaks and doubled quotes. Empty lines are left out. */
export function parseCsv(text: string, delimiter = sniffDelimiter(text)): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const char = text.charAt(i);
    if (quoted) {
      if (char !== '"') field += char;
      else if (text.charAt(i + 1) === '"') {
        field += '"';
        i++;
      } else quoted = false;
    } else if (char === '"' && field === "") {
      quoted = true;
    } else if (char === delimiter) {
      row.push(field);
      field = "";
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && text.charAt(i + 1) === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += char;
    }
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((fields) => fields.some((value) => value.trim() !== ""));
}

/** The columns of the fields, by their headers' names. */
export function guessMapping(header: string[]): Mapping {
  const mapping: Mapping = {};
  const taken = new Set<number>();
  for (const field of FIELDS) {
    const index = header.findIndex(
      (name, column) => !taken.has(column) && HEADERS[field].includes(name.trim().toLowerCase()),
    );
    if (index >= 0) {
      mapping[field] = index;
      taken.add(index);
    }
  }
  return mapping;
}

export interface Skipped {
  /** The line in the file, counting from 1. */
  line: number;
  reason: string;
}

/**
 * The rows of a table: each needs a vendor and a product; a missing or empty platform or exposure is
 * the file's default, missing installations are 1.
 */
export function toRows(
  table: string[][],
  mapping: Mapping,
  defaults: { platform: string; exposure: Exposure },
  firstLine = 1,
): { rows: ListRow[]; skipped: Skipped[] } {
  const rows: ListRow[] = [];
  const skipped: Skipped[] = [];
  table.forEach((fields, index) => {
    const line = firstLine + index;
    const value = (field: Field): string => {
      const column = mapping[field];
      return column === undefined ? "" : (fields[column] ?? "").trim();
    };
    const [vendor, product, version, platform] = [value("vendor"), value("product"), value("version"), value("platform")];
    const exposureText = value("exposure").toLowerCase();
    const exposure = exposureText ? EXPOSURES[exposureText] : defaults.exposure;
    // "1.234" or "1,234": thousands; "2.0" is two.
    const installationsText = value("installations");
    const grouped = /^\d{1,3}([.,\s]\d{3})+$/.test(installationsText);
    const installations = installationsText
      ? Number(grouped ? installationsText.replace(/[.,\s]/g, "") : installationsText)
      : 1;
    let reason: string | null = null;
    if (!vendor || !product) reason = `no ${vendor ? "product" : "vendor"}`;
    else if (vendor.length > 300 || product.length > 300 || version.length > 200 || platform.length > 200) {
      reason = "a name or version too long";
    } else if (exposure === undefined) reason = `exposure "${exposureText}": internet-facing, dmz, internal or unknown`;
    else if (!Number.isInteger(installations) || installations < 1 || installations > 1_000_000) {
      reason = `installations "${value("installations")}": a whole number from 1`;
    }
    if (reason !== null || exposure === undefined) {
      skipped.push({ line, reason: reason ?? "" });
      return;
    }
    rows.push({ vendor, product, version, platform: platform || defaults.platform, exposure, installations });
  });
  return { rows, skipped };
}

/** Pasted lines, ``vendor;product;version`` (or tab-separated, as copied from a spreadsheet). */
export function parsePasted(text: string): { entries: { vendor: string; product: string; version: string }[]; skipped: Skipped[] } {
  const delimiter = text.includes("\t") ? "\t" : ";";
  const entries: { vendor: string; product: string; version: string }[] = [];
  const skipped: Skipped[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    if (!line.trim()) return;
    const [vendor = "", product = "", version = "", ...rest] = parseCsv(line, delimiter)[0] ?? [];
    if (!vendor.trim() || !product.trim()) {
      skipped.push({ line: index + 1, reason: `no ${vendor.trim() ? "product" : "vendor"}` });
    } else if (rest.some((value) => value.trim() !== "")) {
      skipped.push({ line: index + 1, reason: "more than vendor, product and version" });
    } else {
      entries.push({ vendor: vendor.trim(), product: product.trim(), version: version.trim() });
    }
  });
  return { entries, skipped };
}
