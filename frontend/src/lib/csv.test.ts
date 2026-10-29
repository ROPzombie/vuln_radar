import { describe, expect, it } from "vitest";

import { decode, guessMapping, parseCsv, parsePasted, sniffDelimiter, toRows } from "./csv";

describe("decode", () => {
  it("reads UTF-8 without its byte order mark, and Windows-1252 otherwise", () => {
    expect(decode(new Uint8Array([0xef, 0xbb, 0xbf, 0x47, 0x65, 0x72, 0xc3, 0xa4, 0x74]))).toBe("Gerät");
    expect(decode(new Uint8Array([0x47, 0x65, 0x72, 0xe4, 0x74]))).toBe("Gerät"); // German Excel
  });
});

describe("parseCsv", () => {
  it("finds the delimiter of the first line", () => {
    expect(sniffDelimiter("Hersteller;Produkt;Version\nMoxa;NPort, 5110;2.10")).toBe(";");
    expect(sniffDelimiter('vendor,product,"version; build"\n')).toBe(",");
    expect(sniffDelimiter("vendor\tproduct\tversion")).toBe("\t");
  });

  it("reads quotes, line breaks and empty lines", () => {
    const text = 'vendor;product;notes\r\nCitrix;"NetScaler ADC; VPX";"two\nnodes, ""HA"""\r\n\r\nMoxa;NPort;\n';
    expect(parseCsv(text)).toEqual([
      ["vendor", "product", "notes"],
      ["Citrix", "NetScaler ADC; VPX", 'two\nnodes, "HA"'],
      ["Moxa", "NPort", ""],
    ]);
  });
});

describe("toRows", () => {
  const defaults = { platform: "", exposure: "unknown" as const };

  it("maps columns by their names, English or German", () => {
    expect(guessMapping(["Hersteller", "Gerät", "Firmware", "Anzahl", "Zone"])).toEqual({
      vendor: 0,
      product: 1,
      version: 2,
      installations: 3,
      exposure: 4,
    });
    expect(guessMapping(["Name", "Vendor", "Notes"])).toEqual({ vendor: 1, product: 0 });
  });

  it("takes rows with a vendor and a product, and says why it leaves others out", () => {
    const table = [
      ["Siemens", "SCALANCE X200", "4.2", "1.234", "DMZ"],
      ["Moxa", "NPort 5110", "", "2.0", ""],
      ["", "EDS-408A", "5.0", "", ""],
      ["Moxa", "EDS-408A", "5.0", "zwei", ""],
      ["Moxa", "EDS-510", "3.1", "", "extern"],
    ];
    const mapping = { vendor: 0, product: 1, version: 2, installations: 3, exposure: 4 };
    const { rows, skipped } = toRows(table, mapping, { platform: "Appliance", exposure: "internal" }, 2);
    expect(rows).toEqual([
      { vendor: "Siemens", product: "SCALANCE X200", version: "4.2", platform: "Appliance", exposure: "dmz", installations: 1234 },
      { vendor: "Moxa", product: "NPort 5110", version: "", platform: "Appliance", exposure: "internal", installations: 2 },
    ]);
    expect(skipped).toEqual([
      { line: 4, reason: "no vendor" },
      { line: 5, reason: 'installations "zwei": a whole number from 1' },
      { line: 6, reason: 'exposure "extern": internet-facing, dmz, internal or unknown' },
    ]);
    expect(toRows([["Moxa", "NPort"]], { vendor: 0, product: 1 }, defaults).rows[0]?.installations).toBe(1);
  });
});

describe("parsePasted", () => {
  it("reads vendor;product;version lines, or columns copied from a spreadsheet", () => {
    expect(parsePasted("Citrix;NetScaler ADC;14.1-29.72\n\nFortinet;FortiGate\nPalo Alto\n")).toEqual({
      entries: [
        { vendor: "Citrix", product: "NetScaler ADC", version: "14.1-29.72" },
        { vendor: "Fortinet", product: "FortiGate", version: "" },
      ],
      skipped: [{ line: 4, reason: "no product" }],
    });
    expect(parsePasted("Moxa\tNPort 5110\t2.10\tspare").skipped).toEqual([
      { line: 1, reason: "more than vendor, product and version" },
    ]);
  });
});
