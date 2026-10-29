import type { Schemas } from "../api/client";

export type Unmapped = Schemas["UnmappedOut"];
export type Gap = Schemas["GapOut"];
export type Rule = Schemas["RuleOut"];
export type Product = Schemas["ProductOut"];

const KEY_TYPES: Record<string, string> = { vp: "CVE records", cpe: "CPE", purl: "package" };

/** "cpe:microsoft:365_apps" -> "CPE microsoft:365_apps": how the vulnerability data names a product. */
export function describeProductKey(key: string): string {
  const [type = "", ...rest] = key.split(":");
  if (type === "name") {
    const [vendor = "", ...product] = rest;
    return `watched name "${product.join(":")}" by ${vendor}`;
  }
  const name = rest.join(":");
  return `${KEY_TYPES[type] ?? type} ${type === "vp" && name.startsWith(":") ? name.slice(1) : name}`;
}

/** A product as people know it: the name one of its records gives, else the canonical one. */
export function productName(item: {
  shown_vendor: string;
  shown_product: string;
  vendor: string;
  product: string;
}): string {
  const vendor = item.shown_vendor || item.vendor;
  const product = item.shown_product || item.product;
  if (!vendor || product.toLowerCase().startsWith(vendor.toLowerCase())) return product;
  return `${vendor} ${product}`;
}

/** Whether the caller may decide about names of the site: an analyst or owner of it, or of one of its teams. */
export function mayDecide(
  site: { role: string | null; teams: { role: string }[] } | undefined,
  isAdmin: boolean,
): boolean {
  if (!site) return false;
  if (isAdmin || site.role === "analyst" || site.role === "owner") return true;
  return site.teams.some((team) => team.role === "analyst");
}

/** The search a mapping starts with: vendor and name without the version at its end ("checkmk agent"). */
export function searchFor(item: { vendor: string; product: string }): string {
  const product = item.product.replace(/\s+v?\d+(?:\.\d+)*[a-z]?$/, "");
  const words = [...item.vendor.split(" "), ...product.split(" ")].filter(Boolean);
  return [...new Set(words)].join(" ");
}

/** A product's identity in a list: its canonical vendor and name (its keys may hold blanks). */
export function productId(item: { vendor: string; product: string }): string {
  return `${item.vendor}\u0000${item.product}`;
}

/** A rule's product to watch for by its name, before any CVE record names it; the server stores it normalised. */
export function watchKey(vendor: string, product: string): string {
  return `name:${vendor.trim()}:${product.trim()}`;
}
