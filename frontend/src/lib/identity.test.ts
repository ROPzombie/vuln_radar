import { describe, expect, it } from "vitest";

import type { Schemas } from "../api/client";
import { describeProductKey, mayDecide, productId, productName, searchFor, watchKey } from "./identity";

describe("describeProductKey", () => {
  it("names the source of a product key", () => {
    expect(describeProductKey("cpe:microsoft:365_apps")).toBe("CPE microsoft:365_apps");
    expect(describeProductKey("vp:google:chrome")).toBe("CVE records google:chrome");
    expect(describeProductKey("vp::intel proset/wireless wifi software")).toBe(
      "CVE records intel proset/wireless wifi software",
    );
  });
});

describe("productName", () => {
  it("joins vendor and product unless the product starts with the vendor", () => {
    const base = { vendor: "intel", product: "proset/wireless wifi software" };
    expect(productName({ ...base, shown_vendor: "", shown_product: "Intel(R) PROSet/Wireless WiFi software" })).toBe(
      "Intel(R) PROSet/Wireless WiFi software",
    );
    expect(productName({ ...base, shown_vendor: "Adobe", shown_product: "Acrobat Reader" })).toBe("Adobe Acrobat Reader");
  });
});

describe("mayDecide", () => {
  const site = (role: Schemas["SiteOut"]["role"], teamRole?: "viewer" | "analyst"): Schemas["SiteOut"] => ({
    id: "1",
    slug: "bga",
    name: "BGA",
    description: "",
    archived: false,
    created_at: "2026-10-26T00:00:00Z",
    mailboxes: [],
    mail_language: "en",
    role,
    teams: teamRole ? [{ slug: "t", name: "T", role: teamRole }] : [],
  });

  it("lets analysts and owners of the site or of a team decide", () => {
    expect(mayDecide(site("analyst"), false)).toBe(true);
    expect(mayDecide(site("viewer"), false)).toBe(false);
    expect(mayDecide(site(null, "analyst"), false)).toBe(true);
    expect(mayDecide(site(null, "viewer"), false)).toBe(false);
    expect(mayDecide(site("viewer"), true)).toBe(true);
    expect(mayDecide(undefined, true)).toBe(false);
  });
});

describe("searchFor", () => {
  it("starts a search with vendor and name, without the version at the end", () => {
    expect(searchFor({ vendor: "checkmk", product: "agent 2.3" })).toBe("checkmk agent");
    expect(searchFor({ vendor: "microsoft", product: "msxml" })).toBe("microsoft msxml");
    expect(searchFor({ vendor: "", product: "google docs offline" })).toBe("google docs offline");
    expect(searchFor({ vendor: "python", product: "python 3.11.0 test suite" })).toBe("python 3.11.0 test suite");
  });
});

describe("productId", () => {
  it("tells products apart whatever their keys hold", () => {
    expect(productId({ vendor: "microsoft", product: "azure active directory" })).toBe(
      "microsoft\u0000azure active directory",
    );
    expect(productId({ vendor: "a b", product: "c" })).not.toBe(productId({ vendor: "a", product: "b c" }));
  });
});

describe("watched names", () => {
  it("build the key of a product to watch for and describe it", () => {
    expect(watchKey(" Citrix ", "Workspace Environment Management ")).toBe("name:Citrix:Workspace Environment Management");
    expect(describeProductKey("name:citrix:workspace environment management")).toBe(
      'watched name "workspace environment management" by citrix',
    );
  });
});
