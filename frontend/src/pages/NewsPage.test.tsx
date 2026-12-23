import { MantineProvider } from "@mantine/core";
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import type { Schemas } from "../api/client";
import { concerns, Inventory } from "./NewsPage";

type Item = Schemas["NewsItemOut"];

function story(overrides: Partial<Item>): Item {
  return {
    key: "story:1password",
    kind: "story",
    cve_id: null,
    label: "1Password",
    title: "1Password: Kundendaten entfleucht",
    cvss_score: null,
    cvss_severity: null,
    epss: null,
    kev: false,
    first_seen: "2026-11-26T02:00:00Z",
    last_seen: "2026-11-26T11:00:00Z",
    sites: ["heise Security", "The Register (security)"],
    articles: [],
    findings: [],
    software: [],
    announcement: false,
    ...overrides,
  };
}

function badges(item: Item, allSites: boolean): string {
  const { container } = render(
    <MantineProvider env="test" withCssVariables={false} withGlobalClasses={false}>
      <Inventory item={item} allSites={allSites} />
    </MantineProvider>,
  );
  return container.textContent;
}

describe("what the caller has of a story", () => {
  it("names the sites whose software carries the story's name", () => {
    const item = story({
      software: [
        { site: "bga", name: "BGA", entries: 1 },
        { site: "bgk", name: "BGK", entries: 3 },
      ],
    });
    expect(badges(item, true)).toBe("BGA: 1 entryBGK: 3 entries");
  });

  it("says nothing of findings for a story, and nothing at all for a notice", () => {
    expect(badges(story({}), true)).toBe("");
    expect(badges(story({ kind: "notice", label: null }), true)).toBe("");
  });
});

describe("what concerns a site", () => {
  it("is a CVE the site has open findings of", () => {
    const item = story({
      key: "cve:CVE-2026-0001",
      kind: "cve",
      cve_id: "CVE-2026-0001",
      label: null,
      findings: [{ site: "bgk", name: "BGK", open: 2 }],
    });
    expect(concerns(item, "bgk")).toBe(true);
    expect(concerns(item, "bga")).toBe(false);
  });

  it("is a story whose name software of the site carries", () => {
    const item = story({ software: [{ site: "bga", name: "BGA", entries: 1 }] });
    expect(concerns(item, "bga")).toBe(true);
    expect(concerns(item, "bgk")).toBe(false);
  });

  it("is no notice without a CVE, and no CVE nobody has", () => {
    expect(concerns(story({ kind: "notice", label: null }), "bgk")).toBe(false);
    expect(concerns(story({ kind: "cve", cve_id: "CVE-2026-0002", label: null }), "bgk")).toBe(false);
  });
});
