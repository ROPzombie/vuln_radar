import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  RouterProvider,
} from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { api, type Schemas } from "../../api/client";
import { linkedFilters } from "../FindingsPage";
import { countedAt, exportUrl, findingsOf, NoCheckPage, publicFor, softwareLine } from "./NoCheckPage";

const GAP: Schemas["Rapid7GapOut"] = {
  vuln_id: "CVE-2026-1001",
  title: "UniFi OS: remote code execution",
  priority: "P1",
  confidence: "confirmed",
  kev: true,
  cvss_score: 9.8,
  cvss_severity: "CRITICAL",
  epss: 0.4,
  published: "2026-11-14T10:00:00Z",
  software: ["Ubiquiti UniFi OS"],
  software_total: 3,
  sites: [
    { site: "bga", name: "BGA", findings: 2, installations: 14 },
    { site: "bgk", name: "BGK", findings: 1, installations: 3 },
  ],
  findings: 3,
  installations: 17,
};

function renderPage(answer: Schemas["Rapid7GapsOut"]): void {
  vi.spyOn(api, "GET").mockResolvedValue({ data: answer, response: new Response() });
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined); // the router's; jsdom has none
  const root = createRootRoute();
  const page = createRoute({ getParentRoute: () => root, path: "/", component: NoCheckPage });
  const router = createRouter({
    routeTree: root.addChildren([page]),
    history: createMemoryHistory({ initialEntries: ["/"] }),
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MantineProvider env="test" withCssVariables={false} withGlobalClasses={false}>
        <RouterProvider router={router as never} />
      </MantineProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the page of CVEs without a Rapid7 check", () => {
  it("shows a row per CVE, with its lookup and each site's findings a click away", async () => {
    renderPage({ loaded: true, total: 1, findings: 3, items: [GAP] });
    const cve = await screen.findByRole("link", { name: "CVE-2026-1001" });
    expect(cve.getAttribute("href")).toBe("/lookup?id=CVE-2026-1001");
    expect(screen.getByText("1 CVE · 3 open findings")).toBeDefined();
    expect(screen.getByText("KEV")).toBeDefined();
    expect(screen.getByText("Ubiquiti UniFi OS and 2 more")).toBeDefined();
    expect(screen.getByRole("link", { name: "BGA · 2" }).getAttribute("href")).toBe(
      "/findings?site=bga&q=CVE-2026-1001&rapid7=no_check",
    );
    expect(screen.getByRole("link", { name: "BGK · 1" }).getAttribute("title")).toBe(
      "1 open finding · 3 installations",
    );
    expect(screen.getByRole("link", { name: "Export CSV" }).getAttribute("href")).toBe("/api/rapid7/gaps/export.csv");
  });

  it("says so while Rapid7's checks are not loaded, and when there is nothing", async () => {
    renderPage({ loaded: false, total: 0, findings: 0, items: [] });
    expect(await screen.findByText("Rapid7's checks are not loaded yet.")).toBeDefined();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("says when no finding is without a check", async () => {
    renderPage({ loaded: true, total: 0, findings: 0, items: [] });
    expect(await screen.findByText("No open finding without a check matches the filters.")).toBeDefined();
    expect(screen.getByText("0 CVEs · 0 open findings")).toBeDefined();
  });
});

describe("the list of CVEs without a Rapid7 check", () => {
  it("says how long a CVE has been public", () => {
    const now = Date.parse("2026-12-05T10:00:00Z");
    expect(publicFor("2026-12-05T08:00:00Z", now)).toBe("today");
    expect(publicFor("2026-12-04T08:00:00Z", now)).toBe("1 day");
    expect(publicFor("2026-11-14T10:00:00Z", now)).toBe("21 days");
    expect(publicFor("2026-12-06T08:00:00Z", now)).toBe("today"); // a date ahead of the clock
    expect(publicFor(null, now)).toBe("");
  });

  it("names the software a row carries and how many more there are", () => {
    expect(softwareLine(["Adobe Acrobat", "Adobe Reader"], 2)).toBe("Adobe Acrobat, Adobe Reader");
    expect(softwareLine(["Adobe Acrobat", "Adobe Reader", "FFmpeg"], 7)).toBe(
      "Adobe Acrobat, Adobe Reader, FFmpeg and 4 more",
    );
  });

  it("says what a site's badge counts", () => {
    expect(countedAt({ site: "bga", name: "BGA", findings: 2, installations: 1400 })).toBe(
      "2 open findings · 1,400 installations",
    );
    expect(countedAt({ site: "bga", name: "BGA", findings: 1, installations: 1 })).toBe(
      "1 open finding · 1 installation",
    );
  });

  it("exports what the filters select, without the page", () => {
    expect(exportUrl({})).toBe("/api/rapid7/gaps/export.csv");
    expect(exportUrl({ priority: "P1", confidence: "confirmed", limit: 100, offset: 200 })).toBe(
      "/api/rapid7/gaps/export.csv?priority=P1&confidence=confirmed",
    );
  });

  it("leads to a site's findings as the row counted them", () => {
    const search = findingsOf("bga", "CVE-2026-1001", { priority: "P1" });
    expect(search).toEqual({
      site: "bga",
      q: "CVE-2026-1001",
      rapid7: "no_check",
      priority: "P1",
      confidence: undefined,
    });
    // ... which the findings page reads back as its filters.
    const asked = new URLSearchParams(
      Object.entries(search).filter((entry): entry is [string, string] => typeof entry[1] === "string"),
    );
    const filters = linkedFilters(asked);
    expect([filters.q, filters.rapid7, filters.priority, filters.confidence, filters.status]).toEqual([
      "CVE-2026-1001",
      "no_check",
      "P1",
      null,
      "open",
    ]);
  });
});
