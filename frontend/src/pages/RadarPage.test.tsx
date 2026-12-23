import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import type { Schemas } from "../api/client";
import { EntryNews } from "./RadarPage";

type News = Schemas["RadarFindingOut"];

function news(count: number): News[] {
  return Array.from({ length: count }, (_, n) => ({
    id: `00000000-0000-0000-0000-${String(n).padStart(12, "0")}`,
    vuln_id: `CVE-2026-10${String(n).padStart(2, "0")}`,
    title: `Flaw ${n}`,
    priority: n === 0 ? "P1" : "P3",
    priority_reason: n === 0 ? "in CISA KEV" : "CVSS 6.5",
    kind: "new",
    previous: null,
    at: "2026-12-09T05:00:00Z",
    kev: n === 0,
    exploit: false,
    exposed: false,
    no_fix: false,
    rapid7: "check",
  }));
}

function listed(items: News[], onOpen: (id: string) => void = () => undefined): string[] {
  render(
    <MantineProvider env="test" withCssVariables={false} withGlobalClasses={false}>
      <EntryNews news={items} onOpen={onOpen} />
    </MantineProvider>,
  );
  return shown();
}

function shown(): string[] {
  return screen.getAllByText(/^CVE-/).map((cve) => cve.textContent);
}

describe("the CVEs of a radar entry", () => {
  it("lists the first five, and the others on a click", () => {
    expect(listed(news(52))).toEqual(["CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"]);
    const more = screen.getByRole("button", { name: "Show 47 more" });
    expect(more.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(more);
    expect(shown()).toHaveLength(52);
    fireEvent.click(screen.getByRole("button", { name: "Show fewer" }));
    expect(shown()).toHaveLength(5);
  });

  it("lists up to five as they are", () => {
    expect(listed(news(5))).toHaveLength(5);
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("opens a CVE's finding", () => {
    const onOpen = vi.fn();
    listed(news(2), onOpen);
    fireEvent.click(screen.getByText("CVE-2026-1001"));
    expect(onOpen).toHaveBeenCalledWith("00000000-0000-0000-0000-000000000001");
  });
});
