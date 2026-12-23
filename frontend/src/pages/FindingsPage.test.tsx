import { describe, expect, it } from "vitest";

import { linkedFilters } from "./FindingsPage";

function linked(query: string): ReturnType<typeof linkedFilters> {
  return linkedFilters(new URLSearchParams(query));
}

describe("the filters a link asks for", () => {
  it("shows what the radar resolved since its window began, of the team chosen there", () => {
    const filters = linked("site=bga&resolved=2026-12-02T18%3A00%3A00Z&team=windows");
    expect(filters.status).toBe("resolved");
    expect(filters.resolvedSince).toBe("2026-12-02T18:00:00Z");
    expect(filters.team).toBe("windows");
    expect(filters.since).toBeNull();
  });

  it("shows the open findings with news for a mail's link", () => {
    const filters = linked("site=bga&since=2026-12-02T06%3A00%3A00Z&software=0190a5c2-0000-7000-8000-000000000001");
    expect(filters.status).toBe("open");
    expect(filters.since).toBe("2026-12-02T06:00:00Z");
    expect(filters.software?.id).toBe("0190a5c2-0000-7000-8000-000000000001");
    expect(filters.resolvedSince).toBeNull();
    expect(filters.team).toBeNull();
  });

  it("shows a CVE's findings without a check for the admins' list, and ignores values it does not know", () => {
    const filters = linked("site=bga&q=CVE-2026-1001&rapid7=no_check&priority=P1&confidence=probable");
    expect(filters.q).toBe("CVE-2026-1001");
    expect(filters.rapid7).toBe("no_check");
    expect(filters.priority).toBe("P1");
    expect(filters.confidence).toBe("probable");
    expect(filters.status).toBe("open");

    const odd = linked(`site=bga&q=${"x".repeat(300)}&rapid7=unknown&priority=P9&confidence=possible`);
    expect(odd.q).toHaveLength(100);
    expect([odd.rapid7, odd.priority, odd.confidence]).toEqual([null, null, null]);
  });

  it("asks for nothing without a site", () => {
    const filters = linked("resolved=2026-12-02T18%3A00%3A00Z");
    expect(filters.status).toBe("open");
    expect(filters.resolvedSince).toBeNull();
  });
});
