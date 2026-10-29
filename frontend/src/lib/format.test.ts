import { describe, expect, it } from "vitest";

import { formatAge, formatDate, formatDateTime } from "./format";

const NOW = Date.parse("2026-10-22T09:00:00Z");

describe("format", () => {
  it("shows ages relative to now", () => {
    expect(formatAge("2026-10-22T08:55:00Z", NOW)).toBe("5 minutes ago");
    expect(formatAge("2026-10-22T06:00:00Z", NOW)).toBe("3 hours ago");
    expect(formatAge("2026-10-21T09:00:00Z", NOW)).toBe("yesterday");
    expect(formatAge(null, NOW)).toBe("–");
  });

  it("shows times in German time", () => {
    expect(formatDateTime("2026-10-22T09:13:00Z")).toBe("22.10.26, 11:13");
    expect(formatDateTime(undefined)).toBe("–");
    expect(formatDate("2026-08-31T23:30:00Z")).toBe("01.09.26");
  });
});
