import { describe, expect, it } from "vitest";

import { safeNextPath } from "./safeNext";

describe("safeNextPath", () => {
  it.each([
    ["/findings?site=bga", "/findings?site=bga"],
    ["/", "/"],
    [undefined, "/"],
    ["", "/"],
    ["//evil.example/path", "/"],
    ["/\\evil.example", "/"],
    ["https://evil.example/", "/"],
    ["javascript:alert(1)", "/"],
    ["/ok\r\nx", "/"],
    [42, "/"],
  ])("%j -> %j", (value, expected) => {
    expect(safeNextPath(value)).toBe(expected);
  });
});
