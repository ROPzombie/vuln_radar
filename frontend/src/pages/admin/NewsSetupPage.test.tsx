import { describe, expect, it } from "vitest";

import { mailHours } from "../../components/MailSettings";
import { announced } from "./NewsSetupPage";

describe("the news mail's hours and what a mail announced", () => {
  it("writes the hours of the setting as times of the day", () => {
    expect(mailHours("7-18")).toBe("07:00–18:00");
    expect(mailHours("10-22")).toBe("10:00–22:00");
  });

  it("names what an hour's mail announced by kind", () => {
    expect(announced({ cve: 2, notice: 1, story: 0 })).toBe("2 CVEs, 1 notice");
    expect(announced({ story: 1 })).toBe("1 story");
    expect(announced({})).toBe("");
  });
});
