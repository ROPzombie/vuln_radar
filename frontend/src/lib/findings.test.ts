import { describe, expect, it } from "vitest";

import {
  addMonths,
  confidenceText,
  describeChange,
  describeCoverage,
  describeEvidence,
  describeExploit,
  describeKey,
  describeTriage,
  describeVia,
  displayVersion,
  nextDay,
  today,
} from "./findings";

const base = { feed: "ubuntu_oval", feed_title: "Ubuntu (OVAL)", key: "ubuntu:22.04/src:openssh" };

describe("describeKey", () => {
  it("names distro packages, kernels and products", () => {
    expect(describeKey("ubuntu:22.04/src:openssh")).toBe("Ubuntu 22.04, source package openssh");
    expect(describeKey("ubuntu:22.04/kernel:linux-hwe-6.8")).toBe("Ubuntu 22.04, kernel linux-hwe-6.8");
    expect(describeKey("oracle:9/kernel-uek")).toBe("Oracle Linux 9, package kernel-uek");
    expect(describeKey("notepad++:notepad++")).toBe('vendor and product "notepad++:notepad++"');
    expect(describeKey("msft-cve-2025-59230", "rapid7_detections")).toBe("InsightVM: msft-cve-2025-59230");
  });
});

describe("describeEvidence", () => {
  it("compares with the fix", () => {
    expect(
      describeEvidence({ ...base, verdict: "affected", installed: "1:8.9p1-3ubuntu0.6", fixed: "1:8.9p1-3ubuntu0.10" }),
    ).toBe("1:8.9p1-3ubuntu0.6 is older than the fix 1:8.9p1-3ubuntu0.10");
    expect(describeEvidence({ ...base, verdict: "affected", installed: "0:5.15.0-100", fixed: "0:5.15.0-121" })).toBe(
      "5.15.0-100 is older than the fix 5.15.0-121",
    );
  });

  it("tells ranges and what cannot be told", () => {
    expect(
      describeEvidence({
        ...base,
        verdict: "affected",
        installed: "8.6.2",
        interval: { status: "affected", scheme: "semver", fixed: "8.6.5" },
      }),
    ).toBe("8.6.2 is in < 8.6.5");
    expect(describeEvidence({ ...base, verdict: "unknown", note: "might be affected; no fix yet" })).toBe(
      "might be affected; no fix yet",
    );
    expect(describeEvidence({ ...base, verdict: "unknown" })).toBe("the version cannot be told");
  });

  it("names the fixed build of a Windows build line", () => {
    const note = "24H2 is build 10.0.26100; the inventory does not show the installed monthly update";
    const windows = { feed: "cvelist", feed_title: "CVE List V5", key: "microsoft:windows server 2025" };
    expect(
      describeEvidence({ ...windows, verdict: "unknown", installed: "10.0.26100", fixed: "10.0.26100.6899", note }),
    ).toBe("fixed in 10.0.26100.6899");
    expect(confidenceText({ confidence: "probable", verdict: "unknown", note, confirmed_by: null })).toBe(
      `probable: ${note}`,
    );
  });
});

describe("helpers", () => {
  it("drops epoch 0 only", () => {
    expect(displayVersion("0:1.2-3")).toBe("1.2-3");
    expect(displayVersion("1:8.9p1")).toBe("1:8.9p1");
  });

  it("explains probable matches", () => {
    const finding = { confidence: "probable", verdict: "unknown", note: null, confirmed_by: null } as const;
    expect(confidenceText({ ...finding, confidence: "confirmed", verdict: "affected" })).toBe("confirmed");
    expect(confidenceText({ ...finding, note: "might be affected; no fix yet" })).toBe(
      "probable: might be affected; no fix yet",
    );
    expect(confidenceText({ confidence: "probable", verdict: "unknown", note: null, confirmed_by: null })).toBe(
      "probable: the version cannot be told",
    );
    expect(confidenceText({ confidence: "probable", verdict: "affected", note: null, confirmed_by: null })).toBe(
      "probable: release not known",
    );
  });
});

describe("Rapid7 coverage", () => {
  const coverage = { check_added: "2024-07-02", machines: null, first_found: null, exploits: [] };

  it("says what InsightVM knows", () => {
    expect(describeCoverage({ ...coverage, state: "detected", machines: 12 })).toBe("on 12 machines");
    expect(describeCoverage({ ...coverage, state: "detected", machines: 1 })).toBe("on 1 machine");
    expect(describeCoverage({ ...coverage, state: "check" })).toBe("check since 2024-07-02");
    expect(describeCoverage({ ...coverage, state: "no_check", check_added: null })).toBe(
      "InsightVM cannot detect it yet",
    );
  });

  it("confirms by Rapid7", () => {
    expect(confidenceText({ confidence: "confirmed", verdict: "affected", note: null, confirmed_by: "rapid7" })).toBe(
      "confirmed by Rapid7",
    );
  });

  it("describes exploits and Metasploit modules", () => {
    const eternalblue = {
      source: "metasploit",
      id: "exploit/windows/smb/ms17_010_eternalblue",
      name: "MS17-010 EternalBlue",
      skill_level: "",
      severity: "",
      exploit_type: "",
    } as const;
    expect(describeExploit({ ...eternalblue, rank: "great", module_type: "exploit", check: true })).toBe(
      "exploit module · rank great · can check a target without exploiting it",
    );
    expect(describeExploit({ ...eternalblue, rank: "normal", module_type: "post", check: false })).toBe(
      "post module, needs a session first · rank normal",
    );
    const edb = {
      source: "exploitdb",
      id: "42315",
      name: "",
      rank: "",
      skill_level: "",
      module_type: "",
      severity: "",
      exploit_type: "",
    } as const;
    expect(describeExploit(edb)).toBe(""); // from Rapid7's content only: nothing known about it
    expect(describeExploit({ ...edb, exploit_type: "webapps", verified: false })).toBe(
      "web application · not verified by Exploit-DB",
    );
    expect(describeExploit({ ...edb, exploit_type: "dos", verified: true })).toBe(
      "denial of service only, raises no priority",
    );
    const template = { source: "nuclei", id: "http/cves/2021/CVE-2021-44228.yaml", name: "Log4j", rank: "" } as const;
    expect(
      describeExploit({ ...template, skill_level: "", module_type: "", severity: "critical", exploit_type: "" }),
    ).toBe("rated critical");
  });
});

describe("describeVia", () => {
  it("says how software was identified where not by its own name", () => {
    expect(describeVia("rule")).toBe("identified by the site's mapping rule");
    expect(describeVia("base")).toBe("identified by its name without the version");
    expect(describeVia(undefined)).toBeNull();
    expect(describeVia("name")).toBeNull();
  });
});

describe("triage days", () => {
  it("are days in German time, six months at most", () => {
    expect(today(new Date("2026-10-27T23:30:00Z"))).toBe("2026-10-28"); // after midnight in Berlin
    expect(addMonths("2026-10-27", 6)).toBe("2027-04-27");
    expect(addMonths("2026-08-31", 6)).toBe("2027-02-28");
    expect(addMonths("2027-08-31", 6)).toBe("2028-02-29");
    expect(nextDay("2026-12-31")).toBe("2027-01-01");
  });

  it("say who triaged a finding, and until when a risk is accepted", () => {
    const at = (value: string): string => `at ${value}`;
    const accepted = { status: "risk_accepted", triaged_by: "Olga", triaged_at: "2026-10-27T09:00:00Z" } as const;
    expect(describeTriage({ ...accepted, review_by: "2027-04-27" }, at)).toBe(
      "risk accepted until 2027-04-27, by Olga on at 2026-10-27T09:00:00Z",
    );
    expect(describeTriage({ status: "new", triaged_by: null, triaged_at: null, review_by: null }, at)).toBe(
      "new: not triaged yet",
    );
  });
});

describe("describeChange", () => {
  it("says what changed, as the mails do", () => {
    expect(describeChange("new")).toBe("new");
    expect(describeChange("reopened")).toBe("back again");
    expect(describeChange("raised", "P3")).toBe("raised from P3");
    expect(describeChange("review", null)).toBe("risk acceptance ran out");
    expect(describeChange("fix", null)).toBe("fix available");
    expect(describeChange("detected", null)).toBe("detected by Rapid7");
  });
});
