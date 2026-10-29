import type { Schemas } from "../api/client";
import { formatInterval } from "./vulnerability";

export type Finding = Schemas["FindingOut"];
export type Evidence = Schemas["EvidenceOut"];
export type Rapid7Coverage = Schemas["Rapid7CoverageOut"];

export const PRIORITY_COLORS: Record<string, string> = { P1: "red", P2: "orange", P3: "yellow", P4: "gray" };
export const PRIORITY_LABELS: Record<string, string> = {
  P1: "Critical Priority / Immediate Action",
  P2: "High Priority",
  P3: "Medium Priority",
  P4: "Low Priority / Deferred Action",
};
export const STATUS_LABELS: Record<string, string> = {
  new: "new",
  acknowledged: "acknowledged",
  in_progress: "in progress",
  mitigated: "mitigated",
  not_affected: "not affected",
  risk_accepted: "risk accepted",
  resolved: "resolved",
};

export type TriageStatus = Schemas["TriageIn"]["status"];
export type TriageChange = Pick<Schemas["TriageIn"], "status" | "reason" | "review_by">;

/** What triage may set, in the order of the work; "resolved" is the matcher's (backend triage.py). */
export const TRIAGE_STATUSES: TriageStatus[] = [
  "new",
  "acknowledged",
  "in_progress",
  "mitigated",
  "not_affected",
  "risk_accepted",
];
/** These need a reason. */
export const NEEDS_REASON: ReadonlySet<string> = new Set(["not_affected", "risk_accepted"]);
/** A risk is accepted for six months at most (decided 2026-10-27). */
export const MAX_ACCEPTANCE_MONTHS = 6;

const berlinDay = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Berlin" });

/** The day in German time, "2026-10-27": review dates are days there. */
export function today(now: Date = new Date()): string {
  return berlinDay.format(now);
}

/** ``months`` after ``day``; the month's last day where it is shorter (31 August → 28 February). */
export function addMonths(day: string, months: number): string {
  const [year = 0, month = 1, date = 1] = day.split("-").map(Number);
  const total = month - 1 + months;
  const y = year + Math.floor(total / 12);
  const m = total % 12;
  const last = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
  return `${y.toString()}-${(m + 1).toString().padStart(2, "0")}-${Math.min(date, last).toString().padStart(2, "0")}`;
}

/** The day after ``day``. */
export function nextDay(day: string): string {
  const next = new Date(`${day}T00:00:00Z`);
  next.setUTCDate(next.getUTCDate() + 1);
  return next.toISOString().slice(0, 10);
}

/** "in progress, by Ana on 27.10.2026, 10:44"; an accepted risk with its last day. */
export function describeTriage(
  finding: Pick<Finding, "status" | "triaged_by" | "triaged_at" | "review_by">,
  formatDateTime: (value: string) => string,
): string {
  const status = STATUS_LABELS[finding.status] ?? finding.status;
  if (finding.status === "resolved") return "resolved by the radar: the software or the vulnerability changed";
  if (!finding.triaged_by || !finding.triaged_at) return `${status}: not triaged yet`;
  const until = finding.status === "risk_accepted" && finding.review_by ? ` until ${finding.review_by}` : "";
  return `${status}${until}, by ${finding.triaged_by} on ${formatDateTime(finding.triaged_at)}`;
}

/**
 * What changed: "new", "back again", "raised from P3", "risk acceptance ran out", "fix available" (the mails'
 * words); "detected by Rapid7" (the radar's alone).
 */
export function describeChange(kind: string, previous?: string | null): string {
  if (kind === "raised") return previous ? `raised from ${previous}` : "raised";
  if (kind === "reopened") return "back again";
  if (kind === "review") return "risk acceptance ran out";
  if (kind === "fix") return "fix available";
  if (kind === "detected") return "detected by Rapid7";
  return "new";
}

/** What a triage request did: "3 set; 1 had it already; 2 not yours to triage or resolved meanwhile". */
export function describeTriageResult(result: Schemas["TriageOut"]): string {
  const parts = [`${result.changed.toLocaleString("en")} set`];
  if (result.unchanged > 0) parts.push(`${result.unchanged.toLocaleString("en")} had it already`);
  if (result.refused > 0) {
    parts.push(`${result.refused.toLocaleString("en")} not yours to triage (another team's software) or resolved`);
  }
  return parts.join("; ");
}

/** The evidence of a detection by InsightVM (matching/engine.py). */
export const RAPID7_DETECTIONS = "rapid7_detections";
export const RAPID7_STATES: Record<string, { label: string; color: string }> = {
  detected: { label: "detected", color: "red" },
  check: { label: "check available", color: "blue" },
  no_check: { label: "no check yet", color: "orange" },
  unknown: { label: "not loaded yet", color: "gray" },
};
export const EXPLOIT_LABELS: Record<string, string> = {
  metasploit: "Metasploit",
  exploitdb: "Exploit-DB",
  nuclei: "Nuclei",
};
/** Metasploit's module types; a post module needs a session on the target first and raises no priority. */
export const MODULE_TYPES: Record<string, string> = {
  exploit: "exploit module",
  auxiliary: "auxiliary module",
  post: "post module, needs a session first",
};
/** Exploit-DB's types; an entry that only crashes the service raises no priority. */
export const EXPLOIT_TYPES: Record<string, string> = {
  webapps: "web application",
  remote: "remote",
  local: "local",
  dos: "denial of service only, raises no priority",
  hardware: "hardware",
};
export const POST_KINDS: Record<string, { label: string; color: string }> = {
  etr: { label: "Emergent Threat Response", color: "orange" },
  disclosure: { label: "Rapid7 disclosure", color: "blue" },
};

/** "exploit module · rank great · can check a target without exploiting it". */
export function describeExploit(exploit: Schemas["ExploitOut"]): string {
  return [
    exploit.module_type && (MODULE_TYPES[exploit.module_type] ?? exploit.module_type),
    exploit.rank && `rank ${exploit.rank}`,
    exploit.skill_level,
    exploit.check && "can check a target without exploiting it",
    exploit.severity && `rated ${exploit.severity}`,
    exploit.exploit_type && (EXPLOIT_TYPES[exploit.exploit_type] ?? exploit.exploit_type),
    exploit.verified === false && "not verified by Exploit-DB",
  ]
    .filter(Boolean)
    .join(" · ");
}

const DISTROS: Record<string, string> = { ubuntu: "Ubuntu", oracle: "Oracle Linux", almalinux: "AlmaLinux" };
const DISTRO_KEY = /^([a-z]+):([\d.]+)\/(src:|kernel:)?(.+)$/;

/** Epoch 0 says nothing: "0:5.15.0-121" is "5.15.0-121". */
export function displayVersion(version: string): string {
  return version.startsWith("0:") ? version.slice(2) : version;
}

/** What the software was looked up by, in words. */
export function describeKey(key: string, feed?: string): string {
  if (feed === RAPID7_DETECTIONS) return `InsightVM: ${key}`;
  const [, distroId = "", release = "", kind, name = ""] = DISTRO_KEY.exec(key) ?? [];
  const distro = DISTROS[distroId];
  if (!distro) return `vendor and product "${key}"`;
  const what = kind === "src:" ? "source package" : kind === "kernel:" ? "kernel" : "package";
  return `${distro} ${release}, ${what} ${name}`;
}

const VIA_TEXT: Record<string, string> = {
  rule: "identified by the site's mapping rule",
  alias: "identified by the radar's alias list",
  base: "identified by its name without the version",
};

/** How the software was identified, where not by its own name ("identified by the site's mapping rule"). */
export function describeVia(via: string | null | undefined): string | null {
  return via ? (VIA_TEXT[via] ?? null) : null;
}

/** Why a statement decided as it did: "1.2-1 is older than the fix 1.2-3", "no fix yet", a range. */
export function describeEvidence(item: Evidence): string {
  const installed = item.installed ? displayVersion(item.installed) : "the installed version";
  if (item.fixed) {
    const fixed = displayVersion(item.fixed);
    return item.verdict === "affected" ? `${installed} is older than the fix ${fixed}` : `fixed in ${fixed}`;
  }
  if (item.interval) {
    const interval = { ...item.interval, status: item.interval.status ?? "affected", scheme: item.interval.scheme ?? "" };
    return `${installed} is in ${formatInterval(interval)}`;
  }
  return item.note ?? (item.verdict === "unknown" ? "the version cannot be told" : item.verdict);
}

/** "confirmed", "confirmed by Rapid7", or "probable" with the reason. */
export function confidenceText(finding: Pick<Finding, "confidence" | "verdict" | "note" | "confirmed_by">): string {
  if (finding.confirmed_by === "rapid7") return "confirmed by Rapid7";
  if (finding.confidence !== "probable") return finding.confidence;
  if (finding.verdict === "affected") return "probable: release not known";
  return `probable: ${finding.note ?? "the version cannot be told"}`;
}

/** What InsightVM knows of the finding's CVE, in a few words. */
export function describeCoverage(coverage: Rapid7Coverage): string {
  if (coverage.state === "detected") {
    const machines = coverage.machines ?? 0;
    return `on ${machines.toLocaleString("en")} machine${machines === 1 ? "" : "s"}`;
  }
  if (coverage.state === "check") {
    return coverage.check_added ? `check since ${coverage.check_added}` : "check available";
  }
  if (coverage.state === "no_check") return "InsightVM cannot detect it yet";
  return "Rapid7's content is not loaded yet";
}
