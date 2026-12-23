import { Alert, Badge, Button, Group, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { IconSearch } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate, useRouterState } from "@tanstack/react-router";
import { type JSX, useState } from "react";

import { api, ApiError, type Schemas, unwrap } from "../api/client";
import { ExploitList } from "../components/ExploitList";
import { ExternalLink } from "../components/ExternalLink";
import { QueryState } from "../components/QueryState";
import { QuickAdd } from "../components/QuickAdd";
import { Rapid7Posts } from "../components/Rapid7Posts";
import { confidenceText, describeCoverage, displayVersion, PRIORITY_COLORS, RAPID7_STATES } from "../lib/findings";
import { formatDateTime } from "../lib/format";
import {
  cweName,
  elsewhere,
  formatInterval,
  formatPercent,
  referenceTags,
  severityColor,
  VULN_ID,
  WID_ID,
} from "../lib/vulnerability";

type Vulnerability = Schemas["VulnerabilityOut"];
type Advisory = Schemas["AdvisoryOut"];

const QUALITY: Record<string, { label: string; color: string }> = {
  range: { label: "versions", color: "teal" },
  all: { label: "all versions", color: "orange" },
  unparseable: { label: "not understood", color: "gray" },
  missing: { label: "no versions", color: "gray" },
};

export function LookupPage(): JSX.Element {
  const navigate = useNavigate();
  const id = new URLSearchParams(useRouterState({ select: (s) => s.location.searchStr })).get("id") ?? "";
  const [input, setInput] = useState(id);
  const valid = VULN_ID.test(input.trim());

  const advisory = WID_ID.test(id);
  const result = useQuery({
    queryKey: ["vulnerabilities", id.toUpperCase()],
    queryFn: async () =>
      unwrap(await api.GET("/api/vulnerabilities/{vuln_id}", { params: { path: { vuln_id: id } } })),
    enabled: VULN_ID.test(id) && !advisory,
    retry: (count, error) => !(error instanceof ApiError && error.status === 404) && count < 2,
  });
  const advisoryResult = useQuery({
    queryKey: ["advisories", id.toUpperCase()],
    queryFn: async () =>
      unwrap(await api.GET("/api/advisories/{advisory_id}", { params: { path: { advisory_id: id } } })),
    enabled: advisory,
    retry: (count, error) => !(error instanceof ApiError && error.status === 404) && count < 2,
  });
  const shown = advisory ? advisoryResult : result;
  const notFound = shown.error instanceof ApiError && shown.error.status === 404;

  return (
    <Stack gap="lg">
      <Stack gap={4} maw={760}>
        <Title order={2}>Lookup</Title>
        <Text c="dimmed">CVE Lookup</Text>
      </Stack>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (valid) void navigate({ to: "/lookup", search: { id: input.trim().toUpperCase() } });
        }}
      >
        <Group gap="sm" align="flex-end">
          <TextInput
            label="Vulnerability or advisory ID"
            placeholder="CVE-2024-3400 or WID-SEC-W-2026-1437"
            value={input}
            onChange={(e) => {
              setInput(e.currentTarget.value);
            }}
            error={input && !valid ? "Not an ID" : undefined}
            w={300}
          />
          <Button type="submit" leftSection={<IconSearch size={16} />} disabled={!valid}>
            Look up
          </Button>
        </Group>
      </form>
      {notFound ? (
        <Alert variant="light" color="gray">
          {id} is not in the radar&apos;s data.{" "}
          {advisory ? "BSI's advisories arrive within an hour of publication." : "It may be reserved, or not published yet."}
        </Alert>
      ) : (
        <QueryState isPending={shown.isPending && shown.fetchStatus !== "idle"} error={shown.error} />
      )}
      {result.data && !advisory && <VulnerabilityView vuln={result.data} />}
      {advisoryResult.data && advisory && <AdvisoryView advisory={advisoryResult.data} />}
    </Stack>
  );
}

function VulnerabilityView({ vuln }: { vuln: Vulnerability }): JSX.Element {
  return (
    <Stack gap="lg">
      <Stack gap="xs">
        <Group gap="sm">
          <Title order={3}>{vuln.id}</Title>
          {vuln.state === "rejected" && <Badge color="red">rejected</Badge>}
          {vuln.cvss && (
            <Badge color={severityColor(vuln.cvss.severity)} variant="filled">
              CVSS {vuln.cvss.score.toFixed(1)} {vuln.cvss.severity?.toLowerCase()}
            </Badge>
          )}
          {vuln.kev && (
            <Badge color="red" variant="filled">
              known exploited (CISA KEV){vuln.kev.known_ransomware ? ", ransomware" : ""}
            </Badge>
          )}
          {!vuln.kev && vuln.euvd?.exploited_since && (
            <Badge color="red" variant="filled">
              exploited (ENISA EUVD)
            </Badge>
          )}
          {!vuln.kev && !vuln.euvd?.exploited_since && vuln.msrc?.exploited && (
            <Badge color="red" variant="filled">
              exploited (Microsoft)
            </Badge>
          )}
          {vuln.epss && <Badge variant="light">EPSS {formatPercent(vuln.epss.score)}</Badge>}
          {vuln.ssvc?.exploitation && vuln.ssvc.exploitation !== "none" && (
            <Badge color="orange" variant="light">
              exploitation: {vuln.ssvc.exploitation}
            </Badge>
          )}
        </Group>
        <Text size="sm" c="dimmed">
          {[
            vuln.assigner && `assigned by ${vuln.assigner}`,
            `published ${formatDateTime(vuln.published_at)}`,
            `updated ${formatDateTime(vuln.updated_at)}`,
            vuln.cwes.length > 0 && vuln.cwes.map(cweName).join(", "),
            vuln.nvd_status && `NVD: ${vuln.nvd_status}`,
          ]
            .filter(Boolean)
            .join(" · ")}
        </Text>
        {vuln.title && (
          <Text fw={600} className="plain-text">
            {vuln.title}
          </Text>
        )}
        <Text className="plain-text">
          {vuln.description || "No description."}
        </Text>
        <Group gap="md">
          {elsewhere(vuln.id, vuln.euvd?.euvd_id).map((link) => (
            <ExternalLink key={link.label} href={link.url}>
              {link.label}
            </ExternalLink>
          ))}
        </Group>
      </Stack>

      <YourSoftware id={vuln.id} />

      {(vuln.kev ?? vuln.euvd?.exploited_since ?? vuln.msrc ?? vuln.epss ?? vuln.ssvc) && <Exploitation vuln={vuln} />}

      <Rapid7 content={vuln.rapid7} />

      {vuln.metrics.length > 0 && (
        <Stack gap="xs">
          <Title order={4}>Scores</Title>
          <div className="table-scroll">
            <Table verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>From</Table.Th>
                  <Table.Th>CVSS</Table.Th>
                  <Table.Th>Score</Table.Th>
                  <Table.Th>Vector</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {vuln.metrics.map((m) => (
                  <Table.Tr key={`${m.provider}-${m.version}`}>
                    <Table.Td>
                      {m.provider}
                      {vuln.cvss?.provider === m.provider && vuln.cvss.version === m.version && (
                        <Badge size="xs" variant="outline" ml={6}>
                          shown
                        </Badge>
                      )}
                    </Table.Td>
                    <Table.Td>{m.version}</Table.Td>
                    <Table.Td>
                      <Badge color={severityColor(m.severity)} variant="light">
                        {m.score.toFixed(1)} {m.severity?.toLowerCase()}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="plain-text">
                        {m.vector ?? ""}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </div>
        </Stack>
      )}

      <Affected vuln={vuln} />

      <References references={vuln.references} />
    </Stack>
  );
}

const SHOWN_REFERENCES = 15;

/** A BSI WID advisory: what BSI wrote, its CVEs with the caller's open findings of each, the products named. */
function AdvisoryView({ advisory }: { advisory: Advisory }): JSX.Element {
  const navigate = useNavigate();
  const affected = advisory.cves.reduce((sum, cve) => sum + cve.open_findings, 0);
  return (
    <Stack gap="lg">
      <Stack gap="xs">
        <Group gap="xs" align="center">
          <Title order={3}>{advisory.id}</Title>
          {advisory.severity && (
            <Badge color={severityColor(advisory.severity)} variant="light">
              {advisory.severity}
            </Badge>
          )}
          <Badge variant="outline" color="gray">
            {advisory.source}
          </Badge>
        </Group>
        <Text fw={600} className="plain-text">
          {advisory.title}
        </Text>
        <Text size="sm" c="dimmed">
          {[
            advisory.published && `published ${formatDateTime(advisory.published)}`,
            advisory.updated && `updated ${formatDateTime(advisory.updated)}`,
          ]
            .filter(Boolean)
            .join(" · ")}
        </Text>
        {advisory.summary && (
          <Text size="sm" className="plain-text" style={{ whiteSpace: "pre-wrap" }}>
            {advisory.summary}
          </Text>
        )}
        <Group gap="md">
          <ExternalLink href={advisory.link}>{advisory.id} at BSI</ExternalLink>
        </Group>
      </Stack>

      <Stack gap="xs">
        <Title order={4}>
          {advisory.cves.length} {advisory.cves.length === 1 ? "vulnerability" : "vulnerabilities"}
        </Title>
        <Text size="sm" c="dimmed">
          {affected === 0
            ? "No open findings for the software you see."
            : `${affected.toString()} open ${affected === 1 ? "finding" : "findings"} for the software you see.`}
        </Text>
        <div className="table-scroll">
          <Table verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>CVE</Table.Th>
                <Table.Th>Title</Table.Th>
                <Table.Th>CVSS</Table.Th>
                <Table.Th>Your findings</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {advisory.cves.map((cve) => (
                <Table.Tr key={cve.id}>
                  <Table.Td>
                    <Button
                      variant="subtle"
                      size="compact-sm"
                      onClick={() => void navigate({ to: "/lookup", search: { id: cve.id } })}
                    >
                      {cve.id}
                    </Button>
                    {cve.kev && (
                      <Badge color="red" variant="filled" size="xs" ml="xs">
                        KEV
                      </Badge>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm" className="plain-text">
                      {cve.title ?? "–"}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {cve.cvss_score != null ? (
                      <Badge color={severityColor(cve.cvss_severity)} variant="light">
                        {cve.cvss_score.toFixed(1)}
                      </Badge>
                    ) : (
                      "–"
                    )}
                  </Table.Td>
                  <Table.Td>{cve.open_findings > 0 ? <Text fw={600}>{cve.open_findings}</Text> : "–"}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      </Stack>

      {advisory.products.length > 0 && (
        <Stack gap="xs">
          <Title order={4}>Products named with versions</Title>
          <div className="table-scroll">
            <Table striped verticalSpacing={4}>
              <Table.Tbody>
                {advisory.products.map((p) => (
                  <Table.Tr key={`${p.vendor}\u0000${p.product}`}>
                    <Table.Td>
                      <Text size="sm" className="plain-text">
                        {[p.vendor, p.product].filter(Boolean).join(" ")}
                      </Text>
                    </Table.Td>
                    <Table.Td w={1}>
                      <QuickAdd vendor={p.vendor} product={p.product} />
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </div>
        </Stack>
      )}
    </Stack>
  );
}

/** Does it affect us? The open findings of this vulnerability in the caller's sites (their teams' software). */
function YourSoftware({ id }: { id: string }): JSX.Element {
  const findings = useQuery({
    queryKey: ["vulnerabilities", id, "findings"],
    queryFn: async () =>
      unwrap(await api.GET("/api/vulnerabilities/{vuln_id}/findings", { params: { path: { vuln_id: id } } })),
    // Software added from this page gets its findings when the site's matching has run, minutes later.
    refetchInterval: 30_000,
  });
  const open = (findings.data ?? []).filter((f) => f.status !== "resolved");
  return (
    <Stack gap="xs">
      <Title order={4}>Your software</Title>
      <QueryState isPending={findings.isPending} error={findings.error} />
      {findings.data && open.length === 0 && (
        <Text size="sm" c="dimmed">
          No findings for the software you see. Not covered: software that Rapid7 names differently from the CVE
          record, and Windows CVEs older than 60 days (Rapid7 checks the installed updates).
        </Text>
      )}
      {open.length > 0 && (
        <div className="table-scroll">
          <Table verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Site</Table.Th>
                <Table.Th>Software</Table.Th>
                <Table.Th>Platform</Table.Th>
                <Table.Th>Priority</Table.Th>
                <Table.Th>Match</Table.Th>
                <Table.Th>Rapid7</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {open.map((finding) => (
                <Table.Tr key={finding.id}>
                  <Table.Td>{finding.site_name}</Table.Td>
                  <Table.Td>
                    <Text size="sm" fw={600} className="plain-text">
                      {finding.software.product}
                    </Text>
                    <Text size="xs" c="dimmed" className="plain-text">
                      {finding.software.version}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{finding.software.platform || "unknown"}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge color={PRIORITY_COLORS[finding.priority]} variant="filled">
                      {finding.priority}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{confidenceText(finding)}</Text>
                    {finding.fixed && (
                      <Text size="xs" c="dimmed" className="plain-text">
                        fixed in {displayVersion(finding.fixed)}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Badge variant="light" color={RAPID7_STATES[finding.rapid7.state]?.color ?? "gray"}>
                      {RAPID7_STATES[finding.rapid7.state]?.label ?? finding.rapid7.state}
                    </Badge>
                    <Text size="xs" c="dimmed">
                      {describeCoverage(finding.rapid7)}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}
    </Stack>
  );
}

function References({ references }: { references: Vulnerability["references"] }): JSX.Element | null {
  const [all, setAll] = useState(false);
  if (references.length === 0) return null;
  const shown = all ? references : references.slice(0, SHOWN_REFERENCES);
  return (
    <Stack gap="xs">
      <Title order={4}>References</Title>
      <Stack gap={4}>
        {shown.map((ref) => (
          <Group key={ref.url} gap="xs">
            <ExternalLink href={ref.url}>{ref.name ?? ref.url}</ExternalLink>
            {referenceTags(ref.tags ?? []).map((t) => (
              <Badge key={t} size="xs" variant="light" color="gray">
                {t}
              </Badge>
            ))}
          </Group>
        ))}
      </Stack>
      {references.length > shown.length && (
        <div>
          <Button
            variant="subtle"
            size="compact-sm"
            onClick={() => {
              setAll(true);
            }}
          >
            Show all {references.length} references
          </Button>
        </div>
      )}
    </Stack>
  );
}

function Exploitation({ vuln }: { vuln: Vulnerability }): JSX.Element {
  return (
    <Stack gap="xs">
      <Title order={4}>Exploitation</Title>
      {vuln.kev && (
        <Text size="sm">
          In CISA&apos;s catalog of known exploited vulnerabilities since {vuln.kev.date_added ?? "–"}
          {vuln.kev.due_date && ` (federal deadline ${vuln.kev.due_date})`}.{" "}
          <span className="plain-text">{vuln.kev.required_action}</span>
        </Text>
      )}
      {vuln.euvd?.exploited_since && (
        <Text size="sm">
          ENISA&apos;s EU Vulnerability Database lists it as exploited since {vuln.euvd.exploited_since} (
          {vuln.euvd.euvd_id}).
        </Text>
      )}
      {vuln.msrc && (
        <Text size="sm">
          Microsoft&apos;s Security Update Guide ({vuln.msrc.month}):{" "}
          {vuln.msrc.exploited ? "exploited" : "not seen exploited"}
          {vuln.msrc.publicly_disclosed ? ", publicly disclosed" : ""}
          {vuln.msrc.exploitability ? `, ${vuln.msrc.exploitability.toLowerCase()}` : ""}.
        </Text>
      )}
      {vuln.epss && (
        <Text size="sm">
          EPSS: {formatPercent(vuln.epss.score)} probability of exploitation in the next 30 days, higher than{" "}
          {formatPercent(vuln.epss.percentile)} of all CVEs (as of {vuln.epss.scored_on ?? "–"}
          {vuln.epss.previous_score != null && `, before ${formatPercent(vuln.epss.previous_score)}`}).
        </Text>
      )}
      {vuln.ssvc && (
        <Text size="sm">
          CISA SSVC: exploitation {vuln.ssvc.exploitation ?? "–"}, automatable {vuln.ssvc.automatable ?? "–"},
          technical impact {vuln.ssvc.technical_impact ?? "–"}.
        </Text>
      )}
    </Stack>
  );
}

/** What Rapid7 knows of the vulnerability; whether InsightVM found it on your machines is in "Your software". */
function Rapid7({ content }: { content: Vulnerability["rapid7"] }): JSX.Element {
  const checks = `${content.checks_total.toLocaleString("en")} check${content.checks_total === 1 ? "" : "s"}`;
  return (
    <Stack gap="xs">
      <Title order={4}>Rapid7</Title>
      <Text size="sm">
        {!content.loaded
          ? "Rapid7's vulnerability content is not loaded yet."
          : content.checks_total > 0
            ? `InsightVM can detect it: ${checks}, the first added on ${content.check_added ?? "–"}.`
            : "InsightVM cannot detect it yet: no Rapid7 check names this CVE."}
      </Text>
      {content.checks.length > 0 && (
        <div className="table-scroll">
          <Table verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Check</Table.Th>
                <Table.Th>Added</Table.Th>
                <Table.Th>Rating</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {content.checks.map((check) => (
                <Table.Tr key={check.id}>
                  <Table.Td>
                    <Text size="sm" className="plain-text">
                      {check.id}
                    </Text>
                    <Text size="xs" c="dimmed" className="plain-text">
                      {check.title}
                    </Text>
                  </Table.Td>
                  <Table.Td>{check.added ?? "–"}</Table.Td>
                  <Table.Td className="plain-text">{check.severity}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}
      {content.checks_total > content.checks.length && (
        <Text size="xs" c="dimmed">
          The first {content.checks.length} of {content.checks_total.toLocaleString("en")} checks.
        </Text>
      )}
      <Rapid7Posts posts={content.posts} />
      <ExploitList exploits={content.exploits} />
    </Stack>
  );
}

function Affected({ vuln }: { vuln: Vulnerability }): JSX.Element | null {
  if (vuln.affected.length === 0) return null;
  return (
    <Stack gap="xs">
      <Title order={4}>Affected products</Title>
      {vuln.affected_total > vuln.affected.length && (
        <Text size="sm" c="dimmed">
          The first {vuln.affected.length} of {vuln.affected_total} entries.
        </Text>
      )}
      <div className="table-scroll">
        <Table striped verticalSpacing="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Product</Table.Th>
              <Table.Th>Versions</Table.Th>
              <Table.Th>Other versions</Table.Th>
              <Table.Th>From</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {vuln.affected.map((entry, index) => (
              // Entries have no ID of their own; the order is stable.
              <Table.Tr key={index}>
                <Table.Td>
                  <Text size="sm" fw={600} className="plain-text">
                    {entry.product ?? entry.package_name ?? entry.key}
                  </Text>
                  <Text size="xs" c="dimmed" className="plain-text">
                    {[entry.vendor, `${entry.key_type}: ${entry.key}`, entry.platforms.join(", ")]
                      .filter(Boolean)
                      .join(" · ")}
                  </Text>
                  <QuickAdd vendor={entry.vendor ?? ""} product={entry.product ?? entry.package_name ?? ""} />
                </Table.Td>
                <Table.Td>
                  <Badge size="xs" variant="light" color={QUALITY[entry.quality]?.color ?? "gray"}>
                    {QUALITY[entry.quality]?.label ?? entry.quality}
                  </Badge>
                  {entry.ranges.map((r, i) => (
                    <Text key={i} size="sm" className="plain-text">
                      {formatInterval(r)}
                    </Text>
                  ))}
                  {entry.note && (
                    <Text size="xs" c="dimmed" className="plain-text">
                      {entry.note}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>{entry.default_status ?? "–"}</Table.Td>
                <Table.Td>
                  <Text size="xs">{entry.origin}</Text>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </div>
    </Stack>
  );
}
