import { Alert, Anchor, Badge, Button, Group, Pagination, Select, Stack, Table, Text, Title } from "@mantine/core";
import { IconDownload } from "@tabler/icons-react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../../api/client";
import type { paths } from "../../api/schema";
import { QueryState } from "../../components/QueryState";
import { PRIORITY_COLORS, PRIORITY_LABELS } from "../../lib/findings";
import { formatDate } from "../../lib/format";
import { severityColor } from "../../lib/vulnerability";

type Query = NonNullable<paths["/api/rapid7/gaps"]["get"]["parameters"]["query"]>;
type Gap = Schemas["Rapid7GapOut"];
type Priority = Gap["priority"];
type Confidence = Gap["confidence"];

const PAGE_SIZE = 100;
const PRIORITIES: Priority[] = ["P1", "P2", "P3", "P4"];
const CONFIDENCES: { value: Confidence; label: string }[] = [
  { value: "confirmed", label: "Confirmed" },
  { value: "probable", label: "Probable" },
];
const DAY = 24 * 60 * 60 * 1000;

/** How long a CVE has been public: "12 days", "today"; nothing where its date is unknown. */
export function publicFor(published: string | null | undefined, now: number = Date.now()): string {
  if (!published) return "";
  const days = Math.max(0, Math.floor((now - new Date(published).getTime()) / DAY));
  if (days === 0) return "today";
  return `${days.toLocaleString("en")} ${days === 1 ? "day" : "days"}`;
}

/** "Adobe Acrobat, Adobe Reader and 4 more": the names a row carries, and how many more there are. */
export function softwareLine(names: string[], total: number): string {
  const more = total - names.length;
  return more > 0 ? `${names.join(", ")} and ${more.toLocaleString("en")} more` : names.join(", ");
}

/** What a site's badge counts, for its tooltip: "2 open findings · 14 installations". */
export function countedAt(site: Schemas["Rapid7GapSiteOut"]): string {
  const findings = `${site.findings.toLocaleString("en")} open ${site.findings === 1 ? "finding" : "findings"}`;
  const installations = `${site.installations.toLocaleString("en")} ${site.installations === 1 ? "installation" : "installations"}`;
  return `${findings} · ${installations}`;
}

/** The list the filters select as CSV: the page's query without its page. */
export function exportUrl(query: Query): string {
  const params = new URLSearchParams();
  if (query.priority) params.set("priority", query.priority);
  if (query.confidence) params.set("confidence", query.confidence);
  const asked = params.toString();
  return `/api/rapid7/gaps/export.csv${asked ? `?${asked}` : ""}`;
}

/** A site's findings of the CVE on the findings page, with the filters the row was counted under. */
export function findingsOf(
  site: string,
  vulnId: string,
  query: Query,
): { site: string; q: string; rapid7: "no_check"; priority?: Priority; confidence?: Confidence } {
  return {
    site,
    q: vulnId,
    rapid7: "no_check",
    priority: query.priority ?? undefined,
    confidence: query.confidence ?? undefined,
  };
}

/** The admins' list of the CVEs with open findings that InsightVM has no check for, over all sites. */
export function NoCheckPage(): JSX.Element {
  const [priority, setPriority] = useState<Priority | null>(null);
  const [confidence, setConfidence] = useState<Confidence | null>(null);
  const [page, setPage] = useState(1);
  const filters: Query = { priority: priority ?? undefined, confidence: confidence ?? undefined };
  const query: Query = { ...filters, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE };
  const gaps = useQuery({
    queryKey: ["rapid7", "gaps", query],
    queryFn: async () => unwrap(await api.GET("/api/rapid7/gaps", { params: { query } })),
    placeholderData: keepPreviousData,
  });
  const pages = Math.max(1, Math.ceil((gaps.data?.total ?? 0) / PAGE_SIZE));

  return (
    <Stack gap="lg">
      <Title order={2}>No Rapid7 check</Title>
      <Group gap="sm" align="flex-end">
        <Select
          label="Priority"
          placeholder="All"
          clearable
          data={PRIORITIES.map((p) => ({ value: p, label: `${p} ${PRIORITY_LABELS[p]}` }))}
          value={priority}
          onChange={(value) => {
            setPriority(value);
            setPage(1);
          }}
          w={150}
        />
        <Select
          label="Confidence"
          placeholder="All"
          clearable
          data={CONFIDENCES}
          value={confidence}
          onChange={(value) => {
            setConfidence(value);
            setPage(1);
          }}
          w={150}
        />
        <Button
          component="a"
          href={exportUrl(filters)}
          download
          variant="subtle"
          leftSection={<IconDownload size={16} />}
        >
          Export CSV
        </Button>
      </Group>
      <QueryState isPending={gaps.isPending} error={gaps.error} />
      {gaps.data && !gaps.data.loaded && (
        <Alert variant="light" color="gray">
          Rapid7's checks are not loaded yet.
        </Alert>
      )}
      {gaps.data?.loaded && (
        <>
          <Text size="sm" c="dimmed">
            {gaps.data.total.toLocaleString("en")} {gaps.data.total === 1 ? "CVE" : "CVEs"} ·{" "}
            {gaps.data.findings.toLocaleString("en")} open {gaps.data.findings === 1 ? "finding" : "findings"}
          </Text>
          {gaps.data.total === 0 ? (
            <Alert variant="light" color="gray">
              No open finding without a check matches the filters.
            </Alert>
          ) : (
            <div className="table-scroll">
              <Table striped verticalSpacing="xs" fz="sm">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Priority</Table.Th>
                    <Table.Th>CVE</Table.Th>
                    <Table.Th>CVSS</Table.Th>
                    <Table.Th>Published</Table.Th>
                    <Table.Th>Software</Table.Th>
                    <Table.Th>Sites</Table.Th>
                    <Table.Th ta="right">Installations</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {gaps.data.items.map((gap) => (
                    <Table.Tr key={gap.vuln_id}>
                      <Table.Td>
                        <Badge color={PRIORITY_COLORS[gap.priority]} variant="filled">
                          {gap.priority}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <Anchor
                            size="sm"
                            fw={600}
                            className="nowrap"
                            renderRoot={(props) => <Link to="/lookup" search={{ id: gap.vuln_id }} {...props} />}
                          >
                            {gap.vuln_id}
                          </Anchor>
                          {gap.kev && (
                            <Badge size="xs" color="red" variant="light">
                              KEV
                            </Badge>
                          )}
                        </Group>
                        <Text size="xs" c="dimmed" lineClamp={2} maw={420} className="plain-text">
                          {gap.title ?? ""}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        {gap.cvss_score !== null && (
                          <Badge variant="light" color={severityColor(gap.cvss_severity)}>
                            {gap.cvss_score.toFixed(1)}
                          </Badge>
                        )}
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" className="nowrap">
                          {formatDate(gap.published)}
                        </Text>
                        <Text size="xs" c="dimmed" className="nowrap">
                          {publicFor(gap.published)}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" maw={320} className="plain-text">
                          {softwareLine(gap.software, gap.software_total)}
                        </Text>
                        {gap.confidence !== "confirmed" && (
                          <Text size="xs" c="dimmed">
                            {gap.confidence}
                          </Text>
                        )}
                      </Table.Td>
                      <Table.Td>
                        <Group gap={6}>
                          {gap.sites.map((site) => (
                            <Badge
                              key={site.site}
                              variant="light"
                              className="plain-text"
                              title={countedAt(site)}
                              style={{ cursor: "pointer" }}
                              renderRoot={(props) => (
                                <Link to="/findings" search={findingsOf(site.site, gap.vuln_id, filters)} {...props} />
                              )}
                            >
                              {site.name} · {site.findings.toLocaleString("en")}
                            </Badge>
                          ))}
                        </Group>
                      </Table.Td>
                      <Table.Td ta="right">{gap.installations.toLocaleString("en")}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </div>
          )}
          {pages > 1 && <Pagination total={pages} value={page} onChange={setPage} />}
        </>
      )}
    </Stack>
  );
}
