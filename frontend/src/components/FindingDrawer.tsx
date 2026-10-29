import { Anchor, Badge, Drawer, Group, Stack, Table, Text, Title } from "@mantine/core";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { JSX } from "react";

import { api, type Schemas, unwrap } from "../api/client";
import {
  confidenceText,
  describeEvidence,
  describeKey,
  describeTriage,
  describeVia,
  PRIORITY_COLORS,
  PRIORITY_LABELS,
  RAPID7_STATES,
  STATUS_LABELS,
  type TriageChange,
} from "../lib/findings";
import { formatDate, formatDateTime } from "../lib/format";
import { euvdUrl, formatPercent, rapid7Url, severityColor, widUrl } from "../lib/vulnerability";
import { ExploitList } from "./ExploitList";
import { ExternalLink } from "./ExternalLink";
import { QueryState } from "./QueryState";
import { QuickAdd } from "./QuickAdd";
import { Rapid7Posts } from "./Rapid7Posts";
import { TriageForm } from "./TriageForm";

type FindingDetail = Schemas["FindingDetailOut"];

/** One finding of a site, with the statements that decided it. */
export function FindingDrawer({
  slug,
  findingId,
  teamView,
  onClose,
}: {
  slug: string;
  findingId: string | null;
  /** The caller sees the site through their teams: Rapid7's counts are their teams'. */
  teamView: boolean;
  onClose: () => void;
}): JSX.Element {
  const detail = useQuery({
    queryKey: ["sites", slug, "findings", findingId],
    queryFn: async () =>
      unwrap(
        await api.GET("/api/sites/{slug}/findings/{finding_id}", {
          params: { path: { slug, finding_id: findingId ?? "" } },
        }),
      ),
    enabled: findingId !== null,
  });
  return (
    <Drawer opened={findingId !== null} onClose={onClose} position="right" size="xl" title={detail.data?.vuln_id}>
      <QueryState isPending={detail.isPending} error={detail.error} />
      {detail.data && <FindingView slug={slug} finding={detail.data} teamView={teamView} />}
    </Drawer>
  );
}

function FindingView({
  slug,
  finding,
  teamView,
}: {
  slug: string;
  finding: FindingDetail;
  teamView: boolean;
}): JSX.Element {
  const software = finding.software;
  return (
    <Stack gap="lg">
      <Stack gap="xs">
        <Group gap="sm">
          <Badge color={PRIORITY_COLORS[finding.priority]} variant="filled">
            {finding.priority} {PRIORITY_LABELS[finding.priority]}
          </Badge>
          {finding.kev && (
            <Badge color="red" variant="filled">
              known exploited (CISA KEV)
            </Badge>
          )}
          {!finding.kev && finding.euvd?.exploited_since && (
            <Badge color="red" variant="filled">
              exploited (ENISA EUVD)
            </Badge>
          )}
          {!finding.kev && !finding.euvd?.exploited_since && finding.msrc?.exploited && (
            <Badge color="red" variant="filled">
              exploited (Microsoft)
            </Badge>
          )}
          {finding.cvss_score != null && (
            <Badge color={severityColor(finding.cvss_severity)} variant="light">
              CVSS {finding.cvss_score.toFixed(1)}
            </Badge>
          )}
          {finding.epss != null && <Badge variant="light">EPSS {formatPercent(finding.epss)}</Badge>}
          <Badge variant="outline">{STATUS_LABELS[finding.status]}</Badge>
        </Group>
        <Text size="sm" c="dimmed">
          {finding.priority_reason}
          {` · found ${formatDateTime(finding.first_seen)}`}
          {finding.is_baseline && " with the site's first matching (not alerted)"}
        </Text>
        {finding.title && (
          <Text fw={600} className="plain-text">
            {finding.title}
          </Text>
        )}
        <Text size="sm" className="plain-text">
          {finding.description || "No description yet: the CVE list has not delivered the record."}
        </Text>
        <Group gap="md">
          <Anchor size="sm" renderRoot={(props) => <Link to="/lookup" search={{ id: finding.vuln_id }} {...props} />}>
            Everything about {finding.vuln_id}
          </Anchor>
          {finding.euvd && <ExternalLink href={euvdUrl(finding.euvd.euvd_id)}>{finding.euvd.euvd_id} at ENISA</ExternalLink>}
        </Group>
      </Stack>

      <TriageView slug={slug} finding={finding} />

      <Stack gap="xs">
        <Title order={4}>Software</Title>
        <Text className="plain-text">
          <Text span fw={600}>
            {software.product}
          </Text>{" "}
          {software.version}
        </Text>
        <Text size="sm" c="dimmed" className="plain-text">
          {[
            software.vendor,
            software.platform || "platform unknown",
            software.exposure,
            software.installations != null && `${software.installations.toLocaleString("en")} installations`,
          ]
            .filter(Boolean)
            .join(" · ")}
        </Text>
        {software.teams.length > 0 && (
          <Group gap={4}>
            {software.teams.map((team) => (
              <Badge key={team.slug} variant="light" color="teal">
                {team.name}: {team.installations}
              </Badge>
            ))}
          </Group>
        )}
        <div>
          <QuickAdd
            vendor={software.vendor}
            product={software.product}
            version={software.version}
            exclude={slug}
            label="Add to another site"
          />
        </div>
      </Stack>

      <Stack gap="xs">
        <Title order={4}>Why it matched</Title>
        <Text size="sm">
          {finding.verdict === "affected" ? "The version is affected" : "Whether the version is affected is open"}
          {` (${confidenceText(finding)}).`}
        </Text>
        <div className="table-scroll">
          <Table verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Source</Table.Th>
                <Table.Th>Looked up as</Table.Th>
                <Table.Th>Result</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {finding.evidence.map((item, index) => (
                <Table.Tr key={`${item.key}-${index.toString()}`}>
                  <Table.Td>
                    <Text size="sm">{item.feed_title}</Text>
                    <Text size="xs" c="dimmed" className="plain-text">
                      {item.feed === "bsi_wid" && item.advisory ? (
                        <ExternalLink href={widUrl(item.advisory)}>{item.advisory}</ExternalLink>
                      ) : (
                        item.advisory
                      )}
                      {item.severity && `${item.advisory ? " · " : ""}rated ${item.severity}`}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm" className="plain-text">
                      {describeKey(item.key, item.feed)}
                    </Text>
                    {describeVia(item.via) && (
                      <Text size="xs" c="dimmed">
                        {describeVia(item.via)}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm" className="plain-text">
                      {describeEvidence(item)}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      </Stack>

      <Rapid7View finding={finding} teamView={teamView} />
    </Stack>
  );
}

/** The finding's status, who set it and why; the form for those who may triage it. */
function TriageView({ slug, finding }: { slug: string; finding: FindingDetail }): JSX.Element {
  const queryClient = useQueryClient();
  async function triage(change: TriageChange): Promise<void> {
    unwrap(
      await api.POST("/api/sites/{slug}/findings/triage", {
        params: { path: { slug } },
        body: { ...change, finding_ids: [finding.id] },
      }),
    );
    await queryClient.invalidateQueries({ queryKey: ["sites", slug, "findings"] });
  }
  return (
    <Stack gap="xs">
      <Title order={4}>Triage</Title>
      <Text size="sm">{describeTriage(finding, formatDateTime)}</Text>
      {finding.status_reason && (
        <Text size="sm" c="dimmed" className="plain-text">
          {finding.status_reason}
        </Text>
      )}
      {finding.may_triage ? (
        <TriageForm
          key={`${finding.status}-${finding.triaged_at ?? ""}`}
          initial={{
            status: finding.status === "new" || finding.status === "resolved" ? "acknowledged" : finding.status,
            reason: finding.triaged_by ? (finding.status_reason ?? "") : "",
            review_by: finding.triaged_by ? finding.review_by : null,
          }}
          mayAcceptRisk={finding.may_accept_risk}
          onSubmit={triage}
        />
      ) : (
        finding.status !== "resolved" && (
          <Text size="xs" c="dimmed">
            Analysts of the software&apos;s teams and of the whole site triage it; the site&apos;s owners accept a
            risk.
          </Text>
        )
      )}
    </Stack>
  );
}

/** What Rapid7 knows of the CVE: whether InsightVM finds it or can detect it, Rapid7's posts and the public exploits. */
function Rapid7View({ finding, teamView }: { finding: FindingDetail; teamView: boolean }): JSX.Element {
  const coverage = finding.rapid7;
  const content = finding.rapid7_content;
  const machines = teamView ? "your teams' machines" : "the site's machines";
  let summary: string;
  if (coverage.state === "detected") {
    const count = coverage.machines ?? 0;
    summary = `InsightVM finds it on ${count.toLocaleString("en")} of ${machines}`;
    summary += coverage.first_found ? `, first on ${formatDate(coverage.first_found)}.` : ".";
  } else if (coverage.state === "check") {
    summary = `InsightVM can detect it and does not find it on ${machines}.`;
  } else if (coverage.state === "no_check") {
    summary =
      "InsightVM cannot detect it yet: no Rapid7 check names this CVE. Until one does, this finding is the only " +
      "warning.";
  } else {
    summary = "Rapid7's vulnerability content is not loaded yet.";
  }
  const lag =
    content.check_added && finding.published_at
      ? Math.round((Date.parse(content.check_added) - Date.parse(finding.published_at)) / 86_400_000)
      : null;
  return (
    <Stack gap="xs">
      <Group justify="space-between">
        <Title order={4}>Rapid7</Title>
        <ExternalLink href={rapid7Url(finding.vuln_id)}>{finding.vuln_id} in the Rapid7 database</ExternalLink>
      </Group>
      <Group gap="sm">
        <Badge variant="light" color={RAPID7_STATES[coverage.state]?.color ?? "gray"}>
          {RAPID7_STATES[coverage.state]?.label ?? coverage.state}
        </Badge>
        <Text size="sm">{summary}</Text>
      </Group>
      {content.checks_total > 0 && (
        <Text size="sm" c="dimmed">
          {content.checks_total.toLocaleString("en")} check{content.checks_total === 1 ? "" : "s"}
          {content.check_added && `, the first added on ${content.check_added}`}
          {lag !== null && lag >= 0 && ` (${lag.toLocaleString("en")} days after publication)`}:{" "}
          <span className="plain-text">
            {content.checks
              .slice(0, 8)
              .map((check) => check.id)
              .join(", ")}
            {content.checks_total > 8 && ", ..."}
          </span>
        </Text>
      )}
      <Rapid7Posts posts={content.posts} />
      <ExploitList exploits={content.exploits} />
    </Stack>
  );
}
