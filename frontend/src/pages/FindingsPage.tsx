import {
  Alert,
  Anchor,
  Badge,
  Button,
  Checkbox,
  CloseButton,
  Group,
  Modal,
  Pagination,
  Paper,
  SegmentedControl,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconDownload, IconSearch } from "@tabler/icons-react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useRouterState } from "@tanstack/react-router";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../api/client";
import type { paths } from "../api/schema";
import { sessionQuery } from "../api/session";
import { FindingDrawer } from "../components/FindingDrawer";
import { QueryState } from "../components/QueryState";
import { TriageForm } from "../components/TriageForm";
import {
  confidenceText,
  describeCoverage,
  describeKey,
  describeTriageResult,
  displayVersion,
  type Finding,
  PRIORITY_COLORS,
  PRIORITY_LABELS,
  RAPID7_STATES,
  STATUS_LABELS,
  type TriageChange,
} from "../lib/findings";
import { formatDateTime } from "../lib/format";

type Query = NonNullable<paths["/api/sites/{slug}/findings"]["get"]["parameters"]["query"]>;
type Priority = Schemas["FindingOut"]["priority"];
type View = "findings" | "software";

/** The findings the filters select as CSV (for Excel in German): the list's query without its page. */
function exportUrl(slug: string, query: Query): string {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) {
    if (name === "limit" || name === "offset") continue;
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      params.set(name, String(value));
    }
  }
  return `/api/sites/${encodeURIComponent(slug)}/findings/export.csv?${params.toString()}`;
}

const PAGE_SIZE = 100;
const PRIORITIES: Priority[] = ["P1", "P2", "P3", "P4"];
const CONFIDENCES = ["confirmed", "probable"] as const;
/** The Rapid7 states to filter by; "unknown" is none of them. */
const RAPID7_FILTERS = ["detected", "check", "no_check"] as const;
/** The longest search the API takes. */
const MAX_SEARCH = 100;
const EXPOSURE_COLORS: Record<string, string> = {
  "internet-facing": "red",
  dmz: "orange",
  internal: "blue",
  unknown: "gray",
};
/** Open: still to be dealt with; settled by triage: mitigated, not affected, risk accepted; resolved by the radar. */
const STATUSES = [
  { value: "open", label: "Open" },
  { value: "settled", label: "Settled" },
  { value: "resolved", label: "Resolved" },
  { value: "all", label: "All" },
];

interface Filters {
  q: string;
  status: string;
  priority: Priority | null;
  confidence: string | null;
  kev: string | null;
  team: string | null;
  exposure: string | null;
  rapid7: string | null;
  /** "available": a fix is named; "none": the distribution has none yet. */
  fix: string | null;
  /** One software entry's findings, with how it is shown: "Google Chrome 143.0.7499.170". */
  software: { id: string; label: string } | null;
  /** The findings of an Ubuntu source package's binary packages (a mail's link): its key. */
  source: string | null;
  /** Only findings with news since then (a mail's link: its digest's start), an ISO time. */
  since: string | null;
  /** Only what the radar resolved since then (the radar page's tile), an ISO time; goes with status "resolved". */
  resolvedSince: string | null;
}

const NO_FILTERS: Filters = {
  q: "",
  status: "open",
  priority: null,
  confidence: null,
  kev: null,
  team: null,
  exposure: null,
  rapid7: null,
  fix: null,
  software: null,
  source: null,
  since: null,
  resolvedSince: null,
};

/** What a link's parameter may name: one of a filter's values, anything else is no filter. */
function oneOf<T extends string>(value: string | null, known: readonly T[]): T | null {
  return known.find((item) => item === value) ?? null;
}

/**
 * The filters a link asks for (a mail's, the radar page's, the admins' list without a Rapid7 check): a software
 * entry or a source package, the news since a time, what was resolved since a time, a team; a search with a
 * Rapid7 state, a priority, a confidence. A link names its site; without one there are none.
 */
export function linkedFilters(linked: URLSearchParams): Filters {
  if (!linked.get("site")) return NO_FILTERS;
  const software = linked.get("software");
  const resolved = linked.get("resolved");
  return {
    ...NO_FILTERS,
    q: (linked.get("q") ?? "").slice(0, MAX_SEARCH),
    status: resolved ? "resolved" : NO_FILTERS.status,
    priority: oneOf(linked.get("priority"), PRIORITIES),
    confidence: oneOf(linked.get("confidence"), CONFIDENCES),
    rapid7: oneOf(linked.get("rapid7"), RAPID7_FILTERS),
    team: linked.get("team"),
    software: software ? { id: software, label: "" } : null,
    source: linked.get("source"),
    since: linked.get("since"),
    resolvedSince: resolved,
  };
}

export function FindingsPage(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const sites = session?.sites ?? [];
  // A mail's link names the site, and the finding to open or the software entry to show.
  const linked = new URLSearchParams(useRouterState({ select: (s) => s.location.searchStr }));
  const [siteSlug, setSiteSlug] = useState<string | null>(linked.get("site"));
  const site = sites.find((s) => s.slug === siteSlug) ?? sites[0];
  const slug = site?.slug ?? "";
  const [filters, setFilters] = useState<Filters>(() => linkedFilters(linked));
  const [view, setView] = useState<View>("findings");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<string | null>(linked.get("site") ? linked.get("finding") : null);
  const [q] = useDebouncedValue(filters.q, 300);
  const queryClient = useQueryClient();
  // Findings chosen for triage, and what the last triage did.
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const [triaging, setTriaging] = useState<Schemas["SoftwareGroupOut"] | null>(null);
  const [outcome, setOutcome] = useState<string | null>(null);

  function update(change: Partial<Filters>): void {
    setFilters({ ...filters, ...change });
    setPage(1);
    setChosen(new Set());
  }

  async function triage(change: TriageChange, selection: { finding_ids: string[] } | { software_id: string }) {
    const result = unwrap(
      await api.POST("/api/sites/{slug}/findings/triage", { params: { path: { slug } }, body: { ...change, ...selection } }),
    );
    setOutcome(describeTriageResult(result));
    setChosen(new Set());
    setTriaging(null);
    await queryClient.invalidateQueries({ queryKey: ["sites", slug, "findings"] });
  }

  const summary = useQuery({
    queryKey: ["sites", slug, "findings", "summary"],
    queryFn: async () =>
      unwrap(await api.GET("/api/sites/{slug}/findings/summary", { params: { path: { slug } } })),
    enabled: slug !== "",
  });
  const siteTeams = useQuery({
    queryKey: ["sites", slug, "teams"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/teams", { params: { path: { slug } } })),
    enabled: slug !== "",
  });
  const query: Query = {
    status: filters.status as Query["status"],
    priority: filters.priority ?? undefined,
    confidence: (filters.confidence ?? undefined) as Query["confidence"],
    kev: filters.kev === null ? undefined : filters.kev === "yes",
    team: filters.team ?? undefined,
    exposure: (filters.exposure ?? undefined) as Query["exposure"],
    rapid7: (filters.rapid7 ?? undefined) as Query["rapid7"],
    fix: (filters.fix ?? undefined) as Query["fix"],
    software: filters.software?.id,
    source: filters.source ?? undefined,
    news_since: filters.since ?? undefined,
    resolved_since: filters.resolvedSince ?? undefined,
    q: q || undefined,
    limit: PAGE_SIZE,
    offset: (page - 1) * PAGE_SIZE,
  };
  const findings = useQuery({
    queryKey: ["sites", slug, "findings", query],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/findings", { params: { path: { slug }, query } })),
    enabled: slug !== "" && view === "findings",
    placeholderData: keepPreviousData,
  });
  const groups = useQuery({
    queryKey: ["sites", slug, "findings", "by-software", query],
    queryFn: async () =>
      unwrap(await api.GET("/api/sites/{slug}/findings/by-software", { params: { path: { slug }, query } })),
    enabled: slug !== "" && view === "software",
    placeholderData: keepPreviousData,
  });

  if (!site) {
    return (
      <Stack gap="lg">
        <Title order={2}>Findings</Title>
        <Alert variant="light" color="gray">
          You are not a member of any site or team yet.
        </Alert>
      </Stack>
    );
  }

  // Analysts triage (a team's only its software: the API refuses the rest); owners also accept risks.
  const mayTriage = site.role === "analyst" || site.role === "owner" || site.teams.some((t) => t.role === "analyst");
  const mayAcceptRisk = site.role === "owner";
  const counts = summary.data;
  const shown = view === "findings" ? findings.data?.total : groups.data?.total;
  const pages = Math.max(1, Math.ceil((shown ?? 0) / PAGE_SIZE));
  const tiles: { label: string; count: number; color: string; apply: Partial<Filters> }[] = counts
    ? [
        ...PRIORITIES.map((p) => ({
          label: `${p} ${PRIORITY_LABELS[p]}`,
          count: counts[p.toLowerCase() as "p1" | "p2" | "p3" | "p4"],
          color: PRIORITY_COLORS[p] ?? "gray",
          apply: { priority: p, status: "open" },
        })),
        { label: "in CISA KEV", count: counts.kev, color: "red", apply: { kev: "yes", status: "open" } },
        {
          label: "found by Rapid7",
          count: counts.detected,
          color: "red",
          apply: { rapid7: "detected", status: "open" },
        },
        ...(counts.rapid7_loaded
          ? [
              {
                label: "no Rapid7 check",
                count: counts.no_check,
                color: "orange",
                apply: { rapid7: "no_check", status: "open" },
              },
            ]
          : []),
      ]
    : [];

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-start">
        <Stack gap={4} maw={760}>
          <Title order={2}>Findings</Title>
          {site.role == null && <Text c="dimmed">You see the findings of your teams&apos; software.</Text>}
        </Stack>
        {sites.length > 1 && (
          <Select
            label="Site"
            data={sites.map((s) => ({ value: s.slug, label: s.name }))}
            value={slug}
            allowDeselect={false}
            onChange={(value) => {
              setSiteSlug(value);
              setFilters(NO_FILTERS);
              setPage(1);
            }}
            w={240}
          />
        )}
      </Group>
      <QueryState isPending={summary.isPending} error={summary.error} />
      {counts && !counts.matched_at && (
        <Alert variant="light" color="gray">
          The radar has not matched this site&apos;s software yet. It does after each import and each update of the
          vulnerability data.
        </Alert>
      )}
      {counts?.matched_at && (
        <>
          <Group gap="sm">
            {tiles.map((tile) => (
              <Button
                key={tile.label}
                variant={tile.count > 0 ? "light" : "default"}
                color={tile.color}
                onClick={() => {
                  update({ ...NO_FILTERS, ...tile.apply });
                }}
              >
                {tile.count.toLocaleString("en")} {tile.label}
              </Button>
            ))}
            <Text size="sm" c="dimmed">
              {counts.open.toLocaleString("en")} open ({counts.confirmed.toLocaleString("en")} confirmed,{" "}
              {counts.probable.toLocaleString("en")} probable) · matched {formatDateTime(counts.matched_at)}
            </Text>
          </Group>
          <Group gap="sm" align="flex-end">
            <TextInput
              label="Search"
              placeholder="CVE, product or vendor"
              leftSection={<IconSearch size={14} />}
              value={filters.q}
              onChange={(e) => {
                update({ q: e.currentTarget.value });
              }}
              w={240}
            />
            <Select
              label="Status"
              data={STATUSES}
              value={filters.status}
              allowDeselect={false}
              onChange={(value) => {
                // "Resolved since" is about resolved findings only: another status ends it.
                update({ status: value ?? "open", resolvedSince: value === "resolved" ? filters.resolvedSince : null });
              }}
              w={130}
            />
            <Select
              label="Priority"
              placeholder="All"
              clearable
              data={PRIORITIES.map((p) => ({ value: p, label: `${p} ${PRIORITY_LABELS[p]}` }))}
              value={filters.priority}
              onChange={(value) => {
                update({ priority: value });
              }}
              w={150}
            />
            <Select
              label="Confidence"
              placeholder="All"
              clearable
              data={CONFIDENCES.map((c) => ({ value: c, label: c === "confirmed" ? "Confirmed" : "Probable" }))}
              value={filters.confidence}
              onChange={(value) => {
                update({ confidence: value });
              }}
              w={150}
            />
            <Select
              label="CISA KEV"
              placeholder="All"
              clearable
              data={[
                { value: "yes", label: "In KEV" },
                { value: "no", label: "Not in KEV" },
              ]}
              value={filters.kev}
              onChange={(value) => {
                update({ kev: value });
              }}
              w={140}
            />
            <Select
              label="Team"
              placeholder="All"
              clearable
              data={(siteTeams.data ?? []).map((t) => ({ value: t.slug, label: t.name }))}
              value={filters.team}
              onChange={(value) => {
                update({ team: value });
              }}
              w={170}
            />
            <Select
              label="Exposure"
              placeholder="All"
              clearable
              data={["internet-facing", "dmz", "internal", "unknown"]}
              value={filters.exposure}
              onChange={(value) => {
                update({ exposure: value });
              }}
              w={170}
            />
            <Select
              label="Rapid7"
              placeholder="All"
              clearable
              data={RAPID7_FILTERS.map((state) => ({
                value: state,
                label: RAPID7_STATES[state]?.label ?? state,
              }))}
              value={filters.rapid7}
              onChange={(value) => {
                update({ rapid7: value });
              }}
              w={170}
            />
            <Select
              label="Fix"
              placeholder="All"
              clearable
              data={[
                { value: "available", label: "fix available" },
                { value: "none", label: "no fix yet" },
              ]}
              value={filters.fix}
              onChange={(value) => {
                update({ fix: value });
              }}
              w={150}
            />
          </Group>
          <Group gap="sm">
            <SegmentedControl
              data={[
                { value: "findings", label: "Findings" },
                { value: "software", label: "By software" },
              ]}
              value={view}
              onChange={(value) => {
                setView(value);
                setPage(1);
              }}
            />
            <Button
              component="a"
              href={exportUrl(slug, query)}
              download
              variant="subtle"
              leftSection={<IconDownload size={16} />}
            >
              Export CSV
            </Button>
            {filters.software && (
              <Badge
                size="lg"
                variant="light"
                rightSection={
                  <CloseButton
                    size="xs"
                    aria-label="Show the findings of all software"
                    onClick={() => {
                      update({ software: null });
                    }}
                  />
                }
              >
                <span className="plain-text">{filters.software.label || linkedLabel(findings.data?.items[0])}</span>
              </Badge>
            )}
            {filters.source && (
              <Badge
                size="lg"
                variant="light"
                rightSection={
                  <CloseButton
                    size="xs"
                    aria-label="Show the findings of all software"
                    onClick={() => {
                      update({ source: null });
                    }}
                  />
                }
              >
                <span className="plain-text">{describeKey(filters.source)}</span>
              </Badge>
            )}
            {filters.since && (
              <Badge
                size="lg"
                variant="light"
                color="orange"
                rightSection={
                  <CloseButton
                    size="xs"
                    aria-label="Show the findings with and without news"
                    onClick={() => {
                      update({ since: null });
                    }}
                  />
                }
              >
                News since {formatDateTime(filters.since)}
              </Badge>
            )}
            {filters.resolvedSince && (
              <Badge
                size="lg"
                variant="light"
                color="teal"
                rightSection={
                  <CloseButton
                    size="xs"
                    aria-label="Show all resolved findings"
                    onClick={() => {
                      update({ resolvedSince: null });
                    }}
                  />
                }
              >
                Resolved since {formatDateTime(filters.resolvedSince)}
              </Badge>
            )}
          </Group>
          {view === "software" && (
            <SoftwareGroups
              groups={groups.data}
              isPending={groups.isPending}
              error={groups.error}
              onTriage={mayTriage ? setTriaging : undefined}
              onOpen={(group) => {
                const label = [group.software.product, displayVersion(group.software.version)].join(" ");
                setFilters({ ...filters, software: { id: group.software.id ?? "", label } });
                setView("findings");
                setPage(1);
              }}
            />
          )}
          {view === "software" && pages > 1 && <Pagination total={pages} value={page} onChange={setPage} />}
          {view === "findings" && <QueryState isPending={findings.isPending} error={findings.error} />}
          {outcome && (
            <Alert
              variant="light"
              color="teal"
              withCloseButton
              onClose={() => {
                setOutcome(null);
              }}
            >
              Triage: {outcome}.
            </Alert>
          )}
          {view === "findings" && findings.data && (
            <>
              <Text size="sm" c="dimmed">
                {findings.data.total.toLocaleString("en")} matching findings
              </Text>
              {mayTriage && chosen.size > 0 && (
                <Paper withBorder p="sm">
                  <Group justify="space-between" mb="xs">
                    <Text size="sm" fw={600}>
                      {chosen.size.toLocaleString("en")} finding{chosen.size === 1 ? "" : "s"} chosen
                    </Text>
                    <Button
                      size="xs"
                      variant="subtle"
                      onClick={() => {
                        setChosen(new Set());
                      }}
                    >
                      Choose none
                    </Button>
                  </Group>
                  <TriageForm
                    mayAcceptRisk={mayAcceptRisk}
                    submitLabel={`Set for ${chosen.size.toLocaleString("en")}`}
                    onSubmit={(change) => triage(change, { finding_ids: [...chosen] })}
                  />
                </Paper>
              )}
              <div className="table-scroll">
                <Table striped highlightOnHover verticalSpacing="xs">
                  <Table.Thead>
                    <Table.Tr>
                      {mayTriage && (
                        <Table.Th>
                          <Checkbox
                            aria-label="Choose the findings on this page"
                            checked={findings.data.items.length > 0 && findings.data.items.every((f) => chosen.has(f.id))}
                            onChange={(event) => {
                              const next = new Set(chosen);
                              for (const f of findings.data.items) {
                                if (event.currentTarget.checked) next.add(f.id);
                                else next.delete(f.id);
                              }
                              setChosen(next);
                            }}
                          />
                        </Table.Th>
                      )}
                      <Table.Th>Priority</Table.Th>
                      <Table.Th>Vulnerability</Table.Th>
                      <Table.Th>Software</Table.Th>
                      <Table.Th>Exposure</Table.Th>
                      <Table.Th>Match</Table.Th>
                      <Table.Th>Rapid7</Table.Th>
                      <Table.Th>Found</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {findings.data.items.map((finding) => (
                      <Table.Tr
                        key={finding.id}
                        className="clickable-row"
                        onClick={() => {
                          setSelected(finding.id);
                        }}
                      >
                        {mayTriage && (
                          <Table.Td
                            onClick={(event) => {
                              event.stopPropagation();
                            }}
                          >
                            <Checkbox
                              aria-label={`Choose ${finding.vuln_id}`}
                              checked={chosen.has(finding.id)}
                              onChange={(event) => {
                                const next = new Set(chosen);
                                if (event.currentTarget.checked) next.add(finding.id);
                                else next.delete(finding.id);
                                setChosen(next);
                              }}
                            />
                          </Table.Td>
                        )}
                        <Table.Td>
                          <Badge color={PRIORITY_COLORS[finding.priority]} variant="filled">
                            {finding.priority}
                          </Badge>
                          <Text size="xs" c="dimmed" maw={220}>
                            {finding.priority_reason}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Anchor
                            size="sm"
                            fw={600}
                            className="nowrap"
                            onClick={(e) => {
                              e.stopPropagation();
                            }}
                            renderRoot={(props) => <Link to="/lookup" search={{ id: finding.vuln_id }} {...props} />}
                          >
                            {finding.vuln_id}
                          </Anchor>
                          <Text size="xs" c="dimmed" lineClamp={2} maw={420} className="plain-text">
                            {finding.title ?? ""}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="sm" fw={600} className="plain-text">
                            {finding.software.product}
                          </Text>
                          <Text size="xs" c="dimmed" className="plain-text">
                            {finding.software.version} · {finding.software.platform || "platform unknown"}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          {finding.software.exposure && (
                            <Badge variant="light" color={EXPOSURE_COLORS[finding.software.exposure] ?? "gray"}>
                              {finding.software.exposure}
                            </Badge>
                          )}
                        </Table.Td>
                        <Table.Td>
                          <Text size="sm">{confidenceText(finding)}</Text>
                          <Text size="xs" c="dimmed" className="plain-text">
                            {finding.fixed ? `fixed in ${displayVersion(finding.fixed)}` : "no fix named"}
                            {finding.source && ` · ${finding.source}`}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Badge variant="light" color={RAPID7_STATES[finding.rapid7.state]?.color ?? "gray"}>
                            {RAPID7_STATES[finding.rapid7.state]?.label ?? finding.rapid7.state}
                          </Badge>
                          <Text size="xs" c="dimmed" className="nowrap">
                            {describeCoverage(finding.rapid7)}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="sm">{formatDateTime(finding.first_seen)}</Text>
                          <Group gap={4}>
                            {finding.status !== "new" && (
                              <Badge size="xs" variant="outline">
                                {STATUS_LABELS[finding.status]}
                              </Badge>
                            )}
                            {finding.is_baseline && (
                              <Badge size="xs" variant="light" color="gray">
                                baseline
                              </Badge>
                            )}
                          </Group>
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </div>
              {findings.data.total === 0 && (
                <Alert variant="light" color="gray">
                  No findings match the filters.
                </Alert>
              )}
              {pages > 1 && <Pagination total={pages} value={page} onChange={setPage} />}
            </>
          )}
        </>
      )}
      <Modal
        opened={triaging !== null}
        title={
          triaging && (
            <span className="plain-text">
              {triaging.software.product} {displayVersion(triaging.software.version)}: its open findings
            </span>
          )
        }
        onClose={() => {
          setTriaging(null);
        }}
      >
        {triaging?.software.id && (
          <TriageForm
            mayAcceptRisk={mayAcceptRisk}
            submitLabel="Set for all of them"
            onSubmit={(change) => triage(change, { software_id: triaging.software.id ?? "" })}
          />
        )}
      </Modal>
      <FindingDrawer
        slug={slug}
        findingId={selected}
        teamView={site.role == null}
        onClose={() => {
          setSelected(null);
        }}
      />
    </Stack>
  );
}

/** A mail's link names the software entry by its id only: its findings name it, once they are there. */
function linkedLabel(finding: Finding | undefined): string {
  return finding ? [finding.software.product, displayVersion(finding.software.version)].join(" ") : "one software entry";
}

/** The findings by software entry: what an update of each would resolve. */
function SoftwareGroups({
  groups,
  isPending,
  error,
  onOpen,
  onTriage,
}: {
  groups: Schemas["SoftwareGroupPage"] | undefined;
  isPending: boolean;
  error: Error | null;
  onOpen: (group: Schemas["SoftwareGroupOut"]) => void;
  /** For those who may triage: a status for all open findings of an entry. */
  onTriage?: (group: Schemas["SoftwareGroupOut"]) => void;
}): JSX.Element {
  return (
    <>
      <QueryState isPending={isPending} error={error} />
      {groups && (
        <>
          <Text size="sm" c="dimmed">
            {groups.total.toLocaleString("en")} software entries with matching findings. Updating one to the version
            shown resolves its findings that name a fix.
          </Text>
          <div className="table-scroll">
            <Table striped highlightOnHover verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Software</Table.Th>
                  <Table.Th>Installations</Table.Th>
                  <Table.Th>Findings</Table.Th>
                  <Table.Th>Update to</Table.Th>
                  <Table.Th>Exposure</Table.Th>
                  {onTriage && <Table.Th>Triage</Table.Th>}
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {groups.items.map((group) => (
                  <Table.Tr
                    key={group.software.id}
                    className="clickable-row"
                    onClick={() => {
                      onOpen(group);
                    }}
                  >
                    <Table.Td>
                      <Text size="sm" fw={600} className="plain-text">
                        {group.software.product}
                      </Text>
                      <Text size="xs" c="dimmed" className="plain-text">
                        {displayVersion(group.software.version)} · {group.software.platform || "platform unknown"}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm">{group.software.installations?.toLocaleString("en") ?? "–"}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4} wrap="nowrap">
                        <Text size="sm" fw={600} mr={4}>
                          {group.findings.toLocaleString("en")}
                        </Text>
                        {PRIORITIES.map((p) => {
                          const count = group[p.toLowerCase() as "p1" | "p2" | "p3" | "p4"];
                          return count > 0 ? (
                            <Badge
                              key={p}
                              size="sm"
                              variant={p === group.priority ? "filled" : "light"}
                              color={PRIORITY_COLORS[p]}
                            >
                              {count.toLocaleString("en")} {p}
                            </Badge>
                          ) : null;
                        })}
                        {group.kev > 0 && (
                          <Badge size="sm" variant="outline" color="red">
                            {group.kev.toLocaleString("en")} KEV
                          </Badge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" className="plain-text">
                        {group.update_to ? `${displayVersion(group.update_to)} or later` : "no fix named"}
                      </Text>
                      {group.update_to && group.without_fix > 0 && (
                        <Text size="xs" c="dimmed">
                          {group.without_fix.toLocaleString("en")} name no fix
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      {group.software.exposure && (
                        <Badge variant="light" color={EXPOSURE_COLORS[group.software.exposure] ?? "gray"}>
                          {group.software.exposure}
                        </Badge>
                      )}
                    </Table.Td>
                    {onTriage && (
                      <Table.Td>
                        <Button
                          size="xs"
                          variant="light"
                          onClick={(event) => {
                            event.stopPropagation();
                            onTriage(group);
                          }}
                        >
                          Set status
                        </Button>
                      </Table.Td>
                    )}
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </div>
          {groups.total === 0 && (
            <Alert variant="light" color="gray">
              No findings match the filters.
            </Alert>
          )}
        </>
      )}
    </>
  );
}
