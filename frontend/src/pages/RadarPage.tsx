import {
  Alert,
  Anchor,
  Badge,
  Group,
  Paper,
  SegmentedControl,
  Select,
  Stack,
  Table,
  Text,
  Title,
  UnstyledButton,
} from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../api/client";
import { sessionQuery } from "../api/session";
import { FindingDrawer } from "../components/FindingDrawer";
import { QueryState } from "../components/QueryState";
import { SourceStatusBadge } from "../components/SourceStatusBadge";
import { describeChange, displayVersion, PRIORITY_COLORS, PRIORITY_LABELS, RAPID7_STATES } from "../lib/findings";
import { formatAge, formatDateTime } from "../lib/format";

export const sourcesQueryOptions = {
  queryKey: ["sources"],
  queryFn: async () => unwrap(await api.GET("/api/sources")),
  refetchInterval: 60_000,
};

type Radar = Schemas["RadarOut"];
type Entry = Schemas["RadarEntryOut"];
type News = Schemas["RadarFindingOut"];
type TeamNews = Schemas["RadarTeamOut"];

const WINDOWS = [
  { value: "24", label: "24 hours" },
  { value: "48", label: "48 hours" },
  { value: "72", label: "72 hours" },
  { value: "168", label: "7 days" },
];
const PRIORITIES = ["P1", "P2", "P3", "P4"] as const;
type Priority = (typeof PRIORITIES)[number];
/**
 * A tile narrows the list: to a priority, to CVEs in KEV or with a public exploit, to exposed software, to a fix
 * or a detection by Rapid7 named now, to CVEs the distribution has no fix for yet, or to those InsightVM cannot
 * detect yet.
 */
type Only = Priority | "kev" | "exposed" | "exploit" | "fix" | "no_fix" | "detected" | "no_check";

function shows(only: Only | null, news: News): boolean {
  if (only === null) return true;
  if (only === "kev") return news.kev;
  if (only === "exposed") return news.exposed;
  if (only === "exploit") return news.exploit;
  if (only === "no_fix") return news.no_fix;
  if (only === "fix" || only === "detected") return news.kind === only;
  if (only === "no_check") return news.rapid7 === "no_check";
  return news.priority === only;
}

/** A count by priority, as the API names them: p1 … p4. */
function byPriority(counts: Record<"p1" | "p2" | "p3" | "p4", number>, p: Priority): number {
  return counts[p.toLowerCase() as "p1" | "p2" | "p3" | "p4"];
}

/**
 * The news of a window, the digest's view live: findings new, back again, raised, with a fix or a detection by
 * Rapid7 named now; by software entry.
 */
export function RadarPage(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const sites = session?.sites ?? [];
  const [siteSlug, setSiteSlug] = useState<string | null>(null);
  const site = sites.find((s) => s.slug === siteSlug) ?? sites[0];
  const slug = site?.slug ?? "";
  const [hours, setHours] = useState("24");
  const [team, setTeam] = useState<string | null>(null);
  const [only, setOnly] = useState<Only | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const sources = useQuery(sourcesQueryOptions);
  const teams = useQuery({
    queryKey: ["sites", slug, "teams"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/teams", { params: { path: { slug } } })),
    enabled: slug !== "" && site?.role != null,
  });
  const radar = useQuery({
    queryKey: ["sites", slug, "findings", "radar", hours, team],
    queryFn: async () =>
      unwrap(
        await api.GET("/api/sites/{slug}/radar", {
          params: { path: { slug }, query: { hours: Number(hours), team: team ?? undefined } },
        }),
      ),
    enabled: slug !== "",
    refetchInterval: 60_000,
  });
  // Site members choose among the site's teams; someone in teams only, among theirs.
  const teamChoices = (site?.role == null ? site?.teams : teams.data) ?? [];

  return (
    <Stack gap="lg" maw={1200}>
      <Group justify="space-between" align="flex-end">
        <Stack gap={4}>
          <Title order={2}>Radar</Title>
          {site?.role == null && site && <Text c="dimmed">You see the news of your teams&apos; software.</Text>}
        </Stack>
        <Group gap="sm" align="flex-end">
          {sites.length > 1 && (
            <Select
              label="Site"
              data={sites.map((s) => ({ value: s.slug, label: s.name }))}
              value={slug}
              allowDeselect={false}
              w={200}
              onChange={(value) => {
                setSiteSlug(value);
                setTeam(null);
                setOnly(null);
              }}
            />
          )}
          {teamChoices.length > 0 && (
            <Select
              label="Team"
              placeholder={site?.role == null ? "All of your teams" : "All of the site"}
              clearable
              data={teamChoices.map((t) => ({ value: t.slug, label: t.name }))}
              value={team}
              w={200}
              onChange={setTeam}
            />
          )}
          <SegmentedControl data={WINDOWS} value={hours} onChange={setHours} />
        </Group>
      </Group>

      {!site && (
        <Alert variant="light" color="gray">
          You are not a member of any site or team yet.
        </Alert>
      )}
      <QueryState isPending={radar.isPending && slug !== ""} error={radar.error} />
      {radar.data && (
        <RadarView
          radar={radar.data}
          slug={slug}
          team={team}
          only={only}
          onOnly={setOnly}
          onTeam={team === null && teamChoices.length > 0 ? setTeam : null}
          onOpen={(id) => {
            setSelected(id);
          }}
        />
      )}

      <Stack gap="xs">
        <Title order={4}>Feeds</Title>
        <QueryState isPending={sources.isPending} error={sources.error} />
        <Group gap="sm">
          {sources.data?.map((source) => (
            <Paper key={source.name} withBorder p="xs" radius="md" miw={200}>
              <Group justify="space-between" gap="xs">
                <Text fw={600} size="sm">
                  {source.title}
                </Text>
                <Group gap={6} wrap="nowrap">
                  <Text size="xs" c="dimmed">
                    Status
                  </Text>
                  <SourceStatusBadge status={source.status} />
                </Group>
              </Group>
              <Text size="xs" c="dimmed" mt={4}>
                last success {formatAge(source.last_success_at)}
              </Text>
            </Paper>
          ))}
        </Group>
      </Stack>

      <FindingDrawer
        slug={slug}
        findingId={selected}
        teamView={site?.role == null}
        onClose={() => {
          setSelected(null);
        }}
      />
    </Stack>
  );
}

function RadarView({
  radar,
  slug,
  team,
  only,
  onOnly,
  onTeam,
  onOpen,
}: {
  radar: Radar;
  slug: string;
  /** The team chosen, whose news these are; the links to Findings keep it. */
  team: string | null;
  only: Only | null;
  onOnly: (only: Only | null) => void;
  /** Chooses a team; null while one is chosen, or where there is none to choose. */
  onTeam: ((team: string) => void) | null;
  onOpen: (findingId: string) => void;
}): JSX.Element {
  const tiles: { key: Only; label: string; count: number; color: string }[] = [
    ...PRIORITIES.map((p) => ({
      key: p,
      label: `${p} ${PRIORITY_LABELS[p] ?? ""}`,
      count: byPriority(radar, p),
      color: PRIORITY_COLORS[p] ?? "gray",
    })),
    { key: "kev", label: "in CISA KEV", count: radar.kev, color: "red" },
    { key: "exposed", label: "internet-facing or DMZ", count: radar.exposed, color: "red" },
    { key: "exploit", label: "public exploit", count: radar.exploit, color: "orange" },
    { key: "fix", label: "fix available", count: radar.fix, color: "blue" },
    { key: "no_fix", label: "no fix yet", count: radar.no_fix, color: "grape" },
    ...(radar.rapid7_loaded
      ? [
          {
            key: "detected" as const,
            label: "detected by Rapid7",
            count: radar.detected,
            color: RAPID7_STATES.detected?.color ?? "red",
          },
          { key: "no_check" as const, label: "no Rapid7 check yet", count: radar.no_check, color: "orange" },
        ]
      : []),
  ];
  const entries = radar.entries
    .map((entry) => ({ entry, news: entry.findings.filter((news) => shows(only, news)) }))
    .filter(({ news }) => news.length > 0);
  return (
    <Stack gap="md">
      <div className="radar-tiles">
        {tiles.map((tile) => (
          <UnstyledButton
            key={tile.key}
            aria-pressed={only === tile.key}
            onClick={() => {
              onOnly(only === tile.key ? null : tile.key);
            }}
          >
            <Paper withBorder p="sm" radius="md" bg={only === tile.key ? "var(--mantine-color-gray-1)" : undefined}>
              <Text size="xl" fw={700} c={tile.count > 0 ? tile.color : "dimmed"}>
                {tile.count.toLocaleString("en")}
              </Text>
              <Text size="xs" c="dimmed">
                {tile.label}
              </Text>
            </Paper>
          </UnstyledButton>
        ))}
        {/* Not a filter of the list below, which holds open findings: it leads to the resolved ones in Findings. */}
        <UnstyledButton
          renderRoot={(props) => (
            <Link
              to="/findings"
              search={{ site: slug, resolved: radar.since, team: team ?? undefined }}
              {...props}
            />
          )}
        >
          <Paper withBorder p="sm" radius="md">
            <Text size="xl" fw={700} c={radar.resolved > 0 ? "teal" : "dimmed"}>
              {radar.resolved.toLocaleString("en")}
            </Text>
            <Text size="xs" c="dimmed">
              resolved
            </Text>
          </Paper>
        </UnstyledButton>
      </div>
      {onTeam && radar.teams.length > 1 && <TeamTable teams={radar.teams} onTeam={onTeam} />}
      <Group justify="space-between">
        <Text size="sm" c="dimmed">
          News since {formatDateTime(radar.since)}
          {only !== null && " · narrowed by the tile; click it again for all"}
        </Text>
        <Anchor
          size="sm"
          renderRoot={(props) => (
            <Link to="/findings" search={{ site: slug, since: radar.since, team: team ?? undefined }} {...props} />
          )}
        >
          All of it in Findings
        </Anchor>
      </Group>
      {entries.length === 0 && (
        <Alert variant="light" color="gray">
          {only === null ? "Nothing new in this window." : "None of the news is of this kind."}
        </Alert>
      )}
      {entries.map(({ entry, news }) => (
        <EntryCard
          key={entry.source ?? entry.software.id ?? news[0]?.id}
          entry={entry}
          news={news}
          slug={slug}
          since={radar.since}
          onOpen={onOpen}
        />
      ))}
      {radar.more > 0 && (
        <Text size="sm" c="dimmed">
          {radar.more.toLocaleString("en")} more software entries with news: see Findings.
        </Text>
      )}
    </Stack>
  );
}

/** The news by team: the findings of the software each team owns; a team's name chooses it. */
function TeamTable({ teams, onTeam }: { teams: TeamNews[]; onTeam: (team: string) => void }): JSX.Element {
  return (
    <Paper withBorder p="sm" radius="md">
      <Text fw={600} size="sm">
        By team
      </Text>
      <Table verticalSpacing={4} mt="xs">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Team</Table.Th>
            {PRIORITIES.map((p) => (
              <Table.Th key={p} ta="right">
                {p}
              </Table.Th>
            ))}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {teams.map((t) => {
            const team = t.slug;
            return (
              <Table.Tr key={team ?? ""}>
                <Table.Td>
                  {team === null ? (
                    <Text size="sm" c="dimmed">
                      {t.name}
                    </Text>
                  ) : (
                    <Anchor
                      size="sm"
                      onClick={() => {
                        onTeam(team);
                      }}
                    >
                      {t.name}
                    </Anchor>
                  )}
                </Table.Td>
                {PRIORITIES.map((p) => (
                  <Table.Td key={p} ta="right">
                    <Text size="sm" c={byPriority(t, p) > 0 ? PRIORITY_COLORS[p] : "dimmed"}>
                      {byPriority(t, p).toLocaleString("en")}
                    </Text>
                  </Table.Td>
                ))}
              </Table.Tr>
            );
          })}
        </Table.Tbody>
      </Table>
    </Paper>
  );
}

/** CVEs of an entry listed at once, as in the digest; a click shows the others. */
const LISTED = 5;

/** An entry's news, each CVE with what changed: the most urgent first, the others on a click. */
export function EntryNews({ news, onOpen }: { news: News[]; onOpen: (findingId: string) => void }): JSX.Element {
  const [all, setAll] = useState(false);
  const hidden = news.length - LISTED;
  const listed = all ? news : news.slice(0, LISTED);
  return (
    <Stack gap={4} mt="xs">
      {listed.map((item) => (
        <Group key={item.id} gap="xs" wrap="nowrap" align="flex-start">
          <Badge size="sm" color={PRIORITY_COLORS[item.priority]} variant="light" miw={34}>
            {item.priority}
          </Badge>
          <Stack gap={0}>
            <Group gap="xs">
              <Anchor
                size="sm"
                fw={600}
                onClick={() => {
                  onOpen(item.id);
                }}
              >
                {item.vuln_id}
              </Anchor>
              <Text size="sm">{describeChange(item.kind, item.previous)}</Text>
              {item.kev && (
                <Badge size="xs" color="red" variant="filled">
                  KEV
                </Badge>
              )}
              {item.exploit && (
                <Badge size="xs" color="orange" variant="light">
                  public exploit
                </Badge>
              )}
              {item.no_fix && (
                <Badge size="xs" color="grape" variant="light">
                  no fix yet
                </Badge>
              )}
              {item.rapid7 === "no_check" && (
                <Badge size="xs" color="orange" variant="light">
                  no Rapid7 check
                </Badge>
              )}
            </Group>
            <Text size="xs" c="dimmed" lineClamp={1} className="plain-text">
              {[item.priority_reason, item.title].filter(Boolean).join(" · ")}
            </Text>
          </Stack>
        </Group>
      ))}
      {hidden > 0 && (
        <Anchor
          component="button"
          type="button"
          size="xs"
          style={{ alignSelf: "flex-start" }}
          aria-expanded={all}
          onClick={() => {
            setAll(!all);
          }}
        >
          {all ? "Show fewer" : `Show ${hidden.toLocaleString("en")} more`}
        </Anchor>
      )}
    </Stack>
  );
}

/** A software entry with its news: what to update to, and each CVE with what changed. */
function EntryCard({
  entry,
  news,
  slug,
  since,
  onOpen,
}: {
  entry: Entry;
  news: News[];
  slug: string;
  since: string;
  onOpen: (findingId: string) => void;
}): JSX.Element {
  const software = entry.software;
  const counts = PRIORITIES.map((p) => [p, byPriority(entry, p)] as const);
  const fix = entry.update_to
    ? `update to ${displayVersion(entry.update_to)}${entry.advisories.length ? ` (${entry.advisories.join(", ")})` : ""}`
    : entry.no_fix
      ? "no fix yet"
      : null;
  return (
    <Paper withBorder p="sm" radius="md">
      <Group justify="space-between" align="flex-start">
        <Stack gap={2}>
          <Text fw={600} className="plain-text">
            {software.product} {displayVersion(software.version)}
          </Text>
          <Text size="xs" c="dimmed" className="plain-text">
            {[
              software.vendor,
              software.platform || "platform unknown",
              entry.packages > 1 && `${entry.packages.toLocaleString("en")} packages`,
              software.exposure,
              software.installations != null && `${software.installations.toLocaleString("en")} installations`,
            ]
              .filter(Boolean)
              .join(" · ")}
          </Text>
          {software.teams.length > 0 && (
            <Group gap={4}>
              {software.teams.map((t) => (
                <Badge key={t.slug} size="xs" variant="light" color="teal">
                  {t.name}
                </Badge>
              ))}
            </Group>
          )}
        </Stack>
        <Stack gap={4} align="flex-end">
          <Group gap={4}>
            {counts.map(([p, count]) =>
              count > 0 ? (
                <Badge key={p} size="sm" color={PRIORITY_COLORS[p]} variant={p === entry.priority ? "filled" : "light"}>
                  {count.toLocaleString("en")} {p}
                </Badge>
              ) : null,
            )}
          </Group>
          {fix && (
            <Text size="sm" className="plain-text">
              {fix}
            </Text>
          )}
        </Stack>
      </Group>
      <EntryNews news={news} onOpen={onOpen} />
      {(software.id || entry.source) &&
        (entry.more > 0 || news.length < entry.findings.length || news.length > 1 || entry.packages > 1) && (
          <Anchor
            size="xs"
            mt="xs"
            renderRoot={(props) => (
              <Link
                to="/findings"
                search={
                  entry.source
                    ? { site: slug, source: entry.source, since }
                    : { site: slug, software: software.id ?? undefined, since }
                }
                {...props}
              />
            )}
          >
            {entry.more > 0
              ? `all ${(entry.findings.length + entry.more).toLocaleString("en")} of its news in Findings`
              : "all of its news in Findings"}
          </Anchor>
        )}
    </Paper>
  );
}
