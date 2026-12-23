import { Anchor, Badge, Group, SegmentedControl, Select, Stack, Text, Title, Tooltip } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../api/client";
import { sessionQuery } from "../api/session";
import { ExternalLink } from "../components/ExternalLink";
import { QueryState } from "../components/QueryState";
import { formatDateTime } from "../lib/format";
import { formatPercent, severityColor } from "../lib/vulnerability";

type Item = Schemas["NewsItemOut"];

const WINDOWS = [
  { value: "24", label: "24 hours" },
  { value: "72", label: "3 days" },
  { value: "168", label: "7 days" },
  { value: "672", label: "4 weeks" },
];

/**
 * Whether an entry concerns a site: the site has open findings of its CVE, or software that carries the
 * story's name. A notice without a CVE concerns none.
 */
export function concerns(item: Item, site: string): boolean {
  return item.findings.some((f) => f.site === site) || (item.software ?? []).some((s) => s.site === site);
}

/**
 * What the IT security press and BSI write about, hourly: CVEs the sites name, BSI's notices, and stories
 * without a CVE that two sites or more tell about something in the caller's inventory. Three sites make
 * an announcement. A site chosen narrows it to what concerns that site.
 */
export function NewsPage(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const sites = session?.sites ?? [];
  const [hours, setHours] = useState("24");
  const [chosen, setSite] = useState<string | null>(null);
  // A site the caller no longer sees narrows nothing.
  const site = sites.some((s) => s.slug === chosen) ? chosen : null;
  const ofSite = (items: Item[]): Item[] => (site === null ? items : items.filter((item) => concerns(item, site)));
  const board = useQuery({
    queryKey: ["news", hours],
    queryFn: async () => unwrap(await api.GET("/api/news", { params: { query: { hours: Number(hours) } } })),
    refetchInterval: 15 * 60 * 1000,
  });
  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-end">
        <Title order={2}>News</Title>
        <Group gap="sm" align="flex-end">
          {sites.length > 0 && (
            <Select
              label="Site"
              placeholder="All news"
              clearable
              data={sites.map((s) => ({ value: s.slug, label: s.name }))}
              value={site}
              w={200}
              onChange={setSite}
            />
          )}
          <SegmentedControl data={WINDOWS} value={hours} onChange={setHours} />
        </Group>
      </Group>
      <QueryState isPending={board.isPending} error={board.error} />
      {board.data && (
        <>
          <Section title="Announcements" items={ofSite(board.data.announcements)} allSites={board.data.all_sites} />
          <Section title="Mentions" items={ofSite(board.data.mentions)} allSites={board.data.all_sites} compact />
        </>
      )}
    </Stack>
  );
}

function Section({
  title,
  items,
  allSites,
  compact = false,
}: {
  title: string;
  items: Item[];
  allSites: boolean;
  compact?: boolean;
}): JSX.Element {
  return (
    <Stack gap="sm">
      <Title order={3}>{title}</Title>
      {items.length === 0 && (
        <Text size="sm" c="dimmed">
          Nothing in this period.
        </Text>
      )}
      {items.map((item) => (
        <NewsItem key={item.key} item={item} allSites={allSites} compact={compact} />
      ))}
    </Stack>
  );
}

function NewsItem({ item, allSites, compact }: { item: Item; allSites: boolean; compact: boolean }): JSX.Element {
  const shown = compact ? item.articles.slice(0, 3) : item.articles;
  return (
    <Stack gap={4} className="news-item">
      <Group gap="xs" wrap="wrap">
        {item.cve_id ? (
          <Anchor fw={600} renderRoot={(props) => <Link to="/lookup" search={{ id: item.cve_id ?? "" }} {...props} />}>
            {item.cve_id}
          </Anchor>
        ) : item.kind === "story" ? (
          <Text fw={600}>{item.label}</Text>
        ) : (
          <Badge color="grape" variant="light">
            BSI notice
          </Badge>
        )}
        {item.kev && (
          <Badge color="red" variant="filled">
            CISA KEV
          </Badge>
        )}
        {item.cvss_score != null && (
          <Badge color={severityColor(item.cvss_severity)} variant="light">
            CVSS {item.cvss_score.toFixed(1)}
          </Badge>
        )}
        {item.epss != null && item.epss >= 0.1 && (
          <Badge color="orange" variant="light">
            EPSS {formatPercent(item.epss)}
          </Badge>
        )}
        <Inventory item={item} allSites={allSites} />
        <Text size="xs" c="dimmed">
          {item.sites.join(" · ")} · {formatDateTime(item.last_seen)}
        </Text>
      </Group>
      <Text className="plain-text" fw={item.kind === "notice" ? 600 : undefined}>
        {item.title}
      </Text>
      <Stack gap={0}>
        {shown.map((article) => (
          <Text key={`${article.feed}:${article.link}:${article.title}`} size="sm" className="plain-text">
            <Text span c="dimmed" size="sm">
              {article.site} ·{" "}
            </Text>
            {article.by_title && (
              <Tooltip label="Names no CVE: listed for its headline">
                <Text span c="dimmed" size="sm">
                  ≈{" "}
                </Text>
              </Tooltip>
            )}
            {article.link ? <ExternalLink href={article.link}>{article.title}</ExternalLink> : article.title}
          </Text>
        ))}
        {item.articles.length > shown.length && (
          <Text size="xs" c="dimmed">
            and {item.articles.length - shown.length} more
          </Text>
        )}
      </Stack>
    </Stack>
  );
}

/**
 * Our findings of the CVE, per site the caller sees; for admins, the absence is a fact too. A story has
 * no findings: its badge is the software that carries its name (the board shows a story only where
 * there is some).
 */
export function Inventory({ item, allSites }: { item: Item; allSites: boolean }): JSX.Element | null {
  if (item.kind === "notice") return null;
  if (item.kind === "story") {
    return (
      <>
        {(item.software ?? []).map((s) => (
          <Badge key={s.site} color="teal" variant="light">
            {s.name}: {s.entries} {s.entries === 1 ? "entry" : "entries"}
          </Badge>
        ))}
      </>
    );
  }
  if (item.findings.length === 0) {
    return allSites ? (
      <Badge color="gray" variant="outline">
        not in any inventory
      </Badge>
    ) : (
      <Badge color="gray" variant="outline">
        none in your sites
      </Badge>
    );
  }
  return (
    <>
      {item.findings.map((f) => (
        <Badge
          key={f.site}
          color="teal"
          variant="light"
          renderRoot={(props) => <Link to="/findings" search={{ site: f.site }} {...props} />}
        >
          {f.name}: {f.open}
        </Badge>
      ))}
    </>
  );
}
