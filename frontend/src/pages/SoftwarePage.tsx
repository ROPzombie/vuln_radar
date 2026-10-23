import { Alert, Badge, Checkbox, Group, Pagination, Select, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconSearch } from "@tabler/icons-react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, unwrap } from "../api/client";
import { sessionQuery } from "../api/session";
import { QueryState } from "../components/QueryState";
import { formatDateTime } from "../lib/format";
import { ImportSummary } from "./SiteRapid7";

const PAGE_SIZE = 100;
const EXPOSURE_COLORS: Record<string, string> = {
  "internet-facing": "red",
  dmz: "orange",
  internal: "blue",
  unknown: "gray",
};
const KINDS = [
  { value: "all", label: "Software and operating systems" },
  { value: "software", label: "Software only" },
  { value: "os", label: "Operating systems only" },
];

interface Filters {
  q: string;
  platform: string | null;
  exposure: string | null;
  team: string | null;
  kind: string;
  unassigned: boolean;
}

const NO_FILTERS: Filters = { q: "", platform: null, exposure: null, team: null, kind: "all", unassigned: false };

/** "Ubuntu" + "Linux" -> "Ubuntu Linux": Rapid7 splits an OS name into vendor and product (as platforms do). */
function osName(vendor: string, product: string): string {
  if (!vendor || product.toLowerCase().startsWith(vendor.toLowerCase())) return product;
  if (vendor.toLowerCase().includes(product.toLowerCase())) return vendor;
  return `${vendor} ${product}`;
}

export function SoftwarePage(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const sites = session?.sites ?? [];
  const [siteSlug, setSiteSlug] = useState<string | null>(null);
  const site = sites.find((s) => s.slug === siteSlug) ?? sites[0];
  const slug = site?.slug ?? "";
  // A role in the whole site (or admin): everything, including software no team owns.
  const wholeSite = site?.role != null;
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [page, setPage] = useState(1);
  const [q] = useDebouncedValue(filters.q, 300);

  function update(change: Partial<Filters>): void {
    setFilters({ ...filters, ...change });
    setPage(1);
  }

  const summary = useQuery({
    queryKey: ["sites", slug, "software", "summary"],
    queryFn: async () =>
      unwrap(await api.GET("/api/sites/{slug}/software/summary", { params: { path: { slug } } })),
    enabled: slug !== "",
  });
  const siteTeams = useQuery({
    queryKey: ["sites", slug, "teams"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/teams", { params: { path: { slug } } })),
    enabled: slug !== "",
  });
  const query = {
    q: q || undefined,
    platform: filters.platform ?? undefined,
    exposure: filters.exposure ?? undefined,
    team: filters.team ?? undefined,
    unassigned: filters.unassigned || undefined,
    os: filters.kind === "all" ? undefined : filters.kind === "os",
    limit: PAGE_SIZE,
    offset: (page - 1) * PAGE_SIZE,
  };
  const software = useQuery({
    queryKey: ["sites", slug, "software", query],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/software", { params: { path: { slug }, query } })),
    enabled: slug !== "",
    placeholderData: keepPreviousData,
  });

  if (!site) {
    return (
      <Stack gap="lg">
        <Title order={2}>Software</Title>
        <Alert variant="light" color="gray">
          You are not a member of any site or team yet.
        </Alert>
      </Stack>
    );
  }

  const pages = Math.max(1, Math.ceil((software.data?.total ?? 0) / PAGE_SIZE));
  const empty = summary.data?.entries === 0 && !summary.data.last_import;

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-start">
        <Stack gap={4} maw={760}>
          <Title order={2}>Software</Title>
          <Text c="dimmed">
            What runs at {site.name}, without the machines: each entry is a version of a product on a platform, with the
            number of installations.
            {!wholeSite && " You see the software of your teams."}
          </Text>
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
      {summary.data && (
        <Stack gap="xs">
          <Text size="sm">
            {summary.data.entries.toLocaleString("en")} entries, {summary.data.installations.toLocaleString("en")}{" "}
            installations
            {summary.data.unassigned != null &&
              summary.data.unassigned > 0 &&
              `, ${summary.data.unassigned.toLocaleString("en")} entries no team owns yet`}
            .
          </Text>
          <ImportSummary record={summary.data.last_import} />
        </Stack>
      )}
      {empty && (
        <Alert variant="light" color="gray">
          No software yet. An admin chooses the site&apos;s Rapid7 asset groups under Sites; the next import (daily at
          05:00) fills it.
        </Alert>
      )}
      {!empty && (
        <>
          <Group gap="sm" align="flex-end">
            <TextInput
              label="Search"
              placeholder="Product, vendor or version"
              leftSection={<IconSearch size={14} />}
              value={filters.q}
              onChange={(e) => {
                update({ q: e.currentTarget.value });
              }}
              w={260}
            />
            <Select
              label="Platform"
              placeholder="All"
              clearable
              searchable
              data={(summary.data?.platforms ?? []).map((p) => ({
                value: p.name,
                label: `${p.name || "unknown"} (${p.entries.toLocaleString("en")})`,
              }))}
              value={filters.platform}
              onChange={(value) => {
                update({ platform: value });
              }}
              w={280}
            />
            <Select
              label="Exposure"
              placeholder="All"
              clearable
              data={(summary.data?.exposures ?? []).map((e) => ({ value: e.name, label: `${e.name} (${e.entries})` }))}
              value={filters.exposure}
              onChange={(value) => {
                update({ exposure: value });
              }}
              w={190}
            />
            <Select
              label="Team"
              placeholder="All"
              clearable
              data={(siteTeams.data ?? []).map((t) => ({ value: t.slug, label: t.name }))}
              value={filters.team}
              onChange={(value) => {
                update({ team: value, unassigned: false });
              }}
              w={190}
            />
            <Select
              label="Kind"
              data={KINDS}
              value={filters.kind}
              allowDeselect={false}
              onChange={(value) => {
                update({ kind: value ?? "all" });
              }}
              w={250}
            />
            {wholeSite && (
              <Checkbox
                label="Only software no team owns"
                checked={filters.unassigned}
                onChange={(e) => {
                  update({ unassigned: e.currentTarget.checked, team: null });
                }}
                mb={8}
              />
            )}
          </Group>
          <QueryState isPending={software.isPending} error={software.error} />
          {software.data && (
            <>
              <Text size="sm" c="dimmed">
                {software.data.total.toLocaleString("en")} matching entries
              </Text>
              <div className="table-scroll">
                <Table striped verticalSpacing="xs">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Software</Table.Th>
                      <Table.Th>Version</Table.Th>
                      <Table.Th>Platform</Table.Th>
                      <Table.Th>Exposure</Table.Th>
                      <Table.Th>Installations</Table.Th>
                      <Table.Th>Teams</Table.Th>
                      <Table.Th>Last seen</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {software.data.items.map((entry) => (
                      <Table.Tr key={entry.id}>
                        <Table.Td>
                          <Group gap={6} wrap="nowrap">
                            <Text size="sm" fw={600} className="plain-text">
                              {entry.is_os ? osName(entry.vendor, entry.product) : entry.product}
                            </Text>
                            {entry.is_os && (
                              <Badge size="xs" variant="outline">
                                OS
                              </Badge>
                            )}
                          </Group>
                          <Text size="xs" c="dimmed" className="plain-text">
                            {[entry.vendor, entry.type].filter(Boolean).join(" · ")}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="sm" className="plain-text">
                            {entry.version}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="sm">{entry.platform || "unknown"}</Text>
                          {entry.os_type && (
                            <Text size="xs" c="dimmed">
                              {entry.os_type}
                            </Text>
                          )}
                        </Table.Td>
                        <Table.Td>
                          <Badge variant="light" color={EXPOSURE_COLORS[entry.exposure] ?? "gray"}>
                            {entry.exposure}
                          </Badge>
                        </Table.Td>
                        <Table.Td>{entry.installations.toLocaleString("en")}</Table.Td>
                        <Table.Td>
                          <Group gap={4}>
                            {entry.teams.map((team) => (
                              <Badge key={team.slug} variant="light" color="teal">
                                {team.name}: {team.installations}
                              </Badge>
                            ))}
                          </Group>
                        </Table.Td>
                        <Table.Td>
                          <Text size="sm">{formatDateTime(entry.last_seen)}</Text>
                          {entry.missing_runs > 0 && (
                            <Text size="xs" c="orange">
                              missing from the last {entry.missing_runs === 1 ? "import" : `${entry.missing_runs} imports`}
                            </Text>
                          )}
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </div>
              {pages > 1 && <Pagination total={pages} value={page} onChange={setPage} />}
            </>
          )}
        </>
      )}
    </Stack>
  );
}
