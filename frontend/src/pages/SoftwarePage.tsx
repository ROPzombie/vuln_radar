import {
  Alert,
  Anchor,
  Badge,
  Button,
  Checkbox,
  Group,
  Modal,
  Pagination,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconFileImport, IconFilter, IconPencil, IconPlus, IconSearch, IconTrash } from "@tabler/icons-react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type JSX, useState } from "react";

import { api, ensureOk, type Schemas, unwrap } from "../api/client";
import { searchProducts } from "../api/products";
import { sessionQuery } from "../api/session";
import { AddSoftwareForm } from "../components/AddSoftwareForm";
import { ListImport } from "../components/ListImport";
import { NoiseFilter } from "../components/NoiseFilter";
import { QueryState } from "../components/QueryState";
import { today } from "../lib/findings";
import { formatDateTime } from "../lib/format";
import { ImportSummary } from "./SiteRapid7";

type Entry = Schemas["SoftwareOut"];
type SoftwareList = Schemas["SoftwareListOut"];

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
const ORIGINS: { value: Entry["origin"]; label: string }[] = [
  { value: "rapid7", label: "Rapid7" },
  { value: "file", label: "Lists from files" },
  { value: "manual", label: "Added by hand" },
];

interface Filters {
  q: string;
  platform: string | null;
  exposure: string | null;
  team: string | null;
  kind: string;
  origin: Entry["origin"] | null;
  unassigned: boolean;
}

const NO_FILTERS: Filters = {
  q: "",
  platform: null,
  exposure: null,
  team: null,
  kind: "all",
  origin: null,
  unassigned: false,
};

/** "Ubuntu" + "Linux" -> "Ubuntu Linux": Rapid7 splits an OS name into vendor and product (as platforms do). */
function osName(vendor: string, product: string): string {
  if (!vendor || product.toLowerCase().startsWith(vendor.toLowerCase())) return product;
  if (vendor.toLowerCase().includes(product.toLowerCase())) return vendor;
  return `${vendor} ${product}`;
}

/** What is being added, changed or removed in a dialog. */
type Dialog =
  | { kind: "add" }
  | { kind: "change"; entry: Entry }
  | { kind: "remove"; entry: Entry }
  | { kind: "import"; list?: SoftwareList }
  | { kind: "drop"; list: SoftwareList }
  | { kind: "noise" };

export function SoftwarePage(): JSX.Element {
  const queryClient = useQueryClient();
  const { data: session } = useQuery(sessionQuery);
  const sites = session?.sites ?? [];
  const [siteSlug, setSiteSlug] = useState<string | null>(null);
  const site = sites.find((s) => s.slug === siteSlug) ?? sites[0];
  const slug = site?.slug ?? "";
  // A role in the whole site (or admin): everything, including software no team owns.
  const wholeSite = site?.role != null;
  // The site's analysts and owners add software for any team; analysts of teams for theirs.
  const siteAnalyst = site?.role === "analyst" || site?.role === "owner";
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [page, setPage] = useState(1);
  const [q] = useDebouncedValue(filters.q, 300);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [outcome, setOutcome] = useState<string | null>(null);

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
  const lists = useQuery({
    queryKey: ["sites", slug, "software", "lists"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/lists", { params: { path: { slug } } })),
    enabled: slug !== "",
  });
  const noise = useQuery({
    queryKey: ["sites", slug, "software", "noise"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/noise", { params: { path: { slug } } })),
    enabled: slug !== "" && wholeSite && dialog?.kind === "noise",
  });
  const query = {
    q: q || undefined,
    platform: filters.platform ?? undefined,
    exposure: filters.exposure ?? undefined,
    team: filters.team ?? undefined,
    unassigned: filters.unassigned || undefined,
    os: filters.kind === "all" ? undefined : filters.kind === "os",
    origin: filters.origin ?? undefined,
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

  const analystTeams = site.teams.filter((t) => t.role === "analyst");
  const mayAdd = siteAnalyst || analystTeams.length > 0;
  const teamChoices = siteAnalyst ? (siteTeams.data ?? []) : analystTeams;
  const platforms = (summary.data?.platforms ?? []).map((p) => p.name).filter(Boolean);

  async function changed(message: string): Promise<void> {
    setDialog(null);
    setOutcome(message);
    await queryClient.invalidateQueries({ queryKey: ["sites", slug, "software"] });
  }

  async function add(body: Schemas["SoftwareAddIn"]): Promise<void> {
    const result = unwrap(await api.POST("/api/sites/{slug}/software", { params: { path: { slug } }, body }));
    const known = result.existing > 0 ? `; ${result.existing.toLocaleString("en")} listed already, now also yours` : "";
    await changed(`${result.added.toLocaleString("en")} added${known}. Their findings follow within minutes.`);
  }

  async function change(entry: Entry, body: Schemas["SoftwareAddIn"]): Promise<void> {
    const [changes] = body.entries;
    if (!changes) return;
    ensureOk(
      await api.PUT("/api/sites/{slug}/software/{software_id}", {
        params: { path: { slug, software_id: entry.id } },
        body: { ...changes, teams: body.teams },
      }),
    );
    await changed(`${changes.product} changed.`);
  }

  async function remove(entry: Entry): Promise<void> {
    ensureOk(
      await api.DELETE("/api/sites/{slug}/software/{software_id}", {
        params: { path: { slug, software_id: entry.id } },
      }),
    );
    await changed(`${entry.product} removed; its findings resolve with the next matching.`);
  }

  async function importList(body: Schemas["SoftwareListIn"]): Promise<void> {
    const result = unwrap(await api.POST("/api/sites/{slug}/lists", { params: { path: { slug } }, body }));
    const last = result.last_import;
    const counts = last ? `: ${last.added.toLocaleString("en")} new, ${last.replaced.toLocaleString("en")} updated, ${last.removed.toLocaleString("en")} removed` : "";
    await changed(`${result.name} imported, ${result.entries.toLocaleString("en")} entries${counts}.`);
  }

  async function saveNoise(kinds: { type: string; family: string }[]): Promise<void> {
    unwrap(await api.PUT("/api/sites/{slug}/noise", { params: { path: { slug } }, body: { kinds } }));
    await changed("Noise filter saved; the matching starting now applies it.");
  }

  async function dropList(list: SoftwareList): Promise<void> {
    ensureOk(
      await api.DELETE("/api/sites/{slug}/lists/{list_id}", { params: { path: { slug, list_id: list.id } } }),
    );
    await changed(`${list.name} removed; its findings resolve with the next matching.`);
  }

  const pages = Math.max(1, Math.ceil((software.data?.total ?? 0) / PAGE_SIZE));
  const empty = summary.data?.entries === 0 && !summary.data.last_import;
  const day = today();

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-start">
        <Stack gap={4} maw={760}>
          <Title order={2}>Software</Title>
          {!wholeSite && <Text c="dimmed">You see the software of your teams.</Text>}
        </Stack>
        <Group gap="sm" align="flex-end">
          {wholeSite && (
            <Button
              variant="subtle"
              leftSection={<IconFilter size={16} />}
              onClick={() => {
                setDialog({ kind: "noise" });
              }}
            >
              Noise filter
            </Button>
          )}
          {mayAdd && (
            <>
              <Button
                variant="light"
                leftSection={<IconPlus size={16} />}
                onClick={() => {
                  setDialog({ kind: "add" });
                }}
              >
                Add software
              </Button>
              <Button
                variant="light"
                leftSection={<IconFileImport size={16} />}
                onClick={() => {
                  setDialog({ kind: "import" });
                }}
              >
                Import a list
              </Button>
            </>
          )}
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
                setOutcome(null);
              }}
              w={240}
            />
          )}
        </Group>
      </Group>
      {outcome && (
        <Alert
          variant="light"
          color="teal"
          withCloseButton
          onClose={() => {
            setOutcome(null);
          }}
        >
          {outcome}
        </Alert>
      )}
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
      {(lists.data ?? []).length > 0 && (
        <Lists
          lists={lists.data ?? []}
          onImport={(list) => {
            setDialog({ kind: "import", list });
          }}
          onDrop={(list) => {
            setDialog({ kind: "drop", list });
          }}
        />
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
            <Select
              label="Source"
              placeholder="All"
              clearable
              data={ORIGINS}
              value={filters.origin}
              onChange={(value) => {
                update({ origin: ORIGINS.find((o) => o.value === value)?.value ?? null });
              }}
              w={190}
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
                      <Table.Th />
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
                            {entry.origin !== "rapid7" && (
                              <Badge size="xs" variant="light" color="grape" className="plain-text">
                                {entry.origin === "manual" ? "added by hand" : `list: ${entry.source}`}
                              </Badge>
                            )}
                            {entry.filtered && (
                              <Badge size="xs" variant="outline" color="gray">
                                noise filter
                              </Badge>
                            )}
                          </Group>
                          <Text size="xs" c="dimmed" className="plain-text">
                            {[entry.vendor, entry.type].filter(Boolean).join(" · ")}
                          </Text>
                          {entry.notes && (
                            <Text size="xs" c="dimmed" lineClamp={2} className="plain-text">
                              {entry.notes}
                            </Text>
                          )}
                        </Table.Td>
                        <Table.Td>
                          {entry.version ? (
                            <Text size="sm" className="plain-text">
                              {entry.version}
                            </Text>
                          ) : (
                            <Text size="sm" c="dimmed">
                              any version
                            </Text>
                          )}
                        </Table.Td>
                        <Table.Td>
                          <Text size="sm" className="plain-text">
                            {entry.platform || "unknown"}
                          </Text>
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
                          {entry.origin === "rapid7" || !entry.changed_at ? (
                            <Text size="sm">{formatDateTime(entry.last_seen)}</Text>
                          ) : (
                            <Text size="sm" className="plain-text">
                              {formatDateTime(entry.changed_at)}
                              {entry.changed_by && (
                                <Text span size="xs" c="dimmed">
                                  {" "}
                                  by {entry.changed_by}
                                </Text>
                              )}
                            </Text>
                          )}
                          {entry.missing_runs > 0 && (
                            <Text size="xs" c="orange">
                              missing from the last {entry.missing_runs === 1 ? "import" : `${entry.missing_runs} imports`}
                            </Text>
                          )}
                          {entry.review_by && (
                            <Text size="xs" c={entry.review_by <= day ? "orange" : "dimmed"}>
                              {entry.review_by <= day ? "to confirm: still in use?" : `confirm by ${entry.review_by}`}
                            </Text>
                          )}
                        </Table.Td>
                        <Table.Td>
                          <Group gap={4} wrap="nowrap">
                            <Anchor
                              size="xs"
                              renderRoot={(props) => (
                                <Link to="/findings" search={{ site: slug, software: entry.id }} {...props} />
                              )}
                            >
                              Findings
                            </Anchor>
                            {entry.may_change && (
                              <>
                                <Button
                                  size="compact-xs"
                                  variant="subtle"
                                  aria-label={`Change ${entry.product}`}
                                  onClick={() => {
                                    setDialog({ kind: "change", entry });
                                  }}
                                >
                                  <IconPencil size={14} />
                                </Button>
                                <Button
                                  size="compact-xs"
                                  variant="subtle"
                                  color="red"
                                  aria-label={`Remove ${entry.product}`}
                                  onClick={() => {
                                    setDialog({ kind: "remove", entry });
                                  }}
                                >
                                  <IconTrash size={14} />
                                </Button>
                              </>
                            )}
                          </Group>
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

      <Modal
        size="lg"
        opened={dialog?.kind === "add" || dialog?.kind === "change"}
        title={dialog?.kind === "change" ? "Change software added by hand" : "Add software Rapid7 does not see"}
        onClose={() => {
          setDialog(null);
        }}
      >
        {dialog?.kind === "add" && (
          <AddSoftwareForm
            teams={teamChoices}
            needsTeam={!siteAnalyst}
            platforms={platforms}
            findProducts={searchProducts}
            onSubmit={add}
          />
        )}
        {dialog?.kind === "change" && (
          <AddSoftwareForm
            teams={teamChoices}
            needsTeam={!siteAnalyst}
            platforms={platforms}
            entry={dialog.entry}
            findProducts={searchProducts}
            onSubmit={(body) => change(dialog.entry, body)}
          />
        )}
      </Modal>
      <Modal
        size="xl"
        opened={dialog?.kind === "import"}
        title="Import a list of software"
        onClose={() => {
          setDialog(null);
        }}
      >
        {dialog?.kind === "import" && (
          <ListImport
            teams={teamChoices}
            needsTeam={!siteAnalyst}
            lists={lists.data ?? []}
            initial={dialog.list ? { name: dialog.list.name, team: dialog.list.team?.slug ?? null } : undefined}
            onSubmit={importList}
          />
        )}
      </Modal>
      <Modal
        size="xl"
        opened={dialog?.kind === "noise"}
        title="Noise filter"
        onClose={() => {
          setDialog(null);
        }}
      >
        <QueryState isPending={noise.isPending} error={noise.error} />
        {dialog?.kind === "noise" && noise.data && (
          <NoiseFilter kinds={noise.data.kinds} mayChange={site.role === "owner"} onSave={saveNoise} />
        )}
      </Modal>
      <Modal
        opened={dialog?.kind === "remove" || dialog?.kind === "drop"}
        title="Remove"
        onClose={() => {
          setDialog(null);
        }}
      >
        {(dialog?.kind === "remove" || dialog?.kind === "drop") && (
          <Confirm
            question={
              dialog.kind === "remove"
                ? `Remove ${dialog.entry.vendor} ${dialog.entry.product} ${dialog.entry.version}? Its findings resolve with the next matching.`
                : `Remove the list "${dialog.list.name}" and its ${dialog.list.entries.toLocaleString("en")} entries? Their findings resolve with the next matching.`
            }
            onConfirm={() => (dialog.kind === "remove" ? remove(dialog.entry) : dropList(dialog.list))}
          />
        )}
      </Modal>
    </Stack>
  );
}

/** The site's lists from files, with their last import. */
function Lists({
  lists,
  onImport,
  onDrop,
}: {
  lists: SoftwareList[];
  onImport: (list: SoftwareList) => void;
  onDrop: (list: SoftwareList) => void;
}): JSX.Element {
  return (
    <Stack gap={4}>
      <Text fw={600} size="sm">
        Lists from files
      </Text>
      <div className="table-scroll">
        <Table verticalSpacing={4}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>List</Table.Th>
              <Table.Th>Team</Table.Th>
              <Table.Th>Entries</Table.Th>
              <Table.Th>Last import</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {lists.map((list) => (
              <Table.Tr key={list.id}>
                <Table.Td className="plain-text">{list.name}</Table.Td>
                <Table.Td>{list.team?.name ?? <Text c="dimmed">no team</Text>}</Table.Td>
                <Table.Td>{list.entries.toLocaleString("en")}</Table.Td>
                <Table.Td>
                  {list.last_import && (
                    <Text size="sm" className="plain-text">
                      {formatDateTime(list.last_import.started_at)}
                      {list.last_import.imported_by && ` by ${list.last_import.imported_by}`}:{" "}
                      {list.last_import.added.toLocaleString("en")} new, {list.last_import.removed.toLocaleString("en")}{" "}
                      removed
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  {list.may_change && (
                    <Group gap={4} wrap="nowrap">
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        onClick={() => {
                          onImport(list);
                        }}
                      >
                        Import again
                      </Button>
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        color="red"
                        onClick={() => {
                          onDrop(list);
                        }}
                      >
                        Remove
                      </Button>
                    </Group>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </div>
    </Stack>
  );
}

function Confirm({ question, onConfirm }: { question: string; onConfirm: () => Promise<void> }): JSX.Element {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <Stack gap="sm">
      <Text size="sm" className="plain-text">
        {question}
      </Text>
      {error && (
        <Alert variant="light" color="red">
          {error}
        </Alert>
      )}
      <Group>
        <Button
          color="red"
          loading={busy}
          onClick={() => {
            setBusy(true);
            setError(null);
            onConfirm()
              .catch((failure: unknown) => {
                setError(failure instanceof Error ? failure.message : "The request failed.");
              })
              .finally(() => {
                setBusy(false);
              });
          }}
        >
          Remove
        </Button>
      </Group>
    </Stack>
  );
}
