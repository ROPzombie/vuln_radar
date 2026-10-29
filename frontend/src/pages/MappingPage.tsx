import {
  Alert,
  Anchor,
  Badge,
  Button,
  Checkbox,
  Group,
  Modal,
  Pagination,
  Radio,
  SegmentedControl,
  Select,
  Stack,
  Table,
  Tabs,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { IconSearch } from "@tabler/icons-react";
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type JSX, useState } from "react";

import { api, ensureOk, unwrap } from "../api/client";
import { sessionQuery } from "../api/session";
import { QueryState } from "../components/QueryState";
import { formatDateTime } from "../lib/format";
import {
  describeProductKey,
  type Gap,
  mayDecide,
  type Product,
  productId,
  productName,
  type Rule,
  searchFor,
  type Unmapped,
  watchKey,
} from "../lib/identity";

const PAGE_SIZE = 100;

type RuleBody = {
  vendor: string;
  product: string;
  any_version: boolean;
  action: "map" | "ignore";
  keys: string[];
  shown_vendor: string;
  shown_product: string;
};

/** Create (or replace) a rule; the site's matching follows by itself. */
function useCreateRule(slug: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: RuleBody) =>
      unwrap(await api.POST("/api/sites/{slug}/identity/rules", { params: { path: { slug } }, body })),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["sites", slug, "identity"] });
    },
  });
}

export function MappingPage(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const sites = session?.sites ?? [];
  const [siteSlug, setSiteSlug] = useState<string | null>(null);
  const site = sites.find((s) => s.slug === siteSlug) ?? sites[0];
  const slug = site?.slug ?? "";
  const deciding = mayDecide(site, session?.user.is_admin ?? false);

  if (!site) {
    return (
      <Stack gap="lg">
        <Title order={2}>Mapping review</Title>
        <Alert variant="light" color="gray">
          You are not a member of any site or team yet.
        </Alert>
      </Stack>
    );
  }

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-start">
        <Stack gap={4} maw={760}>
          <Title order={2}>Mapping review</Title>
          <Text c="dimmed">Unmapped entries</Text>
        </Stack>
        {sites.length > 1 && (
          <Select
            label="Site"
            data={sites.map((s) => ({ value: s.slug, label: s.name }))}
            value={slug}
            allowDeselect={false}
            onChange={setSiteSlug}
            w={240}
          />
        )}
      </Group>
      <Tabs defaultValue="unmapped" keepMounted={false}>
        <Tabs.List>
          <Tabs.Tab value="unmapped">Unmapped entries</Tabs.Tab>
          <Tabs.Tab value="gaps">Rapid7 finds, radar doesn&apos;t</Tabs.Tab>
          <Tabs.Tab value="rules">Rules</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="unmapped" pt="md">
          <UnmappedView key={slug} slug={slug} />
        </Tabs.Panel>
        <Tabs.Panel value="gaps" pt="md">
          <GapsView key={slug} slug={slug} />
        </Tabs.Panel>
        <Tabs.Panel value="rules" pt="md">
          <RulesView key={slug} slug={slug} deciding={deciding} />
        </Tabs.Panel>
      </Tabs>
    </Stack>
  );
}

function UnmappedView({ slug }: { slug: string }): JSX.Element {
  const [search, setSearch] = useState("");
  const [q] = useDebouncedValue(search, 300);
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [mapping, setMapping] = useState<Unmapped | null>(null);
  const create = useCreateRule(slug);
  const query = { q: q || undefined, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE };
  const unmapped = useQuery({
    queryKey: ["sites", slug, "identity", "unmapped", query],
    queryFn: async () =>
      unwrap(await api.GET("/api/sites/{slug}/identity/unmapped", { params: { path: { slug }, query } })),
    placeholderData: keepPreviousData,
  });
  const items = unmapped.data?.items ?? [];
  const nameOf = (item: Unmapped): string => `${item.vendor}\u0000${item.product}`;
  const decidable = items.filter((item) => item.can_decide);
  const chosen = decidable.filter((item) => selected.has(nameOf(item)));

  async function ignore(list: Unmapped[]): Promise<void> {
    for (const item of list) {
      await create.mutateAsync({
        vendor: item.vendor,
        product: item.product,
        any_version: false,
        action: "ignore",
        keys: [],
        shown_vendor: item.shown_vendor,
        shown_product: item.shown_product,
      });
    }
    setSelected(new Set());
  }

  return (
    <Stack gap="sm">
      <Group gap="sm" align="flex-end">
        <TextInput
          label="Search"
          placeholder="Vendor or product"
          leftSection={<IconSearch size={14} />}
          value={search}
          onChange={(e) => {
            setSearch(e.currentTarget.value);
            setPage(1);
            setSelected(new Set());
          }}
          w={260}
        />
        <Button
          variant="light"
          disabled={chosen.length === 0}
          loading={create.isPending}
          onClick={() => {
            void ignore(chosen);
          }}
        >
          Ignore {chosen.length > 0 ? `${chosen.length.toString()} ` : ""}selected
        </Button>
      </Group>
      {create.error && (
        <Alert color="red" variant="light">
          {create.error.message}
        </Alert>
      )}
      <QueryState isPending={unmapped.isPending} error={unmapped.error} />
      {unmapped.data && (
        <>
          <Text size="sm" c="dimmed">
            {unmapped.data.total.toLocaleString("en")} unmapped names
          </Text>
          <div className="table-scroll">
            <Table striped verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th w={36}>
                    <Checkbox
                      aria-label="Select all on this page"
                      checked={decidable.length > 0 && chosen.length === decidable.length}
                      indeterminate={chosen.length > 0 && chosen.length < decidable.length}
                      disabled={decidable.length === 0}
                      onChange={(e) => {
                        setSelected(new Set(e.currentTarget.checked ? decidable.map(nameOf) : []));
                      }}
                    />
                  </Table.Th>
                  <Table.Th>Software</Table.Th>
                  <Table.Th>Entries</Table.Th>
                  <Table.Th>Installations</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {items.map((item) => (
                  <Table.Tr key={nameOf(item)}>
                    <Table.Td>
                      {item.can_decide && (
                        <Checkbox
                          aria-label="Select"
                          checked={selected.has(nameOf(item))}
                          onChange={(e) => {
                            const next = new Set(selected);
                            if (e.currentTarget.checked) next.add(nameOf(item));
                            else next.delete(nameOf(item));
                            setSelected(next);
                          }}
                        />
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" fw={600} className="plain-text">
                        {item.shown_product}
                      </Text>
                      <Text size="xs" c="dimmed" className="plain-text">
                        {item.shown_vendor || "no vendor"}
                      </Text>
                    </Table.Td>
                    <Table.Td>{item.entries.toLocaleString("en")}</Table.Td>
                    <Table.Td>{item.installations.toLocaleString("en")}</Table.Td>
                    <Table.Td>
                      {item.can_decide && (
                        <Group gap={6} wrap="nowrap">
                          <Button
                            size="xs"
                            variant="light"
                            onClick={() => {
                              setMapping(item);
                            }}
                          >
                            Map
                          </Button>
                          <Button
                            size="xs"
                            variant="subtle"
                            color="gray"
                            loading={create.isPending && create.variables.product === item.product}
                            onClick={() => {
                              void ignore([item]);
                            }}
                          >
                            Ignore
                          </Button>
                        </Group>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </div>
          {unmapped.data.total > PAGE_SIZE && (
            <Pagination
              total={Math.ceil(unmapped.data.total / PAGE_SIZE)}
              value={page}
              onChange={(value) => {
                setPage(value);
                setSelected(new Set());
              }}
            />
          )}
        </>
      )}
      {mapping && (
        <MapModal
          slug={slug}
          item={mapping}
          onClose={() => {
            setMapping(null);
          }}
        />
      )}
    </Stack>
  );
}

/**
 * Map a software name to a product of the vulnerability data, found by search; or to a product name to watch
 * for, which no CVE record names yet (Citrix's Workspace Environment Management).
 */
function MapModal({ slug, item, onClose }: { slug: string; item: Unmapped; onClose: () => void }): JSX.Element {
  const [mode, setMode] = useState<"data" | "watch">("data");
  // The product itself: its keys may hold blanks ("vp:microsoft:azure active directory").
  const [chosen, setChosen] = useState<Product | null>(null);
  const [watchVendor, setWatchVendor] = useState(item.shown_vendor);
  const [watchProduct, setWatchProduct] = useState(item.shown_product);
  const [anyVersion, setAnyVersion] = useState(false);
  const [search, setSearch] = useState(searchFor(item));
  const [q] = useDebouncedValue(search.trim(), 300);
  const create = useCreateRule(slug);
  const found = useQuery({
    queryKey: ["identity", "products", q],
    queryFn: async () => unwrap(await api.GET("/api/identity/products", { params: { query: { q } } })),
    enabled: mode === "data" && q.length >= 2,
  });
  const watching = watchVendor.trim() !== "" && watchProduct.trim() !== "";
  const keys = mode === "data" ? (chosen?.keys ?? null) : watching ? [watchKey(watchVendor, watchProduct)] : null;

  return (
    <Modal opened onClose={onClose} title={`Map ${item.shown_product}`} size="lg">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!keys) return;
          create.mutate(
            {
              vendor: item.vendor,
              product: item.product,
              any_version: anyVersion,
              action: "map",
              keys,
              shown_vendor: item.shown_vendor,
              shown_product: item.shown_product,
            },
            { onSuccess: onClose },
          );
        }}
      >
        <Stack gap="sm">
          <Text size="sm">
            Which product is <b className="plain-text">{item.shown_product}</b>
            {item.shown_vendor && (
              <>
                {" "}
                by <span className="plain-text">{item.shown_vendor}</span>
              </>
            )}
            ? The rule holds for all {item.entries.toLocaleString("en")} entries of this name in the site.
          </Text>
          <SegmentedControl
            value={mode}
            onChange={(value) => {
              setMode(value === "watch" ? "watch" : "data");
            }}
            data={[
              { value: "data", label: "Product in the CVE data" },
              { value: "watch", label: "Product name to watch for" },
            ]}
          />
          {mode === "data" ? (
            <>
              <TextInput
                label="Search the products of the vulnerability data"
                description="Every word must appear in the vendor or product name; remove words to widen the search."
                leftSection={<IconSearch size={14} />}
                value={search}
                onChange={(e) => {
                  setSearch(e.currentTarget.value);
                }}
              />
              <QueryState isPending={found.isFetching && !found.data} error={found.error} />
              <Radio.Group
                value={chosen ? productId(chosen) : null}
                onChange={(value) => {
                  setChosen(found.data?.find((option) => productId(option) === value) ?? null);
                }}
              >
                <Stack gap={6} mah={320} style={{ overflowY: "auto" }}>
                  {found.data?.length === 0 && (
                    <Text size="sm" c="dimmed">
                      No product matches every word. If no CVE record names the product yet, watch for its name.
                    </Text>
                  )}
                  {(found.data ?? []).map((option) => (
                    <Radio
                      key={productId(option)}
                      value={productId(option)}
                      label={
                        <Stack gap={0}>
                          <Text size="sm" className="plain-text">
                            {productName(option)}
                          </Text>
                          <Text size="xs" c="dimmed" className="plain-text">
                            {option.cves.toLocaleString("en")} CVEs · {option.keys.map(describeProductKey).join(", ")}
                          </Text>
                        </Stack>
                      }
                    />
                  ))}
                </Stack>
              </Radio.Group>
            </>
          ) : (
            <>
              <Text size="sm" c="dimmed">
                For a product no CVE record names yet. The entry leaves the list now and is matched as soon as a CVE
                record names the product. Vendor words (&quot;Inc.&quot;, &quot;Systems&quot;), bitness and language
                tags are evened out; the words of the product name must be the CVE record&apos;s.
              </Text>
              <Group grow align="flex-start">
                <TextInput
                  label="Vendor"
                  value={watchVendor}
                  onChange={(e) => {
                    setWatchVendor(e.currentTarget.value);
                  }}
                />
                <TextInput
                  label="Product"
                  description='As a CVE record would name it, e.g. without "Agent"'
                  value={watchProduct}
                  onChange={(e) => {
                    setWatchProduct(e.currentTarget.value);
                  }}
                />
              </Group>
            </>
          )}
          <Checkbox
            label="Also for other versions in the name (Java 8 Update 401, ... 411)"
            checked={anyVersion}
            onChange={(e) => {
              setAnyVersion(e.currentTarget.checked);
            }}
          />
          {create.error && (
            <Alert color="red" variant="light">
              {create.error.message}
            </Alert>
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={!keys} loading={create.isPending}>
              {mode === "data" ? "Map" : "Watch"}
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function GapsView({ slug }: { slug: string }): JSX.Element {
  const [mapping, setMapping] = useState<Gap | null>(null);
  const gaps = useQuery({
    queryKey: ["sites", slug, "identity", "gaps"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/identity/gaps", { params: { path: { slug } } })),
  });
  return (
    <Stack gap="sm">
      <QueryState isPending={gaps.isPending} error={gaps.error} />
      {gaps.data?.length === 0 && (
        <Alert variant="light" color="gray">
          Nothing to review: every CVE InsightVM finds here is either a finding or belongs to mapped software.
        </Alert>
      )}
      {gaps.data && gaps.data.length > 0 && (
        <div className="table-scroll">
          <Table striped verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Product</Table.Th>
                <Table.Th>CVEs</Table.Th>
                <Table.Th>Machines</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {gaps.data.map((gap) => (
                <Table.Tr key={`${gap.vendor}\u0000${gap.product}`}>
                  <Table.Td>
                    <Text size="sm" fw={600} className="plain-text">
                      {productName(gap)}
                    </Text>
                    <Text size="xs" c="dimmed" className="plain-text">
                      {gap.keys.map(describeProductKey).join(", ")}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{gap.cves.toLocaleString("en")}</Text>
                    <Group gap={6}>
                      {gap.examples.map((cve) => (
                        <Anchor
                          key={cve}
                          size="xs"
                          renderRoot={(props) => <Link to="/lookup" search={{ id: cve }} {...props} />}
                        >
                          {cve}
                        </Anchor>
                      ))}
                    </Group>
                  </Table.Td>
                  <Table.Td>{gap.machines.toLocaleString("en")}</Table.Td>
                  <Table.Td>
                    <Button
                      size="xs"
                      variant="light"
                      onClick={() => {
                        setMapping(gap);
                      }}
                    >
                      Map a name
                    </Button>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}
      {mapping && (
        <GapModal
          slug={slug}
          gap={mapping}
          onClose={() => {
            setMapping(null);
          }}
        />
      )}
    </Stack>
  );
}

/** Map one of the site's unmapped software names, found by search, to a product InsightVM finds CVEs of. */
function GapModal({ slug, gap, onClose }: { slug: string; gap: Gap; onClose: () => void }): JSX.Element {
  const [choice, setChoice] = useState<string | null>(null);
  const [search, setSearch] = useState(searchFor({ vendor: "", product: gap.product }));
  const [q] = useDebouncedValue(search.trim(), 300);
  const create = useCreateRule(slug);
  const query = { q: q || undefined, limit: 50 };
  const names = useQuery({
    queryKey: ["sites", slug, "identity", "unmapped", query],
    queryFn: async () =>
      unwrap(await api.GET("/api/sites/{slug}/identity/unmapped", { params: { path: { slug }, query } })),
  });
  const options = (names.data?.items ?? []).filter((item) => item.can_decide);
  const nameOf = (item: Unmapped): string => `${item.vendor}\u0000${item.product}`;
  return (
    <Modal opened onClose={onClose} title={`Map to ${productName(gap)}`} size="lg">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          const name = options.find((item) => nameOf(item) === choice);
          if (!name) return;
          create.mutate(
            {
              vendor: name.vendor,
              product: name.product,
              any_version: false,
              action: "map",
              keys: gap.keys,
              shown_vendor: name.shown_vendor,
              shown_product: name.shown_product,
            },
            { onSuccess: onClose },
          );
        }}
      >
        <Stack gap="sm">
          <Text size="sm">Which of the site&apos;s unmapped software names is this product?</Text>
          <TextInput
            label="Search the unmapped names"
            leftSection={<IconSearch size={14} />}
            value={search}
            onChange={(e) => {
              setSearch(e.currentTarget.value);
            }}
          />
          <QueryState isPending={names.isPending} error={names.error} />
          <Radio.Group value={choice} onChange={setChoice}>
            <Stack gap={6} mah={320} style={{ overflowY: "auto" }}>
              {names.data && options.length === 0 && (
                <Text size="sm" c="dimmed">
                  No unmapped name contains this text.
                </Text>
              )}
              {options.map((item) => (
                <Radio
                  key={nameOf(item)}
                  value={nameOf(item)}
                  label={
                    <Text size="sm" className="plain-text">
                      {productName(item)} ({item.installations.toLocaleString("en")} installations)
                    </Text>
                  }
                />
              ))}
            </Stack>
          </Radio.Group>
          {create.error && (
            <Alert color="red" variant="light">
              {create.error.message}
            </Alert>
          )}
          <Group justify="flex-end">
            <Button variant="default" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={choice === null} loading={create.isPending}>
              Map
            </Button>
          </Group>
        </Stack>
      </form>
    </Modal>
  );
}

function RulesView({ slug, deciding }: { slug: string; deciding: boolean }): JSX.Element {
  const queryClient = useQueryClient();
  const rules = useQuery({
    queryKey: ["sites", slug, "identity", "rules"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/identity/rules", { params: { path: { slug } } })),
  });
  const remove = useMutation({
    mutationFn: async (rule: Rule) => {
      ensureOk(
        await api.DELETE("/api/sites/{slug}/identity/rules/{rule_id}", {
          params: { path: { slug, rule_id: rule.id } },
        }),
      );
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["sites", slug, "identity"] });
    },
  });
  return (
    <Stack gap="sm">
      {remove.error && (
        <Alert color="red" variant="light">
          {remove.error.message}
        </Alert>
      )}
      <QueryState isPending={rules.isPending} error={rules.error} />
      {rules.data?.length === 0 && (
        <Alert variant="light" color="gray">
          No rules yet.
        </Alert>
      )}
      {rules.data && rules.data.length > 0 && (
        <div className="table-scroll">
          <Table striped verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Software name</Table.Th>
                <Table.Th>Decision</Table.Th>
                <Table.Th>By</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rules.data.map((rule) => (
                <Table.Tr key={rule.id}>
                  <Table.Td>
                    <Text size="sm" fw={600} className="plain-text">
                      {rule.shown_product || rule.product}
                    </Text>
                    <Text size="xs" c="dimmed" className="plain-text">
                      {[rule.shown_vendor, rule.any_version ? "every version in the name" : ""]
                        .filter(Boolean)
                        .join(" · ")}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {rule.action === "ignore" ? (
                      <Badge color="gray" variant="light">
                        ignored
                      </Badge>
                    ) : (
                      <Text size="sm" className="plain-text">
                        {rule.keys.map(describeProductKey).join(", ")}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{rule.created_by ?? "unknown"}</Text>
                    <Text size="xs" c="dimmed">
                      {formatDateTime(rule.created_at)}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {deciding && (
                      <Button
                        size="xs"
                        variant="subtle"
                        color="red"
                        loading={remove.isPending && remove.variables.id === rule.id}
                        onClick={() => {
                          remove.mutate(rule);
                        }}
                      >
                        Delete
                      </Button>
                    )}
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
