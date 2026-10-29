import { Button, Group, Modal, Select, Stack, Text } from "@mantine/core";
import { IconPlus } from "@tabler/icons-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../api/client";
import { searchProducts } from "../api/products";
import { sessionQuery } from "../api/session";
import { AddSoftwareForm } from "./AddSoftwareForm";

type Site = Schemas["SiteRoleOut"];

/** The names to start with. */
export interface Named {
  vendor: string;
  product: string;
  version: string;
}

/** The sites the caller adds software to: as analyst or owner of the site, or as analyst of one of its teams. */
export function addableSites(sites: Site[], exclude?: string): Site[] {
  return sites.filter(
    (site) =>
      site.slug !== exclude &&
      (site.role === "analyst" || site.role === "owner" || site.teams.some((team) => team.role === "analyst")),
  );
}

/**
 * "Add to site": the product of a lookup result or of a finding as software of one of the caller's sites, its
 * names filled in. Nothing for people who may not add software anywhere (or only in the site `exclude`).
 */
export function QuickAdd({
  vendor,
  product,
  version = "",
  exclude,
  label = "Add to site",
}: {
  vendor: string;
  product: string;
  version?: string;
  /** The site the product is listed in already (a finding's). */
  exclude?: string;
  label?: string;
}): JSX.Element | null {
  const { data: session } = useQuery(sessionQuery);
  const sites = addableSites(session?.sites ?? [], exclude);
  const [opened, setOpened] = useState(false);
  if (sites.length === 0 || product.trim() === "") return null;
  return (
    <>
      <Button
        variant="subtle"
        size="compact-xs"
        leftSection={<IconPlus size={14} />}
        onClick={() => {
          setOpened(true);
        }}
      >
        {label}
      </Button>
      {opened && (
        <QuickAddDialog
          sites={sites}
          initial={{ vendor, product, version }}
          onClose={() => {
            setOpened(false);
          }}
        />
      )}
    </>
  );
}

function QuickAddDialog({
  sites,
  initial,
  onClose,
}: {
  sites: Site[];
  initial: Named;
  onClose: () => void;
}): JSX.Element {
  const queryClient = useQueryClient();
  const [slug, setSlug] = useState(sites[0]?.slug ?? "");
  const site = sites.find((s) => s.slug === slug) ?? sites[0];
  // The site's analysts and owners add software for any team; analysts of teams for theirs (as SoftwarePage).
  const siteAnalyst = site?.role === "analyst" || site?.role === "owner";
  const analystTeams = (site?.teams ?? []).filter((team) => team.role === "analyst");
  const siteTeams = useQuery({
    queryKey: ["sites", slug, "teams"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/teams", { params: { path: { slug } } })),
    enabled: slug !== "" && siteAnalyst,
  });
  const summary = useQuery({
    queryKey: ["sites", slug, "software", "summary"],
    queryFn: async () =>
      unwrap(await api.GET("/api/sites/{slug}/software/summary", { params: { path: { slug } } })),
    enabled: slug !== "",
  });
  const [outcome, setOutcome] = useState<string | null>(null);
  const teams = siteAnalyst ? (siteTeams.data ?? []) : analystTeams;
  const platforms = (summary.data?.platforms ?? []).map((p) => p.name).filter(Boolean);

  async function add(body: Schemas["SoftwareAddIn"]): Promise<void> {
    const result = unwrap(await api.POST("/api/sites/{slug}/software", { params: { path: { slug } }, body }));
    const known = result.existing > 0 ? `; ${result.existing.toLocaleString("en")} listed already, now also yours` : "";
    setOutcome(
      `${result.added.toLocaleString("en")} added to ${site?.name ?? slug}${known}. Their findings follow within minutes.`,
    );
    await queryClient.invalidateQueries({ queryKey: ["sites", slug, "software"] });
  }

  return (
    <Modal
      opened
      onClose={onClose}
      title={`Add ${[initial.vendor, initial.product].filter(Boolean).join(" ")}`}
      size="lg"
    >
      {outcome ? (
        <Stack gap="md">
          <Text>{outcome}</Text>
          <Group>
            <Button onClick={onClose}>Close</Button>
          </Group>
        </Stack>
      ) : (
        <Stack gap="md">
          {sites.length > 1 && (
            <Select
              label="Site"
              data={sites.map((s) => ({ value: s.slug, label: s.name }))}
              value={slug}
              allowDeselect={false}
              onChange={(value) => {
                if (value) setSlug(value);
              }}
            />
          )}
          <AddSoftwareForm
            key={slug}
            teams={teams}
            needsTeam={!siteAnalyst}
            platforms={platforms}
            initial={initial}
            findProducts={searchProducts}
            onSubmit={add}
          />
        </Stack>
      )}
    </Modal>
  );
}
