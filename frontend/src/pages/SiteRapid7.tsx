import { Alert, Badge, Button, Group, MultiSelect, Stack, Text } from "@mantine/core";
import { useDebouncedValue } from "@mantine/hooks";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../api/client";
import { QueryState } from "../components/QueryState";
import { formatDateTime } from "../lib/format";
import { rapid7GroupsQuery } from "./admin/Rapid7Page";

type Site = Schemas["SiteOut"];
type Import = Schemas["ImportOut"];

export function siteRapid7Query(slug: string) {
  return {
    queryKey: ["sites", slug, "rapid7"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/rapid7", { params: { path: { slug } } })),
  };
}

/** The last import of a site, in one or two lines. */
export function ImportSummary({ record }: { record: Import | null | undefined }): JSX.Element {
  if (!record) {
    return <Text c="dimmed">Not imported yet.</Text>;
  }
  return (
    <Stack gap={4}>
      <Text size="sm">
        Last import {formatDateTime(record.started_at)}:{" "}
        <Badge variant="light" color={record.status === "done" ? "green" : "red"}>
          {record.status}
        </Badge>{" "}
        {record.machines.toLocaleString("en")} machines ({record.machines_with_software.toLocaleString("en")} with a
        software list), {record.entries.toLocaleString("en")} entries, {record.added} new, {record.removed} removed
        {record.is_baseline ? " (baseline: no alerts for what it found)" : ""}.
      </Text>
      {record.message && (
        <Alert variant="light" color="red" className="plain-text">
          {record.message}
        </Alert>
      )}
    </Stack>
  );
}

/** For admins: the Rapid7 asset groups whose machines make up a site, with a preview. */
export function SiteRapid7({ site }: { site: Site }): JSX.Element {
  const queryClient = useQueryClient();
  const current = useQuery(siteRapid7Query(site.slug));
  const groups = useQuery(rapid7GroupsQuery);
  const [edited, setEdited] = useState<string[] | null>(null);
  const selected = edited ?? current.data?.groups ?? [];
  const [debounced] = useDebouncedValue(selected, 300);
  const preview = useQuery({
    queryKey: ["rapid7", "preview", site.slug, debounced],
    queryFn: async () =>
      unwrap(await api.POST("/api/rapid7/preview", { body: { groups: debounced, site: site.slug } })),
    enabled: debounced.length > 0,
  });
  const save = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT("/api/sites/{slug}/rapid7", { params: { path: { slug: site.slug } }, body: { groups: selected } }),
      ),
    onSuccess: () => {
      setEdited(null);
      void queryClient.invalidateQueries({ queryKey: ["sites", site.slug] });
      void queryClient.invalidateQueries({ queryKey: rapid7GroupsQuery.queryKey });
    },
  });

  const options = (groups.data ?? []).map((group) => ({
    value: group.name,
    label: `${group.name} (${group.machines.toLocaleString("en")})`,
  }));

  return (
    <Stack gap="md">
      <Text size="sm" c="dimmed">
        The machines in these asset groups make up the site. Their software comes in, the machines themselves do not.
        Changes take effect at the next import (05:00, or Sync now under Rapid7 import).
      </Text>
      <QueryState isPending={current.isPending || groups.isPending} error={current.error ?? groups.error} />
      {groups.data?.length === 0 && (
        <Alert variant="light" color="gray">
          No asset groups yet: run the first import under Rapid7 import (Sync now).
        </Alert>
      )}
      <MultiSelect
        label="Rapid7 asset groups"
        placeholder="Search"
        searchable
        data={options}
        value={selected}
        onChange={setEdited}
        nothingFoundMessage="No such group in the last export"
      />
      {selected.length > 0 && preview.data && (
        <Stack gap={4}>
          <Text size="sm">
            {preview.data.machines.toLocaleString("en")} machines, {preview.data.machines_with_software.toLocaleString("en")}{" "}
            of them with a software list
            {preview.data.machines > preview.data.machines_with_software &&
              ` (${(preview.data.machines - preview.data.machines_with_software).toLocaleString("en")} only with an OS fingerprint)`}
            .
          </Text>
          {preview.data.overlaps.map((overlap) => (
            <Alert key={overlap.slug} variant="light" color="yellow">
              {overlap.machines.toLocaleString("en")} of these machines also belong to {overlap.name}: their software
              would be in both sites.
            </Alert>
          ))}
        </Stack>
      )}
      {save.error && (
        <Alert variant="light" color="red">
          {save.error.message}
        </Alert>
      )}
      <Group justify="space-between">
        <ImportSummary record={current.data?.last_import} />
        <Button disabled={edited === null} loading={save.isPending} onClick={() => {
            save.mutate();
          }}>
          Save
        </Button>
      </Group>
    </Stack>
  );
}
