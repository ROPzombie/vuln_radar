import { Alert, Group, Paper, Stack, Text, Title } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import type { JSX } from "react";

import { api, unwrap } from "../api/client";
import { QueryState } from "../components/QueryState";
import { SourceStatusBadge } from "../components/SourceStatusBadge";
import { formatAge } from "../lib/format";

export const sourcesQueryOptions = {
  queryKey: ["sources"],
  queryFn: async () => unwrap(await api.GET("/api/sources")),
  refetchInterval: 60_000,
};

export function RadarPage(): JSX.Element {
  const sources = useQuery(sourcesQueryOptions);
  return (
    <Stack gap="lg" maw={1100}>
      <Stack gap={4}>
        <Title order={2}>Radar</Title>
        <Text c="dimmed">New and changed findings for your software, last 24 hours.</Text>
      </Stack>
      <Alert variant="light" color="blue" title="Matching starts with phase 1">
        Once SBOM import and the CVE sources are in place, this page lists every vulnerability published or changed in
        the last 24 hours that affects your software, ordered by priority. Until then it shows the state of the feeds.
      </Alert>
      <Stack gap="xs">
        <Title order={4}>Feeds</Title>
        <QueryState isPending={sources.isPending} error={sources.error} />
        <Group gap="sm">
          {sources.data?.map((source) => (
            <Paper key={source.name} withBorder p="sm" radius="md" miw={240}>
              <Group justify="space-between" gap="xs">
                <Text fw={600} size="sm">
                  {source.title}
                </Text>
                <SourceStatusBadge status={source.status} />
              </Group>
              <Text size="xs" c="dimmed" mt={4}>
                last success {formatAge(source.last_success_at)}
                {source.records_last_run !== null ? ` · ${source.records_last_run.toLocaleString("de-DE")} records` : ""}
              </Text>
            </Paper>
          ))}
        </Group>
      </Stack>
    </Stack>
  );
}
