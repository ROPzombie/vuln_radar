import { Alert, Badge, Button, Code, Group, Stack, Table, Text, Title, Tooltip } from "@mantine/core";
import { IconPlayerPlay } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, unwrap } from "../api/client";
import { sessionQuery } from "../api/session";
import { QueryState } from "../components/QueryState";
import { SourceStatusBadge } from "../components/SourceStatusBadge";
import { formatAge, formatDateTime } from "../lib/format";
import { sourcesQueryOptions } from "./RadarPage";

export function SourcesPage(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const isAdmin = session?.user.is_admin ?? false;
  const sources = useQuery(sourcesQueryOptions);
  const queryClient = useQueryClient();
  const [message, setMessage] = useState<string | null>(null);

  const run = useMutation({
    mutationFn: async (name: string) =>
      unwrap(await api.POST("/api/sources/{name}/run", { params: { path: { name } } })),
    onSuccess: (result, name) => {
      setMessage(result.queued ? `A run of ${name} was queued.` : `A run of ${name} is already queued.`);
      void queryClient.invalidateQueries({ queryKey: sourcesQueryOptions.queryKey });
    },
  });

  return (
    <Stack gap="lg">
      <Stack gap={4}>
        <Title order={2}>Sources</Title>
      </Stack>
      {message && (
        <Alert
          variant="light"
          color="blue"
          withCloseButton
          onClose={() => {
            setMessage(null);
          }}
        >
          {message}
        </Alert>
      )}
      {run.error && (
        <Alert variant="light" color="red">
          {run.error.message}
        </Alert>
      )}
      <QueryState isPending={sources.isPending} error={sources.error} />
      {sources.data && (
        <div className="table-scroll">
          <Table striped highlightOnHover verticalSpacing="sm">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Source</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Last success</Table.Th>
                <Table.Th>Last change</Table.Th>
                <Table.Th>Records</Table.Th>
                <Table.Th>Interval</Table.Th>
                {isAdmin && <Table.Th />}
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {sources.data.map((source) => (
                <Table.Tr key={source.name}>
                  <Table.Td>
                    <Text fw={600} size="sm">
                      {source.title}
                    </Text>
                    {source.notice && <Text size="xs">{source.notice}</Text>}
                    <Text size="xs" c="dimmed">
                      {source.name}
                    </Text>
                    {source.last_error && (
                      <Code block mt={6} className="plain-text">
                        {source.last_error}
                      </Code>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Group gap={4}>
                      <SourceStatusBadge status={source.status} />
                      {source.running_since && (
                        <Badge color="blue" variant="light">
                          running since {formatDateTime(source.running_since)}
                        </Badge>
                      )}
                      {source.waiting_until && !source.running_since && (
                        <Tooltip label="A failed run is tried again then. Run now starts it at once.">
                          <Badge color="gray" variant="light">
                            retry at {formatDateTime(source.waiting_until)}
                          </Badge>
                        </Tooltip>
                      )}
                      {source.anomaly && (
                        <Tooltip label="Far fewer records than usual: the feed may be truncated or changed.">
                          <Badge color="orange" variant="light">
                            anomaly
                          </Badge>
                        </Tooltip>
                      )}
                    </Group>
                    {source.consecutive_failures > 0 && (
                      <Text size="xs" c="red" mt={4}>
                        {source.consecutive_failures} failed in a row
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Tooltip label={formatDateTime(source.last_success_at)}>
                      <Text size="sm">{formatAge(source.last_success_at)}</Text>
                    </Tooltip>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{formatAge(source.last_changed_at)}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{source.records_last_run?.toLocaleString("de-DE") ?? "–"}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{Math.round(source.interval_seconds / 60)} min</Text>
                  </Table.Td>
                  {isAdmin && (
                    <Table.Td>
                      <Button
                        size="xs"
                        variant="light"
                        leftSection={<IconPlayerPlay size={14} />}
                        loading={run.isPending && run.variables === source.name}
                        onClick={() => {
                          run.mutate(source.name);
                        }}
                      >
                        Run now
                      </Button>
                    </Table.Td>
                  )}
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}
    </Stack>
  );
}
