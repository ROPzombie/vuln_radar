import { Alert, Badge, Button, Group, Select, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { IconRefresh, IconSearch } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../../api/client";
import { QueryState } from "../../components/QueryState";
import { formatDateTime } from "../../lib/format";

type Exposure = Schemas["ExposureUpdate"]["exposure"];
const EXPOSURES = [
  { value: "none", label: "no exposure" },
  { value: "internet-facing", label: "internet-facing" },
  { value: "dmz", label: "DMZ" },
  { value: "internal", label: "internal" },
];

const statusQuery = { queryKey: ["rapid7"], queryFn: async () => unwrap(await api.GET("/api/rapid7")) };
export const rapid7GroupsQuery = {
  queryKey: ["rapid7", "groups"],
  queryFn: async () => unwrap(await api.GET("/api/rapid7/groups")),
};

const RUN_COLORS: Record<string, string> = { done: "green", running: "blue", failed: "red" };

function Figure({ label, value }: { label: string; value: number }): JSX.Element {
  return (
    <Stack gap={0}>
      <Text size="xl" fw={700}>
        {value.toLocaleString("en")}
      </Text>
      <Text size="sm" c="dimmed">
        {label}
      </Text>
    </Stack>
  );
}

export function Rapid7Page(): JSX.Element {
  const queryClient = useQueryClient();
  const status = useQuery(statusQuery);
  const groups = useQuery(rapid7GroupsQuery);
  const [filter, setFilter] = useState("");
  const [message, setMessage] = useState<string | null>(null);

  const sync = useMutation({
    mutationFn: async () => unwrap(await api.POST("/api/rapid7/sync")),
    onSuccess: (result) => {
      setMessage(
        result.queued
          ? "The import was queued. Rapid7 needs several minutes to prepare the export."
          : "An import is already waiting in the queue.",
      );
      void queryClient.invalidateQueries({ queryKey: statusQuery.queryKey });
    },
  });
  const exposure = useMutation({
    mutationFn: async (args: { group: string; exposure: Exposure }) =>
      unwrap(await api.PUT("/api/rapid7/exposure", { body: args })),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: rapid7GroupsQuery.queryKey }),
  });

  const shown = (groups.data ?? []).filter((group) => group.name.toLowerCase().includes(filter.toLowerCase()));

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-start">
        <Stack gap={4} maw={760}>
          <Title order={2}>Rapid7 import</Title>
          <Text c="dimmed">
            Every day at 05:00 the radar downloads the software of all machines from the Rapid7 Bulk Export, keeps
            each site&apos;s software (selected by its asset groups under Sites) and forgets the machines: no host
            name, IP address or machine ID is stored.
          </Text>
        </Stack>
        <Button leftSection={<IconRefresh size={16} />} loading={sync.isPending} onClick={() => {
            sync.mutate();
          }}>
          Sync now
        </Button>
      </Group>
      {message && (
        <Alert variant="light" color="blue" withCloseButton onClose={() => {
            setMessage(null);
          }}>
          {message}
        </Alert>
      )}
      {(sync.error ?? exposure.error) && (
        <Alert variant="light" color="red">
          {(sync.error ?? exposure.error)?.message}
        </Alert>
      )}
      <QueryState isPending={status.isPending} error={status.error} />
      {status.data && (
        <>
          {/* Not SimpleGrid: responsive props make Mantine inject a <style> element, which the CSP blocks. */}
          <Group gap="xl" align="flex-start">
            <Figure label="asset groups in the last export" value={status.data.groups} />
            <Figure label="machines" value={status.data.machines} />
            <Figure label="machines with a software list" value={status.data.machines_with_software} />
          </Group>
          <Stack gap="xs">
            <Title order={4}>Runs</Title>
            {status.data.runs.length === 0 ? (
              <Text c="dimmed">No run yet. Sync now to load the asset groups for the first time.</Text>
            ) : (
              <div className="table-scroll">
                <Table verticalSpacing="xs">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Started</Table.Th>
                      <Table.Th>By</Table.Th>
                      <Table.Th>Status</Table.Th>
                      <Table.Th>Machines</Table.Th>
                      <Table.Th>Installations</Table.Th>
                      <Table.Th>Message</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {status.data.runs.map((run) => (
                      <Table.Tr key={run.id}>
                        <Table.Td>{formatDateTime(run.started_at)}</Table.Td>
                        <Table.Td>{run.trigger}</Table.Td>
                        <Table.Td>
                          <Badge variant="light" color={RUN_COLORS[run.status] ?? "gray"}>
                            {run.status}
                          </Badge>
                        </Table.Td>
                        <Table.Td>{run.machines?.toLocaleString("en") ?? ""}</Table.Td>
                        <Table.Td>{run.installations?.toLocaleString("en") ?? ""}</Table.Td>
                        <Table.Td>
                          <Text size="sm" className="plain-text">
                            {run.message ?? ""}
                          </Text>
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </div>
            )}
          </Stack>
        </>
      )}
      <Stack gap="xs">
        <Group justify="space-between" align="flex-end">
          <Stack gap={2}>
            <Title order={4}>Asset groups</Title>
            <Text size="sm" c="dimmed">
              Groups that stand for an exposure decide the exposure of their machines&apos; software (the most exposed
              one wins); it takes effect at the next import.
            </Text>
          </Stack>
          <TextInput
            placeholder="Filter"
            leftSection={<IconSearch size={14} />}
            value={filter}
            onChange={(e) => {
              setFilter(e.currentTarget.value);
            }}
            w={240}
          />
        </Group>
        <QueryState isPending={groups.isPending} error={groups.error} />
        {groups.data && (
          <div className="table-scroll">
            <Table striped verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Asset group</Table.Th>
                  <Table.Th>Machines</Table.Th>
                  <Table.Th>With software list</Table.Th>
                  <Table.Th>Sites</Table.Th>
                  <Table.Th>Exposure</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {shown.map((group) => (
                  <Table.Tr key={group.name}>
                    <Table.Td>
                      <Text size="sm" className="plain-text">
                        {group.name}
                      </Text>
                    </Table.Td>
                    <Table.Td>{group.machines.toLocaleString("en")}</Table.Td>
                    <Table.Td>{group.machines_with_software.toLocaleString("en")}</Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        {group.sites.map((slug) => (
                          <Badge key={slug} variant="light">
                            {slug}
                          </Badge>
                        ))}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Select
                        size="xs"
                        w={160}
                        data={EXPOSURES}
                        value={group.exposure ?? "none"}
                        allowDeselect={false}
                        onChange={(value) => {
                          if (value === null) return;
                          exposure.mutate({
                            group: group.name,
                            exposure: value === "none" ? null : (value as NonNullable<Exposure>),
                          });
                        }}
                      />
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </div>
        )}
      </Stack>
    </Stack>
  );
}
