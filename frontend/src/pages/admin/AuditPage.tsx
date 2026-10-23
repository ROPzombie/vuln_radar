import { Button, Code, Group, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { IconSearch } from "@tabler/icons-react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../../api/client";
import { QueryState } from "../../components/QueryState";
import { formatDateTime } from "../../lib/format";

type Entry = Schemas["AuditEntryOut"];
const PAGE = 100;

function details(entry: Entry): string {
  const text = JSON.stringify(entry.details);
  return text === "{}" ? "" : text;
}

export function AuditPage(): JSX.Element {
  const [filter, setFilter] = useState("");
  const [action, setAction] = useState("");
  const audit = useInfiniteQuery({
    queryKey: ["audit", action],
    initialPageParam: undefined as number | undefined,
    queryFn: async ({ pageParam }) =>
      unwrap(
        await api.GET("/api/audit", {
          params: { query: { limit: PAGE, before_id: pageParam, action: action || undefined } },
        }),
      ),
    getNextPageParam: (last) => (last.length === PAGE ? last[last.length - 1]?.id : undefined),
  });
  const entries = audit.data?.pages.flat() ?? [];

  return (
    <Stack gap="lg">
      <Stack gap={4}>
        <Title order={2}>Audit log</Title>
        <Text c="dimmed">
          Every sign-in, failed sign-in and change, newest first. Entries cannot be changed or deleted.
        </Text>
      </Stack>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          setAction(filter.trim().toLowerCase());
        }}
      >
        <Group gap="sm" align="flex-end">
          <TextInput
            label="Action starts with"
            name="action"
            placeholder="e.g. auth. or site.member"
            value={filter}
            onChange={(e) => {
              setFilter(e.currentTarget.value);
            }}
            w={280}
          />
          <Button type="submit" variant="light" leftSection={<IconSearch size={16} />}>
            Filter
          </Button>
        </Group>
      </form>
      <QueryState isPending={audit.isPending} error={audit.error} />
      {entries.length > 0 && (
        <div className="table-scroll">
          <Table striped verticalSpacing="xs" fz="sm">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Time</Table.Th>
                <Table.Th>Who</Table.Th>
                <Table.Th>Action</Table.Th>
                <Table.Th>Target</Table.Th>
                <Table.Th>From</Table.Th>
                <Table.Th>Details</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {entries.map((entry) => (
                <Table.Tr key={entry.id}>
                  <Table.Td className="nowrap">{formatDateTime(entry.at)}</Table.Td>
                  <Table.Td>{entry.actor_name ?? "–"}</Table.Td>
                  <Table.Td>
                    <Code>{entry.action}</Code>
                  </Table.Td>
                  <Table.Td>{entry.target_type ? `${entry.target_type} ${entry.target_id ?? ""}` : "–"}</Table.Td>
                  <Table.Td>{entry.ip ?? "–"}</Table.Td>
                  <Table.Td>
                    <span className="plain-text">{details(entry)}</span>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}
      {audit.data && entries.length === 0 && <Text c="dimmed">No entries.</Text>}
      {audit.hasNextPage && (
        <Button
          variant="default"
          loading={audit.isFetchingNextPage}
          onClick={() => void audit.fetchNextPage()}
          w="fit-content"
        >
          Load older entries
        </Button>
      )}
    </Stack>
  );
}
