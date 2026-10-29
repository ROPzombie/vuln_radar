import { Alert, Button, Checkbox, Group, Stack, Table, Text } from "@mantine/core";
import { type JSX, useState } from "react";

import type { Schemas } from "../api/client";

type Kind = Schemas["NoiseKindOut"];

function key(kind: { type: string; family: string }): string {
  return `${kind.type}\u001f${kind.family}`;
}

/** The kinds of software Rapid7 reports on a site, and which of them its noise filter leaves out (owners change it). */
export function NoiseFilter({
  kinds,
  mayChange,
  onSave,
}: {
  kinds: Kind[];
  mayChange: boolean;
  onSave: (kinds: { type: string; family: string }[]) => Promise<unknown>;
}): JSX.Element {
  const [chosen, setChosen] = useState(() => new Set(kinds.filter((kind) => kind.in_filter).map(key)));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      await onSave(kinds.filter((kind) => chosen.has(key(kind))).map(({ type, family }) => ({ type, family })));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "The request failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Stack gap="sm">
      <div className="table-scroll">
        <Table verticalSpacing={4}>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Left out</Table.Th>
              <Table.Th>Type</Table.Th>
              <Table.Th>Family</Table.Th>
              <Table.Th ta="right">Entries</Table.Th>
              <Table.Th ta="right">With findings</Table.Th>
              <Table.Th ta="right">Findings</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {kinds.map((kind) => (
              <Table.Tr key={key(kind)}>
                <Table.Td>
                  <Checkbox
                    aria-label={`Leave out ${kind.type || kind.family}`}
                    checked={chosen.has(key(kind))}
                    disabled={!mayChange}
                    onChange={(event) => {
                      const next = new Set(chosen);
                      if (event.currentTarget.checked) next.add(key(kind));
                      else next.delete(key(kind));
                      setChosen(next);
                    }}
                  />
                </Table.Td>
                <Table.Td className="plain-text">{kind.type || "–"}</Table.Td>
                <Table.Td className="plain-text">
                  {kind.family || (kind.in_filter ? "any" : "–")}
                  {kind.filtered && !kind.in_filter && (
                    <Text span size="xs" c="dimmed">
                      {" "}
                      (left out by its type)
                    </Text>
                  )}
                </Table.Td>
                <Table.Td ta="right">{kind.entries.toLocaleString("en")}</Table.Td>
                <Table.Td ta="right">{kind.with_findings.toLocaleString("en")}</Table.Td>
                <Table.Td ta="right">{kind.findings.toLocaleString("en")}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </div>
      {error && (
        <Alert variant="light" color="red">
          {error}
        </Alert>
      )}
      {mayChange && (
        <Group>
          <Button
            loading={busy}
            onClick={() => {
              void save();
            }}
          >
            Save
          </Button>
        </Group>
      )}
    </Stack>
  );
}
