import {
  Alert,
  Autocomplete,
  Button,
  Checkbox,
  FileInput,
  Group,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
} from "@mantine/core";
import { type JSX, useState } from "react";

import type { Schemas } from "../api/client";
import {
  decode,
  FIELD_LABELS,
  FIELDS,
  guessMapping,
  type Mapping,
  MAX_FILE_BYTES,
  MAX_ROWS,
  parseCsv,
  toRows,
} from "../lib/csv";
import { EXPOSURE_CHOICES } from "./AddSoftwareForm";

type Exposure = (typeof EXPOSURE_CHOICES)[number]["value"];
/** Rows shown before the import. */
const PREVIEW_ROWS = 8;

/**
 * A list of software from a CSV file (read here, in the browser), with a name: importing under a list's
 * name replaces that list. Columns are found by their headers and can be chosen.
 */
export function ListImport({
  teams,
  needsTeam,
  lists,
  initial,
  onSubmit,
}: {
  /** The teams to choose from: the site's for its analysts and owners, an analyst's own otherwise. */
  teams: { slug: string; name: string }[];
  /** Analysts of teams name one of theirs. */
  needsTeam: boolean;
  /** The site's lists the caller sees. */
  lists: Schemas["SoftwareListOut"][];
  /** A list to import again. */
  initial?: { name: string; team: string | null };
  onSubmit: (body: Schemas["SoftwareListIn"]) => Promise<unknown>;
}): JSX.Element {
  const [name, setName] = useState(initial?.name ?? "");
  const [team, setTeam] = useState<string | null>(
    initial ? initial.team : teams.length === 1 && needsTeam ? (teams[0]?.slug ?? null) : null,
  );
  const [file, setFile] = useState<File | null>(null);
  const [table, setTable] = useState<string[][] | null>(null);
  const [header, setHeader] = useState(true);
  const [mapping, setMapping] = useState<Mapping>({});
  const [platform, setPlatform] = useState("");
  const [exposure, setExposure] = useState<Exposure>("unknown");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function read(chosen: File | null): Promise<void> {
    setFile(chosen);
    setTable(null);
    setError(null);
    if (!chosen) return;
    if (chosen.size > MAX_FILE_BYTES) {
      setError(`The file is larger than ${(MAX_FILE_BYTES / 1024 / 1024).toString()} MB.`);
      return;
    }
    const rows = parseCsv(decode(new Uint8Array(await chosen.arrayBuffer())));
    if (rows.length === 0) {
      setError("The file has no rows.");
      return;
    }
    setTable(rows);
    setHeader(true);
    setMapping(guessMapping(rows[0] ?? []));
  }

  const width = Math.max(0, ...(table ?? []).map((row) => row.length));
  const columns = Array.from({ length: width }, (_, index) => {
    const named = header ? (table?.[0]?.[index] ?? "").trim() : "";
    return { value: index.toString(), label: named || `Column ${(index + 1).toString()}` };
  });
  const body = table ? (header ? table.slice(1) : table) : [];
  const { rows, skipped } = toRows(body, mapping, { platform: platform.trim(), exposure }, header ? 2 : 1);
  const replaces = lists.find((list) => list.name.toLowerCase() === name.trim().toLowerCase());

  let missing: string | null = null;
  if (!name.trim()) missing = "Name the list, e.g. OT appliances.";
  else if (needsTeam && !team) missing = "Name one of your teams: it owns the list's software.";
  else if (!table) missing = "Choose a CSV file.";
  else if (mapping.vendor === undefined || mapping.product === undefined) missing = "Choose the columns of vendor and product.";
  else if (rows.length === 0) missing = "No row has a vendor and a product.";
  else if (rows.length > MAX_ROWS) missing = `${MAX_ROWS.toLocaleString("en")} rows at most.`;

  async function submit(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      await onSubmit({ name: name.trim(), team, rows });
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "The request failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Stack gap="sm">
      <Group grow align="flex-start">
        <Autocomplete
          label="List"
          description="Importing under a list's name replaces that list"
          placeholder="OT appliances"
          required
          maxLength={100}
          data={lists.map((list) => list.name)}
          value={name}
          onChange={setName}
        />
        <Select
          label="Team"
          description={needsTeam ? "One of your teams owns its software" : "None: the site's owners see it as unassigned"}
          placeholder="No team"
          clearable={!needsTeam}
          data={teams.map((t) => ({ value: t.slug, label: t.name }))}
          value={team}
          onChange={setTeam}
        />
      </Group>
      {replaces && (
        <Text size="xs" c="orange">
          Replaces the list &quot;{replaces.name}&quot; ({replaces.entries.toLocaleString("en")} entries): what is not in
          the file goes, with its findings.
        </Text>
      )}
      <FileInput
        label="CSV file"
        description="Comma, semicolon or tab between columns; UTF-8 or Windows (Excel)"
        placeholder="Choose a file"
        accept=".csv,.txt,text/csv,text/plain"
        clearable
        value={file}
        onChange={(chosen) => {
          void read(chosen);
        }}
      />
      {table && (
        <>
          <Checkbox
            label="The first line names the columns"
            checked={header}
            onChange={(event) => {
              const named = event.currentTarget.checked;
              setHeader(named);
              setMapping(named ? guessMapping(table[0] ?? []) : {});
            }}
          />
          <Group grow align="flex-start">
            {FIELDS.map((field) => (
              <Select
                key={field}
                label={FIELD_LABELS[field]}
                placeholder={field === "vendor" || field === "product" ? "Choose" : "None"}
                clearable={field !== "vendor" && field !== "product"}
                data={columns}
                value={mapping[field]?.toString() ?? null}
                onChange={(value) => {
                  const next: Mapping = Object.fromEntries(Object.entries(mapping).filter(([key]) => key !== field));
                  if (value !== null) next[field] = Number(value);
                  setMapping(next);
                }}
              />
            ))}
          </Group>
          <Group grow align="flex-start">
            <TextInput
              label="Platform where the file names none"
              placeholder="empty: an appliance's own firmware"
              maxLength={200}
              value={platform}
              onChange={(event) => {
                setPlatform(event.currentTarget.value);
              }}
            />
            <Select
              label="Exposure where the file names none"
              data={EXPOSURE_CHOICES}
              value={exposure}
              allowDeselect={false}
              onChange={(value) => {
                const found = EXPOSURE_CHOICES.find((choice) => choice.value === value);
                if (found) setExposure(found.value);
              }}
            />
          </Group>
          <Text size="sm">
            {rows.length.toLocaleString("en")} rows to import
            {skipped.length > 0 && `; ${skipped.length.toLocaleString("en")} lines left out`}
          </Text>
          {skipped.length > 0 && (
            <Text size="xs" c="dimmed">
              {skipped
                .slice(0, 5)
                .map((s) => `line ${s.line.toString()}: ${s.reason}`)
                .join("; ")}
              {skipped.length > 5 && " …"}
            </Text>
          )}
          {rows.length > 0 && (
            <div className="table-scroll">
              <Table verticalSpacing={4} fz="xs">
                <Table.Thead>
                  <Table.Tr>
                    {FIELDS.map((field) => (
                      <Table.Th key={field}>{FIELD_LABELS[field]}</Table.Th>
                    ))}
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {rows.slice(0, PREVIEW_ROWS).map((row, index) => (
                    <Table.Tr key={index}>
                      {FIELDS.map((field) => (
                        <Table.Td key={field} className="plain-text">
                          {field === "version" && !row.version ? "any version" : String(row[field])}
                        </Table.Td>
                      ))}
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </div>
          )}
        </>
      )}
      {missing && (
        <Text size="xs" c="dimmed">
          {missing}
        </Text>
      )}
      {error && (
        <Alert variant="light" color="red">
          {error}
        </Alert>
      )}
      <Group>
        <Button
          loading={busy}
          disabled={missing !== null}
          onClick={() => {
            void submit();
          }}
        >
          Import {rows.length > 0 ? `${rows.length.toLocaleString("en")} rows` : ""}
        </Button>
      </Group>
    </Stack>
  );
}
