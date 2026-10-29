import {
  Alert,
  Autocomplete,
  Button,
  Group,
  MultiSelect,
  NumberInput,
  SegmentedControl,
  Select,
  Stack,
  Text,
  Textarea,
  TextInput,
} from "@mantine/core";
import { type JSX, useState } from "react";

import type { Schemas } from "../api/client";
import { parsePasted } from "../lib/csv";
import { addMonths, nextDay, today } from "../lib/findings";

type Exposure = NonNullable<Schemas["AddedSoftwareIn"]["exposure"]>;

export const EXPOSURE_CHOICES: { value: Exposure; label: string }[] = [
  { value: "internet-facing", label: "internet-facing" },
  { value: "dmz", label: "DMZ" },
  { value: "internal", label: "internal" },
  { value: "unknown", label: "unknown" },
];
/** New entries are to be confirmed after half a year. */
const REVIEW_MONTHS = 6;
/** The most entries one request adds (the API's limit). */
const MAX_ENTRIES = 500;

/**
 * Software Rapid7 does not see, added by hand: one entry, or pasted ``vendor;product;version`` lines that
 * share the rest. With an ``entry`` it changes that one.
 */
export function AddSoftwareForm({
  teams,
  needsTeam,
  platforms,
  entry,
  onSubmit,
}: {
  /** The teams to choose from: the site's for its analysts and owners, an analyst's own otherwise. */
  teams: { slug: string; name: string }[];
  /** Analysts of teams name one of theirs. */
  needsTeam: boolean;
  /** The platforms of the site's software, as suggestions. */
  platforms: string[];
  entry?: Schemas["SoftwareOut"];
  onSubmit: (body: Schemas["SoftwareAddIn"]) => Promise<unknown>;
}): JSX.Element {
  const day = today();
  const [mode, setMode] = useState<"one" | "paste">("one");
  const [vendor, setVendor] = useState(entry?.vendor ?? "");
  const [product, setProduct] = useState(entry?.product ?? "");
  const [version, setVersion] = useState(entry?.version ?? "");
  const [pasted, setPasted] = useState("");
  const [platform, setPlatform] = useState(entry?.platform ?? "");
  const [exposure, setExposure] = useState<Exposure>(entry?.exposure ?? "unknown");
  const [installations, setInstallations] = useState<number>(entry?.installations ?? 1);
  const [chosen, setChosen] = useState<string[]>(
    entry ? entry.teams.map((t) => t.slug) : teams.length === 1 && needsTeam ? teams.map((t) => t.slug) : [],
  );
  const [reviewBy, setReviewBy] = useState(entry ? (entry.review_by ?? "") : addMonths(day, REVIEW_MONTHS));
  const [notes, setNotes] = useState(entry?.notes ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const paste = parsePasted(pasted);
  let missing: string | null = null;
  if (mode === "one" && (!vendor.trim() || !product.trim())) missing = "Vendor and product are needed.";
  else if (mode === "paste" && paste.entries.length === 0) missing = "Paste one line per entry: vendor;product;version.";
  else if (mode === "paste" && paste.entries.length > MAX_ENTRIES) {
    missing = `${MAX_ENTRIES.toString()} entries at most at once.`;
  } else if (needsTeam && chosen.length === 0) missing = "Name one of your teams: it owns the software.";

  async function submit(): Promise<void> {
    setBusy(true);
    setError(null);
    const shared = { platform: platform.trim(), exposure, installations, notes: notes.trim(), review_by: reviewBy || null };
    const named = mode === "one" ? [{ vendor, product, version: version.trim() }] : paste.entries;
    try {
      await onSubmit({ entries: named.map((name) => ({ ...name, ...shared })), teams: chosen });
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "The request failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Stack gap="sm">
      {!entry && (
        <SegmentedControl
          data={[
            { value: "one", label: "One entry" },
            { value: "paste", label: "Paste several" },
          ]}
          value={mode}
          onChange={(value) => {
            setMode(value === "paste" ? "paste" : "one");
          }}
        />
      )}
      {mode === "one" ? (
        <>
          <Group grow align="flex-start">
            <TextInput
              label="Vendor"
              placeholder="Citrix"
              required
              maxLength={300}
              value={vendor}
              onChange={(event) => {
                setVendor(event.currentTarget.value);
              }}
            />
            <TextInput
              label="Product"
              placeholder="NetScaler ADC"
              required
              maxLength={300}
              value={product}
              onChange={(event) => {
                setProduct(event.currentTarget.value);
              }}
            />
          </Group>
          <TextInput
            label="Version"
            placeholder="14.1-29.72"
            description={version.trim() ? undefined : "Without a version every CVE of the product is a probable finding."}
            maxLength={200}
            value={version}
            onChange={(event) => {
              setVersion(event.currentTarget.value);
            }}
          />
        </>
      ) : (
        <Textarea
          label="Entries"
          description="One per line: vendor;product;version (the version may be left out). Columns copied from a spreadsheet work too."
          placeholder={"Citrix;NetScaler ADC;14.1-29.72\nFortinet;FortiGate;7.4.4"}
          rows={6}
          value={pasted}
          onChange={(event) => {
            setPasted(event.currentTarget.value);
          }}
        />
      )}
      {mode === "paste" && pasted.trim() !== "" && (
        <Text size="xs" c="dimmed">
          {paste.entries.length.toLocaleString("en")} entries
          {paste.skipped.length > 0 &&
            `; left out: ${paste.skipped
              .slice(0, 3)
              .map((s) => `line ${s.line.toString()} (${s.reason})`)
              .join(", ")}${paste.skipped.length > 3 ? " …" : ""}`}
        </Text>
      )}
      <Group grow align="flex-start">
        <Autocomplete
          label="Platform"
          description="The system it runs on; empty for an appliance's own firmware"
          data={platforms}
          maxLength={200}
          value={platform}
          onChange={setPlatform}
        />
        <Select
          label="Exposure"
          data={EXPOSURE_CHOICES}
          value={exposure}
          allowDeselect={false}
          onChange={(value) => {
            const found = EXPOSURE_CHOICES.find((choice) => choice.value === value);
            if (found) setExposure(found.value);
          }}
        />
        <NumberInput
          label="Installations"
          min={1}
          max={1_000_000}
          allowDecimal={false}
          value={installations}
          onChange={(value) => {
            setInstallations(typeof value === "number" && value >= 1 ? value : 1);
          }}
        />
      </Group>
      <Group grow align="flex-start">
        <MultiSelect
          label="Teams"
          description={needsTeam ? "One of your teams owns it" : "None: the site's owners see it as unassigned"}
          data={teams.map((t) => ({ value: t.slug, label: t.name }))}
          value={chosen}
          onChange={setChosen}
        />
        <TextInput
          type="date"
          label="Confirm by"
          description="The day to check it is still in use"
          min={nextDay(day)}
          value={reviewBy}
          onChange={(event) => {
            setReviewBy(event.currentTarget.value);
          }}
        />
      </Group>
      <Textarea
        label="Notes"
        rows={2}
        maxLength={2000}
        value={notes}
        onChange={(event) => {
          setNotes(event.currentTarget.value);
        }}
      />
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
          {entry ? "Save" : mode === "paste" ? `Add ${paste.entries.length.toLocaleString("en")} entries` : "Add"}
        </Button>
      </Group>
    </Stack>
  );
}
