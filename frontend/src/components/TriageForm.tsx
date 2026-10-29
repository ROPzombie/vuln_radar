import { Alert, Button, Group, Select, Stack, Text, Textarea, TextInput } from "@mantine/core";
import { type JSX, useState } from "react";

import {
  addMonths,
  MAX_ACCEPTANCE_MONTHS,
  NEEDS_REASON,
  nextDay,
  STATUS_LABELS,
  today,
  TRIAGE_STATUSES,
  type TriageChange,
  type TriageStatus,
} from "../lib/findings";

/** A status for one finding or many: a reason where one is needed, and the last day of an accepted risk. */
export function TriageForm({
  initial,
  mayAcceptRisk,
  submitLabel = "Save",
  onSubmit,
}: {
  initial?: Partial<TriageChange>;
  /** Only the site's owners accept a risk. */
  mayAcceptRisk: boolean;
  submitLabel?: string;
  onSubmit: (change: TriageChange) => Promise<unknown>;
}): JSX.Element {
  const allowed = TRIAGE_STATUSES.filter((value) => value !== "risk_accepted" || mayAcceptRisk);
  const day = today();
  const latest = addMonths(day, MAX_ACCEPTANCE_MONTHS);
  const [status, setStatus] = useState<TriageStatus>(
    initial?.status && allowed.includes(initial.status) ? initial.status : "acknowledged",
  );
  const [reason, setReason] = useState(initial?.reason ?? "");
  const [reviewBy, setReviewBy] = useState(initial?.review_by ?? latest);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const accepting = status === "risk_accepted";
  let missing: string | null = null;
  if (NEEDS_REASON.has(status) && reason.trim() === "") {
    missing = "Not affected and risk accepted need a reason.";
  } else if (accepting && (reviewBy <= day || reviewBy > latest)) {
    missing = `A risk is accepted for ${MAX_ACCEPTANCE_MONTHS.toString()} months at most: pick a day up to ${latest}.`;
  }

  async function submit(): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      await onSubmit({ status, reason: reason.trim() || null, review_by: accepting ? reviewBy : null });
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "The request failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Stack gap="xs">
      <Group align="flex-end" gap="sm">
        <Select
          label="Status"
          data={allowed.map((value) => ({ value, label: STATUS_LABELS[value] ?? value }))}
          value={status}
          allowDeselect={false}
          w={180}
          onChange={(value) => {
            if (value) setStatus(value);
          }}
        />
        {accepting && (
          <TextInput
            type="date"
            label="Accepted until"
            min={nextDay(day)}
            max={latest}
            value={reviewBy}
            w={170}
            onChange={(event) => {
              setReviewBy(event.currentTarget.value);
            }}
          />
        )}
      </Group>
      <Textarea
        label={NEEDS_REASON.has(status) ? "Reason (needed)" : "Reason"}
        rows={3}
        maxLength={1000}
        value={reason}
        onChange={(event) => {
          setReason(event.currentTarget.value);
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
          size="xs"
          loading={busy}
          disabled={missing !== null}
          onClick={() => {
            void submit();
          }}
        >
          {submitLabel}
        </Button>
      </Group>
    </Stack>
  );
}
