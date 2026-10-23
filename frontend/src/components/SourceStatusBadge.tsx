import { Badge } from "@mantine/core";
import type { JSX } from "react";

import type { Schemas } from "../api/client";

type Status = Schemas["SourceHealthOut"]["status"];

export const STATUS_LOOK: Record<Status, { color: string; label: string }> = {
  ok: { color: "green", label: "ok" },
  stale: { color: "yellow", label: "stale" },
  failing: { color: "red", label: "failing" },
  never_run: { color: "gray", label: "never run" },
  disabled: { color: "gray", label: "disabled" },
};

export function SourceStatusBadge({ status }: { status: Status }): JSX.Element {
  const look = STATUS_LOOK[status];
  return (
    <Badge color={look.color} variant="light">
      {look.label}
    </Badge>
  );
}
