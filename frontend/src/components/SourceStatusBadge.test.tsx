import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { SourceStatusBadge } from "./SourceStatusBadge";

describe("SourceStatusBadge", () => {
  it.each([
    ["ok", "ok"],
    ["failing", "failing"],
    ["never_run", "never run"],
  ] as const)("%s", (status, label) => {
    render(
      <MantineProvider withCssVariables={false} withGlobalClasses={false}>
        <SourceStatusBadge status={status} />
      </MantineProvider>,
    );
    expect(screen.getByText(label)).toBeDefined();
  });
});
