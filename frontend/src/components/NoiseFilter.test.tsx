import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import type { Schemas } from "../api/client";
import { NoiseFilter } from "./NoiseFilter";

const KINDS: Schemas["NoiseKindOut"][] = [
  {
    type: "Application Management",
    family: "Intune Store App",
    entries: 405,
    with_findings: 5,
    findings: 5,
    in_filter: true,
    filtered: true,
  },
  { type: "Browser Add-On", family: "", entries: 2, with_findings: 0, findings: 0, in_filter: true, filtered: true },
  { type: "Middleware", family: "Java", entries: 53, with_findings: 22, findings: 126, in_filter: false, filtered: false },
];

function renderFilter(mayChange: boolean) {
  const onSave = vi.fn(() => Promise.resolve());
  render(
    <MantineProvider withCssVariables={false} withGlobalClasses={false}>
      <NoiseFilter kinds={KINDS} mayChange={mayChange} onSave={onSave} />
    </MantineProvider>,
  );
  return onSave;
}

describe("NoiseFilter", () => {
  it("lets owners choose the kinds the site leaves out", () => {
    const onSave = renderFilter(true);
    expect(screen.getByText("any")).toBeDefined(); // the add-ons of any family
    fireEvent.click(screen.getByLabelText("Leave out Browser Add-On"));
    fireEvent.click(screen.getByLabelText("Leave out Middleware"));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onSave).toHaveBeenCalledWith([
      { type: "Application Management", family: "Intune Store App" },
      { type: "Middleware", family: "Java" },
    ]);
  });

  it("shows the others what is left out", () => {
    renderFilter(false);
    expect(screen.getByLabelText("Leave out Application Management").hasAttribute("disabled")).toBe(true);
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });
});
