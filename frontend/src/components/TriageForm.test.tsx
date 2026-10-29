import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { addMonths, today } from "../lib/findings";
import { TriageForm } from "./TriageForm";

function renderForm(props: Partial<Parameters<typeof TriageForm>[0]> = {}) {
  const onSubmit = vi.fn(() => Promise.resolve());
  render(
    <MantineProvider withCssVariables={false} withGlobalClasses={false}>
      <TriageForm mayAcceptRisk={false} onSubmit={onSubmit} {...props} />
    </MantineProvider>,
  );
  return onSubmit;
}

describe("TriageForm", () => {
  it("needs a reason for not affected", () => {
    const onSubmit = renderForm({ initial: { status: "not_affected" } });
    const save = screen.getByRole("button", { name: "Save" });
    expect(save.hasAttribute("disabled")).toBe(true);
    expect(screen.getByText("Not affected and risk accepted need a reason.")).toBeDefined();
    fireEvent.change(screen.getByLabelText("Reason (needed)"), { target: { value: " not loaded " } });
    fireEvent.click(save);
    expect(onSubmit).toHaveBeenCalledWith({ status: "not_affected", reason: "not loaded", review_by: null });
  });

  it("accepts a risk until a day six months ahead at most, for owners only", () => {
    const onSubmit = renderForm({ initial: { status: "risk_accepted", reason: "isolated" }, mayAcceptRisk: true });
    const until = screen.getByLabelText("Accepted until");
    expect(until.getAttribute("max")).toBe(addMonths(today(), 6));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onSubmit).toHaveBeenCalledWith({ status: "risk_accepted", reason: "isolated", review_by: addMonths(today(), 6) });
  });

  it("offers no risk acceptance to analysts", () => {
    const onSubmit = renderForm({ initial: { status: "risk_accepted", reason: "isolated" } });
    expect(screen.queryByLabelText("Accepted until")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(onSubmit).toHaveBeenCalledWith({ status: "acknowledged", reason: "isolated", review_by: null });
  });
});
