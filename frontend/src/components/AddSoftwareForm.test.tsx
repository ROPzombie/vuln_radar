import { MantineProvider } from "@mantine/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import type { Schemas } from "../api/client";
import { addMonths, today } from "../lib/findings";
import { AddSoftwareForm } from "./AddSoftwareForm";

function renderForm(props: Partial<Parameters<typeof AddSoftwareForm>[0]> = {}) {
  const onSubmit = vi.fn((body: Schemas["SoftwareAddIn"]) => Promise.resolve(body));
  render(
    <MantineProvider withCssVariables={false} withGlobalClasses={false}>
      <AddSoftwareForm
        teams={[{ slug: "network", name: "Network" }]}
        needsTeam
        platforms={[]}
        onSubmit={onSubmit}
        {...props}
      />
    </MantineProvider>,
  );
  return onSubmit;
}

const PRODUCT: Schemas["ProductOut"] = {
  vendor: "citrix",
  product: "netscaler adc",
  shown_vendor: "Citrix",
  shown_product: "NetScaler ADC",
  keys: ["vp:citrix:netscaler adc"],
  cves: 120,
};

describe("AddSoftwareForm", () => {
  it("suggests the products the vulnerability data names and takes the chosen one's names", async () => {
    const findProducts = vi.fn((q: string) => Promise.resolve(q.includes("netsc") ? [PRODUCT] : []));
    const onSubmit = renderForm({ findProducts });
    fireEvent.change(screen.getByRole("combobox", { name: /^Product/ }), { target: { value: "netscaler" } });
    fireEvent.click(await screen.findByText("Citrix NetScaler ADC", {}, { timeout: 2000 }));
    expect(findProducts).toHaveBeenCalledWith("netscaler");
    expect(screen.getByLabelText<HTMLInputElement>(/^Vendor/).value).toBe("Citrix");
    expect(screen.getByRole<HTMLInputElement>("combobox", { name: /^Product/ }).value).toBe("NetScaler ADC");
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(onSubmit.mock.calls[0]?.[0].entries[0]).toMatchObject({ vendor: "Citrix", product: "NetScaler ADC" });
  });

  it("starts a new entry with the names given", () => {
    renderForm({ initial: { vendor: "Fortinet", product: "FortiGate", version: "7.4.4" } });
    expect(screen.getByLabelText<HTMLInputElement>(/^Vendor/).value).toBe("Fortinet");
    expect(screen.getByRole<HTMLInputElement>("combobox", { name: /^Product/ }).value).toBe("FortiGate");
    expect(screen.getByLabelText<HTMLInputElement>(/^Version/).value).toBe("7.4.4");
  });

  it("adds one entry for the analyst's team, to be confirmed in half a year", () => {
    const onSubmit = renderForm();
    fireEvent.change(screen.getByLabelText(/^Vendor/), { target: { value: "Citrix" } });
    fireEvent.change(screen.getByRole("combobox", { name: /^Product/ }), { target: { value: " NetScaler ADC" } });
    expect(screen.getByText("Without a version every CVE of the product is a probable finding.")).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(onSubmit).toHaveBeenCalledWith({
      entries: [
        {
          vendor: "Citrix",
          product: " NetScaler ADC",
          version: "",
          platform: "",
          exposure: "unknown",
          installations: 1,
          notes: "",
          review_by: addMonths(today(), 6),
        },
      ],
      teams: ["network"],
    });
  });

  it("adds pasted lines, which share the rest", () => {
    const onSubmit = renderForm({ needsTeam: false, teams: [] });
    fireEvent.click(screen.getByText("Paste several"));
    fireEvent.change(screen.getByLabelText(/^Entries/), {
      target: { value: "Citrix;NetScaler ADC;14.1-29.72\nFortinet;FortiGate\nPalo Alto" },
    });
    expect(screen.getByText("2 entries; left out: line 3 (no product)")).toBeDefined();
    fireEvent.click(screen.getByRole("button", { name: "Add 2 entries" }));
    const body = onSubmit.mock.calls[0]?.[0];
    expect(body?.entries.map((entry) => [entry.product, entry.version])).toEqual([
      ["NetScaler ADC", "14.1-29.72"],
      ["FortiGate", ""],
    ]);
    expect(body?.teams).toEqual([]);
  });

  it("needs one of the analyst's teams", () => {
    renderForm({ teams: [{ slug: "network", name: "Network" }, { slug: "ot", name: "OT" }] });
    fireEvent.change(screen.getByLabelText(/^Vendor/), { target: { value: "Moxa" } });
    fireEvent.change(screen.getByRole("combobox", { name: /^Product/ }), { target: { value: "NPort 5110" } });
    expect(screen.getByText("Name one of your teams: it owns the software.")).toBeDefined();
    expect(screen.getByRole("button", { name: "Add" }).hasAttribute("disabled")).toBe(true);
  });
});
