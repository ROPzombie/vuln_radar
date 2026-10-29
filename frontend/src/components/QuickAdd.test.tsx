import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { api, type Schemas } from "../api/client";
import { sessionQuery } from "../api/session";
import { addableSites, QuickAdd } from "./QuickAdd";

type Site = Schemas["SiteRoleOut"];

const TEAM_ANALYST: Site = {
  slug: "bga",
  name: "BGA",
  role: null,
  teams: [{ slug: "network", name: "Network", role: "analyst" }],
};
const TEAM_VIEWER: Site = { slug: "bgv", name: "BGV", role: null, teams: [{ slug: "linux", name: "Linux", role: "viewer" }] };
const OWNER: Site = { slug: "bgk", name: "BGK", role: "owner", teams: [] };

function session(sites: Site[]): Schemas["SessionInfo"] {
  return {
    user: { id: "u1", display_name: "Ana", username: "ana", email: null, is_admin: false, auth_source: "local" },
    sites,
    csrf_token: "token",
    expires_at: "2026-10-29T18:00:00Z",
    idle_timeout_seconds: 1800,
  };
}

function renderQuickAdd(sites: Site[], props: Partial<Parameters<typeof QuickAdd>[0]> = {}): void {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  queryClient.setQueryData(sessionQuery.queryKey, session(sites));
  render(
    <QueryClientProvider client={queryClient}>
      <MantineProvider env="test" withCssVariables={false} withGlobalClasses={false}>
        <QuickAdd vendor="Citrix" product="NetScaler ADC" {...props} />
      </MantineProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("addableSites", () => {
  it("lists the sites the caller adds software to, leaving one out", () => {
    expect(addableSites([TEAM_ANALYST, TEAM_VIEWER, OWNER]).map((s) => s.slug)).toEqual(["bga", "bgk"]);
    expect(addableSites([TEAM_ANALYST, OWNER], "bga").map((s) => s.slug)).toEqual(["bgk"]);
  });
});

describe("QuickAdd", () => {
  it("shows nothing to someone who may not add software", () => {
    renderQuickAdd([TEAM_VIEWER]);
    expect(screen.queryByRole("button")).toBeNull();
    renderQuickAdd([OWNER], { exclude: "bgk" });
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("adds the product to the first of the caller's sites, the names filled in, for the analyst's team", async () => {
    vi.spyOn(api, "GET").mockImplementation((path: string) =>
      Promise.resolve({
        data: path.endsWith("/teams")
          ? []
          : { entries: 0, installations: 0, platforms: [], exposures: [], unassigned: null, last_import: null },
        response: new Response(),
      }),
    );
    const post = vi.spyOn(api, "POST").mockResolvedValue({ data: { added: 1, existing: 0 }, response: new Response() });
    renderQuickAdd([TEAM_ANALYST, OWNER]);
    fireEvent.click(screen.getByRole("button", { name: "Add to site" }));
    expect(screen.getByLabelText<HTMLInputElement>(/^Vendor/).value).toBe("Citrix");
    expect(screen.getByRole<HTMLInputElement>("combobox", { name: /^Product/ }).value).toBe("NetScaler ADC");
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(await screen.findByText(/1 added to BGA\./)).toBeDefined();
    expect(post).toHaveBeenCalledWith(
      "/api/sites/{slug}/software",
      expect.objectContaining({ params: { path: { slug: "bga" } } }),
    );
    const body = (post.mock.calls[0]?.[1] as { body: Schemas["SoftwareAddIn"] } | undefined)?.body;
    expect(body?.entries[0]).toMatchObject({ vendor: "Citrix", product: "NetScaler ADC", version: "" });
    expect(body?.teams).toEqual(["network"]);
  });
});
