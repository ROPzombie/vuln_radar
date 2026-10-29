import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ExternalLink, isWebUrl } from "./ExternalLink";

function renderLink(href: string, text = "reference") {
  return render(
    <MantineProvider withCssVariables={false} withGlobalClasses={false}>
      <ExternalLink href={href}>{text}</ExternalLink>
    </MantineProvider>,
  );
}

describe("ExternalLink", () => {
  it("links http(s) with no referrer and no opener", () => {
    renderLink("https://example.org/advisory");
    const link = screen.getByRole("link", { name: "reference" });
    expect(link.getAttribute("href")).toBe("https://example.org/advisory");
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
    expect(link.getAttribute("target")).toBe("_blank");
  });

  it.each(["javascript:alert(1)", "data:text/html,<b>x</b>", "/api/session", "ftp://example.org/x"])(
    "shows %s as text, never as a link",
    (href) => {
      renderLink(href);
      expect(screen.queryByRole("link")).toBeNull();
      expect(screen.getByText("reference")).toBeDefined();
    },
  );

  it("knows web URLs", () => {
    expect(isWebUrl("http://example.org")).toBe(true);
    expect(isWebUrl("JAVASCRIPT:alert(1)")).toBe(false);
    expect(isWebUrl("not a url")).toBe(false);
  });
});
