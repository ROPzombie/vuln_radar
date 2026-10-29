import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { Rapid7Posts } from "./Rapid7Posts";

const etr = {
  title: "CVE-2026-1731: Critical BeyondTrust remote code execution",
  link: "https://www.rapid7.com/blog/post/etr-cve-2026-1731/",
  published: "2026-10-23T14:02:11Z",
  kind: "etr",
} as const;

function renderPosts(posts: Parameters<typeof Rapid7Posts>[0]["posts"]) {
  return render(
    <MantineProvider withCssVariables={false} withGlobalClasses={false}>
      <Rapid7Posts posts={posts} />
    </MantineProvider>,
  );
}

describe("Rapid7Posts", () => {
  it("links each post to Rapid7's blog and names its kind", () => {
    renderPosts([etr]);
    expect(screen.getByRole("link", { name: etr.title }).getAttribute("href")).toBe(etr.link);
    expect(screen.getByText("Emergent Threat Response")).toBeDefined();
    expect(screen.getByText("23.10.26")).toBeDefined();
  });

  it("shows a post without a link as text", () => {
    renderPosts([{ ...etr, link: "", kind: "disclosure", published: null }]);
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.getByText(etr.title)).toBeDefined();
    expect(screen.getByText("Rapid7 disclosure")).toBeDefined();
  });

  it("shows nothing without posts", () => {
    const { container } = renderPosts([]);
    expect(container.textContent).toBe("");
  });
});
