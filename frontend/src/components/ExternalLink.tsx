import { Anchor } from "@mantine/core";
import type { JSX, ReactNode } from "react";

/** True for absolute http(s) URLs; everything else (javascript:, data:, relative) is not a link. */
export function isWebUrl(url: string): boolean {
  try {
    const { protocol } = new URL(url);
    return protocol === "https:" || protocol === "http:";
  } catch {
    return false;
  }
}

/**
 * A link to another site, from untrusted data (vulnerability references): only
 * http(s) becomes a link, it opens in a new tab and gives away no referrer and
 * no window handle. Anything else is shown as plain text.
 */
export function ExternalLink({ href, children }: { href: string; children?: ReactNode }): JSX.Element {
  if (!isWebUrl(href)) {
    return <span className="plain-text">{children ?? href}</span>;
  }
  return (
    <Anchor href={href} target="_blank" rel="noopener noreferrer" className="plain-text">
      {children ?? href}
    </Anchor>
  );
}
