import { Badge, Group, Stack, Text } from "@mantine/core";
import type { JSX } from "react";

import type { Schemas } from "../api/client";
import { POST_KINDS } from "../lib/findings";
import { formatDate } from "../lib/format";
import { ExternalLink } from "./ExternalLink";

/** Rapid7's blog posts on the vulnerability: Emergent Threat Responses and Rapid7's own disclosures. */
export function Rapid7Posts({ posts }: { posts: Schemas["Rapid7PostOut"][] }): JSX.Element | null {
  if (posts.length === 0) return null;
  return (
    <Stack gap={4}>
      <Text size="sm" fw={600}>
        Rapid7 blog
      </Text>
      {posts.map((post) => (
        <Group key={`${post.link}|${post.title}`} gap="xs" wrap="nowrap">
          <Badge size="sm" variant="light" color={POST_KINDS[post.kind]?.color ?? "gray"}>
            {POST_KINDS[post.kind]?.label ?? post.kind}
          </Badge>
          <Text size="sm">
            {post.link ? (
              <ExternalLink href={post.link}>{post.title || post.link}</ExternalLink>
            ) : (
              <span className="plain-text">{post.title}</span>
            )}
          </Text>
          <Text size="xs" c="dimmed">
            {formatDate(post.published)}
          </Text>
        </Group>
      ))}
    </Stack>
  );
}
