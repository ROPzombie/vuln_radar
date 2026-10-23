import { Anchor, Stack, Text, Title } from "@mantine/core";
import { Link } from "@tanstack/react-router";
import type { JSX } from "react";

export function NotFound(): JSX.Element {
  return (
    <Stack p="xl" gap="xs">
      <Title order={2}>Page not found</Title>
      <Text>
        <Anchor renderRoot={(props) => <Link to="/" {...props} />}>Back to the radar</Anchor>
      </Text>
    </Stack>
  );
}
