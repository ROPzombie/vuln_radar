import { Alert, Badge, Group, Stack, Text, Title } from "@mantine/core";
import type { JSX } from "react";

/** A page that arrives with phase 1 of the plan (docs/PLAN.md). */
export function PlaceholderPage({ title, text }: { title: string; text: string }): JSX.Element {
  return (
    <Stack gap="md" maw={760}>
      <Group gap="sm">
        <Title order={2}>{title}</Title>
        <Badge variant="light" color="gray">
          phase 1
        </Badge>
      </Group>
      <Text>{text}</Text>
      <Alert variant="light" color="gray">
        This part of the radar is not built yet.
      </Alert>
    </Stack>
  );
}
