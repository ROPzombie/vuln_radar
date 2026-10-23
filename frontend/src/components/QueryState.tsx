import { Alert, Center, Loader } from "@mantine/core";
import type { JSX } from "react";

/** Loading spinner or error message for a query; renders nothing once data is there. */
export function QueryState({ isPending, error }: { isPending: boolean; error: Error | null }): JSX.Element | null {
  if (error) {
    return (
      <Alert color="red" variant="light" title="Could not load the data">
        <span className="plain-text">{error.message}</span>
      </Alert>
    );
  }
  if (isPending) {
    return (
      <Center py="xl">
        <Loader size="sm" />
      </Center>
    );
  }
  return null;
}
