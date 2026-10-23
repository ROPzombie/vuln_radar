import { Alert, Button, Group, PasswordInput, Stack, Text, TextInput } from "@mantine/core";
import { useMutation } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, ensureOk } from "../api/client";

/** Change the password of the signed-in local account. Other sessions end. */
export function ChangePassword({ onDone }: { onDone: () => void }): JSX.Element {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [code, setCode] = useState("");
  const change = useMutation({
    mutationFn: async () => {
      ensureOk(
        await api.POST("/api/auth/password", {
          body: { current_password: current, new_password: next, totp: code },
        }),
      );
    },
    onSettled: () => {
      setCode("");
    },
  });
  const mismatch = repeat.length > 0 && repeat !== next;

  if (change.isSuccess) {
    return (
      <Stack gap="md">
        <Alert color="green">Password changed. Other browsers signed in to your account were signed out.</Alert>
        <Group justify="flex-end">
          <Button onClick={onDone}>Done</Button>
        </Group>
      </Stack>
    );
  }
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        if (!mismatch) change.mutate();
      }}
    >
      <Stack gap="sm">
        <PasswordInput
          label="Current password"
          name="current-password"
          autoComplete="current-password"
          required
          value={current}
          onChange={(e) => {
            setCurrent(e.currentTarget.value);
          }}
        />
        <PasswordInput
          label="New password (at least 12 characters)"
          name="new-password"
          autoComplete="new-password"
          required
          minLength={12}
          value={next}
          onChange={(e) => {
            setNext(e.currentTarget.value);
          }}
        />
        <PasswordInput
          label="Repeat the new password"
          name="repeat-password"
          autoComplete="new-password"
          required
          error={mismatch ? "The passwords differ." : undefined}
          value={repeat}
          onChange={(e) => {
            setRepeat(e.currentTarget.value);
          }}
        />
        <TextInput
          label="Authenticator code"
          name="totp"
          inputMode="numeric"
          autoComplete="one-time-code"
          pattern="[0-9]{6}"
          maxLength={6}
          required
          value={code}
          onChange={(e) => {
            setCode(e.currentTarget.value.replace(/\D/g, ""));
          }}
        />
        <Text size="xs" c="dimmed">
          Lost your authenticator? An admin can reset your sign-in and send you a new setup link.
        </Text>
        {change.error && (
          <Alert color="red" variant="light">
            {change.error.message}
          </Alert>
        )}
        <Group justify="flex-end">
          <Button type="submit" loading={change.isPending} disabled={mismatch}>
            Change password
          </Button>
        </Group>
      </Stack>
    </form>
  );
}
