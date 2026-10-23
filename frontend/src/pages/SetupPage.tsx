import { Alert, Anchor, Button, Center, Code, Loader, Paper, PasswordInput, Stack, Text, TextInput, Title } from "@mantine/core";
import { IconRadar } from "@tabler/icons-react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { QRCodeSVG } from "qrcode.react";
import { type JSX, useEffect, useState } from "react";

import { api, ensureOk, unwrap } from "../api/client";
import { formatDateTime } from "../lib/format";

/** The TOTP secret in groups of four, easier to type into an app by hand. */
function grouped(secret: string): string {
  return secret.replace(/(.{4})(?=.)/g, "$1 ");
}

/**
 * Set password and TOTP of a local account from a one-time setup link
 * (`/setup#<token>`). The token is in the fragment, which never reaches the
 * server's logs; it is removed from the address bar as soon as it is read.
 */
export function SetupPage(): JSX.Element {
  const [token] = useState(() => window.location.hash.slice(1));
  useEffect(() => {
    if (window.location.hash) window.history.replaceState(null, "", window.location.pathname);
  }, []);

  const info = useQuery({
    queryKey: ["account-setup", token],
    queryFn: async () => unwrap(await api.POST("/api/auth/setup/start", { body: { token } })),
    enabled: token.length > 0,
    retry: false,
    staleTime: Infinity,
  });

  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [code, setCode] = useState("");
  const complete = useMutation({
    mutationFn: async () => {
      ensureOk(await api.POST("/api/auth/setup/complete", { body: { token, password, totp: code } }));
    },
    onError: () => {
      setCode("");
    },
  });
  const mismatch = repeat.length > 0 && repeat !== password;

  let content: JSX.Element;
  if (!token) {
    content = <Alert color="red">This page needs a setup link. Ask an admin to create one for you.</Alert>;
  } else if (info.isPending) {
    content = (
      <Center py="xl">
        <Loader size="sm" />
      </Center>
    );
  } else if (info.error) {
    content = <Alert color="red">{info.error.message}</Alert>;
  } else if (complete.isSuccess) {
    content = (
      <Stack gap="md">
        <Alert color="green" title="Your account is ready">
          Sign in with your user name, your new password and a code from the authenticator app.
        </Alert>
        <Button renderRoot={(props) => <Link to="/login" search={{}} {...props} />}>Go to sign-in</Button>
      </Stack>
    );
  } else {
    const setup = info.data;
    content = (
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (!mismatch) complete.mutate();
        }}
      >
        <Stack gap="md">
          <Text>
            Account <b>{setup.username}</b> ({setup.display_name}). This link works until{" "}
            {formatDateTime(setup.expires_at)}.
          </Text>

          <Stack gap={6}>
            <Text fw={600}>1. Add the account to an authenticator app</Text>
            <Text size="sm" c="dimmed">
              For example Microsoft Authenticator, Google Authenticator or FreeOTP: scan the code, or enter the key
              by hand.
            </Text>
            <Center py="xs">
              <QRCodeSVG value={setup.otpauth_uri} size={176} marginSize={2} title="Authenticator QR code" />
            </Center>
            <Code block ta="center">
              {grouped(setup.totp_secret)}
            </Code>
          </Stack>

          <Stack gap={6}>
            <Text fw={600}>2. Choose a password</Text>
            <PasswordInput
              label={`New password (at least ${setup.min_password_length} characters)`}
              name="new-password"
              autoComplete="new-password"
              required
              minLength={setup.min_password_length}
              value={password}
              onChange={(e) => {
                setPassword(e.currentTarget.value);
              }}
            />
            <PasswordInput
              label="Repeat the password"
              name="repeat-password"
              autoComplete="new-password"
              required
              error={mismatch ? "The passwords differ." : undefined}
              value={repeat}
              onChange={(e) => {
                setRepeat(e.currentTarget.value);
              }}
            />
          </Stack>

          <Stack gap={6}>
            <Text fw={600}>3. Confirm with a code from the app</Text>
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
          </Stack>

          {complete.error && (
            <Alert color="red" variant="light">
              {complete.error.message}
            </Alert>
          )}
          <Button type="submit" loading={complete.isPending} disabled={mismatch}>
            Set up account
          </Button>
        </Stack>
      </form>
    );
  }

  return (
    <div className="login-page">
      <Paper className="setup-card" withBorder shadow="sm" p="xl" radius="md">
        <Stack gap="lg">
          <Stack gap={4} align="center">
            <IconRadar size={40} stroke={1.4} color="var(--mantine-color-blue-6)" />
            <Title order={3}>Set up your account</Title>
          </Stack>
          {content}
          <Text size="xs" c="dimmed" ta="center">
            <Anchor renderRoot={(props) => <Link to="/login" search={{}} {...props} />}>Back to sign-in</Anchor>
          </Text>
        </Stack>
      </Paper>
    </div>
  );
}
