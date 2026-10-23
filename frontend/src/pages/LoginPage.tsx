import { Alert, Button, Divider, Paper, PasswordInput, Stack, Text, TextInput, Title } from "@mantine/core";
import { IconLogin, IconRadar } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { type JSX, useEffect, useState } from "react";

import { api, unwrap } from "../api/client";
import { rememberSession, sessionQuery } from "../api/session";
import { safeNextPath } from "../lib/safeNext";

const ERRORS: Record<string, string> = {
  sso: "Single sign-on did not complete. Please try again; if it keeps failing, contact the administrators.",
  sso_unavailable: "The identity provider cannot be reached right now.",
};

export function LoginPage(props: { next?: string | undefined; error?: string | undefined }): JSX.Element {
  const next = safeNextPath(props.next);
  const router = useRouter();
  const queryClient = useQueryClient();
  const session = useQuery(sessionQuery);
  const config = useQuery({
    queryKey: ["auth-config"],
    queryFn: async () => unwrap(await api.GET("/api/auth/config")),
    staleTime: Infinity,
  });

  // Already signed in (e.g. back button): continue.
  useEffect(() => {
    if (session.data) router.history.push(next);
  }, [session.data, next, router]);

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const login = useMutation({
    mutationFn: async () =>
      unwrap(await api.POST("/api/auth/local/login", { body: { username, password, totp } })),
    onSuccess: (info) => {
      rememberSession(queryClient, info);
      router.history.push(next);
    },
    onSettled: () => {
      setPassword("");
      setTotp("");
    },
  });

  const errorText = props.error ? (ERRORS[props.error] ?? ERRORS.sso) : undefined;

  return (
    <div className="login-page">
      <Paper className="login-card" withBorder shadow="sm" p="xl" radius="md">
        <Stack gap="lg">
          <Stack gap={4} align="center">
            <IconRadar size={40} stroke={1.4} color="var(--mantine-color-blue-6)" />
            <Title order={3}>bgk-vuln-radar</Title>
            <Text size="sm" c="dimmed">
              Vulnerability radar for the BGK IT software inventory
            </Text>
          </Stack>

          {errorText && (
            <Alert color="red" variant="light">
              {errorText}
            </Alert>
          )}

          {config.data?.oidc && (
            <Button
              size="md"
              leftSection={<IconLogin size={18} />}
              onClick={() => {
                window.location.assign(`/api/auth/oidc/login?next=${encodeURIComponent(next)}`);
              }}
            >
              Sign in with your company account
            </Button>
          )}

          {config.data?.local && (
            <>
              {config.data.oidc && <Divider label="or with a local account" labelPosition="center" />}
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  login.mutate();
                }}
              >
                <Stack gap="sm">
                  <TextInput
                    label="Username"
                    name="username"
                    autoComplete="username"
                    required
                    value={username}
                    onChange={(e) => {
                      setUsername(e.currentTarget.value);
                    }}
                  />
                  <PasswordInput
                    label="Password"
                    name="password"
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(e) => {
                      setPassword(e.currentTarget.value);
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
                    value={totp}
                    onChange={(e) => {
                      setTotp(e.currentTarget.value.replace(/\D/g, ""));
                    }}
                  />
                  {login.error && (
                    <Alert color="red" variant="light">
                      {login.error.message}
                    </Alert>
                  )}
                  <Button type="submit" variant={config.data.oidc ? "default" : "filled"} loading={login.isPending}>
                    Sign in
                  </Button>
                  <Text size="xs" c="dimmed" ta="center">
                    No account yet, or lost your authenticator? Ask an admin for a setup link.
                  </Text>
                </Stack>
              </form>
            </>
          )}

          {config.error && (
            <Alert color="red" variant="light">
              The server cannot be reached.
            </Alert>
          )}
        </Stack>
      </Paper>
    </div>
  );
}
