import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Checkbox,
  Code,
  CopyButton,
  Group,
  Menu,
  Modal,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { IconDots, IconPlus } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../../api/client";
import { sessionQuery } from "../../api/session";
import { QueryState } from "../../components/QueryState";
import { formatDateTime } from "../../lib/format";

type User = Schemas["UserAdminOut"];
type SetupLink = Schemas["SetupLinkOut"];

const usersQuery = { queryKey: ["users"], queryFn: async () => unwrap(await api.GET("/api/users")) };

/** Shown once after creating an account or resetting its sign-in. */
function SetupLinkView({ name, link, onClose }: { name: string; link: SetupLink; onClose: () => void }): JSX.Element {
  return (
    <Stack gap="md">
      <Text>
        Give this link to <b>{name}</b> over a trusted channel (in person, phone, encrypted mail). With it they set
        their password and add the account to an authenticator app. It works once, until{" "}
        {formatDateTime(link.expires_at)}, and is not shown again.
      </Text>
      <Code block className="plain-text">
        {link.setup_url}
      </Code>
      <Group justify="flex-end">
        <CopyButton value={link.setup_url}>
          {({ copied, copy }) => (
            <Button variant="light" color={copied ? "green" : "blue"} onClick={copy}>
              {copied ? "Copied" : "Copy link"}
            </Button>
          )}
        </CopyButton>
        <Button onClick={onClose}>Done</Button>
      </Group>
    </Stack>
  );
}

function CreateAccount({ onCreated }: { onCreated: (name: string, link: SetupLink) => void }): JSX.Element {
  const queryClient = useQueryClient();
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [isAdmin, setIsAdmin] = useState(false);
  const create = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST("/api/users", {
          body: { username, display_name: displayName, email: email || null, is_admin: isAdmin },
        }),
      ),
    onSuccess: (created) => {
      void queryClient.invalidateQueries({ queryKey: usersQuery.queryKey });
      onCreated(created.user.display_name, created);
    },
  });
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        create.mutate();
      }}
    >
      <Stack gap="sm">
        <TextInput
          label="User name"
          description="Lower case, e.g. erika.mustermann. Used to sign in; cannot be changed."
          name="account_username"
          required
          pattern="[a-z][a-z0-9._\-]{2,63}"
          value={username}
          onChange={(e) => {
            setUsername(e.currentTarget.value.toLowerCase());
          }}
        />
        <TextInput
          label="Display name"
          name="account_display_name"
          required
          maxLength={200}
          value={displayName}
          onChange={(e) => {
            setDisplayName(e.currentTarget.value);
          }}
        />
        <TextInput
          label="E-mail (optional)"
          type="email"
          name="account_email"
          value={email}
          onChange={(e) => {
            setEmail(e.currentTarget.value);
          }}
        />
        <Checkbox
          label="Admin (sees every site; manages accounts, sites and feeds)"
          checked={isAdmin}
          onChange={(e) => {
            setIsAdmin(e.currentTarget.checked);
          }}
        />
        <Text size="xs" c="dimmed">
          Site roles are granted under Sites, once the account exists. Admins need none: they see every site.
        </Text>
        {create.error && (
          <Alert color="red" variant="light">
            {create.error.message}
          </Alert>
        )}
        <Group justify="flex-end">
          <Button type="submit" loading={create.isPending}>
            Create account
          </Button>
        </Group>
      </Stack>
    </form>
  );
}

type Pending = { kind: "reset" | "deactivate" | "reactivate" | "grant" | "revoke"; user: User };

const CONFIRM_TEXT: Record<Pending["kind"], (name: string) => string> = {
  reset: (name) =>
    `${name} is signed out everywhere; password and authenticator are removed. A new setup link replaces them.`,
  deactivate: (name) => `${name} is signed out everywhere and cannot sign in until reactivated.`,
  reactivate: (name) => `${name} will be able to sign in again.`,
  grant: (name) => `${name} will see every site and manage accounts, sites and feeds.`,
  revoke: (name) => `${name} keeps their site roles but no longer sees the other sites or administers the radar.`,
};

export function UsersPage(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const queryClient = useQueryClient();
  const users = useQuery(usersQuery);
  const config = useQuery({
    queryKey: ["auth-config"],
    queryFn: async () => unwrap(await api.GET("/api/auth/config")),
    staleTime: Infinity,
  });
  const [creating, setCreating] = useState(false);
  const [shownLink, setShownLink] = useState<{ name: string; link: SetupLink } | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);

  const act = useMutation({
    mutationFn: async ({ kind, user }: Pending): Promise<SetupLink | null> => {
      const path = { params: { path: { user_id: user.id } } };
      if (kind === "reset") return unwrap(await api.POST("/api/users/{user_id}/setup-link", path));
      const body =
        kind === "grant" || kind === "revoke" ? { is_admin: kind === "grant" } : { is_active: kind === "reactivate" };
      unwrap(await api.PATCH("/api/users/{user_id}", { ...path, body }));
      return null;
    },
    onSuccess: (link, { user }) => {
      setPending(null);
      if (link) setShownLink({ name: user.display_name, link });
      void queryClient.invalidateQueries({ queryKey: usersQuery.queryKey });
    },
  });

  function actions(user: User): { kind: Pending["kind"]; label: string; danger?: boolean }[] {
    const list: { kind: Pending["kind"]; label: string; danger?: boolean }[] = [];
    if (user.auth_source === "local") {
      list.push({ kind: "reset", label: user.pending_setup ? "New setup link" : "Reset sign-in", danger: true });
      list.push(user.is_admin ? { kind: "revoke", label: "Revoke admin" } : { kind: "grant", label: "Make admin" });
    }
    list.push(
      user.is_active
        ? { kind: "deactivate", label: "Deactivate", danger: true }
        : { kind: "reactivate", label: "Reactivate" },
    );
    return list;
  }

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-start">
        <Stack gap={4}>
          <Title order={2}>Users</Title>
          <Text c="dimmed" maw={760}>
            Local accounts sign in with password and authenticator code; you create them here and their owners set
            them up through a one-time link. With single sign-on, people appear after their first sign-in.
          </Text>
        </Stack>
        {config.data?.local && (
          <Button
            leftSection={<IconPlus size={16} />}
            onClick={() => {
              setCreating(true);
            }}
          >
            New account
          </Button>
        )}
      </Group>
      <QueryState isPending={users.isPending} error={users.error} />
      {users.data && (
        <div className="table-scroll">
          <Table striped verticalSpacing="sm">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Sign-in</Table.Th>
                <Table.Th>Last sign-in</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {users.data.map((user) => (
                <Table.Tr key={user.id}>
                  <Table.Td>
                    <Group gap={6}>
                      <Text size="sm" fw={600}>
                        {user.display_name}
                      </Text>
                      {user.is_admin && (
                        <Badge size="xs" variant="light">
                          admin
                        </Badge>
                      )}
                    </Group>
                    <Text size="xs" c="dimmed">
                      {user.username ?? user.email}
                      {user.username && user.email ? ` · ${user.email}` : ""}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge variant="light" color={user.auth_source === "local" ? "orange" : "blue"}>
                      {user.auth_source === "local" ? "local account" : "single sign-on"}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{formatDateTime(user.last_login_at)}</Text>
                  </Table.Td>
                  <Table.Td>
                    {user.pending_setup && user.is_active ? (
                      <Badge color="yellow" variant="light">
                        setup pending
                      </Badge>
                    ) : (
                      <Badge color={user.is_active ? "green" : "gray"} variant="light">
                        {user.is_active ? "active" : "deactivated"}
                      </Badge>
                    )}
                  </Table.Td>
                  <Table.Td>
                    {user.id !== session?.user.id && (
                      <Menu position="bottom-end" withinPortal>
                        <Menu.Target>
                          <ActionIcon variant="subtle" aria-label={`Actions for ${user.display_name}`}>
                            <IconDots size={18} />
                          </ActionIcon>
                        </Menu.Target>
                        <Menu.Dropdown>
                          {actions(user).map((action) => (
                            <Menu.Item
                              key={action.kind}
                              color={action.danger ? "red" : undefined}
                              onClick={() => {
                                act.reset();
                                setPending({ kind: action.kind, user });
                              }}
                            >
                              {action.label}
                            </Menu.Item>
                          ))}
                        </Menu.Dropdown>
                      </Menu>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}

      <Modal
        opened={creating}
        onClose={() => {
          setCreating(false);
        }}
        title="New local account"
      >
        <CreateAccount
          onCreated={(name, link) => {
            setCreating(false);
            setShownLink({ name, link });
          }}
        />
      </Modal>

      <Modal
        opened={shownLink !== null}
        onClose={() => {
          setShownLink(null);
        }}
        title="Setup link"
        size="lg"
      >
        {shownLink && (
          <SetupLinkView
            name={shownLink.name}
            link={shownLink.link}
            onClose={() => {
              setShownLink(null);
            }}
          />
        )}
      </Modal>

      <Modal
        opened={pending !== null}
        onClose={() => {
          setPending(null);
        }}
        title="Please confirm"
      >
        {pending && (
          <Stack gap="md">
            <Text>{CONFIRM_TEXT[pending.kind](pending.user.display_name)}</Text>
            {act.error && (
              <Alert color="red" variant="light">
                {act.error.message}
              </Alert>
            )}
            <Group justify="flex-end">
              <Button
                variant="default"
                onClick={() => {
                  setPending(null);
                }}
              >
                Cancel
              </Button>
              <Button
                color={pending.kind === "reset" || pending.kind === "deactivate" ? "red" : "blue"}
                loading={act.isPending}
                onClick={() => {
                  act.mutate(pending);
                }}
              >
                Confirm
              </Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </Stack>
  );
}
