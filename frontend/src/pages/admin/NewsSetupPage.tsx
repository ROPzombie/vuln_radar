import { Alert, Badge, Button, Group, SegmentedControl, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { IconPlus, IconTrash } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../../api/client";
import { MAIL_LANGUAGES, mailHours } from "../../components/MailSettings";
import { QueryState } from "../../components/QueryState";
import { formatDateTime } from "../../lib/format";

type Setup = Schemas["NewsSetupOut"];
type Language = Schemas["NewsMailboxIn"]["language"];
const SETUP_QUERY = ["news", "setup"];

/** What an hour's mail announced, by kind: "2 CVEs, 1 notice". */
export function announced(counts: Record<string, number>): string {
  const names: [string, string, string][] = [
    ["cve", "CVE", "CVEs"],
    ["notice", "notice", "notices"],
    ["story", "story", "stories"],
  ];
  return names
    .filter(([kind]) => (counts[kind] ?? 0) > 0)
    .map(([kind, one, many]) => `${counts[kind]} ${counts[kind] === 1 ? one : many}`)
    .join(", ");
}

/** The admins' view of the news: who gets the mail about announcements, and the sites the board reads. */
export function NewsSetupPage(): JSX.Element {
  const queryClient = useQueryClient();
  const setup = useQuery({
    queryKey: SETUP_QUERY,
    queryFn: async () => unwrap(await api.GET("/api/news/setup")),
  });
  const [address, setAddress] = useState("");
  const [language, setLanguage] = useState<Language>("en");
  const refresh = (): void => {
    void queryClient.invalidateQueries({ queryKey: SETUP_QUERY });
  };
  const add = useMutation({
    mutationFn: async () =>
      unwrap(await api.POST("/api/news/mailboxes", { body: { address: address.trim(), language } })),
    onSuccess: () => {
      setAddress("");
      refresh();
    },
  });
  const remove = useMutation({
    mutationFn: async (id: number) => {
      unwrap(await api.DELETE("/api/news/mailboxes/{mailbox_id}", { params: { path: { mailbox_id: id } } }));
    },
    onSuccess: refresh,
  });

  return (
    <Stack gap="lg">
      <Title order={2}>News setup</Title>
      <QueryState isPending={setup.isPending} error={setup.error} />
      {setup.data && (
        <>
          <Stack gap="sm">
            <Title order={3}>Mail</Title>
            <Text size="sm" c="dimmed">
              {setup.data.subscribers} {setup.data.subscribers === 1 ? "user" : "users"} · weekdays{" "}
              {mailHours(setup.data.hours)}
            </Text>
            {!setup.data.relay && (
              <Alert variant="light" color="gray">
                The radar cannot send mail yet: no mail relay is set up.
              </Alert>
            )}
            {(add.error ?? remove.error) && (
              <Alert variant="light" color="red">
                {(add.error ?? remove.error)?.message}
              </Alert>
            )}
            <Mailboxes
              mailboxes={setup.data.mailboxes}
              busy={remove.isPending}
              onRemove={(id) => {
                remove.mutate(id);
              }}
            />
            <form
              onSubmit={(event) => {
                event.preventDefault();
                if (address.trim()) add.mutate();
              }}
            >
              <Group gap="sm" align="flex-end">
                <TextInput
                  label="Shared mailbox"
                  name="address"
                  type="email"
                  placeholder="soc@example.org"
                  value={address}
                  onChange={(event) => {
                    setAddress(event.currentTarget.value);
                  }}
                  w={320}
                />
                <SegmentedControl
                  size="sm"
                  data={MAIL_LANGUAGES}
                  value={language}
                  onChange={(value) => {
                    setLanguage(value);
                  }}
                />
                <Button type="submit" variant="light" leftSection={<IconPlus size={16} />} loading={add.isPending}>
                  Add
                </Button>
              </Group>
            </form>
          </Stack>
          <Feeds feeds={setup.data.feeds} />
          <Mails mails={setup.data.mails} />
        </>
      )}
    </Stack>
  );
}

function Mailboxes({
  mailboxes,
  busy,
  onRemove,
}: {
  mailboxes: Setup["mailboxes"];
  busy: boolean;
  onRemove: (id: number) => void;
}): JSX.Element | null {
  if (mailboxes.length === 0) return null;
  return (
    <div className="table-scroll">
      <Table verticalSpacing="xs">
        <Table.Tbody>
          {mailboxes.map((mailbox) => (
            <Table.Tr key={mailbox.id}>
              <Table.Td className="plain-text">{mailbox.address}</Table.Td>
              <Table.Td>{MAIL_LANGUAGES.find((l) => l.value === mailbox.language)?.label}</Table.Td>
              <Table.Td>
                <Group justify="flex-end">
                  <Button
                    size="xs"
                    variant="subtle"
                    color="red"
                    leftSection={<IconTrash size={14} />}
                    disabled={busy}
                    aria-label={`Remove ${mailbox.address}`}
                    onClick={() => {
                      onRemove(mailbox.id);
                    }}
                  >
                    Remove
                  </Button>
                </Group>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </div>
  );
}

function Feeds({ feeds }: { feeds: Setup["feeds"] }): JSX.Element {
  return (
    <Stack gap="sm">
      <Title order={3}>Sites</Title>
      <div className="table-scroll">
        <Table verticalSpacing="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Site</Table.Th>
              <Table.Th>Articles, 30 days</Table.Th>
              <Table.Th>Read</Table.Th>
              <Table.Th>With a CVE</Table.Th>
              <Table.Th>Newest</Table.Th>
              <Table.Th>Last run</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {feeds.map((feed) => (
              <Table.Tr key={feed.name}>
                <Table.Td>
                  <Group gap="xs">
                    <Text size="sm">{feed.title}</Text>
                    {feed.kind === "authority" && (
                      <Badge color="grape" variant="light">
                        announces alone
                      </Badge>
                    )}
                    {!feed.counts && (
                      <Badge color="gray" variant="light">
                        joins, does not count
                      </Badge>
                    )}
                  </Group>
                </Table.Td>
                <Table.Td>{feed.articles}</Table.Td>
                <Table.Td>{feed.reads_articles ? feed.read : "–"}</Table.Td>
                <Table.Td>{feed.with_cve}</Table.Td>
                <Table.Td>{feed.newest ? formatDateTime(feed.newest) : "–"}</Table.Td>
                <Table.Td>
                  {feed.problem ? (
                    <Text size="sm" c="red" className="plain-text">
                      {feed.problem}
                    </Text>
                  ) : (
                    "ok"
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </div>
    </Stack>
  );
}

function Mails({ mails }: { mails: Setup["mails"] }): JSX.Element | null {
  if (mails.length === 0) return null;
  return (
    <Stack gap="sm">
      <Title order={3}>Mails sent</Title>
      <div className="table-scroll">
        <Table verticalSpacing="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>When</Table.Th>
              <Table.Th>Announced</Table.Th>
              <Table.Th>Mails</Table.Th>
              <Table.Th>Status</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {mails.map((mail) => (
              <Table.Tr key={mail.created_at}>
                <Table.Td>{formatDateTime(mail.created_at)}</Table.Td>
                <Table.Td>{announced(mail.counts)}</Table.Td>
                <Table.Td>
                  {mail.recipients}
                  {mail.refused > 0 && `, ${mail.refused} refused`}
                </Table.Td>
                <Table.Td>
                  <Text size="sm" c={mail.status === "sent" ? undefined : "red"} className="plain-text">
                    {mail.status}
                    {mail.error ? `: ${mail.error}` : ""}
                  </Text>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </div>
    </Stack>
  );
}
