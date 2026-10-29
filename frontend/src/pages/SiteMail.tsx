import { Alert, Badge, Button, Group, SegmentedControl, Stack, Table, TagsInput, Text, Title } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../api/client";
import { MAIL_LANGUAGES } from "../components/MailSettings";
import { QueryState } from "../components/QueryState";
import { formatDateTime } from "../lib/format";

type Site = Schemas["SiteOut"];
type Team = Schemas["TeamOut"];
type Language = Site["mail_language"];

const STATUS_COLORS: Record<string, string> = { sent: "teal", partly: "yellow", failed: "red", empty: "gray" };
const KINDS: Record<string, string> = { digest: "digest", alert: "P1 mail", test: "test" };

/** Shared mailboxes and the language of their mails, saved together. */
function Mailboxes({
  label,
  saved,
  savedLanguage,
  onSave,
  saving,
}: {
  label: string;
  saved: string[];
  savedLanguage: Language;
  onSave: (mailboxes: string[], language: Language) => void;
  saving: boolean;
}): JSX.Element {
  const [value, setValue] = useState<string[]>(saved);
  const [language, setLanguage] = useState<Language>(savedLanguage);
  const changed = value.join("\n") !== saved.join("\n") || language !== savedLanguage;
  return (
    <Group align="flex-end" gap="xs" wrap="nowrap">
      <TagsInput
        label={label}
        placeholder="it-team@example.org, then Enter"
        value={value}
        onChange={setValue}
        splitChars={[",", ";", " "]}
        clearable
        style={{ flex: 1 }}
      />
      <SegmentedControl
        size="sm"
        data={MAIL_LANGUAGES}
        value={language}
        aria-label={`Language of the mails to ${label}`}
        onChange={(next) => {
          setLanguage(next);
        }}
      />
      <Button
        size="sm"
        disabled={!changed}
        loading={saving}
        onClick={() => {
          onSave(value, language);
        }}
      >
        Save
      </Button>
    </Group>
  );
}

/** A site's mail, for its owners: shared mailboxes of the site and its teams, and what was sent. */
export function SiteMail({ site }: { site: Site }): JSX.Element {
  const queryClient = useQueryClient();
  const teams = useQuery({
    queryKey: ["sites", site.slug, "teams"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/teams", { params: { path: { slug: site.slug } } })),
  });
  const log = useQuery({
    queryKey: ["sites", site.slug, "mail", "log"],
    queryFn: async () =>
      unwrap(await api.GET("/api/sites/{slug}/mail/log", { params: { path: { slug: site.slug } } })),
  });
  const saveSite = useMutation({
    mutationFn: async (args: { mailboxes: string[]; language: Language }) =>
      unwrap(
        await api.PATCH("/api/sites/{slug}", {
          params: { path: { slug: site.slug } },
          body: { mailboxes: args.mailboxes, mail_language: args.language },
        }),
      ),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["sites"] }),
  });
  const saveTeam = useMutation({
    mutationFn: async (args: { team: Team; mailboxes: string[]; language: Language }) =>
      unwrap(
        await api.PATCH("/api/sites/{slug}/teams/{team_slug}", {
          params: { path: { slug: site.slug, team_slug: args.team.slug } },
          body: { mailboxes: args.mailboxes, mail_language: args.language },
        }),
      ),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["sites", site.slug, "teams"] }),
  });
  const error = saveSite.error ?? saveTeam.error;

  return (
    <Stack gap="md">
      <Text size="sm">
        Shared mailboxes get the weekday digest and the P1 mails, like users who switch them on for themselves
        (account menu → E-mail notifications), in the language chosen beside them. A team&apos;s mail covers the
        team&apos;s software only. Empty: none.
      </Text>
      {error && (
        <Alert variant="light" color="red">
          {error.message}
        </Alert>
      )}
      <Mailboxes
        label={`${site.name}: the whole site`}
        saved={site.mailboxes}
        savedLanguage={site.mail_language}
        saving={saveSite.isPending}
        onSave={(mailboxes, language) => {
          saveSite.mutate({ mailboxes, language });
        }}
      />
      <QueryState isPending={teams.isPending} error={teams.error} />
      {teams.data?.map((team) => (
        <Mailboxes
          key={team.id}
          label={`Team ${team.name}`}
          saved={team.mailboxes}
          savedLanguage={team.mail_language}
          saving={saveTeam.isPending && saveTeam.variables.team.id === team.id}
          onSave={(mailboxes, language) => {
            saveTeam.mutate({ team, mailboxes, language });
          }}
        />
      ))}

      <Title order={5} mt="sm">
        Recent mails
      </Title>
      <QueryState isPending={log.isPending} error={log.error} />
      {log.data && log.data.length === 0 && (
        <Text size="sm" c="dimmed">
          None yet.
        </Text>
      )}
      {log.data && log.data.length > 0 && (
        <div className="table-scroll">
          <Table verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>When</Table.Th>
                <Table.Th>Mail</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Recipients</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {log.data.map((entry) => (
                <Table.Tr key={entry.id}>
                  <Table.Td>
                    <Text size="sm">{formatDateTime(entry.created_at)}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">
                      {KINDS[entry.kind] ?? entry.kind}
                      {entry.team ? ` · team ${entry.team}` : ""}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge size="sm" variant="light" color={STATUS_COLORS[entry.status] ?? "gray"}>
                      {entry.status === "empty" ? "nothing new" : entry.status}
                    </Badge>
                    {entry.error && (
                      <Text size="xs" c="dimmed" className="plain-text">
                        {entry.error}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{entry.recipients.length}</Text>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}
    </Stack>
  );
}
