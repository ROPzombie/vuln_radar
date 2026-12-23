import { Alert, Button, Code, Group, Modal, SegmentedControl, Stack, Switch, Table, Text } from "@mantine/core";
import { IconEye } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, type Schemas, unwrap } from "../api/client";
import { formatDateTime } from "../lib/format";
import { QueryState } from "./QueryState";

type Scope = Schemas["MailScopeOut"];
type Language = Schemas["MailLanguageChoice"]["language"];
const MAIL_QUERY = ["me", "mail"];
/** The languages a mail can be in; the radar itself stays in English. */
export const MAIL_LANGUAGES: { value: Language; label: string }[] = [
  { value: "en", label: "English" },
  { value: "de", label: "Deutsch" },
];

/** "7-18" as the hours of a day: "07:00–18:00". */
export function mailHours(hours: string): string {
  const [from = "7", to = "18"] = hours.split("-");
  return `${from.padStart(2, "0")}:00–${to.padStart(2, "0")}:00`;
}

/** The mail about today's announcements of the News page as the caller would get it, were they all new. */
export function NewsMailPreview(): JSX.Element {
  const preview = useQuery({
    queryKey: ["me", "mail", "news", "preview"],
    queryFn: async () => unwrap(await api.GET("/api/me/mail/news/preview", { params: { query: { hours: 24 } } })),
  });
  return (
    <Stack gap="xs">
      <QueryState isPending={preview.isPending} error={preview.error} />
      {preview.data && preview.data.news === 0 && (
        <Text size="sm" c="dimmed">
          No announcement in the last 24 hours that your mail would hold.
        </Text>
      )}
      {preview.data && preview.data.news > 0 && (
        <>
          <Text size="sm" fw={600} className="plain-text">
            {preview.data.subject}
          </Text>
          <Code block className="plain-text">
            {preview.data.text}
          </Code>
        </>
      )}
    </Stack>
  );
}

/** The digest of a site or team as it would go out now. */
export function DigestPreview({ site, team }: { site: string; team: string | null }): JSX.Element {
  const preview = useQuery({
    queryKey: ["sites", site, "mail", "preview", team],
    queryFn: async () =>
      unwrap(
        await api.GET("/api/sites/{slug}/mail/preview", {
          params: { path: { slug: site }, query: team ? { team } : {} },
        }),
      ),
  });
  return (
    <Stack gap="xs">
      <QueryState isPending={preview.isPending} error={preview.error} />
      {preview.data && (
        <>
          <Text size="sm" c="dimmed">
            News from {formatDateTime(preview.data.period_from)} to {formatDateTime(preview.data.period_to)}.{" "}
            {preview.data.news === 0 && "Nothing new: no mail would go out now."}
          </Text>
          <Text size="sm" fw={600} className="plain-text">
            {preview.data.subject}
          </Text>
          <Code block className="plain-text">
            {preview.data.text}
          </Code>
        </>
      )}
    </Stack>
  );
}

/** The caller's own mail: the weekday digest and the P1 mails, per site and team. Off unless switched on. */
export function MailSettings(): JSX.Element {
  const queryClient = useQueryClient();
  const settings = useQuery({ queryKey: MAIL_QUERY, queryFn: async () => unwrap(await api.GET("/api/me/mail")) });
  const choose = useMutation({
    mutationFn: async (body: Schemas["MailChoice"]) => unwrap(await api.PUT("/api/me/mail", { body })),
    onSuccess: (data) => {
      queryClient.setQueryData(MAIL_QUERY, data);
    },
  });
  const language = useMutation({
    mutationFn: async (value: Language) =>
      unwrap(await api.PUT("/api/me/mail/language", { body: { language: value } })),
    onSuccess: (data) => {
      queryClient.setQueryData(MAIL_QUERY, data);
      void queryClient.invalidateQueries({ queryKey: ["sites"], predicate: (q) => q.queryKey.includes("preview") });
    },
  });
  const news = useMutation({
    mutationFn: async (wanted: boolean) => unwrap(await api.PUT("/api/me/mail/news", { body: { news: wanted } })),
    onSuccess: (data) => {
      queryClient.setQueryData(MAIL_QUERY, data);
    },
  });
  const [previewing, setPreviewing] = useState<Scope | null>(null);
  const [previewingNews, setPreviewingNews] = useState(false);

  const set = (scope: Scope, change: Partial<Pick<Scope, "digest" | "alerts">>): void => {
    choose.mutate({ site: scope.site, team: scope.team, digest: scope.digest, alerts: scope.alerts, ...change });
  };

  return (
    <Stack gap="sm">
      <Text size="sm">
        Digest werktags 07:00 Uhr. P1 E-Mails sobald neue Befunde im R7Radar auftauchen. Security News werktags{" "}
        {mailHours(settings.data?.news_hours ?? "7-18")} Uhr, sobald drei Seiten über eine CVE berichten oder das BSI
        warnt.
      </Text>
      <QueryState isPending={settings.isPending} error={settings.error} />
      {settings.data && !settings.data.email && (
        <Alert variant="light" color="yellow">
          Your account has no e-mail address, so no mail can reach you. Ask an admin to add one.
        </Alert>
      )}
      {settings.data && !settings.data.relay && (
        <Alert variant="light" color="gray">
          The radar cannot send mail yet: no mail relay is set up. Your choice takes effect once it is.
        </Alert>
      )}
      {settings.data?.email && (
        <Text size="sm" c="dimmed">
          Mail goes to <span className="plain-text">{settings.data.email}</span>.
        </Text>
      )}
      {settings.data && (
        <Group gap="sm">
          <Text size="sm">Language of your mails</Text>
          <SegmentedControl
            size="xs"
            data={MAIL_LANGUAGES}
            value={settings.data.language}
            disabled={language.isPending}
            onChange={(value) => {
              language.mutate(value);
            }}
          />
        </Group>
      )}
      {settings.data && (
        <Group gap="sm">
          <Switch
            label="Security news"
            checked={settings.data.news}
            disabled={news.isPending}
            onChange={(event) => {
              news.mutate(event.currentTarget.checked);
            }}
          />
          <Button
            size="xs"
            variant="subtle"
            leftSection={<IconEye size={14} />}
            onClick={() => {
              setPreviewingNews(true);
            }}
          >
            Preview
          </Button>
        </Group>
      )}
      {(choose.error ?? language.error ?? news.error) && (
        <Alert variant="light" color="red">
          {(choose.error ?? language.error ?? news.error)?.message}
        </Alert>
      )}
      {settings.data && settings.data.scopes.length === 0 && (
        <Text size="sm" c="dimmed">
          You are not a member of any site or team yet.
        </Text>
      )}
      {settings.data && settings.data.scopes.length > 0 && (
        <div className="table-scroll">
          <Table verticalSpacing="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Site or team</Table.Th>
                <Table.Th>Digest</Table.Th>
                <Table.Th>P1 mails</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {settings.data.scopes.map((scope) => (
                <Table.Tr key={`${scope.site}/${scope.team ?? ""}`}>
                  <Table.Td>
                    <Text size="sm" fw={scope.team ? 400 : 600}>
                      {scope.team ? `${scope.site_name} / ${scope.team_name ?? scope.team}` : scope.site_name}
                    </Text>
                    {!scope.team && (
                      <Text size="xs" c="dimmed">
                        the whole site
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Switch
                      checked={scope.digest}
                      disabled={choose.isPending}
                      aria-label={`Digest of ${scope.team_name ?? scope.site_name}`}
                      onChange={(event) => {
                        set(scope, { digest: event.currentTarget.checked });
                      }}
                    />
                  </Table.Td>
                  <Table.Td>
                    <Switch
                      checked={scope.alerts}
                      disabled={choose.isPending}
                      aria-label={`P1 mails of ${scope.team_name ?? scope.site_name}`}
                      onChange={(event) => {
                        set(scope, { alerts: event.currentTarget.checked });
                      }}
                    />
                  </Table.Td>
                  <Table.Td>
                    <Group justify="flex-end">
                      <Button
                        size="xs"
                        variant="subtle"
                        leftSection={<IconEye size={14} />}
                        onClick={() => {
                          setPreviewing(scope);
                        }}
                      >
                        Preview
                      </Button>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}
      <Modal
        opened={previewing !== null}
        onClose={() => {
          setPreviewing(null);
        }}
        title="The digest as it would go out now"
        size="xl"
      >
        {previewing && <DigestPreview site={previewing.site} team={previewing.team} />}
      </Modal>
      <Modal
        opened={previewingNews}
        onClose={() => {
          setPreviewingNews(false);
        }}
        title="The security news mail, as today's announcements would look in it"
        size="xl"
      >
        {previewingNews && <NewsMailPreview />}
      </Modal>
    </Stack>
  );
}
