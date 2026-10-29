import { Alert, Badge, Button, Group, Modal, Stack, Table, Text, Textarea, TextInput, Title } from "@mantine/core";
import { IconCloudDownload, IconMail, IconPlus, IconTrash, IconUsers, IconUsersGroup } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, ensureOk, type Schemas, unwrap } from "../api/client";
import { nothingFoundText, useCandidates } from "../api/people";
import { sessionQuery } from "../api/session";
import { MembersEditor } from "../components/MembersEditor";
import { QueryState } from "../components/QueryState";
import { SiteMail } from "./SiteMail";
import { SiteRapid7 } from "./SiteRapid7";
import { SiteTeams } from "./SiteTeams";

type Site = Schemas["SiteOut"];
type View = "members" | "teams" | "mail" | "rapid7";
const VIEW_TITLES: Record<View, string> = {
  members: "Members",
  teams: "Teams",
  mail: "Mail",
  rapid7: "Rapid7 asset groups",
};
type Role = Schemas["MemberUpdate"]["role"];
const ROLES: Role[] = ["viewer", "analyst", "owner"];

const sitesQuery = {
  queryKey: ["sites"],
  queryFn: async () => unwrap(await api.GET("/api/sites")),
};

function CreateSite({ onClose }: { onClose: () => void }): JSX.Element {
  const queryClient = useQueryClient();
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const create = useMutation({
    mutationFn: async () => unwrap(await api.POST("/api/sites", { body: { slug, name, description } })),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: sitesQuery.queryKey });
      void queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey });
      onClose();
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
          label="Short name"
          name="slug"
          description="Lower case, digits and dashes, e.g. bga. Used in links; cannot be changed."
          required
          pattern="[a-z0-9][a-z0-9\-]{1,39}"
          value={slug}
          onChange={(e) => {
            setSlug(e.currentTarget.value.toLowerCase());
          }}
        />
        <TextInput
          label="Name"
          name="site_name"
          required
          maxLength={100}
          value={name}
          onChange={(e) => {
            setName(e.currentTarget.value);
          }}
        />
        <Textarea
          label="Description"
          name="description"
          maxLength={2000}
          rows={3}
          value={description}
          onChange={(e) => {
            setDescription(e.currentTarget.value);
          }}
        />
        {create.error && (
          <Alert color="red" variant="light">
            {create.error.message}
          </Alert>
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={create.isPending}>
            Create site
          </Button>
        </Group>
      </Stack>
    </form>
  );
}

/** Deleting a site, for admins: the short name must be typed to confirm. */
function DeleteSite({ site, onClose }: { site: Site; onClose: () => void }): JSX.Element {
  const queryClient = useQueryClient();
  const [typed, setTyped] = useState("");
  const remove = useMutation({
    mutationFn: async () => {
      ensureOk(await api.DELETE("/api/sites/{slug}", { params: { path: { slug: site.slug } } }));
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: sitesQuery.queryKey });
      void queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey });
      onClose();
    },
  });
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        remove.mutate();
      }}
    >
      <Stack gap="sm">
        <Text size="sm">
          This deletes {site.name} for good: its software, findings, teams and members, and its Rapid7 asset groups
          and detections. The audit log keeps its entries.
        </Text>
        <TextInput
          label={`Type the short name ${site.slug} to confirm`}
          name="confirm_slug"
          autoComplete="off"
          value={typed}
          onChange={(e) => {
            setTyped(e.currentTarget.value);
          }}
        />
        {remove.error && (
          <Alert color="red" variant="light">
            {remove.error.message}
          </Alert>
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" color="red" disabled={typed !== site.slug} loading={remove.isPending}>
            Delete site
          </Button>
        </Group>
      </Stack>
    </form>
  );
}

function Members({ site, isAdmin }: { site: Site; isAdmin: boolean }): JSX.Element {
  const queryClient = useQueryClient();
  const members = useQuery({
    queryKey: ["sites", site.slug, "members"],
    queryFn: async () =>
      unwrap(await api.GET("/api/sites/{slug}/members", { params: { path: { slug: site.slug } } })),
  });
  const refresh = (): void => void queryClient.invalidateQueries({ queryKey: ["sites", site.slug] });
  const setMember = useMutation({
    mutationFn: async (args: { userId: string; role: Role }) =>
      unwrap(
        await api.PUT("/api/sites/{slug}/members/{user_id}", {
          params: { path: { slug: site.slug, user_id: args.userId } },
          body: { role: args.role },
        }),
      ),
    onSuccess: refresh,
  });
  const removeMember = useMutation({
    mutationFn: async (memberId: string) => {
      ensureOk(
        await api.DELETE("/api/sites/{slug}/members/{user_id}", {
          params: { path: { slug: site.slug, user_id: memberId } },
        }),
      );
    },
    onSuccess: refresh,
  });
  const candidates = useCandidates(site.slug, isAdmin, new Set(members.data?.map((member) => member.user_id)));

  return (
    <MembersEditor
      members={members.data}
      isPending={members.isPending}
      error={members.error}
      roles={ROLES}
      defaultRole="viewer"
      candidates={candidates}
      nothingFound={nothingFoundText(isAdmin)}
      changeError={setMember.error ?? removeMember.error}
      saving={setMember.isPending}
      onSet={(userId, role) => {
        setMember.mutate({ userId, role });
      }}
      onRemove={(userId) => {
        removeMember.mutate(userId);
      }}
    />
  );
}

export function SitesPage(): JSX.Element {
  const { data: session } = useQuery(sessionQuery);
  const isAdmin = session?.user.is_admin ?? false;
  const sites = useQuery(sitesQuery);
  const [creating, setCreating] = useState(false);
  const [managing, setManaging] = useState<{ site: Site; view: View } | null>(null);
  const [deleting, setDeleting] = useState<Site | null>(null);

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Stack gap={4}>
          <Title order={2}>Sites</Title>
        </Stack>
        {isAdmin && (
          <Button
            leftSection={<IconPlus size={16} />}
            onClick={() => {
              setCreating(true);
            }}
          >
            New site
          </Button>
        )}
      </Group>
      <QueryState isPending={sites.isPending} error={sites.error} />
      {sites.data && sites.data.length === 0 && (
        <Alert variant="light" color="gray">
          {isAdmin ? "No sites yet. Create the first one." : "You are not a member of any site or team yet."}
        </Alert>
      )}
      {sites.data && sites.data.length > 0 && (
        <div className="table-scroll">
          <Table striped highlightOnHover verticalSpacing="sm">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Short name</Table.Th>
                <Table.Th>Your role</Table.Th>
                <Table.Th>Your teams</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {sites.data.map((site) => (
                <Table.Tr key={site.id}>
                  <Table.Td>
                    <Text size="sm" fw={600}>
                      {site.name}
                    </Text>
                    {site.description && (
                      <Text size="xs" c="dimmed" className="plain-text">
                        {site.description}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{site.slug}</Text>
                  </Table.Td>
                  <Table.Td>
                    {isAdmin || site.role ? (
                      <Badge variant="light">{isAdmin ? "admin" : site.role}</Badge>
                    ) : (
                      <Text size="sm" c="dimmed">
                        teams only
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Group gap={4}>
                      {site.teams.map((team) => (
                        <Badge key={team.slug} variant="light" color="teal">
                          {team.name}: {team.role}
                        </Badge>
                      ))}
                    </Group>
                  </Table.Td>
                  <Table.Td>
                    {site.role === "owner" && (
                      <Group gap={4} justify="flex-end" wrap="nowrap">
                        <Button
                          size="xs"
                          variant="light"
                          leftSection={<IconUsers size={14} />}
                          onClick={() => {
                            setManaging({ site, view: "members" });
                          }}
                        >
                          Members
                        </Button>
                        <Button
                          size="xs"
                          variant="light"
                          leftSection={<IconUsersGroup size={14} />}
                          onClick={() => {
                            setManaging({ site, view: "teams" });
                          }}
                        >
                          Teams
                        </Button>
                        <Button
                          size="xs"
                          variant="light"
                          leftSection={<IconMail size={14} />}
                          onClick={() => {
                            setManaging({ site, view: "mail" });
                          }}
                        >
                          Mail
                        </Button>
                        {isAdmin && (
                          <Button
                            size="xs"
                            variant="light"
                            leftSection={<IconCloudDownload size={14} />}
                            onClick={() => {
                              setManaging({ site, view: "rapid7" });
                            }}
                          >
                            Rapid7
                          </Button>
                        )}
                        {isAdmin && (
                          <Button
                            size="xs"
                            variant="light"
                            color="red"
                            leftSection={<IconTrash size={14} />}
                            onClick={() => {
                              setDeleting(site);
                            }}
                          >
                            Delete
                          </Button>
                        )}
                      </Group>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </div>
      )}
      {isAdmin && (
        <Text size="xs" c="dimmed">
          As an admin you see and manage every site. Everyone else sees only the sites they are members of.
        </Text>
      )}
      <Modal
        opened={creating}
        onClose={() => {
          setCreating(false);
        }}
        title="New site"
      >
        <CreateSite
          onClose={() => {
            setCreating(false);
          }}
        />
      </Modal>
      <Modal
        opened={managing !== null}
        onClose={() => {
          setManaging(null);
        }}
        title={managing ? `${VIEW_TITLES[managing.view]} of ${managing.site.name}` : ""}
        size="xl"
      >
        {managing?.view === "members" && <Members site={managing.site} isAdmin={isAdmin} />}
        {managing?.view === "teams" && <SiteTeams site={managing.site} isAdmin={isAdmin} />}
        {managing?.view === "mail" && <SiteMail site={managing.site} />}
        {managing?.view === "rapid7" && <SiteRapid7 site={managing.site} />}
      </Modal>
      <Modal
        opened={deleting !== null}
        onClose={() => {
          setDeleting(null);
        }}
        title={deleting ? `Delete ${deleting.name}` : ""}
      >
        {deleting && (
          <DeleteSite
            site={deleting}
            onClose={() => {
              setDeleting(null);
            }}
          />
        )}
      </Modal>
    </Stack>
  );
}
