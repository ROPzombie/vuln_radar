import { Alert, Badge, Button, Group, MultiSelect, Stack, Table, Text, TextInput } from "@mantine/core";
import { IconArrowLeft, IconCloudDownload, IconPlus, IconUsers } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type JSX, useState } from "react";

import { api, ensureOk, type Schemas, unwrap } from "../api/client";
import { nothingFoundText, useCandidates } from "../api/people";
import { MembersEditor } from "../components/MembersEditor";
import { QueryState } from "../components/QueryState";
import { siteRapid7Query } from "./SiteRapid7";

type Site = Schemas["SiteOut"];
type Team = Schemas["TeamOut"];
type TeamRole = Schemas["TeamMemberUpdate"]["role"];
const TEAM_ROLES: TeamRole[] = ["viewer", "analyst"];

function TeamMembers({ site, team, isAdmin }: { site: Site; team: Team; isAdmin: boolean }): JSX.Element {
  const queryClient = useQueryClient();
  const path = { slug: site.slug, team_slug: team.slug };
  const members = useQuery({
    queryKey: ["sites", site.slug, "teams", team.slug, "members"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/teams/{team_slug}/members", { params: { path } })),
  });
  // Member counts, the people list and the caller's own teams change too.
  const refresh = (): void => void queryClient.invalidateQueries({ queryKey: ["sites"] });
  const setMember = useMutation({
    mutationFn: async (args: { userId: string; role: TeamRole }) =>
      unwrap(
        await api.PUT("/api/sites/{slug}/teams/{team_slug}/members/{user_id}", {
          params: { path: { ...path, user_id: args.userId } },
          body: { role: args.role },
        }),
      ),
    onSuccess: refresh,
  });
  const removeMember = useMutation({
    mutationFn: async (userId: string) => {
      ensureOk(
        await api.DELETE("/api/sites/{slug}/teams/{team_slug}/members/{user_id}", {
          params: { path: { ...path, user_id: userId } },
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
      roles={TEAM_ROLES}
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

function NewTeam({ site }: { site: Site }): JSX.Element {
  const queryClient = useQueryClient();
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const create = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST("/api/sites/{slug}/teams", {
          params: { path: { slug: site.slug } },
          body: { slug, name, description: "" },
        }),
      ),
    onSuccess: () => {
      setSlug("");
      setName("");
      void queryClient.invalidateQueries({ queryKey: ["sites", site.slug, "teams"] });
    },
  });
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        create.mutate();
      }}
    >
      <Stack gap="xs">
        <Group align="flex-end" gap="sm">
          <TextInput
            label="Short name"
            name="team_slug"
            placeholder="linux"
            required
            pattern="[a-z0-9][a-z0-9\-]{1,39}"
            value={slug}
            onChange={(e) => {
              setSlug(e.currentTarget.value.toLowerCase());
            }}
            w={160}
          />
          <TextInput
            label="Name"
            name="team_name"
            placeholder="Linux servers"
            required
            maxLength={100}
            value={name}
            onChange={(e) => {
              setName(e.currentTarget.value);
            }}
            flex={1}
          />
          <Button type="submit" leftSection={<IconPlus size={16} />} loading={create.isPending}>
            Add team
          </Button>
        </Group>
        {create.error && (
          <Alert color="red" variant="light">
            {create.error.message}
          </Alert>
        )}
      </Stack>
    </form>
  );
}

/** The teams of a site, for its owners and admins: create, delete, manage members. */
/** The Rapid7 asset groups whose machines' software a team owns, chosen among the site's own groups. */
function TeamGroups({ site, team, onSaved }: { site: Site; team: Team; onSaved: () => void }): JSX.Element {
  const queryClient = useQueryClient();
  const siteRapid7 = useQuery(siteRapid7Query(site.slug));
  const [edited, setEdited] = useState<string[] | null>(null);
  const selected = edited ?? team.rapid7_groups;
  const save = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT("/api/sites/{slug}/teams/{team_slug}/rapid7", {
          params: { path: { slug: site.slug, team_slug: team.slug } },
          body: { groups: selected },
        }),
      ),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["sites", site.slug] });
      onSaved();
    },
  });
  const siteGroups = siteRapid7.data?.site_groups ?? [];
  const known = new Set(siteGroups.map((group) => group.name));
  const options = [
    ...siteGroups.map((group) => ({ value: group.name, label: `${group.name} (${group.machines.toLocaleString("en")})` })),
    ...team.rapid7_groups
      .filter((name) => !known.has(name))
      .map((name) => ({ value: name, label: `${name} (not on the site's machines)` })),
  ];

  return (
    <Stack gap="md">
      <Text size="sm" c="dimmed">
        The team owns the software found on the site&apos;s machines in these asset groups. The groups are defined in
        Rapid7 (by domain, IP range, operating system, …). Changes take effect at the next import.
      </Text>
      <QueryState isPending={siteRapid7.isPending} error={siteRapid7.error} />
      {siteRapid7.data && siteGroups.length === 0 && (
        <Alert variant="light" color="gray">
          The site has no imported machines yet. Once an admin has chosen its asset groups and an import has run, their
          groups show up here.
        </Alert>
      )}
      <MultiSelect
        label="Rapid7 asset groups"
        placeholder="Search"
        searchable
        data={options}
        value={selected}
        onChange={setEdited}
        nothingFoundMessage="No such group on the site's machines"
      />
      {save.error && (
        <Alert variant="light" color="red">
          {save.error.message}
        </Alert>
      )}
      <Group justify="flex-end">
        <Button
          disabled={edited === null}
          loading={save.isPending}
          onClick={() => {
            save.mutate();
          }}
        >
          Save
        </Button>
      </Group>
    </Stack>
  );
}

export function SiteTeams({ site, isAdmin }: { site: Site; isAdmin: boolean }): JSX.Element {
  const queryClient = useQueryClient();
  const teams = useQuery({
    queryKey: ["sites", site.slug, "teams"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/teams", { params: { path: { slug: site.slug } } })),
  });
  const [selected, setSelected] = useState<{ team: Team; view: "members" | "groups" } | null>(null);
  const [deleting, setDeleting] = useState<Team | null>(null);
  const remove = useMutation({
    mutationFn: async (team: Team) => {
      ensureOk(
        await api.DELETE("/api/sites/{slug}/teams/{team_slug}", {
          params: { path: { slug: site.slug, team_slug: team.slug } },
        }),
      );
    },
    onSuccess: () => {
      setDeleting(null);
      void queryClient.invalidateQueries({ queryKey: ["sites"] });
      void queryClient.invalidateQueries({ queryKey: ["session"] });
    },
  });

  if (selected) {
    return (
      <Stack gap="md">
        <Group gap="sm">
          <Button
            size="xs"
            variant="subtle"
            leftSection={<IconArrowLeft size={14} />}
            onClick={() => {
              setSelected(null);
            }}
          >
            All teams
          </Button>
          <Text fw={600}>{selected.team.name}</Text>
        </Group>
        {selected.view === "members" && <TeamMembers site={site} team={selected.team} isAdmin={isAdmin} />}
        {selected.view === "groups" && (
          <TeamGroups
            site={site}
            team={selected.team}
            onSaved={() => {
              setSelected(null);
            }}
          />
        )}
      </Stack>
    );
  }

  return (
    <Stack gap="md">
      <Text size="sm" c="dimmed">
        A team owns part of the site&apos;s software, for example Linux or the DMZ. Its members see only that part and
        its CVEs; the site&apos;s owners and admins see everything.
      </Text>
      <QueryState isPending={teams.isPending} error={teams.error} />
      {teams.data && teams.data.length === 0 && <Text c="dimmed">No teams yet.</Text>}
      {teams.data && teams.data.length > 0 && (
        <Table verticalSpacing="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Team</Table.Th>
              <Table.Th>Short name</Table.Th>
              <Table.Th>Members</Table.Th>
              <Table.Th>Asset groups</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {teams.data.map((team) => (
              <Table.Tr key={team.id}>
                <Table.Td>
                  <Text size="sm" fw={600}>
                    {team.name}
                  </Text>
                  {team.description && (
                    <Text size="xs" c="dimmed" className="plain-text">
                      {team.description}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  <Text size="sm">{team.slug}</Text>
                </Table.Td>
                <Table.Td>
                  <Text size="sm">{team.member_count}</Text>
                </Table.Td>
                <Table.Td>
                  <Group gap={4}>
                    {team.rapid7_groups.map((group) => (
                      <Badge key={group} variant="light" color="teal">
                        {group}
                      </Badge>
                    ))}
                  </Group>
                </Table.Td>
                <Table.Td>
                  <Group gap={4} justify="flex-end" wrap="nowrap">
                    <Button
                      size="xs"
                      variant="light"
                      leftSection={<IconUsers size={14} />}
                      onClick={() => {
                        setSelected({ team, view: "members" });
                      }}
                    >
                      Members
                    </Button>
                    <Button
                      size="xs"
                      variant="light"
                      leftSection={<IconCloudDownload size={14} />}
                      onClick={() => {
                        setSelected({ team, view: "groups" });
                      }}
                    >
                      Groups
                    </Button>
                    <Button
                      size="xs"
                      variant="subtle"
                      color="red"
                      onClick={() => {
                        setDeleting(team);
                      }}
                    >
                      Delete
                    </Button>
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
      {deleting && (
        <Alert color="red" variant="light" title={`Delete the team ${deleting.name}?`}>
          <Stack gap="xs">
            <Text size="sm">Its members lose access to the team&apos;s software. This cannot be undone.</Text>
            <Group gap="sm">
              <Button
                size="xs"
                color="red"
                loading={remove.isPending}
                onClick={() => {
                  remove.mutate(deleting);
                }}
              >
                Delete team
              </Button>
              <Button
                size="xs"
                variant="default"
                onClick={() => {
                  setDeleting(null);
                }}
              >
                Cancel
              </Button>
            </Group>
            {remove.error && <Text size="sm">{remove.error.message}</Text>}
          </Stack>
        </Alert>
      )}
      <NewTeam site={site} />
    </Stack>
  );
}
