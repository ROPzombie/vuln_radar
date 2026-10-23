import { Alert, Badge, Button, Group, Select, Stack, Table, Text } from "@mantine/core";
import { type JSX, useState } from "react";

import type { Candidate } from "../api/people";
import { QueryState } from "./QueryState";

/** Someone's role in a site or team, by where it comes from. */
export interface Member<R extends string> {
  user_id: string;
  display_name: string;
  email: string | null;
  role: R;
  manual_role: R | null;
  oidc_role: R | null;
}

interface Props<R extends string> {
  members: Member<R>[] | undefined;
  isPending: boolean;
  error: Error | null;
  roles: R[];
  defaultRole: R;
  candidates: Candidate[];
  nothingFound: string;
  /** The last change failed with this. */
  changeError: Error | null;
  saving: boolean;
  onSet: (userId: string, role: R) => void;
  onRemove: (userId: string) => void;
}

/** The members of a site or team with their roles, and a form to add someone. */
export function MembersEditor<R extends string>({
  members,
  isPending,
  error,
  roles,
  defaultRole,
  candidates,
  nothingFound,
  changeError,
  saving,
  onSet,
  onRemove,
}: Props<R>): JSX.Element {
  const [userId, setUserId] = useState<string | null>(null);
  const [role, setRole] = useState<R>(defaultRole);

  return (
    <Stack gap="md">
      <QueryState isPending={isPending} error={error} />
      {members && members.length === 0 && <Text c="dimmed">No members yet.</Text>}
      {members && members.length > 0 && (
        <Table verticalSpacing="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Person</Table.Th>
              <Table.Th>Role</Table.Th>
              <Table.Th>Granted by</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {members.map((member) => (
              <Table.Tr key={member.user_id}>
                <Table.Td>
                  <Text size="sm">{member.display_name}</Text>
                  {member.email && (
                    <Text size="xs" c="dimmed">
                      {member.email}
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  <Select
                    size="xs"
                    w={120}
                    data={roles}
                    value={member.manual_role}
                    placeholder={member.role}
                    allowDeselect={false}
                    onChange={(value) => {
                      if (value) onSet(member.user_id, value);
                    }}
                  />
                </Table.Td>
                <Table.Td>
                  <Group gap={4}>
                    {member.manual_role && <Badge variant="light">manual: {member.manual_role}</Badge>}
                    {member.oidc_role && (
                      <Badge variant="light" color="grape">
                        IdP group: {member.oidc_role}
                      </Badge>
                    )}
                  </Group>
                </Table.Td>
                <Table.Td>
                  {member.manual_role && (
                    <Button
                      size="xs"
                      variant="subtle"
                      color="red"
                      onClick={() => {
                        onRemove(member.user_id);
                      }}
                    >
                      Remove
                    </Button>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
      <Group align="flex-end" gap="sm">
        <Select
          label="Add a person"
          placeholder="Search by name"
          searchable
          data={candidates}
          value={userId}
          onChange={setUserId}
          nothingFoundMessage={nothingFound}
          flex={1}
        />
        <Select
          label="Role"
          data={roles}
          value={role}
          allowDeselect={false}
          onChange={(value) => {
            if (value) setRole(value);
          }}
          w={130}
        />
        <Button
          disabled={userId === null}
          loading={saving}
          onClick={() => {
            if (userId) onSet(userId, role);
            setUserId(null);
          }}
        >
          Add
        </Button>
      </Group>
      {changeError && (
        <Alert color="red" variant="light">
          {changeError.message}
        </Alert>
      )}
      <Text size="xs" c="dimmed">
        Roles granted through IdP groups are managed in the identity provider and refreshed at each sign-in.
      </Text>
    </Stack>
  );
}
