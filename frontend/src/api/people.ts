import { useQuery } from "@tanstack/react-query";

import { api, unwrap } from "./client";

export interface Candidate {
  value: string;
  label: string;
}

/**
 * People who can be given a role in a site or in one of its teams, as Select
 * options. Admins pick from all active accounts; site owners from the site's
 * people (everyone with a role in the site or its teams), because only admins
 * may list accounts.
 */
export function useCandidates(slug: string, isAdmin: boolean, exclude: ReadonlySet<string>): Candidate[] {
  const users = useQuery({
    queryKey: ["users"],
    queryFn: async () => unwrap(await api.GET("/api/users")),
    enabled: isAdmin,
  });
  const people = useQuery({
    queryKey: ["sites", slug, "people"],
    queryFn: async () => unwrap(await api.GET("/api/sites/{slug}/people", { params: { path: { slug } } })),
    enabled: !isAdmin,
  });
  const all = isAdmin
    ? (users.data ?? [])
        .filter((user) => user.is_active)
        .map((user) => ({ id: user.id, name: user.display_name, email: user.email }))
    : (people.data ?? []).map((person) => ({ id: person.user_id, name: person.display_name, email: person.email }));
  return all
    .filter((person) => !exclude.has(person.id))
    .map((person) => ({ value: person.id, label: person.email ? `${person.name} (${person.email})` : person.name }));
}

export function nothingFoundText(isAdmin: boolean): string {
  return isAdmin
    ? "Nobody found. People appear here after their first sign-in."
    : "Nobody found. Owners can add the people of this site and its teams; admins can add anyone.";
}
