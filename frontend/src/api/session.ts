import { type QueryClient, queryOptions } from "@tanstack/react-query";

import { api, ApiError, ensureOk, type Schemas, setCsrfToken } from "./client";

export type SessionInfo = Schemas["SessionInfo"];

/** The signed-in user, or null. Loading it also refreshes the CSRF token. */
export const sessionQuery = queryOptions({
  queryKey: ["session"],
  queryFn: async (): Promise<SessionInfo | null> => {
    const { data, response } = await api.GET("/api/session");
    if (response.status === 401) {
      setCsrfToken(null);
      return null;
    }
    if (data === undefined) throw new ApiError(response.status, "The session could not be loaded.");
    setCsrfToken(data.csrf_token);
    return data;
  },
  staleTime: 60_000,
  retry: false,
});

export function rememberSession(queryClient: QueryClient, session: SessionInfo): void {
  setCsrfToken(session.csrf_token);
  queryClient.setQueryData(sessionQuery.queryKey, session);
}

export async function logout(queryClient: QueryClient): Promise<void> {
  ensureOk(await api.POST("/api/auth/logout"));
  setCsrfToken(null);
  queryClient.clear();
  queryClient.setQueryData(sessionQuery.queryKey, null);
}
