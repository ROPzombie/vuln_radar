import createClient, { type Middleware } from "openapi-fetch";

import type { components, paths } from "./schema";

export type Schemas = components["schemas"];

/** An error answer from the API: HTTP status and the server's message. */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

// CSRF token of the current session, from GET /api/session. Held in memory
// only (never in browser storage) and sent back on state-changing requests.
let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

let onUnauthorized: () => void = () => undefined;

/** Called when the server reports that the session has ended (idle timeout, logout elsewhere). */
export function setUnauthorizedHandler(handler: () => void): void {
  onUnauthorized = handler;
}

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export const csrfMiddleware: Middleware = {
  onRequest({ request }) {
    if (UNSAFE_METHODS.has(request.method) && csrfToken) {
      request.headers.set("X-CSRF-Token", csrfToken);
    }
    return request;
  },
  onResponse({ request, response }) {
    const path = new URL(request.url).pathname;
    // Sign-in endpoints answer 401 for wrong credentials; that is not a lost session.
    if (response.status === 401 && !path.startsWith("/api/auth/") && path !== "/api/session") {
      onUnauthorized();
    }
    return response;
  },
};

export const api = createClient<paths>({ baseUrl: window.location.origin, credentials: "same-origin" });
api.use(csrfMiddleware);

/** Readable message from a FastAPI error body ({"detail": string | [{msg}]}). */
export function errorMessage(error: unknown, fallback = "The request failed."): string {
  if (error !== null && typeof error === "object" && "detail" in error) {
    const detail: unknown = error.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      const messages = detail
        .map((item: unknown) =>
          item !== null && typeof item === "object" && "msg" in item && typeof item.msg === "string" ? item.msg : "",
        )
        .filter(Boolean);
      if (messages.length > 0) return messages.join("; ");
    }
  }
  return fallback;
}

/** The data of a successful answer; throws {@link ApiError} otherwise. */
export function unwrap<T>(result: { data?: T; error?: unknown; response: Response }): T {
  if (result.error !== undefined || result.data === undefined) {
    throw new ApiError(
      result.response.status,
      errorMessage(result.error, `${result.response.status} ${result.response.statusText}`),
    );
  }
  return result.data;
}

/** For answers without a body (204): throws {@link ApiError} unless successful. */
export function ensureOk(result: { error?: unknown; response: Response }): void {
  if (!result.response.ok) {
    throw new ApiError(result.response.status, errorMessage(result.error, `${result.response.status}`));
  }
}
