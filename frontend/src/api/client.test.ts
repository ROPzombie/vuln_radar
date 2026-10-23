import { afterEach, describe, expect, it, vi } from "vitest";

import { csrfMiddleware, errorMessage, setCsrfToken, setUnauthorizedHandler } from "./client";

type OnRequest = NonNullable<typeof csrfMiddleware.onRequest>;
type OnResponse = NonNullable<typeof csrfMiddleware.onResponse>;

function request(method: string, path = "/api/sites"): Request {
  return new Request(`http://localhost${path}`, { method });
}

async function sent(method: string): Promise<Request> {
  const onRequest = csrfMiddleware.onRequest as OnRequest;
  const result = await onRequest({ request: request(method) } as Parameters<OnRequest>[0]);
  return result as Request;
}

async function answer(path: string, status: number): Promise<void> {
  const onResponse = csrfMiddleware.onResponse as OnResponse;
  await onResponse({
    request: request("GET", path),
    response: new Response(null, { status }),
  } as Parameters<OnResponse>[0]);
}

afterEach(() => {
  setCsrfToken(null);
  setUnauthorizedHandler(() => undefined);
});

describe("CSRF token", () => {
  it("goes with state-changing requests", async () => {
    setCsrfToken("token-1");
    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      expect((await sent(method)).headers.get("X-CSRF-Token")).toBe("token-1");
    }
  });

  it("stays off reads", async () => {
    setCsrfToken("token-1");
    expect((await sent("GET")).headers.get("X-CSRF-Token")).toBeNull();
  });

  it("is not sent before there is a session", async () => {
    expect((await sent("POST")).headers.get("X-CSRF-Token")).toBeNull();
  });
});

describe("lost session", () => {
  it("is reported for 401 on API calls", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    await answer("/api/sites", 401);
    expect(handler).toHaveBeenCalledOnce();
  });

  it("is not reported for wrong credentials or the session probe", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    await answer("/api/auth/local/login", 401);
    await answer("/api/session", 401);
    await answer("/api/sites", 403);
    expect(handler).not.toHaveBeenCalled();
  });
});

describe("errorMessage", () => {
  it("reads FastAPI error bodies", () => {
    expect(errorMessage({ detail: "admins only" })).toBe("admins only");
    expect(errorMessage({ detail: [{ msg: "too short" }, { msg: "bad pattern" }] })).toBe("too short; bad pattern");
    expect(errorMessage("weird", "fallback")).toBe("fallback");
  });
});
