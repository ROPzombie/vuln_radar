import type { QueryClient } from "@tanstack/react-query";
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
  redirect,
  useRouterState,
} from "@tanstack/react-router";
import type { JSX } from "react";

import { sessionQuery } from "./api/session";
import { AppLayout } from "./components/AppLayout";
import { NotFound } from "./components/NotFound";
import { PlaceholderPage } from "./components/PlaceholderPage";
import { LoginPage } from "./pages/LoginPage";
import { RadarPage } from "./pages/RadarPage";
import { SetupPage } from "./pages/SetupPage";

// Pages behind the sign-in load on demand, each as its own file (same origin, so
// the CSP allows them); the first page shows without waiting for them.
const SoftwarePage = lazyRouteComponent(() => import("./pages/SoftwarePage"), "SoftwarePage");
const SourcesPage = lazyRouteComponent(() => import("./pages/SourcesPage"), "SourcesPage");
const SitesPage = lazyRouteComponent(() => import("./pages/SitesPage"), "SitesPage");
const UsersPage = lazyRouteComponent(() => import("./pages/admin/UsersPage"), "UsersPage");
const AuditPage = lazyRouteComponent(() => import("./pages/admin/AuditPage"), "AuditPage");
const Rapid7Page = lazyRouteComponent(() => import("./pages/admin/Rapid7Page"), "Rapid7Page");

interface RouterContext {
  queryClient: QueryClient;
}

const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: Outlet,
  notFoundComponent: NotFound,
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  validateSearch: (search: Record<string, unknown>): { next?: string; error?: string } => ({
    next: typeof search.next === "string" ? search.next : undefined,
    error: typeof search.error === "string" ? search.error : undefined,
  }),
  component: LoginWithSearch,
});

// Read from the raw query string: the typed search hooks of this router
// version resolve to `any` here. LoginPage checks both values itself.
function LoginWithSearch(): JSX.Element {
  const query = new URLSearchParams(useRouterState({ select: (state) => state.location.searchStr }));
  return <LoginPage next={query.get("next") ?? undefined} error={query.get("error") ?? undefined} />;
}

/** Account setup from a one-time link; reachable without a session. */
const setupRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/setup",
  component: SetupPage,
});

/** Everything behind sign-in. Loads the session once; without one, off to /login. */
const appRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: "app",
  beforeLoad: async ({ context, location }) => {
    // Cached while fresh (sessionQuery.staleTime), otherwise asks the server.
    const session = await context.queryClient.query(sessionQuery);
    if (session === null) {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- the router's redirect protocol
      throw redirect({ to: "/login", search: { next: location.href } });
    }
    return { session };
  },
  component: AppLayout,
});

const adminRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/admin",
  beforeLoad: ({ context }) => {
    if (!context.session.user.is_admin) {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- the router's redirect protocol
      throw redirect({ to: "/" });
    }
  },
});

const routeTree = rootRoute.addChildren([
  loginRoute,
  setupRoute,
  appRoute.addChildren([
    createRoute({ getParentRoute: () => appRoute, path: "/", component: RadarPage }),
    createRoute({
      getParentRoute: () => appRoute,
      path: "/findings",
      component: () => (
        <PlaceholderPage
          title="Findings"
          text="All matches of your software against known vulnerabilities, with filters and triage (new, acknowledged, in progress, mitigated, not affected, risk accepted)."
        />
      ),
    }),
    createRoute({ getParentRoute: () => appRoute, path: "/software", component: SoftwarePage }),
    createRoute({
      getParentRoute: () => appRoute,
      path: "/mapping",
      component: () => (
        <PlaceholderPage
          title="Mapping review"
          text="Inventory entries the radar could not identify for sure, with suggested products to confirm or correct."
        />
      ),
    }),
    createRoute({
      getParentRoute: () => appRoute,
      path: "/lookup",
      component: () => (
        <PlaceholderPage
          title="Lookup"
          text="Look up any CVE, EUVD, GHSA or WID-SEC ID and see whether it affects your software."
        />
      ),
    }),
    createRoute({ getParentRoute: () => appRoute, path: "/sources", component: SourcesPage }),
    createRoute({ getParentRoute: () => appRoute, path: "/sites", component: SitesPage }),
    adminRoute.addChildren([
      createRoute({ getParentRoute: () => adminRoute, path: "/users", component: UsersPage }),
      createRoute({ getParentRoute: () => adminRoute, path: "/audit", component: AuditPage }),
      createRoute({ getParentRoute: () => adminRoute, path: "/rapid7", component: Rapid7Page }),
    ]),
  ]),
]);

export function createAppRouter(queryClient: QueryClient) {
  return createRouter({ routeTree, context: { queryClient }, defaultPreload: "intent" });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
