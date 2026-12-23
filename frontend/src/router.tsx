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
import { LoginPage } from "./pages/LoginPage";
import { RadarPage } from "./pages/RadarPage";
import { SetupPage } from "./pages/SetupPage";

// Pages behind the sign-in load on demand, each as its own file (same origin, so
// the CSP allows them); the first page shows without waiting for them.
const SoftwarePage = lazyRouteComponent(() => import("./pages/SoftwarePage"), "SoftwarePage");
const NewsPage = lazyRouteComponent(() => import("./pages/NewsPage"), "NewsPage");
const SourcesPage = lazyRouteComponent(() => import("./pages/SourcesPage"), "SourcesPage");
const SitesPage = lazyRouteComponent(() => import("./pages/SitesPage"), "SitesPage");
const UsersPage = lazyRouteComponent(() => import("./pages/admin/UsersPage"), "UsersPage");
const AuditPage = lazyRouteComponent(() => import("./pages/admin/AuditPage"), "AuditPage");
const Rapid7Page = lazyRouteComponent(() => import("./pages/admin/Rapid7Page"), "Rapid7Page");
const NewsSetupPage = lazyRouteComponent(() => import("./pages/admin/NewsSetupPage"), "NewsSetupPage");
const NoCheckPage = lazyRouteComponent(() => import("./pages/admin/NoCheckPage"), "NoCheckPage");
const LookupPage = lazyRouteComponent(() => import("./pages/LookupPage"), "LookupPage");
const FindingsPage = lazyRouteComponent(() => import("./pages/FindingsPage"), "FindingsPage");
const MappingPage = lazyRouteComponent(() => import("./pages/MappingPage"), "MappingPage");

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
      // A mail's, the radar's or the admins' list's link: the page reads the raw query string itself.
      validateSearch: (
        search: Record<string, unknown>,
      ): {
        site?: string;
        finding?: string;
        software?: string;
        source?: string;
        since?: string;
        resolved?: string;
        team?: string;
        q?: string;
        rapid7?: string;
        priority?: string;
        confidence?: string;
      } => ({
        site: typeof search.site === "string" ? search.site : undefined,
        finding: typeof search.finding === "string" ? search.finding : undefined,
        software: typeof search.software === "string" ? search.software : undefined,
        source: typeof search.source === "string" ? search.source : undefined,
        since: typeof search.since === "string" ? search.since : undefined,
        resolved: typeof search.resolved === "string" ? search.resolved : undefined,
        team: typeof search.team === "string" ? search.team : undefined,
        q: typeof search.q === "string" ? search.q : undefined,
        rapid7: typeof search.rapid7 === "string" ? search.rapid7 : undefined,
        priority: typeof search.priority === "string" ? search.priority : undefined,
        confidence: typeof search.confidence === "string" ? search.confidence : undefined,
      }),
      component: FindingsPage,
    }),
    createRoute({ getParentRoute: () => appRoute, path: "/software", component: SoftwarePage }),
    createRoute({ getParentRoute: () => appRoute, path: "/mapping", component: MappingPage }),
    createRoute({
      getParentRoute: () => appRoute,
      path: "/lookup",
      // The page reads the raw query string itself (see LoginWithSearch).
      validateSearch: (search: Record<string, unknown>): { id?: string } => ({
        id: typeof search.id === "string" ? search.id : undefined,
      }),
      component: LookupPage,
    }),
    createRoute({ getParentRoute: () => appRoute, path: "/news", component: NewsPage }),
    createRoute({ getParentRoute: () => appRoute, path: "/sources", component: SourcesPage }),
    createRoute({ getParentRoute: () => appRoute, path: "/sites", component: SitesPage }),
    adminRoute.addChildren([
      createRoute({ getParentRoute: () => adminRoute, path: "/users", component: UsersPage }),
      createRoute({ getParentRoute: () => adminRoute, path: "/audit", component: AuditPage }),
      createRoute({ getParentRoute: () => adminRoute, path: "/rapid7", component: Rapid7Page }),
      createRoute({ getParentRoute: () => adminRoute, path: "/no-check", component: NoCheckPage }),
      createRoute({ getParentRoute: () => adminRoute, path: "/news", component: NewsSetupPage }),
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
