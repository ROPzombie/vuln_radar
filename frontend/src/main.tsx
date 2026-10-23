import "@mantine/core/styles.css";
import "./styles.css";

import { createTheme, Drawer, MantineProvider, Modal } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { setUnauthorizedHandler } from "./api/client";
import { sessionQuery } from "./api/session";
import { createAppRouter } from "./router";

// Scroll locking under dialogs (react-remove-scroll) works by inserting <style>
// elements, which the Content-Security-Policy blocks. The page behind a dialog
// may scroll instead.
const theme = createTheme({
  components: {
    Modal: Modal.extend({ defaultProps: { lockScroll: false } }),
    Drawer: Drawer.extend({ defaultProps: { lockScroll: false } }),
  },
});

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, staleTime: 15_000 } },
});
const router = createAppRouter(queryClient);

// The session ended on the server (idle timeout, deactivated account): back to login.
setUnauthorizedHandler(() => {
  queryClient.setQueryData(sessionQuery.queryKey, null);
  if (router.state.location.pathname !== "/login") {
    void router.navigate({ to: "/login", search: { next: router.state.location.href } });
  }
});

const root = document.getElementById("root");
if (root === null) throw new Error("#root is missing");

createRoot(root).render(
  <StrictMode>
    {/* No <style> tags at runtime (strict CSP): CSS variables and global
        classes come from the static @mantine/core/styles.css. */}
    <MantineProvider theme={theme} defaultColorScheme="auto" withCssVariables={false} withGlobalClasses={false}>
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </MantineProvider>
  </StrictMode>,
);
