/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The production build must work under the strict CSP the proxy sends
// (nginx/radar.conf.template): only same-origin script and style files, no
// inline code, no data: URLs.
export default defineConfig({
  plugins: [react()],
  build: {
    target: "es2022",
    sourcemap: false,
    // Never inline assets as data: URLs.
    assetsInlineLimit: 0,
    // The polyfill would be an inline script; every supported browser has modulepreload.
    modulePreload: { polyfill: false },
    // The main bundle is about 430 kB (140 kB gzipped), mostly Mantine; pages
    // behind the sign-in are split off as lazy routes (src/router.tsx).
    chunkSizeWarningLimit: 700,
  },
  server: {
    port: 5173,
    strictPort: true,
    // Development only: the API runs on :8000 (`bgk-vuln-radar api --port 8000`).
    proxy: { "/api": { target: "http://127.0.0.1:8000" } },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
