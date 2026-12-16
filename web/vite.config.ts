import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

// The API routes `gva serve` answers. In development they are proxied to a local server;
// the SPA itself uses hash routes, so none of its own paths collide with these.
const API_ROUTES = ["/health", "/tools", "/scans", "/workflows", "/runs", "/findings"];
const API_TARGET = process.env.GVA_API_URL ?? "http://127.0.0.1:8000";

/**
 * Serves MSW's service worker in mock mode only. The worker lives outside `public/`
 * so a real build never ships it.
 */
function mockServiceWorker(): Plugin {
  const workerPath = fileURLToPath(new URL("./mock/mockServiceWorker.js", import.meta.url));
  return {
    name: "gva-mock-service-worker",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use("/mockServiceWorker.js", (_req, res) => {
        res.setHeader("Content-Type", "text/javascript");
        res.end(readFileSync(workerPath));
      });
    },
  };
}

export default defineConfig(({ mode }) => ({
  base: "./",
  plugins: [react(), tailwindcss(), ...(mode === "mock" ? [mockServiceWorker()] : [])],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  server: {
    // In mock mode the service worker answers every API call, so nothing is proxied.
    proxy: mode === "mock" ? undefined : Object.fromEntries(API_ROUTES.map((route) => [route, API_TARGET])),
  },
  build: {
    outDir: fileURLToPath(new URL("../src/gva/interfaces/web/static", import.meta.url)),
    emptyOutDir: true,
  },
}));
