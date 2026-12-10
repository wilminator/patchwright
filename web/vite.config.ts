import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the UI runs on Vite's port (5173) and API calls are proxied
// to the Go server, so the browser sees one origin and the session cookie works.
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      "/api": "http://localhost:8080",
      "/healthz": "http://localhost:8080",
    },
  },
  build: {
    outDir: "dist",
    // dist/ is wiped on each build; the npm "build" script re-creates
    // dist/.gitkeep afterwards so the committed placeholder survives.
    emptyOutDir: true,
  },
});
