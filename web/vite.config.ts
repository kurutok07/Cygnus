import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", sourcemap: false },
  server: {
    // Only used for `npm run dev` on a laptop. In production Caddy serves the
    // built files from the same origin as the API, so the session cookie works
    // with no CORS and no token in localStorage.
    proxy: {
      "/api": { target: "https://172.16.40.197:8443", changeOrigin: true, secure: false },
    },
  },
});
