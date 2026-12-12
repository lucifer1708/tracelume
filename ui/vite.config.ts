import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In dev, proxy API + OTLP to the Rust server; in prod the server embeds dist/.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { "/api": "http://localhost:5080", "/v1": "http://localhost:5080" },
  },
  build: { outDir: "dist", emptyOutDir: true, chunkSizeWarningLimit: 900 },
});
