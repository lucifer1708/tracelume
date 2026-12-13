import { defineConfig } from "vite";

// Tauri serves the built files from dist/; in development it loads the dev server.
export default defineConfig({
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: { target: "es2022", outDir: "dist", emptyOutDir: true },
});
