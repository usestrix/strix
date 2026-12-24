// Part of amberowl, © 2026 Jakob Kretz. Contains code from Strix, © 2025 OmniSecure Inc. (Apache-2.0), modified.
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath, URL } from "node:url";
import { notice } from "./notice";

// The page of `strix gui`. It shares the tool renderers with the viewer, but
// none of the viewer's code that talks to a server. The Python side serves
// exactly three files, so everything goes into one script and one stylesheet.
export default defineConfig({
  root: fileURLToPath(new URL("./gui", import.meta.url)),
  plugins: [react(), tailwindcss(), notice()],
  resolve: {
    alias: {
      "@/lib/hljs": fileURLToPath(new URL("./gui/hljs.ts", import.meta.url)),
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
  build: {
    outDir: fileURLToPath(new URL("../../web/static", import.meta.url)),
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: false,
    cssCodeSplit: false,
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        inlineDynamicImports: true,
        entryFileNames: "app.js",
        assetFileNames: "app[extname]",
      },
    },
  },
});
