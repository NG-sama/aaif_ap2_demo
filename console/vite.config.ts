import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const api = "http://localhost:4000";

export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/graphql": api } },
  build: { modulePreload: { polyfill: false }, assetsInlineLimit: 0 }, // the page's security policy allows no inline code
  // graphql has two builds. Vite would pick one for our code while Node picks the other for Yoga, and Yoga
  // then does not know our errors. Use the one that Node picks, as in production.
  resolve: { alias: { graphql: fileURLToPath(import.meta.resolve("graphql")) } },
});
