import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// graphql has two builds. Vite would pick one for our code while Node picks the other for Yoga, and Yoga
// then does not know our errors. Use the one that Node picks, as in production.
export default defineConfig({ resolve: { alias: { graphql: fileURLToPath(import.meta.resolve("graphql")) } } });
