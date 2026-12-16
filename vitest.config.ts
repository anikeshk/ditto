import { defineConfig } from "vitest/config";

// Unit tests for the pure modules (parsers, versions, SBOM). They run in Node,
// without the Cloudflare plugin.
export default defineConfig({
  test: { include: ["test/**/*.test.ts"], environment: "node" },
});
