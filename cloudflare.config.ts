import { bindings, defineConfig, exports, triggers } from "cf/config";
import * as entrypoint from "./src/worker/index.ts" with { type: "cf-worker" };
import settings from "./config/settings.json" with { type: "json" };

// Ditto runs in the DITTO account and reads the DEMO account with a read-only token.
const DITTO_ACCOUNT_ID = "fcc6cd0da7b7967198b706f220b2de5e";
const DEMO_ACCOUNT_ID = "da4c9a0bf0baf667e3c68a29122bec8b";
const TURNSTILE_SITE_KEY = "0x4AAAAAAGyJqAyFZgNBKCPU";

// scripts/env.sh sync-every <interval> edits config/settings.json and redeploys.
const CRON: Record<string, string> = {
  "24h": "0 6 * * *",
  "10m": "*/10 * * * *",
  "5m": "*/5 * * * *",
  "2m": "*/2 * * * *",
};

// Modes: default (live) and "showcase" (cf deploy --mode showcase): no cron, free text off.
export default defineConfig(({ mode }) => {
  const showcase = mode === "showcase";
  const schedule = CRON[settings.syncEvery] ?? CRON["24h"];
  return {
    accountId: DITTO_ACCOUNT_ID,
    worker: {
      name: "ditto",
      compatibilityDate: "2026-12-07",
      entrypoint,
      observability: { enabled: true },
      assets: {
        notFoundHandling: "single-page-application",
        runWorkerFirst: ["/api/*", "/sbom/*"],
      },
      env: {
        DB: bindings.d1({ id: "e8fb98ee-1cb4-46a5-9cc3-8617082e446a", name: "ditto-db" }),
        AI: bindings.ai(),
        ASSETS: bindings.assets(),
        CHAT: bindings.durableObject({ worker: "ditto", exportName: "ChatSession" }),
        SYNC: bindings.workflow({ name: "ditto-sync", worker: "ditto", exportName: "SyncWorkflow" }),
        // Per client IP, for every chat message (buttons and free text).
        CHAT_LIMIT: bindings.rateLimit({ namespace: "1001", simple: { limit: 20, period: 60 } }),
        FREE_TEXT: bindings.text(showcase ? "off" : settings.freeText),
        DITTO_MODE: bindings.text(showcase ? "showcase" : "live"),
        SYNC_EVERY: bindings.text(showcase ? "off" : settings.syncEvery),
        DEMO_ACCOUNT_ID: bindings.text(DEMO_ACCOUNT_ID),
        TURNSTILE_SITE_KEY: bindings.text(TURNSTILE_SITE_KEY),
        DEMO_READ_TOKEN: bindings.secret(),
        TURNSTILE_SECRET: bindings.secret(),
        ADMIN_TOKEN: bindings.secret(),
      },
      exports: {
        ChatSession: exports.durableObject({ storage: "sqlite" }),
        SyncWorkflow: exports.workflow({ name: "ditto-sync" }),
      },
      triggers: showcase ? [] : [triggers.scheduled({ schedule })],
    },
  };
});
