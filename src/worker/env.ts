import type { ChatSession } from "./chat.ts";
import type { SyncParams } from "./sync.ts";
import appsJson from "../../config/apps.json";

export interface AppConfig {
  name: string;
  repo: string;
  platform: "pages" | "workers";
  cfName: string;
  lockfile: string;
  ecosystem: "npm" | "PyPI";
  url: string;
}

export const APPS = appsJson as AppConfig[];

export interface Env {
  DB: D1Database;
  AI: Ai;
  ASSETS: Fetcher;
  CHAT: DurableObjectNamespace<ChatSession>;
  SYNC: Workflow<SyncParams>;
  CHAT_LIMIT: RateLimit;
  FREE_TEXT: string; // "on" | "off"
  DITTO_MODE: string; // "live" | "showcase"
  SYNC_EVERY: string;
  DEMO_ACCOUNT_ID: string;
  TURNSTILE_SITE_KEY: string;
  // secrets
  DEMO_READ_TOKEN: string;
  TURNSTILE_SECRET?: string;
  ADMIN_TOKEN?: string;
  GITHUB_TOKEN?: string;
}

export const DITTO_VERSION = "0.1.0";
