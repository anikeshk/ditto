// ChatSession: one Durable Object per browser session. It keeps the message
// history and whether the session passed Turnstile.

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env.ts";

export interface ChatMessage {
  id: number;
  role: "user" | "assistant";
  text: string;
  data: unknown | null;
  at: string;
  replayed?: boolean;
}

export class ChatSession extends DurableObject<Env> {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      role TEXT NOT NULL,
      text TEXT NOT NULL,
      data TEXT,
      at TEXT NOT NULL,
      replayed INTEGER NOT NULL DEFAULT 0
    )`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  }

  /** Start the session. `seed` is the saved conversation shown while free text is off. */
  async start(verified: boolean, seed: Omit<ChatMessage, "id">[] = []): Promise<ChatMessage[]> {
    const started = this.sql.exec(`SELECT value FROM meta WHERE key = 'started'`).toArray();
    if (started.length === 0) {
      this.sql.exec(`INSERT INTO meta (key, value) VALUES ('started', ?)`, new Date().toISOString());
      this.sql.exec(`INSERT OR REPLACE INTO meta (key, value) VALUES ('verified', ?)`, verified ? "1" : "0");
      for (const m of seed) {
        this.sql.exec(
          `INSERT INTO messages (role, text, data, at, replayed) VALUES (?, ?, ?, ?, 1)`,
          m.role,
          m.text,
          m.data === null || m.data === undefined ? null : JSON.stringify(m.data),
          m.at,
        );
      }
    }
    return this.messages();
  }

  async isVerified(): Promise<boolean> {
    const r = this.sql.exec(`SELECT value FROM meta WHERE key = 'verified'`).toArray();
    return r[0]?.value === "1";
  }

  async exists(): Promise<boolean> {
    return this.sql.exec(`SELECT value FROM meta WHERE key = 'started'`).toArray().length > 0;
  }

  async add(role: ChatMessage["role"], text: string, data: unknown = null): Promise<ChatMessage> {
    const at = new Date().toISOString();
    const row = this.sql
      .exec(
        `INSERT INTO messages (role, text, data, at) VALUES (?, ?, ?, ?) RETURNING id`,
        role,
        text,
        data === null ? null : JSON.stringify(data),
        at,
      )
      .one();
    return { id: Number(row.id), role, text, data, at };
  }

  async messages(): Promise<ChatMessage[]> {
    return this.sql
      .exec(`SELECT id, role, text, data, at, replayed FROM messages ORDER BY id`)
      .toArray()
      .map((r) => ({
        id: Number(r.id),
        role: r.role as ChatMessage["role"],
        text: String(r.text),
        data: r.data ? JSON.parse(String(r.data)) : null,
        at: String(r.at),
        replayed: r.replayed === 1,
      }));
  }
}
