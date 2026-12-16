export interface ChatMessage {
  id: number;
  role: "user" | "assistant";
  text: string;
  data: any;
  at: string;
  replayed?: boolean;
}

export interface Config {
  freeText: boolean;
  mode: string;
  turnstileSiteKey: string | null;
  syncEvery: string;
  apps: { name: string; url: string; repo: string; platform: string }[];
  lastSync: { started_at: string; finished_at: string | null; status: string; trigger: string } | null;
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok && res.status !== 429) throw new Error(body.error ?? `HTTP ${res.status}`);
  return body as T;
}

export const getConfig = () => call<Config>("/api/config");

export const newSession = (turnstileToken: string | null) =>
  call<{ sessionId: string; messages: ChatMessage[] }>("/api/session", {
    method: "POST",
    body: JSON.stringify({ turnstileToken }),
  });

export const getSession = (id: string) => call<{ sessionId: string; messages: ChatMessage[] }>(`/api/session/${id}`);

export type Ask =
  | { action: "inventory" | "ditto" }
  | { action: "search"; query: string }
  | { text: string };

export const send = (sessionId: string, ask: Ask) =>
  call<{ messages: ChatMessage[] }>("/api/chat", { method: "POST", body: JSON.stringify({ sessionId, ...ask }) });
