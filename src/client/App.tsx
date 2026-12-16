import { useCallback, useEffect, useRef, useState } from "react";
import { getConfig, getSession, newSession, send, type Ask, type ChatMessage, type Config } from "./api.ts";
import { DataCard } from "./cards.tsx";

declare global {
  interface Window {
    turnstile?: {
      render: (el: HTMLElement, opts: Record<string, unknown>) => string;
      remove: (id: string) => void;
    };
  }
}

const SESSION_KEY = "ditto.session";

function loadTurnstile(): Promise<void> {
  if (window.turnstile) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const s = document.createElement("script");
    s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    s.async = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error("Turnstile failed to load"));
    document.head.appendChild(s);
  });
}

function turnstileToken(siteKey: string, el: HTMLElement): Promise<string> {
  return new Promise((resolve, reject) => {
    window.turnstile!.render(el, {
      sitekey: siteKey,
      callback: (token: string) => resolve(token),
      "error-callback": () => reject(new Error("Turnstile check failed")),
    });
  });
}

function storedSession(): string | null {
  try {
    return localStorage.getItem(SESSION_KEY);
  } catch {
    return null;
  }
}

function storeSession(id: string | null) {
  try {
    if (id) localStorage.setItem(SESSION_KEY, id);
    else localStorage.removeItem(SESSION_KEY);
  } catch {
    /* private mode */
  }
}

export default function App() {
  const [config, setConfig] = useState<Config | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [searching, setSearching] = useState(false);
  const [query, setQuery] = useState("");
  const [text, setText] = useState("");
  const tsRef = useRef<HTMLDivElement>(null);
  const endRef = useRef<HTMLDivElement>(null);

  const start = useCallback(async (cfg: Config, fresh = false) => {
    setError(null);
    const existing = fresh ? null : storedSession();
    if (existing) {
      try {
        const s = await getSession(existing);
        setSessionId(s.sessionId);
        setMessages(s.messages);
        return;
      } catch {
        storeSession(null);
      }
    }
    let token: string | null = null;
    if (cfg.turnstileSiteKey && tsRef.current) {
      await loadTurnstile();
      token = await turnstileToken(cfg.turnstileSiteKey, tsRef.current);
    }
    const s = await newSession(token);
    storeSession(s.sessionId);
    setSessionId(s.sessionId);
    setMessages(s.messages);
  }, []);

  useEffect(() => {
    getConfig()
      .then((cfg) => {
        setConfig(cfg);
        return start(cfg);
      })
      .catch((e) => setError(String(e.message ?? e)));
  }, [start]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages, busy]);

  async function ask(a: Ask) {
    if (!sessionId || busy) return;
    setBusy(true);
    setError(null);
    try {
      const r = await send(sessionId, a);
      setMessages((m) => [...m, ...r.messages]);
    } catch (e) {
      setError(String((e as Error).message ?? e));
    } finally {
      setBusy(false);
    }
  }

  function onSearch(e: React.FormEvent) {
    e.preventDefault();
    const q = query.trim();
    if (!q) return;
    setQuery("");
    setSearching(false);
    void ask({ action: "search", query: q });
  }

  function onText(e: React.FormEvent) {
    e.preventDefault();
    const t = text.trim();
    if (!t) return;
    setText("");
    void ask({ text: t });
  }

  const replayed = messages.some((m) => m.replayed);

  return (
    <div className="shell">
      <header>
        <div className="brand">
          <svg viewBox="0 0 40 28" aria-hidden="true" className="logo">
            <rect x="2" y="2" width="22" height="22" rx="5" />
            <rect x="16" y="4" width="22" height="22" rx="5" className="copy" />
          </svg>
          <div>
            <h1>Ditto</h1>
            <p>Is what's live what's on main? Which vulnerable packages are serving traffic?</p>
          </div>
        </div>
        {config && (
          <p className="meta">
            Watching {config.apps.map((a) => a.name).join(" and ")} · last sync{" "}
            {config.lastSync?.finished_at ? new Date(config.lastSync.finished_at).toLocaleString() : "pending"}
            {config.mode === "showcase" ? " · showcase mode (frozen snapshot)" : ""}
          </p>
        )}
      </header>

      <main className="log" aria-live="polite">
        {replayed && (
          <p className="replay-note">
            Free text is turned off on this deployment. The conversation below is a recorded session with it on. The buttons
            work live.
          </p>
        )}
        {messages.length === 0 && !error && (
          <div className="empty">
            <p>Ask with the buttons below.</p>
            <ul>
              <li><b>Search package or CVE</b>: which apps contain it, on main and live, and whether that version is affected.</li>
              <li><b>Ditto or not?</b>: does live match main, and which CVEs are live even though main fixed them.</li>
              <li><b>What's running?</b>: each app's live commit, traffic, package count, CVEs and CycloneDX SBOMs.</li>
            </ul>
          </div>
        )}
        {messages.map((m) => (
          <div key={m.id} className={`msg ${m.role}${m.replayed ? " replayed" : ""}`}>
            <div className="bubble">
              <p>{m.text}</p>
              {m.role === "assistant" && <DataCard data={m.data} />}
              {m.role === "user" && m.data?.kind === "routed" && (
                <p className="note">routed to {m.data.action}{m.data.query ? ` "${m.data.query}"` : ""} by {m.data.via}</p>
              )}
              {m.role === "assistant" && m.data?.explainedBy && (
                <p className="note">{m.data.explainedBy === "sql" ? "Straight from SQL, no LLM." : `Summary by ${m.data.explainedBy === "template" ? "template (LLM unavailable)" : "Llama 3.3"}; table from SQL.`}</p>
              )}
            </div>
          </div>
        ))}
        {busy && <div className="msg assistant"><div className="bubble thinking">Checking…</div></div>}
        {error && <p className="error">{error}</p>}
        <div ref={endRef} />
      </main>

      <footer>
        <div ref={tsRef} className="turnstile" />
        <div className="buttons">
          <button type="button" onClick={() => setSearching((s) => !s)} disabled={!sessionId || busy} aria-expanded={searching}>
            Search package or CVE
          </button>
          <button type="button" className="primary" onClick={() => ask({ action: "ditto" })} disabled={!sessionId || busy}>
            Ditto or not?
          </button>
          <button type="button" onClick={() => ask({ action: "inventory" })} disabled={!sessionId || busy}>
            What's running?
          </button>
          {config && (
            <button type="button" className="ghost" onClick={() => start(config, true)} disabled={busy}>
              New chat
            </button>
          )}
        </div>
        {searching && (
          <form className="inputrow" onSubmit={onSearch}>
            <input
              id="search"
              autoFocus
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Package (axios, starlette) or CVE / GHSA id"
              maxLength={100}
            />
            <button type="submit" disabled={busy || !query.trim()}>Search</button>
          </form>
        )}
        {config?.freeText && (
          <form className="inputrow" onSubmit={onText}>
            <input
              id="freetext"
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="Or ask in your own words, e.g. are we still exposed to anything main already fixed?"
              maxLength={500}
              disabled={!sessionId}
            />
            <button type="submit" disabled={busy || !text.trim()}>Send</button>
          </form>
        )}
        <p className="fine">
          Read-only. Answers come from SQL over D1 and OSV; Llama 3.3 on Workers AI only writes the summary.{" "}
          <a href="https://github.com/anikeshk/ditto" target="_blank" rel="noreferrer">Source</a>
        </p>
      </footer>
    </div>
  );
}
