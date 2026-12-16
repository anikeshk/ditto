// Ditto Worker: chat API, CycloneDX SBOMs, and the cron that starts SyncWorkflow.

import { APPS, DITTO_VERSION, type Env } from "./env.ts";
import { explain, route, type Action } from "./ai.ts";
import { ChatSession, type ChatMessage } from "./chat.ts";
import { dittoReport, inventory, lastSync, resolveRef, sbomFacts, search } from "./facts.ts";
import { buildCycloneDx } from "./sbom.ts";
import { compareVersions } from "./versions.ts";
import { SyncWorkflow } from "./sync.ts";
import savedHistory from "../../history/saved-chat.json";

export { ChatSession, SyncWorkflow };

const json = (body: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });

const freeTextOn = (env: Env) => env.FREE_TEXT === "on";

async function verifyTurnstile(env: Env, token: unknown, ip: string | null): Promise<boolean> {
  if (!env.TURNSTILE_SECRET) return true; // not configured (local dev)
  if (typeof token !== "string" || !token) return false;
  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET);
  form.append("response", token);
  if (ip) form.append("remoteip", ip);
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: form });
  const out = (await res.json()) as { success: boolean };
  return out.success === true;
}

function sessionStub(env: Env, id: string) {
  return env.CHAT.get(env.CHAT.idFromName(id));
}

const MENU_TEXT =
  "I can do three things: search a package or CVE, check whether what's live matches main (\"Ditto or not?\"), and show what's running.";

// Deterministic sentences, used when Workers AI is unavailable and as the LLM's fallback.
function templateFor(action: Action, data: any): string {
  if (action === "inventory") {
    return data.apps
      .map((a: any) => {
        const live = a.live.map((l: any) => `${l.sha ?? "unknown origin"} (${l.pct}%)`).join(" + ") || "nothing live";
        const counts = a.packages === null ? "packages unknown (untagged version)" : `${a.packages} packages, ${a.openCves} open CVEs`;
        return `${a.app}: live ${live}, main ${a.mainSha ?? "?"}, ${a.ditto ? "ditto" : "not ditto"}, ${counts}.`;
      })
      .join(" ");
  }
  if (action === "ditto") {
    return data.apps
      .map((a: any) => {
        if (a.status === "ditto") return `${a.app} is ditto: live is main (${a.mainSha}).`;
        const fixed = a.liveButFixedOnMain.length;
        return `${a.app} is not ditto (${a.status}): live ${a.live.map((l: any) => l.sha ?? "untagged").join(", ")} vs main ${a.mainSha}${
          fixed ? `, ${fixed} vulnerable package version${fixed === 1 ? "" : "s"} live that main already fixed` : ""
        }.`;
      })
      .join(" ");
  }
  if (action === "search") {
    if (!data.found) return `No app has ${data.query} on main or live.`;
    if (data.type === "vuln") return `${data.advisory.id} affects ${data.apps.map((a: any) => a.app).join(", ")}.`;
    return `${data.query} is in ${data.apps.map((a: any) => a.app).join(", ")}.`;
  }
  return MENU_TEXT;
}

// What the LLM sees: only the facts that matter for the question, without UI fields.
function factsForLlm(action: Action, data: any) {
  if (action === "ditto") {
    return data.apps.map((a: any) => ({
      app: a.app,
      status: a.status,
      "main commit": a.mainSha,
      "live commits": a.live.map((l: any) => ({ commit: l.sha ?? "untagged", "traffic %": l.pct, "commits behind main": l.behindBy })),
      "number of vulnerabilities live but already fixed on main": a.liveButFixedOnMain.length,
      "examples of vulnerabilities live but already fixed on main": a.liveButFixedOnMain.slice(0, 5).map((v: any) => ({
        id: v.key,
        package: v.pkg,
        "version live": v.version,
        "version on main": v.mainVersion,
        "traffic % still running the vulnerable version": v.livePct,
        severity: v.severity,
      })),
      "vulnerabilities in live packages": a.liveCves,
      "vulnerabilities in main packages": a.mainCves,
    }));
  }
  if (action === "search") {
    if (!data.found) return { query: data.query, found: false, note: "No tracked commit of any app contains it." };
    return {
      query: data.query,
      advisory: data.advisory ? { id: data.advisory.id, summary: data.advisory.summary, severity: data.advisory.severity } : undefined,
      apps: data.apps.map((a: any) => ({
        app: a.app,
        commits: a.commits.map((c: any) =>
          data.type === "vuln"
            ? {
                which: c.label,
                commit: c.sha,
                trafficPct: c.pct,
                affected: c.affected,
                packages: c.packages.map((p: any) => ({ name: p.name, version: p.version, firstFixedVersion: p.fixed })),
              }
            : {
                which: c.label,
                commit: c.sha,
                trafficPct: c.pct,
                versions: c.versions,
                vulnerabilityCount: c.vulns.length,
                lowestFixThatClearsAll: c.vulns.map((v: any) => v.fixed).filter(Boolean).sort(compareVersions).pop() ?? null,
                examples: c.vulns.slice(0, 4).map((v: any) => ({ id: v.id, severity: v.severity, fixed: v.fixed })),
              },
        ),
      })),
    };
  }
  return data;
}

async function answer(env: Env, action: Action, query: string | null, question: string) {
  let data: any;
  if (action === "inventory") data = await inventory(env.DB);
  else if (action === "ditto") data = await dittoReport(env.DB);
  else if (action === "search" && query) data = await search(env.DB, query);
  else return { text: MENU_TEXT, data: { kind: "menu" } };

  // Inventory is a table, so the template sentence is enough. The others get an LLM summary.
  const kind = action === "search" ? `search-${data.type}` : action;
  const asked = question.startsWith("Search: ") ? `Which apps contain ${query}, on main and live?` : question;
  const llm = action === "inventory" ? null : await explain(env, kind, asked, factsForLlm(action, data));
  return { text: llm ?? templateFor(action, data), data: { ...data, explainedBy: llm ? "llama-3.3" : action === "inventory" ? "sql" : "template" } };
}

async function handleChat(req: Request, env: Env): Promise<Response> {
  const body = (await req.json().catch(() => ({}))) as {
    sessionId?: string;
    action?: Action;
    query?: string;
    text?: string;
  };
  if (!body.sessionId || !/^[0-9a-f-]{36}$/.test(body.sessionId)) return json({ error: "missing session" }, 400);
  const stub = sessionStub(env, body.sessionId);
  if (!(await stub.exists()) || !(await stub.isVerified())) return json({ error: "session not verified" }, 403);

  const ip = req.headers.get("cf-connecting-ip") ?? "unknown";
  const { success } = await env.CHAT_LIMIT.limit({ key: ip });
  if (!success) {
    const msg = await stub.add("assistant", "You're sending messages quickly. Try again in a minute.", { kind: "rate-limited" });
    return json({ messages: [msg] }, 429);
  }

  let action: Action;
  let query: string | null = null;
  let userText: string;
  let routedBy: "button" | "rules" | "llm" = "button";

  if (typeof body.text === "string") {
    if (!freeTextOn(env)) return json({ error: "free text is off" }, 403);
    userText = body.text.trim().slice(0, 500);
    if (!userText) return json({ error: "empty message" }, 400);
    const r = await route(env, userText);
    action = r.action;
    query = r.query;
    routedBy = r.via;
  } else if (body.action === "inventory" || body.action === "ditto") {
    action = body.action;
    userText = action === "inventory" ? "What's running?" : "Ditto or not?";
  } else if (body.action === "search" && typeof body.query === "string" && body.query.trim()) {
    action = "search";
    query = body.query.trim().slice(0, 100);
    userText = `Search: ${query}`;
  } else {
    return json({ error: "unknown action" }, 400);
  }

  const userMsg = await stub.add("user", userText, routedBy === "button" ? null : { kind: "routed", action, query, via: routedBy });
  const reply = await answer(env, action, query, userText);
  const botMsg = await stub.add("assistant", reply.text, reply.data);
  return json({ messages: [userMsg, botMsg] });
}

async function handleSbom(env: Env, appName: string, ref: string): Promise<Response> {
  const app = APPS.find((a) => a.name === appName);
  if (!app) return json({ error: `unknown app ${appName}` }, 404);
  const sha = await resolveRef(env.DB, app.name, ref);
  if (!sha) return json({ error: `no parsed commit for ${appName}@${ref}` }, 404);
  if (ref !== sha) {
    return new Response(null, { status: 302, headers: { location: `/sbom/${app.name}/${sha}`, "cache-control": "no-store" } });
  }
  const facts = await sbomFacts(env.DB, app, sha);
  const bom = await buildCycloneDx({
    app: app.name,
    repo: app.repo,
    sha,
    committedAt: facts.committedAt,
    onMain: facts.onMain,
    livePct: facts.livePct,
    components: facts.components,
    vulns: facts.vulns,
    generatedAt: new Date().toISOString(),
    dittoVersion: DITTO_VERSION,
  });
  return json(bom, 200, {
    "content-type": "application/vnd.cyclonedx+json; version=1.6",
    "content-disposition": `inline; filename="${app.name}-${sha.slice(0, 7)}.cdx.json"`,
  });
}

function isAdmin(req: Request, env: Env) {
  return !!env.ADMIN_TOKEN && req.headers.get("authorization") === `Bearer ${env.ADMIN_TOKEN}`;
}

async function startSync(env: Env, trigger: string) {
  const instance = await env.SYNC.create({ params: { trigger } });
  return instance.id;
}

export default {
  async fetch(req, env): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (path === "/api/config" && req.method === "GET") {
        return json({
          freeText: freeTextOn(env),
          mode: env.DITTO_MODE,
          turnstileSiteKey: env.TURNSTILE_SECRET ? env.TURNSTILE_SITE_KEY : null,
          syncEvery: env.SYNC_EVERY,
          apps: APPS.map((a) => ({ name: a.name, url: a.url, repo: a.repo, platform: a.platform })),
          lastSync: await lastSync(env.DB),
        });
      }
      if (path === "/api/session" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { turnstileToken?: string };
        // Scripts (tests, recording the saved history) authenticate with the admin token instead.
        const ok = isAdmin(req, env) || (await verifyTurnstile(env, body.turnstileToken, req.headers.get("cf-connecting-ip")));
        if (!ok) return json({ error: "Turnstile check failed" }, 403);
        const sessionId = crypto.randomUUID();
        const seed = freeTextOn(env) ? [] : (savedHistory as Omit<ChatMessage, "id">[]);
        const messages = await sessionStub(env, sessionId).start(true, seed);
        return json({ sessionId, messages });
      }
      const sessionMatch = path.match(/^\/api\/session\/([0-9a-f-]{36})$/);
      if (sessionMatch && req.method === "GET") {
        const stub = sessionStub(env, sessionMatch[1]);
        if (!(await stub.exists())) return json({ error: "no such session" }, 404);
        return json({ sessionId: sessionMatch[1], messages: await stub.messages() });
      }
      if (path === "/api/chat" && req.method === "POST") return handleChat(req, env);
      if (path === "/api/status" && req.method === "GET") {
        return json({ ...(await inventory(env.DB)), mode: env.DITTO_MODE, freeText: freeTextOn(env) });
      }
      if (path === "/api/sync" && req.method === "POST") {
        if (!isAdmin(req, env)) return json({ error: "unauthorized" }, 401);
        return json({ started: await startSync(env, "manual") });
      }
      const syncMatch = path.match(/^\/api\/sync\/([\w-]+)$/);
      if (syncMatch && req.method === "GET") {
        if (!isAdmin(req, env)) return json({ error: "unauthorized" }, 401);
        const inst = await env.SYNC.get(syncMatch[1]);
        return json(await inst.status());
      }
      const sbomMatch = path.match(/^\/sbom\/([\w-]+)\/([\w-]+)$/);
      if (sbomMatch && req.method === "GET") return handleSbom(env, sbomMatch[1], sbomMatch[2]);
      if (path.startsWith("/api/") || path.startsWith("/sbom/")) return json({ error: "not found" }, 404);
      return env.ASSETS.fetch(req);
    } catch (e) {
      console.error("request failed", path, String(e));
      return json({ error: "internal error" }, 500);
    }
  },

  async scheduled(_controller, env, ctx) {
    if (env.DITTO_MODE !== "live") return;
    ctx.waitUntil(startSync(env, "cron").then((id) => console.log("sync started", id)));
  },
} satisfies ExportedHandler<Env>;
