// Workers AI (Llama 3.3). Two jobs only:
//   1. route free text to one of the three menu actions
//   2. put the facts computed in facts.ts into a few plain sentences
// If Workers AI fails (for example the Free plan's daily Neurons are used up),
// Ditto still answers with the facts and a template sentence.

import type { Env } from "./env.ts";
import { looksLikeVulnId } from "./facts.ts";

export const MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";

export type Action = "search" | "ditto" | "inventory" | "none";

async function chat(env: Env, messages: { role: string; content: string }[], maxTokens: number): Promise<string | null> {
  try {
    const r = (await env.AI.run(MODEL as Parameters<Ai["run"]>[0], { messages, max_tokens: maxTokens } as never)) as {
      response?: unknown;
      choices?: { message?: { content?: unknown } }[];
    };
    // When the model answers with JSON, Workers AI hands back an already-parsed object.
    const raw = r.response ?? r.choices?.[0]?.message?.content ?? "";
    const text = typeof raw === "string" ? raw : JSON.stringify(raw);
    return text.trim() || null;
  } catch (e) {
    console.error("workers-ai", String(e));
    return null;
  }
}

const ROUTER_PROMPT = `You route messages for Ditto, a tool that compares what is deployed with what is on the main branch for two apps (acme-web and acme-api) and finds vulnerable packages.
Pick exactly one action:
- "search": the user asks about a specific package or vulnerability (CVE, GHSA, PYSEC id). Put the package name or id in "query".
- "ditto": the user asks whether live matches main, about drift, deploy gaps, rollbacks, or what is live but already fixed.
- "inventory": the user asks what is running, which apps exist, versions, URLs, SBOMs, or a general overview.
- "none": anything else.
Reply with only JSON: {"action": "...", "query": "..." or null}`;

/** Cheap rules first, the LLM only when the rules can't tell. */
export async function route(env: Env, text: string): Promise<{ action: Action; query: string | null; via: "rules" | "llm" }> {
  const t = text.trim();
  const id = t.match(/\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+)\b/i)?.[1];
  if (id && looksLikeVulnId(id)) return { action: "search", query: id, via: "rules" };
  if (/^(what'?s|what is) (running|live|deployed)\??$/i.test(t)) return { action: "inventory", query: null, via: "rules" };
  if (/^ditto( or not)?\??$/i.test(t)) return { action: "ditto", query: null, via: "rules" };

  const out = await chat(
    env,
    [
      { role: "system", content: ROUTER_PROMPT },
      { role: "user", content: t.slice(0, 500) },
    ],
    60,
  );
  const json = out?.match(/\{[\s\S]*\}/)?.[0];
  if (json) {
    try {
      const j = JSON.parse(json) as { action?: string; query?: string | null };
      if (j.action === "search" || j.action === "ditto" || j.action === "inventory") {
        const query = typeof j.query === "string" && j.query.trim() ? j.query.trim().slice(0, 100) : null;
        if (j.action === "search" && !query) return { action: "none", query: null, via: "llm" };
        return { action: j.action, query, via: "llm" };
      }
    } catch {
      /* fall through */
    }
  }
  return { action: "none", query: null, via: "llm" };
}

const EXPLAIN_PROMPT = `You are Ditto. Ditto compares what is live on Cloudflare with what is on the main branch, for two apps, and reports vulnerable packages.
You explain the facts to an engineer in at most 4 short sentences (under 90 words). Lead with the answer to the question.
Status meanings: "ditto" = live is exactly main; "behind" = live runs an older commit of main; "split" = traffic is split between main and another version;
"unknown-origin" = a live version has no commit tag (for example deployed from a laptop); "not-on-main" = live was built from a commit that is not on main.
Rules:
- Use only the facts in the JSON. Do not add packages, versions, CVEs or advice that are not there.
- Never say something is or is not vulnerable unless the JSON says so.
- Name exact versions, CVE ids and 7-character commit SHAs.
- If the question is a yes/no question, start with "Yes" or "No".
- Write naturally. Never write JSON field names such as liveButFixedOnMain, liveVersion or firstFixedVersion.
- Plain sentences. No markdown, no headings, no bullet lists.`;

// Per-action guidance, so one action's framing does not leak into another's answer.
const GUIDANCE: Record<string, string> = {
  ditto: `These facts compare live with main for each app.
For every app that is not ditto, say in plain words what is wrong: "behind" = live runs an older commit of main;
"split" = traffic is split, give the percentages; "unknown-origin" = a live version has no commit tag, so nobody can tell which code is serving traffic
or what it contains; "not-on-main" = live was built from a commit that is not on main.
For an app that is not ditto with vulnerabilities live but already fixed on main: give that exact number (copy it, do not count),
name the package with its live version and its version on main, name the first id, say what share of traffic still runs the vulnerable version when it is under 100%, and say that deploying main fully would remove them.`,
  "search-vuln": `These facts show, for each app, the main commit and the live commit and whether each is affected by one advisory.
"firstFixedVersion" is the lowest version that fixes it, not the version on main. Say which commits are affected and at what traffic,
and which are not. A commit labelled "main and live" is both on main and serving traffic.
Start with the first affected app and commit, for example "acme-api's live commit abc1234 is affected, serving 100% of traffic". Do not start with yes or no.`,
  "search-package": `These facts show which versions of one package each app has on main and live, and how many advisories OSV reports for each.
"lowestFixThatClearsAll" is the version that clears every listed advisory. Say whether main and live differ.`,
};

export async function explain(env: Env, kind: string, question: string, facts: unknown): Promise<string | null> {
  return chat(
    env,
    [
      { role: "system", content: `${EXPLAIN_PROMPT}\n\n${GUIDANCE[kind] ?? ""}` },
      { role: "user", content: `Question: ${question}\n\nFacts (JSON):\n${JSON.stringify(facts).slice(0, 6000)}` },
    ],
    220,
  );
}
