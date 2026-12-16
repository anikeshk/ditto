// Read side. Every answer Ditto gives is computed here from D1 with plain SQL.
// The LLM only puts these facts into words; it never decides what is affected.

import { APPS, type AppConfig } from "./env.ts";
import type { Component } from "./lockfiles.ts";
import { normalizePypiName } from "./lockfiles.ts";
import { nextFixed } from "./versions.ts";

export interface LiveRow {
  versionId: string;
  sha: string | null;
  trafficPct: number;
  deployedAt: string | null;
  message: string | null;
  mainStatus: string | null;
  behindBy: number | null;
  committedAt: string | null;
}

export interface VulnHit {
  key: string; // CVE alias when there is one, else the OSV id
  ids: string[];
  summary: string | null;
  severity: string | null;
  pkg: string;
  version: string;
  scope: "required" | "dev";
  fixed: string | null;
}

interface AdvisoryRow {
  id: string;
  aliases: string;
  summary: string | null;
  severity: string | null;
  affected: string;
}

const short = (sha: string | null | undefined) => (sha ? sha.slice(0, 7) : null);

export function vulnKey(id: string, aliases: string[]): string {
  return [id, ...aliases].find((x) => x.startsWith("CVE-")) ?? id;
}

async function appRow(db: D1Database, name: string) {
  return db
    .prepare(`SELECT main_sha, main_seen_at FROM apps WHERE name = ?`)
    .bind(name)
    .first<{ main_sha: string | null; main_seen_at: string | null }>();
}

export async function liveRows(db: D1Database, app: string): Promise<LiveRow[]> {
  const { results } = await db
    .prepare(
      `SELECT l.version_id, l.sha, l.traffic_pct, l.deployed_at, l.message, c.main_status, c.behind_by, c.committed_at
       FROM live l LEFT JOIN commits c ON c.app = l.app AND c.sha = l.sha
       WHERE l.app = ? ORDER BY l.traffic_pct DESC`,
    )
    .bind(app)
    .all<{
      version_id: string;
      sha: string | null;
      traffic_pct: number;
      deployed_at: string | null;
      message: string | null;
      main_status: string | null;
      behind_by: number | null;
      committed_at: string | null;
    }>();
  return results.map((r) => ({
    versionId: r.version_id,
    sha: r.sha,
    trafficPct: r.traffic_pct,
    deployedAt: r.deployed_at,
    message: r.message,
    mainStatus: r.main_status,
    behindBy: r.behind_by,
    committedAt: r.committed_at,
  }));
}

export async function componentsAt(db: D1Database, app: string, sha: string): Promise<Component[]> {
  const { results } = await db
    .prepare(`SELECT ecosystem, name, version, purl, scope FROM components WHERE app = ? AND sha = ? ORDER BY name`)
    .bind(app, sha)
    .all<Component>();
  return results;
}

/** Vulnerabilities OSV reports for the packages in one commit, one entry per (advisory group, package). */
export async function vulnsAt(db: D1Database, app: string, sha: string): Promise<VulnHit[]> {
  const { results } = await db
    .prepare(
      `SELECT c.name, c.version, c.scope, c.ecosystem, a.id, a.aliases, a.summary, a.severity, a.affected
       FROM components c
       JOIN package_vulns v ON v.ecosystem = c.ecosystem AND v.name = c.name AND v.version = c.version
       JOIN advisories a ON a.id = v.vuln_id
       WHERE c.app = ? AND c.sha = ?`,
    )
    .bind(app, sha)
    .all<AdvisoryRow & { name: string; version: string; scope: "required" | "dev"; ecosystem: string }>();
  const byKey = new Map<string, VulnHit>();
  for (const r of results) {
    const aliases = JSON.parse(r.aliases) as string[];
    const key = vulnKey(r.id, aliases);
    const mapKey = `${key}|${r.name}|${r.version}`;
    const affected = JSON.parse(r.affected) as { ecosystem: string; name: string; fixed: string[] }[];
    const norm = (n: string) => (r.ecosystem === "PyPI" ? normalizePypiName(n) : n);
    const fixedList = affected.filter((a) => norm(a.name) === norm(r.name)).flatMap((a) => a.fixed);
    const prev = byKey.get(mapKey);
    if (prev) {
      prev.ids = [...new Set([...prev.ids, r.id])];
      prev.summary ??= r.summary;
      prev.severity ??= r.severity;
      prev.fixed ??= nextFixed(r.version, fixedList);
    } else {
      byKey.set(mapKey, {
        key,
        ids: [r.id],
        summary: r.summary,
        severity: r.severity,
        pkg: r.name,
        version: r.version,
        scope: r.scope,
        fixed: nextFixed(r.version, fixedList),
      });
    }
  }
  return [...byKey.values()].sort((a, b) => a.pkg.localeCompare(b.pkg) || a.key.localeCompare(b.key));
}

const uniqueKeys = (hits: VulnHit[]) => new Set(hits.filter((h) => h.scope === "required").map((h) => h.key)).size;

// ---------- "What's running?" ----------

export async function inventory(db: D1Database) {
  const apps = [];
  for (const app of APPS) {
    const row = await appRow(db, app.name);
    const live = await liveRows(db, app.name);
    const primary = live[0];
    // null = unknown: the live version has no commit tag, so its packages can't be known.
    let packages: number | null = primary && !primary.sha ? null : 0;
    let openCves: number | null = packages;
    if (primary?.sha) {
      const comps = await componentsAt(db, app.name, primary.sha);
      packages = comps.filter((c) => c.scope === "required").length;
      openCves = uniqueKeys(await vulnsAt(db, app.name, primary.sha));
    }
    apps.push({
      app: app.name,
      platform: app.platform,
      url: app.url,
      repo: app.repo,
      mainSha: short(row?.main_sha),
      live: live.map((l) => ({ sha: short(l.sha), pct: l.trafficPct, deployedAt: l.deployedAt })),
      ditto: live.length > 0 && live.every((l) => l.sha && l.sha === row?.main_sha),
      packages,
      openCves,
      sbom: { live: `/sbom/${app.name}/live`, main: `/sbom/${app.name}/main` },
    });
  }
  return { kind: "inventory" as const, apps, lastSync: await lastSync(db) };
}

// ---------- "Ditto or not?" ----------

export type DittoStatus = "ditto" | "behind" | "split" | "unknown-origin" | "not-on-main" | "not-deployed" | "no-data";

export async function dittoReport(db: D1Database) {
  const apps = [];
  for (const app of APPS) apps.push(await dittoForApp(db, app));
  return { kind: "ditto" as const, apps, lastSync: await lastSync(db) };
}

async function dittoForApp(db: D1Database, app: AppConfig) {
  const row = await appRow(db, app.name);
  const mainSha = row?.main_sha ?? null;
  const live = await liveRows(db, app.name);
  const base = {
    app: app.name,
    platform: app.platform,
    url: app.url,
    repo: app.repo,
    mainSha: short(mainSha),
    live: live.map((l) => ({
      sha: short(l.sha),
      pct: l.trafficPct,
      deployedAt: l.deployedAt,
      position: l.sha === null ? "unknown-origin" : l.sha === mainSha ? "main" : l.mainStatus,
      behindBy: l.behindBy,
    })),
  };
  if (!mainSha) return { ...base, status: "no-data" as DittoStatus, packageChanges: [], liveButFixedOnMain: [], liveCves: 0, mainCves: 0 };
  if (live.length === 0) return { ...base, status: "not-deployed" as DittoStatus, packageChanges: [], liveButFixedOnMain: [], liveCves: 0, mainCves: 0 };

  let status: DittoStatus;
  const onMain = live.filter((l) => l.sha === mainSha);
  if (live.some((l) => l.sha === null)) status = "unknown-origin";
  else if (onMain.length === live.length) status = "ditto";
  else if (onMain.length > 0) status = "split";
  else if (live.some((l) => l.mainStatus === "not_on_main" || l.mainStatus === "missing")) status = "not-on-main";
  else status = "behind";

  const mainVulns = await vulnsAt(db, app.name, mainSha);
  const other = live.find((l) => l.sha && l.sha !== mainSha);
  let packageChanges: { name: string; live: string | null; main: string | null }[] = [];
  let liveButFixedOnMain: (VulnHit & { mainVersion: string | null; livePct: number })[] = [];
  let liveCves = uniqueKeys(mainVulns);
  if (other?.sha) {
    const [liveComps, mainComps, liveVulns] = await Promise.all([
      componentsAt(db, app.name, other.sha),
      componentsAt(db, app.name, mainSha),
      vulnsAt(db, app.name, other.sha),
    ]);
    const req = (cs: Component[]) => new Map(cs.filter((c) => c.scope === "required").map((c) => [c.name, c.version]));
    const lm = req(liveComps);
    const mm = req(mainComps);
    packageChanges = [...new Set([...lm.keys(), ...mm.keys()])]
      .filter((n) => lm.get(n) !== mm.get(n))
      .sort()
      .map((n) => ({ name: n, live: lm.get(n) ?? null, main: mm.get(n) ?? null }));
    const mainKeys = new Set(mainVulns.map((v) => `${v.key}|${v.pkg}`));
    liveButFixedOnMain = liveVulns
      .filter((v) => v.scope === "required" && !mainKeys.has(`${v.key}|${v.pkg}`))
      .map((v) => ({ ...v, mainVersion: mm.get(v.pkg) ?? null, livePct: other.trafficPct }));
    liveCves = uniqueKeys(liveVulns);
  }
  return { ...base, status, packageChanges, liveButFixedOnMain, liveCves, mainCves: uniqueKeys(mainVulns) };
}

// ---------- "Search package or CVE" ----------

const VULN_ID = /^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|OSV-\d{4}-\d+)$/i;

export function looksLikeVulnId(q: string) {
  return VULN_ID.test(q.trim());
}

export async function search(db: D1Database, rawQuery: string) {
  const q = rawQuery.trim();
  if (looksLikeVulnId(q)) return searchVuln(db, q.toUpperCase().startsWith("GHSA") ? "GHSA" + q.slice(4).toLowerCase() : q.toUpperCase());
  return searchPackage(db, q);
}

async function trackedCommits(db: D1Database, app: AppConfig) {
  const row = await appRow(db, app.name);
  const live = await liveRows(db, app.name);
  const out: { sha: string; label: string; pct: number }[] = [];
  if (row?.main_sha) {
    const pct = live.filter((l) => l.sha === row.main_sha).reduce((n, l) => n + l.trafficPct, 0);
    out.push({ sha: row.main_sha, label: pct > 0 ? "main and live" : "main", pct });
  }
  for (const l of live) if (l.sha && l.sha !== row?.main_sha) out.push({ sha: l.sha, label: "live", pct: l.trafficPct });
  return out;
}

async function searchVuln(db: D1Database, id: string) {
  const { results: advisories } = await db
    .prepare(`SELECT id, aliases, summary, severity, affected FROM advisories WHERE id = ?1 OR aliases LIKE ?2`)
    .bind(id, `%"${id}"%`)
    .all<AdvisoryRow>();
  if (advisories.length === 0) {
    return { kind: "search" as const, query: id, type: "vuln" as const, found: false, advisory: null, apps: [] };
  }
  const ids = advisories.map((a) => a.id);
  const first = advisories[0];
  const aliases = [...new Set(advisories.flatMap((a) => [a.id, ...(JSON.parse(a.aliases) as string[])]))];
  const apps = [];
  for (const app of APPS) {
    const commits = await trackedCommits(db, app);
    const rows = [];
    for (const c of commits) {
      const hits = (await vulnsAt(db, app.name, c.sha)).filter((h) => h.ids.some((x) => ids.includes(x)));
      rows.push({
        label: c.label,
        sha: short(c.sha),
        pct: c.pct,
        affected: hits.length > 0,
        packages: hits.map((h) => ({ name: h.pkg, version: h.version, scope: h.scope, fixed: h.fixed })),
      });
    }
    if (rows.some((r) => r.affected)) apps.push({ app: app.name, commits: rows });
  }
  return {
    kind: "search" as const,
    query: id,
    type: "vuln" as const,
    found: true,
    advisory: {
      id: vulnKey(first.id, aliases),
      aliases,
      summary: first.summary,
      severity: advisories.map((a) => a.severity).find(Boolean) ?? null,
      url: `https://osv.dev/vulnerability/${first.id}`,
    },
    apps,
  };
}

async function searchPackage(db: D1Database, name: string) {
  const apps = [];
  for (const app of APPS) {
    const lookup = app.ecosystem === "PyPI" ? normalizePypiName(name) : name.toLowerCase();
    const commits = await trackedCommits(db, app);
    const rows = [];
    for (const c of commits) {
      const comps = (await componentsAt(db, app.name, c.sha)).filter((x) => x.name.toLowerCase() === lookup);
      if (comps.length === 0) continue;
      const hits = (await vulnsAt(db, app.name, c.sha)).filter((h) => h.pkg.toLowerCase() === lookup);
      rows.push({
        label: c.label,
        sha: short(c.sha),
        pct: c.pct,
        versions: comps.map((x) => ({ version: x.version, scope: x.scope })),
        vulns: hits.map((h) => ({ id: h.key, severity: h.severity, summary: h.summary, fixed: h.fixed })),
      });
    }
    if (rows.length) apps.push({ app: app.name, commits: rows });
  }
  return { kind: "search" as const, query: name, type: "package" as const, found: apps.length > 0, advisory: null, apps };
}

// ---------- SBOM input ----------

export async function resolveRef(db: D1Database, app: string, ref: string): Promise<string | null> {
  if (ref === "main") return (await appRow(db, app))?.main_sha ?? null;
  if (ref === "live") return (await liveRows(db, app))[0]?.sha ?? null;
  if (/^[0-9a-f]{7,40}$/.test(ref)) {
    const r = await db
      .prepare(`SELECT sha FROM commits WHERE app = ? AND sha LIKE ? AND parsed = 1 LIMIT 2`)
      .bind(app, `${ref}%`)
      .all<{ sha: string }>();
    return r.results.length === 1 ? r.results[0].sha : null;
  }
  return null;
}

export async function sbomFacts(db: D1Database, app: AppConfig, sha: string) {
  const [components, vulns, row, live, commit] = await Promise.all([
    componentsAt(db, app.name, sha),
    vulnsAt(db, app.name, sha),
    appRow(db, app.name),
    liveRows(db, app.name),
    db.prepare(`SELECT committed_at FROM commits WHERE app = ? AND sha = ?`).bind(app.name, sha).first<{ committed_at: string | null }>(),
  ]);
  const purlOf = new Map(components.map((c) => [`${c.name}@${c.version}`, c.purl]));
  const grouped = new Map<string, { id: string; aliases: string[]; summary: string | null; severity: string | null; purls: string[]; fixed: string | null }>();
  for (const v of vulns) {
    const g = grouped.get(v.key) ?? { id: v.key, aliases: v.ids.filter((x) => x !== v.key), summary: v.summary, severity: v.severity, purls: [], fixed: v.fixed };
    const purl = purlOf.get(`${v.pkg}@${v.version}`);
    if (purl && !g.purls.includes(purl)) g.purls.push(purl);
    grouped.set(v.key, g);
  }
  return {
    components,
    vulns: [...grouped.values()],
    onMain: row?.main_sha === sha,
    livePct: live.filter((l) => l.sha === sha).reduce((n, l) => n + l.trafficPct, 0),
    committedAt: commit?.committed_at ?? null,
  };
}

export async function lastSync(db: D1Database) {
  return db
    .prepare(`SELECT id, trigger, started_at, finished_at, status FROM sync_runs ORDER BY started_at DESC LIMIT 1`)
    .first<{ id: string; trigger: string; started_at: string; finished_at: string | null; status: string }>();
}
