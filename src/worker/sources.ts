// Read-only clients for the three places Ditto learns facts from:
// GitHub (what's on main), the DEMO Cloudflare account (what's live), and OSV.

const UA = "ditto-release-checker";
const SHA_RE = /^[0-9a-f]{40}$/;

export const isSha = (s: string | null | undefined): s is string => !!s && SHA_RE.test(s);

// ---------- GitHub ----------

function ghHeaders(token?: string): HeadersInit {
  const h: Record<string, string> = { "User-Agent": UA, Accept: "application/vnd.github+json" };
  if (token) h.Authorization = `Bearer ${token}`;
  return h;
}

/**
 * HEAD of a branch through git's smart-HTTP ref advertisement. This is the same
 * request `git ls-remote` makes and is not counted against the REST API rate limit.
 */
export async function branchHead(repo: string, branch = "main"): Promise<string> {
  const res = await fetch(`https://github.com/${repo}.git/info/refs?service=git-upload-pack`, {
    headers: { "User-Agent": UA },
  });
  if (!res.ok) throw new Error(`GitHub refs for ${repo}: HTTP ${res.status}`);
  const text = await res.text();
  const m = text.match(new RegExp(`([0-9a-f]{40}) refs/heads/${branch}(?:\\n|\\0|$)`));
  if (!m) throw new Error(`Branch ${branch} not found in ${repo}`);
  return m[1];
}

export async function commitInfo(
  repo: string,
  sha: string,
  token?: string,
): Promise<{ message: string; date: string } | null> {
  const res = await fetch(`https://api.github.com/repos/${repo}/commits/${sha}`, { headers: ghHeaders(token) });
  if (!res.ok) return null;
  const j = (await res.json()) as { commit?: { message?: string; committer?: { date?: string } } };
  return { message: (j.commit?.message ?? "").split("\n")[0], date: j.commit?.committer?.date ?? "" };
}

export type MainStatus = "identical" | "behind" | "not_on_main" | "missing" | "unknown";

/** Where a commit sits relative to main. "behind" = main has newer commits on top of it. */
export async function compareToMain(
  repo: string,
  sha: string,
  token?: string,
): Promise<{ status: MainStatus; behindBy: number | null }> {
  const res = await fetch(`https://api.github.com/repos/${repo}/compare/${sha}...main`, { headers: ghHeaders(token) });
  if (res.status === 404) return { status: "missing", behindBy: null };
  if (!res.ok) return { status: "unknown", behindBy: null };
  const j = (await res.json()) as { status: string; ahead_by: number };
  if (j.status === "identical") return { status: "identical", behindBy: 0 };
  if (j.status === "ahead") return { status: "behind", behindBy: j.ahead_by };
  return { status: "not_on_main", behindBy: null };
}

export async function fileAtCommit(repo: string, sha: string, path: string): Promise<string | null> {
  const res = await fetch(`https://raw.githubusercontent.com/${repo}/${sha}/${path}`, { headers: { "User-Agent": UA } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`raw ${repo}@${sha}/${path}: HTTP ${res.status}`);
  return res.text();
}

// ---------- Cloudflare (DEMO account, read-only token) ----------

export interface LiveVersion {
  versionId: string;
  sha: string | null; // null = no commit tag, origin unknown
  trafficPct: number;
  deployedAt: string | null;
  source: string | null;
  message: string | null;
}

export interface LiveState {
  deploymentId: string;
  deployedAt: string | null;
  versions: LiveVersion[];
}

async function cfGet<T>(path: string, token: string): Promise<T> {
  const res = await fetch(`https://api.cloudflare.com/client/v4${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const j = (await res.json()) as { success: boolean; result: T; errors?: { message: string }[] };
  if (!j.success) throw new Error(`Cloudflare API ${path}: ${j.errors?.map((e) => e.message).join("; ")}`);
  return j.result;
}

export async function workersLive(accountId: string, script: string, token: string): Promise<LiveState | null> {
  const r = await cfGet<{
    deployments: {
      id: string;
      created_on: string;
      source: string;
      annotations?: Record<string, string>;
      versions: { version_id: string; percentage: number }[];
    }[];
  }>(`/accounts/${accountId}/workers/scripts/${script}/deployments`, token);
  const current = r.deployments[0];
  if (!current) return null;
  const versions: LiveVersion[] = [];
  for (const v of current.versions) {
    const detail = await cfGet<{
      metadata?: { created_on?: string; source?: string };
      annotations?: Record<string, string>;
    }>(`/accounts/${accountId}/workers/scripts/${script}/versions/${v.version_id}`, token);
    const tag = detail.annotations?.["workers/tag"] ?? null;
    versions.push({
      versionId: v.version_id,
      sha: isSha(tag) ? tag : null,
      trafficPct: v.percentage,
      deployedAt: current.created_on,
      source: detail.metadata?.source ?? current.source ?? null,
      message: detail.annotations?.["workers/message"] ?? null,
    });
  }
  return { deploymentId: current.id, deployedAt: current.created_on, versions };
}

export async function pagesLive(accountId: string, project: string, token: string): Promise<LiveState | null> {
  const p = await cfGet<{
    canonical_deployment?: {
      id: string;
      created_on: string;
      deployment_trigger?: { type?: string; metadata?: { commit_hash?: string; commit_message?: string; branch?: string } };
    } | null;
  }>(`/accounts/${accountId}/pages/projects/${project}`, token);
  const d = p.canonical_deployment;
  if (!d) return null;
  const meta = d.deployment_trigger?.metadata;
  return {
    deploymentId: d.id,
    deployedAt: d.created_on,
    versions: [
      {
        versionId: d.id,
        sha: isSha(meta?.commit_hash) ? meta!.commit_hash! : null,
        trafficPct: 100, // Pages has no traffic splits: the production deployment gets everything
        deployedAt: d.created_on,
        source: d.deployment_trigger?.type ?? null,
        message: meta?.commit_message ?? null,
      },
    ],
  };
}

// ---------- OSV ----------

export interface PackageQuery {
  ecosystem: string;
  name: string;
  version: string;
}

/** OSV /v1/querybatch: vulnerability IDs per package version (IDs only). */
export async function osvBatch(queries: PackageQuery[]): Promise<string[][]> {
  if (queries.length === 0) return [];
  const res = await fetch("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": UA },
    body: JSON.stringify({
      queries: queries.map((q) => ({ package: { ecosystem: q.ecosystem, name: q.name }, version: q.version })),
    }),
  });
  if (!res.ok) throw new Error(`OSV querybatch: HTTP ${res.status}`);
  const j = (await res.json()) as { results: { vulns?: { id: string }[] }[] };
  return j.results.map((r) => (r.vulns ?? []).map((v) => v.id));
}

export interface Advisory {
  id: string;
  aliases: string[];
  summary: string | null;
  severity: string | null;
  published: string | null;
  modified: string | null;
  affected: { ecosystem: string; name: string; fixed: string[] }[];
}

type OsvRecord = {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  published?: string;
  modified?: string;
  database_specific?: { severity?: string };
  affected?: {
    package?: { ecosystem: string; name: string };
    ranges?: { events?: { fixed?: string }[] }[];
    database_specific?: { severity?: string };
  }[];
};

function trimAdvisory(v: OsvRecord): Advisory {
  return {
    id: v.id,
    aliases: v.aliases ?? [],
    summary: v.summary ?? v.details?.slice(0, 200) ?? null,
    severity: v.database_specific?.severity ?? v.affected?.find((a) => a.database_specific?.severity)?.database_specific?.severity ?? null,
    published: v.published ?? null,
    modified: v.modified ?? null,
    affected: (v.affected ?? [])
      .filter((a) => a.package)
      .map((a) => ({
        ecosystem: a.package!.ecosystem,
        name: a.package!.name,
        fixed: (a.ranges ?? []).flatMap((r) => (r.events ?? []).map((e) => e.fixed).filter((f): f is string => !!f)),
      })),
  };
}

/**
 * OSV /v1/query for one package version: full advisory records in one request.
 * Ditto uses this instead of one /v1/vulns/{id} call per advisory, which keeps a
 * sync under the Free plan's 50 outbound requests per invocation.
 */
export async function osvPackageAdvisories(q: PackageQuery): Promise<Advisory[]> {
  const out: Advisory[] = [];
  let pageToken: string | undefined;
  do {
    const res = await fetch("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": UA },
      body: JSON.stringify({
        package: { ecosystem: q.ecosystem, name: q.name },
        version: q.version,
        ...(pageToken ? { page_token: pageToken } : {}),
      }),
    });
    if (!res.ok) throw new Error(`OSV query ${q.name}@${q.version}: HTTP ${res.status}`);
    const j = (await res.json()) as { vulns?: OsvRecord[]; next_page_token?: string };
    out.push(...(j.vulns ?? []).map(trimAdvisory));
    pageToken = j.next_page_token;
  } while (pageToken);
  return out;
}

/** Single advisory by id (used by search when an id is not cached yet). */
export async function osvVuln(id: string): Promise<Advisory | null> {
  const res = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { headers: { "User-Agent": UA } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`OSV vuln ${id}: HTTP ${res.status}`);
  return trimAdvisory((await res.json()) as OsvRecord);
}
