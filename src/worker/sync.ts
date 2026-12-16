// SyncWorkflow: one instance per sync run. Every fetch, parse and match is its
// own retryable step, so each step stays small (Workers Free allows 10 ms CPU
// and 50 outbound requests per invocation) and a failed run resumes where it stopped.

import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep, type WorkflowStepConfig } from "cloudflare:workers";
import { APPS, type AppConfig, type Env } from "./env.ts";
import { parseLockfile } from "./lockfiles.ts";
import {
  branchHead,
  commitInfo,
  compareToMain,
  fileAtCommit,
  osvBatch,
  osvPackageAdvisories,
  type PackageQuery,
  pagesLive,
  workersLive,
  type LiveState,
} from "./sources.ts";

export interface SyncParams {
  trigger: string;
}

const RETRY: WorkflowStepConfig = { retries: { limit: 3, delay: "5 seconds", backoff: "exponential" }, timeout: "2 minutes" };
const OSV_BATCH = 500;
// Workers Free allows 50 outbound requests per invocation, and a Workflow's steps can
// share one invocation, so the whole run has to fit: ~10 for GitHub and Cloudflare,
// 1 OSV batch, then one OSV request per vulnerable package version.
const PACKAGES_PER_STEP = 10;
const RECHECK_AFTER_HOURS = 24;

const now = () => new Date().toISOString();

export class SyncWorkflow extends WorkflowEntrypoint<Env, SyncParams> {
  async run(event: WorkflowEvent<SyncParams>, step: WorkflowStep) {
    const runId = event.instanceId;
    const db = this.env.DB;

    await step.do("start", async () => {
      await db.batch([
        ...APPS.map((a) =>
          db
            .prepare(
              `INSERT INTO apps (name, repo, platform, cf_name, lockfile, ecosystem, url)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
               ON CONFLICT (name) DO UPDATE SET repo = ?2, platform = ?3, cf_name = ?4, lockfile = ?5, ecosystem = ?6, url = ?7`,
            )
            .bind(a.name, a.repo, a.platform, a.cfName, a.lockfile, a.ecosystem, a.url),
        ),
        db
          .prepare(`INSERT OR REPLACE INTO sync_runs (id, trigger, started_at, status) VALUES (?, ?, ?, 'running')`)
          .bind(runId, event.payload?.trigger ?? "unknown", now()),
      ]);
      return true;
    });

    const summary: Record<string, unknown> = {};

    for (const app of APPS) {
      const mainSha = await step.do(`${app.name}: main HEAD`, RETRY, async () => {
        const sha = await branchHead(app.repo, "main");
        await db.prepare(`UPDATE apps SET main_sha = ?, main_seen_at = ? WHERE name = ?`).bind(sha, now(), app.name).run();
        return sha;
      });

      const liveShas = await step.do(`${app.name}: live deployment`, RETRY, async () => {
        const live = await this.readLive(app);
        await this.saveLive(app, live);
        return (live?.versions ?? []).map((v) => v.sha);
      });

      const shas = [...new Set([mainSha, ...liveShas.filter((s): s is string => !!s)])];
      for (const sha of shas) {
        await step.do(`${app.name}: commit ${sha.slice(0, 7)}`, RETRY, async () => {
          await this.syncCommit(app, sha, sha === mainSha);
          return true;
        });
      }
      summary[app.name] = { main: mainSha, live: liveShas };
    }

    const needDetails = await step.do("match: OSV querybatch", RETRY, async () => {
      return this.matchPackages();
    });

    let newAdvisories = 0;
    for (let i = 0; i < needDetails.length; i += PACKAGES_PER_STEP) {
      const chunk = needDetails.slice(i, i + PACKAGES_PER_STEP);
      newAdvisories += await step.do(`match: advisories ${i / PACKAGES_PER_STEP + 1}`, RETRY, async () => {
        return this.fetchAdvisories(chunk);
      });
    }

    await step.do("finish", async () => {
      await db
        .prepare(`UPDATE sync_runs SET finished_at = ?, status = 'done', summary = ? WHERE id = ?`)
        .bind(now(), JSON.stringify({ ...summary, newAdvisories }), runId)
        .run();
      return true;
    });

    return { ...summary, newAdvisories };
  }

  private async readLive(app: AppConfig): Promise<LiveState | null> {
    const { DEMO_ACCOUNT_ID: account, DEMO_READ_TOKEN: token } = this.env;
    return app.platform === "workers"
      ? workersLive(account, app.cfName, token)
      : pagesLive(account, app.cfName, token);
  }

  private async saveLive(app: AppConfig, live: LiveState | null) {
    const db = this.env.DB;
    const stmts: D1PreparedStatement[] = [db.prepare(`DELETE FROM live WHERE app = ?`).bind(app.name)];
    if (live) {
      for (const v of live.versions) {
        stmts.push(
          db
            .prepare(
              `INSERT INTO live (app, version_id, sha, traffic_pct, deployed_at, source, message) VALUES (?, ?, ?, ?, ?, ?, ?)`,
            )
            .bind(app.name, v.versionId, v.sha, v.trafficPct, v.deployedAt, v.source, v.message),
        );
      }
      stmts.push(
        db
          .prepare(
            `INSERT OR IGNORE INTO deploy_history (app, deployment_id, versions_json, deployed_at, first_seen_at) VALUES (?, ?, ?, ?, ?)`,
          )
          .bind(
            app.name,
            live.deploymentId,
            JSON.stringify(live.versions.map((v) => ({ version: v.versionId, sha: v.sha, pct: v.trafficPct }))),
            live.deployedAt,
            now(),
          ),
      );
    }
    await db.batch(stmts);
  }

  private async syncCommit(app: AppConfig, sha: string, isMain: boolean) {
    const db = this.env.DB;
    const token = this.env.GITHUB_TOKEN;
    const existing = await db
      .prepare(`SELECT parsed, message FROM commits WHERE app = ? AND sha = ?`)
      .bind(app.name, sha)
      .first<{ parsed: number; message: string | null }>();

    // Where this commit sits relative to main changes as main moves, so check every run.
    const position = isMain ? { status: "identical" as const, behindBy: 0 } : await compareToMain(app.repo, sha, token);
    const info = existing?.message ? null : await commitInfo(app.repo, sha, token);

    await db
      .prepare(
        `INSERT INTO commits (app, sha, message, committed_at, main_status, behind_by, seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (app, sha) DO UPDATE SET
           message = COALESCE(commits.message, ?3),
           committed_at = COALESCE(commits.committed_at, ?4),
           main_status = ?5, behind_by = ?6`,
      )
      .bind(app.name, sha, info?.message ?? null, info?.date ?? null, position.status, position.behindBy, now())
      .run();

    if (existing?.parsed) return;

    const text = await fileAtCommit(app.repo, sha, app.lockfile);
    if (text === null) {
      await db
        .prepare(`UPDATE commits SET parsed = 1, parse_error = ? WHERE app = ? AND sha = ?`)
        .bind(`${app.lockfile} not found at this commit`, app.name, sha)
        .run();
      return;
    }
    const components = parseLockfile(app.lockfile, text);
    const stmts = [db.prepare(`DELETE FROM components WHERE app = ? AND sha = ?`).bind(app.name, sha)];
    for (const c of components) {
      stmts.push(
        db
          .prepare(
            `INSERT OR REPLACE INTO components (app, sha, ecosystem, name, version, purl, scope) VALUES (?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(app.name, sha, c.ecosystem, c.name, c.version, c.purl, c.scope),
      );
    }
    stmts.push(db.prepare(`UPDATE commits SET parsed = 1, parse_error = NULL WHERE app = ? AND sha = ?`).bind(app.name, sha));
    await db.batch(stmts);
  }

  /**
   * Ask OSV about every package version not checked in the last day. Returns the
   * package versions that have advisories Ditto has no details for yet.
   */
  private async matchPackages(): Promise<PackageQuery[]> {
    const db = this.env.DB;
    const cutoff = new Date(Date.now() - RECHECK_AFTER_HOURS * 3600_000).toISOString();
    const { results: pending } = await db
      .prepare(
        `SELECT DISTINCT c.ecosystem, c.name, c.version FROM components c
         LEFT JOIN package_checks p ON p.ecosystem = c.ecosystem AND p.name = c.name AND p.version = c.version
         WHERE p.checked_at IS NULL OR p.checked_at < ?`,
      )
      .bind(cutoff)
      .all<{ ecosystem: string; name: string; version: string }>();

    for (let i = 0; i < pending.length; i += OSV_BATCH) {
      const batch = pending.slice(i, i + OSV_BATCH);
      const ids = await osvBatch(batch);
      const stmts: D1PreparedStatement[] = [];
      batch.forEach((q, j) => {
        stmts.push(
          db.prepare(`DELETE FROM package_vulns WHERE ecosystem = ? AND name = ? AND version = ?`).bind(q.ecosystem, q.name, q.version),
          db
            .prepare(`INSERT OR REPLACE INTO package_checks (ecosystem, name, version, checked_at) VALUES (?, ?, ?, ?)`)
            .bind(q.ecosystem, q.name, q.version, now()),
        );
        for (const id of ids[j]) {
          stmts.push(
            db
              .prepare(`INSERT OR IGNORE INTO package_vulns (ecosystem, name, version, vuln_id) VALUES (?, ?, ?, ?)`)
              .bind(q.ecosystem, q.name, q.version, id),
          );
        }
      });
      await db.batch(stmts);
    }

    const { results: missing } = await db
      .prepare(
        `SELECT DISTINCT v.ecosystem, v.name, v.version FROM package_vulns v
         LEFT JOIN advisories a ON a.id = v.vuln_id WHERE a.id IS NULL`,
      )
      .all<PackageQuery>();
    return missing;
  }

  /** Full advisory records for each package version, one OSV request per package. */
  private async fetchAdvisories(packages: PackageQuery[]): Promise<number> {
    const db = this.env.DB;
    const stmts: D1PreparedStatement[] = [];
    const seen = new Set<string>();
    for (const pkg of packages) {
      for (const a of await osvPackageAdvisories(pkg)) {
        if (seen.has(a.id)) continue;
        seen.add(a.id);
        stmts.push(
          db
            .prepare(
              `INSERT OR REPLACE INTO advisories (id, aliases, summary, severity, published, modified, affected, fetched_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            )
            .bind(a.id, JSON.stringify(a.aliases), a.summary, a.severity, a.published, a.modified, JSON.stringify(a.affected), now()),
        );
      }
    }
    if (stmts.length) await db.batch(stmts);
    return seen.size;
  }
}
