// CycloneDX 1.6 JSON for one commit of one app, built from D1 rows on request.

import type { Component } from "./lockfiles.ts";

export interface SbomVuln {
  id: string;
  aliases: string[];
  summary: string | null;
  severity: string | null;
  purls: string[]; // affected components in this SBOM
  fixed: string | null;
}

export interface SbomInput {
  app: string;
  repo: string;
  sha: string;
  committedAt: string | null;
  onMain: boolean;
  livePct: number; // 0 when the commit is not serving traffic
  components: Component[];
  vulns: SbomVuln[];
  generatedAt: string;
  dittoVersion: string;
}

async function uuidFrom(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  const b = digest.slice(0, 16);
  b[6] = (b[6] & 0x0f) | 0x50; // name-based UUID layout
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function severityRating(s: string | null): string {
  const v = (s ?? "").toLowerCase();
  return ["critical", "high", "medium", "low"].includes(v) ? v : v === "moderate" ? "medium" : "unknown";
}

export async function buildCycloneDx(input: SbomInput) {
  const appRef = `app:${input.app}@${input.sha}`;
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${await uuidFrom(`${input.app}:${input.sha}:${input.components.length}:${input.vulns.length}`)}`,
    version: 1,
    metadata: {
      timestamp: input.generatedAt,
      lifecycles: [{ phase: input.livePct > 0 ? "operations" : "build" }],
      tools: {
        components: [{ type: "application", name: "ditto", version: input.dittoVersion }],
      },
      component: {
        type: "application",
        "bom-ref": appRef,
        name: input.app,
        version: input.sha,
        externalReferences: [{ type: "vcs", url: `https://github.com/${input.repo}/tree/${input.sha}` }],
        properties: [
          { name: "ditto:commit", value: input.sha },
          { name: "ditto:committed_at", value: input.committedAt ?? "unknown" },
          { name: "ditto:on_main", value: String(input.onMain) },
          { name: "ditto:live_traffic_pct", value: String(input.livePct) },
        ],
      },
    },
    components: input.components.map((c) => ({
      type: "library",
      "bom-ref": c.purl,
      name: c.name,
      version: c.version,
      purl: c.purl,
      scope: c.scope === "required" ? "required" : "optional",
    })),
    dependencies: [{ ref: appRef, dependsOn: input.components.filter((c) => c.scope === "required").map((c) => c.purl) }],
    vulnerabilities: input.vulns.map((v) => ({
      "bom-ref": `vuln:${v.id}`,
      id: v.id,
      source: { name: "OSV", url: `https://osv.dev/vulnerability/${v.id}` },
      references: v.aliases.map((a) => ({ id: a, source: { name: a.startsWith("CVE-") ? "NVD" : "OSV" } })),
      ratings: [{ severity: severityRating(v.severity) }],
      description: v.summary ?? undefined,
      recommendation: v.fixed ? `Upgrade to ${v.fixed} or later.` : undefined,
      affects: v.purls.map((ref) => ({ ref })),
    })),
  };
}
