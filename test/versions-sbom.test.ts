import { describe, expect, it } from "vitest";
import { compareVersions, nextFixed } from "../src/worker/versions.ts";
import { buildCycloneDx } from "../src/worker/sbom.ts";

describe("compareVersions", () => {
  it.each([
    ["1.7.2", "1.7.4", -1],
    ["1.10.0", "1.9.9", 1],
    ["0.40.0", "0.40", 0],
    ["1.0.0-rc.1", "1.0.0", -1],
    ["2.0rc1", "2.0", -1],
    ["1.0.post1", "1.0", 1],
  ])("%s vs %s", (a, b, want) => {
    expect(compareVersions(a, b)).toBe(want);
  });
});

describe("nextFixed", () => {
  it("picks the lowest fix above the current version", () => {
    expect(nextFixed("1.5.1", ["1.6.0", "0.28.0"])).toBe("1.6.0");
    expect(nextFixed("0.27.0", ["1.6.0", "0.28.0"])).toBe("0.28.0");
    expect(nextFixed("2.0.0", ["1.6.0"])).toBeNull();
  });
});

describe("buildCycloneDx", () => {
  const input = {
    app: "acme-api",
    repo: "ditto-acme/acme-api",
    sha: "a".repeat(40),
    committedAt: "2026-12-16T00:00:00Z",
    onMain: false,
    livePct: 100,
    components: [
      { ecosystem: "PyPI" as const, name: "starlette", version: "0.38.6", purl: "pkg:pypi/starlette@0.38.6", scope: "required" as const },
      { ecosystem: "PyPI" as const, name: "workers-py", version: "1.0.0", purl: "pkg:pypi/workers-py@1.0.0", scope: "dev" as const },
    ],
    vulns: [
      { id: "CVE-2024-47874", aliases: ["GHSA-f96h-pmfr-66vw"], summary: "DoS via multipart", severity: "HIGH", purls: ["pkg:pypi/starlette@0.38.6"], fixed: "0.40.0" },
    ],
    generatedAt: "2026-12-16T00:00:00Z",
    dittoVersion: "0.1.0",
  };

  it("produces a CycloneDX 1.6 document with components, scopes and vulnerabilities", async () => {
    const bom = await buildCycloneDx(input);
    expect(bom.bomFormat).toBe("CycloneDX");
    expect(bom.specVersion).toBe("1.6");
    expect(bom.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(bom.metadata.component.version).toBe(input.sha);
    expect(bom.metadata.lifecycles[0].phase).toBe("operations");
    expect(bom.components.map((c) => c.scope)).toEqual(["required", "optional"]);
    expect(bom.dependencies[0].dependsOn).toEqual(["pkg:pypi/starlette@0.38.6"]);
    expect(bom.vulnerabilities[0]).toMatchObject({
      id: "CVE-2024-47874",
      ratings: [{ severity: "high" }],
      recommendation: "Upgrade to 0.40.0 or later.",
      affects: [{ ref: "pkg:pypi/starlette@0.38.6" }],
    });
  });

  it("is deterministic for the same input", async () => {
    expect((await buildCycloneDx(input)).serialNumber).toBe((await buildCycloneDx(input)).serialNumber);
  });
});
