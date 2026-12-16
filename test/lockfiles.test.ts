import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { npmPurl, parseLockfile, parsePackageLock, parseRequirements, parseUvLock, pypiPurl } from "../src/worker/lockfiles.ts";

const fixture = (name: string) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8");

describe("package-lock.json", () => {
  const comps = parsePackageLock(fixture("acme-web.package-lock.json"));
  const byName = (n: string) => comps.filter((c) => c.name === n);

  it("finds the pinned axios as a shipped dependency", () => {
    expect(byName("axios")).toEqual([
      { ecosystem: "npm", name: "axios", version: "1.7.2", purl: "pkg:npm/axios@1.7.2", scope: "required" },
    ]);
  });

  it("marks build tools as dev", () => {
    expect(byName("vite")[0]?.scope).toBe("dev");
    expect(byName("typescript")[0]?.scope).toBe("dev");
  });

  it("names scoped packages and encodes their purls", () => {
    const types = byName("@types/react")[0];
    expect(types?.purl).toMatch(/^pkg:npm\/%40types\/react@/);
  });

  it("does not include the root project", () => {
    expect(byName("acme-web")).toHaveLength(0);
  });

  it("rejects lockfileVersion 1", () => {
    expect(() => parsePackageLock(JSON.stringify({ lockfileVersion: 1, dependencies: {} }))).toThrow(/lockfileVersion 1/);
  });
});

describe("uv.lock", () => {
  const comps = parseUvLock(fixture("acme-api.uv.lock"));
  const get = (n: string) => comps.find((c) => c.name === n);

  it("finds pinned runtime packages as required", () => {
    expect(get("starlette")).toMatchObject({ version: "0.38.6", scope: "required", purl: "pkg:pypi/starlette@0.38.6" });
    expect(get("fastapi")).toMatchObject({ version: "0.115.0", scope: "required" });
    expect(get("pydantic")?.scope).toBe("required"); // transitive through fastapi
  });

  it("marks packages reachable only from the dev group as dev", () => {
    expect(get("workers-py")?.scope).toBe("dev");
  });

  it("skips the project itself", () => {
    expect(get("acme-api")).toBeUndefined();
  });
});

describe("requirements.txt", () => {
  it("reads exact pins and ignores the rest", () => {
    const comps = parseRequirements("Flask==3.0.0\n# comment\nrequests>=2\nJinja2[i18n]==3.1.2 ; python_version>'3'\n");
    expect(comps.map((c) => `${c.name}@${c.version}`)).toEqual(["flask@3.0.0", "jinja2@3.1.2"]);
  });
});

describe("purls and dispatch", () => {
  it("normalizes PyPI names", () => expect(pypiPurl("Typing_Extensions", "4.0")).toBe("pkg:pypi/typing-extensions@4.0"));
  it("encodes npm scopes", () => expect(npmPurl("@babel/core", "7.0.0")).toBe("pkg:npm/%40babel/core@7.0.0"));
  it("picks a parser by file name", () => {
    expect(parseLockfile("app/requirements.txt", "a==1\n")).toHaveLength(1);
    expect(() => parseLockfile("Gemfile.lock", "")).toThrow(/No parser/);
  });
});
