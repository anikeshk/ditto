// Lockfile parsers. Each returns the packages a commit ships ("required")
// and the ones it only needs to build or test ("dev").

export type Scope = "required" | "dev";
export type Ecosystem = "npm" | "PyPI";

export interface Component {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  purl: string;
  scope: Scope;
}

export function npmPurl(name: string, version: string): string {
  // pkg:npm/%40scope/name@1.2.3 (the @ of a scope is percent-encoded)
  const encoded = name.startsWith("@") ? "%40" + name.slice(1) : name;
  return `pkg:npm/${encoded}@${encodeURIComponent(version)}`;
}

export function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

export function pypiPurl(name: string, version: string): string {
  return `pkg:pypi/${normalizePypiName(name)}@${encodeURIComponent(version)}`;
}

function dedupe(list: Component[]): Component[] {
  // If a package@version appears as both required and dev, required wins.
  const byKey = new Map<string, Component>();
  for (const c of list) {
    const key = `${c.name}@${c.version}`;
    const prev = byKey.get(key);
    if (!prev || (prev.scope === "dev" && c.scope === "required")) byKey.set(key, c);
  }
  return [...byKey.values()].sort((a, b) =>
    a.name === b.name ? a.version.localeCompare(b.version) : a.name.localeCompare(b.name),
  );
}

interface NpmLockEntry {
  version?: string;
  dev?: boolean;
  devOptional?: boolean;
  link?: boolean;
  name?: string;
}

/** package-lock.json, lockfileVersion 2 or 3 (the "packages" map). */
export function parsePackageLock(text: string): Component[] {
  const lock = JSON.parse(text) as { lockfileVersion?: number; packages?: Record<string, NpmLockEntry> };
  if (!lock.packages) throw new Error("package-lock.json has no 'packages' map (lockfileVersion 1 is not supported)");
  const out: Component[] = [];
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === "" || entry.link || !entry.version) continue;
    const idx = path.lastIndexOf("node_modules/");
    if (idx === -1) continue; // workspace folders
    const name = entry.name ?? path.slice(idx + "node_modules/".length);
    out.push({
      ecosystem: "npm",
      name,
      version: entry.version,
      purl: npmPurl(name, entry.version),
      scope: entry.dev || entry.devOptional ? "dev" : "required",
    });
  }
  return dedupe(out);
}

interface UvPackage {
  name: string;
  version?: string;
  isRoot: boolean;
  deps: string[];
  devDeps: string[];
}

function namesIn(block: string): string[] {
  return [...block.matchAll(/name\s*=\s*"([^"]+)"/g)].map((m) => normalizePypiName(m[1]));
}

/** Cut a TOML array value that starts at `key = [` and may span lines. */
function arrayValue(section: string, key: string): string {
  const start = section.search(new RegExp(`^${key}\\s*=\\s*\\[`, "m"));
  if (start === -1) return "";
  let depth = 0;
  for (let i = section.indexOf("[", start); i < section.length; i++) {
    const ch = section[i];
    if (ch === "[") depth++;
    else if (ch === "]" && --depth === 0) return section.slice(start, i + 1);
  }
  return section.slice(start);
}

/**
 * uv.lock (TOML). Walks the dependency graph from the project's own package:
 * anything reachable from its runtime dependencies is "required", anything
 * reachable only from its dev groups is "dev".
 */
export function parseUvLock(text: string): Component[] {
  const blocks = text.split(/^\[\[package\]\]\s*$/m).slice(1);
  const pkgs = new Map<string, UvPackage>();
  for (const block of blocks) {
    const sub = block.search(/^\[package\./m);
    const head = sub === -1 ? block : block.slice(0, sub);
    const name = head.match(/^name\s*=\s*"([^"]+)"/m)?.[1];
    if (!name) continue;
    const version = head.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
    const source = head.match(/^source\s*=\s*\{([^}]*)\}/m)?.[1] ?? "";
    const isRoot = /(editable|virtual)\s*=\s*"\."/.test(source);
    const devSection = block.match(/^\[package\.dev-dependencies\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m)?.[1] ?? "";
    pkgs.set(normalizePypiName(name), {
      name,
      version,
      isRoot,
      deps: namesIn(arrayValue(head, "dependencies")),
      devDeps: namesIn(devSection),
    });
  }
  const root = [...pkgs.values()].find((p) => p.isRoot);
  const walk = (start: string[]): Set<string> => {
    const seen = new Set<string>();
    const queue = [...start];
    while (queue.length) {
      const n = queue.shift()!;
      if (seen.has(n)) continue;
      seen.add(n);
      queue.push(...(pkgs.get(n)?.deps ?? []));
    }
    return seen;
  };
  const required = root ? walk(root.deps) : new Set(pkgs.keys());
  const devOnly = root ? walk(root.devDeps) : new Set<string>();
  const out: Component[] = [];
  for (const [key, p] of pkgs) {
    if (p.isRoot || !p.version) continue;
    if (!required.has(key) && !devOnly.has(key)) continue;
    out.push({
      ecosystem: "PyPI",
      name: normalizePypiName(p.name),
      version: p.version,
      purl: pypiPurl(p.name, p.version),
      scope: required.has(key) ? "required" : "dev",
    });
  }
  return dedupe(out);
}

/** requirements.txt with exact pins (name==version). Everything is "required". */
export function parseRequirements(text: string): Component[] {
  const out: Component[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.split("#")[0].trim();
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;]+)/);
    if (!m) continue;
    out.push({
      ecosystem: "PyPI",
      name: normalizePypiName(m[1]),
      version: m[2],
      purl: pypiPurl(m[1], m[2]),
      scope: "required",
    });
  }
  return dedupe(out);
}

export function parseLockfile(path: string, text: string): Component[] {
  const file = path.split("/").pop() ?? path;
  if (file === "package-lock.json") return parsePackageLock(text);
  if (file === "uv.lock") return parseUvLock(text);
  if (file.endsWith(".txt")) return parseRequirements(text);
  throw new Error(`No parser for ${file}`);
}
