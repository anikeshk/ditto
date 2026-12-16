// Small, dependency-free version comparison for npm (semver) and PyPI (PEP 440)
// versions. Ditto only uses it to pick the lowest "fixed" version above the
// version in use. Whether a version is affected always comes from OSV.

function parts(v: string): { nums: number[]; pre: string | null } {
  const clean = v.trim().replace(/^v/i, "").split("+")[0];
  // Split release numbers from a pre-release tag: 1.2.3-rc.1, 1.2.3rc1, 1.2.3.dev0
  const m = clean.match(/^(\d+(?:\.\d+)*)(.*)$/);
  if (!m) return { nums: [], pre: clean || null };
  const nums = m[1].split(".").map((n) => Number.parseInt(n, 10));
  const rest = m[2].replace(/^[-.]/, "");
  // PEP 440 post-releases (1.0.post1) sort after the release.
  if (/^post\d*/i.test(rest)) return { nums: [...nums, 0, Number.parseInt(rest.replace(/\D/g, "") || "0", 10)], pre: null };
  return { nums, pre: rest || null };
}

export function compareVersions(a: string, b: string): number {
  const pa = parts(a);
  const pb = parts(b);
  const len = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < len; i++) {
    const d = (pa.nums[i] ?? 0) - (pb.nums[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  // A pre-release sorts before its release.
  if (pa.pre && !pb.pre) return -1;
  if (!pa.pre && pb.pre) return 1;
  if (pa.pre && pb.pre) return pa.pre < pb.pre ? -1 : pa.pre > pb.pre ? 1 : 0;
  return 0;
}

/** The lowest fixed version that is above `current`, or null. */
export function nextFixed(current: string, fixed: string[]): string | null {
  const above = fixed.filter((f) => compareVersions(f, current) > 0).sort(compareVersions);
  return above[0] ?? null;
}
