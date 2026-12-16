// Structured answers. The text above each card comes from the LLM (or a template);
// the card itself is the SQL result, so every number can be checked.

const when = (iso: string | null | undefined) => {
  if (!iso) return "unknown";
  const d = new Date(iso);
  const mins = Math.round((Date.now() - d.getTime()) / 60000);
  if (mins < 60) return `${mins} min ago`;
  if (mins < 60 * 48) return `${Math.round(mins / 60)} h ago`;
  return d.toLocaleDateString();
};

const Sha = ({ sha }: { sha: string | null }) => (sha ? <code>{sha}</code> : <span className="warn">untagged</span>);

const STATUS: Record<string, { label: string; tone: string }> = {
  ditto: { label: "ditto", tone: "ok" },
  behind: { label: "live is behind main", tone: "bad" },
  split: { label: "rollout split", tone: "bad" },
  "unknown-origin": { label: "unknown origin", tone: "bad" },
  "not-on-main": { label: "built from a commit not on main", tone: "bad" },
  "not-deployed": { label: "not deployed", tone: "mute" },
  "no-data": { label: "no data yet", tone: "mute" },
};

function Badge({ status }: { status: string }) {
  const s = STATUS[status] ?? { label: status, tone: "mute" };
  return <span className={`badge ${s.tone}`}>{s.label}</span>;
}

function Sev({ s }: { s: string | null }) {
  if (!s) return null;
  return <span className={`sev ${s.toLowerCase()}`}>{s.toLowerCase()}</span>;
}

function osv(id: string) {
  return `https://osv.dev/vulnerability/${id}`;
}

export function InventoryCard({ data }: { data: any }) {
  return (
    <div className="card">
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>App</th>
              <th>Live</th>
              <th>Main</th>
              <th>Status</th>
              <th>CVEs live</th>
              <th>Packages</th>
              <th>SBOM</th>
            </tr>
          </thead>
          <tbody>
            {data.apps.map((a: any) => (
              <tr key={a.app}>
                <td>
                  <a href={a.url} target="_blank" rel="noreferrer">{a.app}</a>
                  <div className="note">{a.platform === "pages" ? "Pages" : "Workers"}</div>
                </td>
                <td>
                  {a.live.length === 0 ? "nothing" : a.live.map((l: any, i: number) => (
                    <div key={i}><Sha sha={l.sha} /> {l.pct}% <span className="note">{when(l.deployedAt)}</span></div>
                  ))}
                </td>
                <td><Sha sha={a.mainSha} /></td>
                <td><Badge status={a.ditto ? "ditto" : a.live.length === 0 ? "not-deployed" : a.live.some((l: any) => !l.sha) ? "unknown-origin" : a.live.length > 1 ? "split" : "behind"} /></td>
                <td className={a.openCves !== 0 ? "badnum" : ""}>{a.openCves ?? "unknown"}</td>
                <td>{a.packages ?? "unknown"}</td>
                <td className="links">
                  <a href={a.sbom.live} target="_blank" rel="noreferrer">live</a>
                  <a href={a.sbom.main} target="_blank" rel="noreferrer">main</a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="note">Packages and CVEs count shipped dependencies only, not build tools. SBOMs are CycloneDX 1.6.</p>
    </div>
  );
}

export function DittoCard({ data }: { data: any }) {
  return (
    <div className="card stack-gap">
      {data.apps.map((a: any) => (
        <div key={a.app} className={`app ${a.status === "ditto" ? "" : "drift"}`}>
          <div className="row">
            <strong>{a.app}</strong>
            <Badge status={a.status} />
          </div>
          <div className="compare">
            <span>main <Sha sha={a.mainSha} /></span>
            <span className="arrow">{a.status === "ditto" ? "=" : "≠"}</span>
            <span>
              live{" "}
              {a.live.map((l: any, i: number) => (
                <span key={i}>
                  <Sha sha={l.sha} /> {l.pct}%{l.behindBy ? <span className="note"> ({l.behindBy} behind)</span> : null}{" "}
                </span>
              ))}
            </span>
          </div>
          {a.liveButFixedOnMain.length > 0 && (
            <>
              <h4>Live, but already fixed on main</h4>
              <div className="scroll">
                <table>
                  <thead><tr><th>Advisory</th><th>Package</th><th>Live</th><th>Main</th><th>Severity</th></tr></thead>
                  <tbody>
                    {a.liveButFixedOnMain.map((v: any) => (
                      <tr key={v.key + v.pkg}>
                        <td><a href={osv(v.ids[0])} target="_blank" rel="noreferrer">{v.key}</a></td>
                        <td>{v.pkg}</td>
                        <td className="badnum">{v.version}</td>
                        <td>{v.mainVersion ?? "removed"}</td>
                        <td><Sev s={v.severity} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
          {a.packageChanges.length > 0 && (
            <p className="note">
              {a.packageChanges.length} shipped package{a.packageChanges.length === 1 ? "" : "s"} differ between live and main:{" "}
              {a.packageChanges.slice(0, 8).map((p: any) => `${p.name} ${p.live ?? "–"} → ${p.main ?? "–"}`).join(", ")}
              {a.packageChanges.length > 8 ? "…" : ""}
            </p>
          )}
          <p className="note">CVEs in shipped packages: live {a.liveCves}, main {a.mainCves}.</p>
        </div>
      ))}
    </div>
  );
}

export function SearchCard({ data }: { data: any }) {
  if (!data.found) {
    return (
      <div className="card">
        <p className="note">
          No tracked commit (main or live) of any app contains {data.type === "vuln" ? "a package affected by " : ""}
          <code>{data.query}</code>.
        </p>
      </div>
    );
  }
  return (
    <div className="card stack-gap">
      {data.advisory && (
        <div>
          <div className="row">
            <a href={data.advisory.url} target="_blank" rel="noreferrer"><strong>{data.advisory.id}</strong></a>
            <Sev s={data.advisory.severity} />
          </div>
          <p>{data.advisory.summary}</p>
          <p className="note">Also known as {data.advisory.aliases.filter((x: string) => x !== data.advisory.id).join(", ")}</p>
        </div>
      )}
      {data.apps.map((a: any) => (
        <div key={a.app} className="app">
          <strong>{a.app}</strong>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Commit</th>
                  <th>Traffic</th>
                  {data.type === "vuln" ? <th>Affected</th> : <th>Version</th>}
                  <th>{data.type === "vuln" ? "Package" : "Advisories"}</th>
                </tr>
              </thead>
              <tbody>
                {a.commits.map((c: any) => (
                  <tr key={c.label + c.sha}>
                    <td>{c.label} <Sha sha={c.sha} /></td>
                    <td>{c.pct}%</td>
                    {data.type === "vuln" ? (
                      <>
                        <td className={c.affected ? "badnum" : "oknum"}>{c.affected ? "yes" : "no"}</td>
                        <td>{c.packages.map((p: any) => `${p.name} ${p.version}${p.fixed ? ` → fix ${p.fixed}` : ""}`).join(", ") || "–"}</td>
                      </>
                    ) : (
                      <>
                        <td>{c.versions.map((v: any) => `${v.version}${v.scope === "dev" ? " (dev)" : ""}`).join(", ")}</td>
                        <td>
                          {c.vulns.length === 0 ? <span className="oknum">none</span> : (
                            <details>
                              <summary className="badnum">{c.vulns.length} advisories</summary>
                              <ul>
                                {c.vulns.map((v: any) => (
                                  <li key={v.id}>
                                    <a href={osv(v.id)} target="_blank" rel="noreferrer">{v.id}</a> <Sev s={v.severity} />
                                    {v.fixed ? ` fixed in ${v.fixed}` : ""}
                                  </li>
                                ))}
                              </ul>
                            </details>
                          )}
                        </td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ))}
    </div>
  );
}

export function DataCard({ data }: { data: any }) {
  if (!data) return null;
  if (data.kind === "inventory") return <InventoryCard data={data} />;
  if (data.kind === "ditto") return <DittoCard data={data} />;
  if (data.kind === "search") return <SearchCard data={data} />;
  return null;
}
