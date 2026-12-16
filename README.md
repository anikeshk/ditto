# Ditto

**Is what's live what's on main? Which vulnerable packages are serving traffic?**

Live: https://ditto.ditto-zeroday.workers.dev

![Ditto answering "Ditto or not?"](docs/screenshot.png)

A fix merged to main is not a fix in production. It counts only once it is deployed and serving 100% of traffic. Ditto watches two demo apps on a separate Cloudflare account and, from what is actually deployed, answers three questions:

- **What contains this component?** Search a package or a CVE/GHSA/PYSEC ID.
- **Where is it running?** Which commit serves each app, and what share of traffic it gets.
- **What still needs fixing?** CVEs that are live but already fixed on main.

Everything is a SQL answer over D1. Llama 3.3 only routes free text to an action and writes the summary sentence.

## Demo

The demo fleet lives in the [`ditto-acme`](https://github.com/ditto-acme) GitHub org and a separate Cloudflare account:

| App | Platform | Repo | Lockfile |
| --- | --- | --- | --- |
| [acme-web](https://acme-web-40b.pages.dev) | Pages, React + Vite | [ditto-acme/acme-web](https://github.com/ditto-acme/acme-web) | `package-lock.json`, with `axios@1.7.2` pinned |
| [acme-api](https://acme-api.ditto-acme.workers.dev) | Python Worker, FastAPI | [ditto-acme/acme-api](https://github.com/ditto-acme/acme-api) | `uv.lock`, with `starlette==0.38.6` pinned |

Each app deploys from a manual GitHub Actions workflow. The workflow tags the deployment with the commit SHA: `--tag $GITHUB_SHA` for Workers, `--commit-hash` for Pages.

**The story: "we merged the fix, are we safe?"**

1. Ask **Ditto or not?** Both apps are `ditto`, meaning live equals main. acme-api ships 7 CVEs through starlette.
2. Merge [acme-api PR #2](https://github.com/ditto-acme/acme-api/pull/2), which bumps starlette to 1.10.0. Don't deploy.
3. Start a sync, or wait for cron. Then ask **Ditto or not?** again. acme-api is now `behind`: main has moved on, and the 7 CVEs are listed as *live, but already fixed on main*. Git looks clean, but production is not.
4. Run the acme-api **Deploy** workflow, then sync. acme-api is `ditto` again with 0 CVEs.
5. Optional: run `wrangler rollback`, or split traffic 90/10 between two versions. Ditto reports `behind` or `split`, with the share of traffic still on the vulnerable version. A deploy run from a laptop without `--tag` shows as `unknown-origin`.

All of these states were exercised on the live system.

## Architecture

```
            DEMO account (read-only token)            GitHub (public)            OSV.dev
   Workers deployments API, Pages deployments    main HEAD, lockfiles, compare   advisories
                        \                              |                        /
                         +---------- SyncWorkflow (Cloudflare Workflow, cron) -+
                                              |
                                             D1  (apps, commits, components, live, deploy_history,
                                              |    package_vulns, advisories, sync_runs)
                                              |
   browser --Turnstile--> Worker  /api/*  ----+---- facts.ts (SQL)  --> Workers AI, Llama 3.3 (summary only)
                          static assets         ChatSession Durable Object (SQLite: chat history)
                          /sbom/{app}/{ref} --> CycloneDX 1.6
```

| Take-home requirement | Ditto |
| --- | --- |
| LLM | Llama 3.3 70B (`@cf/meta/llama-3.3-70b-instruct-fp8-fast`) on Workers AI: routes free text, explains results |
| Workflow coordination | `SyncWorkflow`: per-app steps for main HEAD, live deployment and lockfile parsing, then OSV matching in batches, each step retried |
| Chat input | React chat with fixed buttons plus free text |
| Memory / state | A `ChatSession` Durable Object per chat (SQLite storage), and D1 for inventory and history |
| Prompt history | [`prompts/`](prompts/) |

### How a sync works

1. **Main HEAD.** Read through git smart-HTTP (`info/refs`), which avoids the GitHub REST rate limit.
2. **Live deployment.** Workers come from the deployments API: each version's traffic percentage, and its `workers/tag` annotation, which holds the commit SHA. Pages comes from the canonical deployment's `commit_hash`.
3. **Each commit.** Compare it with main (identical, behind, not on main). Fetch the lockfile at that commit and parse it in the Worker:
   - npm `package-lock.json` v2/v3
   - `uv.lock`, walked from the root package so dev dependencies are separate
   - `requirements.txt`

   A commit is parsed once and never again.
4. **Match.** OSV `querybatch` finds the vulnerable package versions. `/v1/query` per package fetches full advisories (fixed versions, aliases, severity) in steps of 10 packages.

Statuses: `ditto`, `behind`, `split`, `unknown-origin`, `not-on-main`, `not-deployed`.

### SBOMs

`GET /sbom/{app}/{ref}` returns CycloneDX 1.6 JSON. `ref` can be `live`, `main` or a commit SHA, and redirects to the full SHA. The document contains:

- purls and scopes (required for shipped dependencies, optional for dev)
- a `vulnerabilities` section with recommendations
- properties recording whether the commit is on main and its live traffic share

Example: [acme-api live](https://ditto.ditto-zeroday.workers.dev/sbom/acme-api/live).

## Security and cost

- **Least privilege.** Ditto reads the DEMO account with an account token limited to *Workers Scripts Read* and *Pages Read*. GitHub and OSV are read anonymously. Ditto cannot deploy, merge or change anything.
- **Bots.** Starting a chat needs a Turnstile token, verified server-side with siteverify. Chat calls are rate limited per IP by the Workers Rate Limiting binding (20 per 60 s).
- **Kill switch.** `FREE_TEXT=off` hides free text and replays a recorded real session ([`history/saved-chat.json`](history/saved-chat.json)). In that mode the LLM only runs behind the fixed buttons.
- **Grounding.** The LLM never decides facts. It gets the computed facts, written with plain-English keys and explicit counts, and writes one or two sentences. If it fails, a template sentence is used.

**Cloudflare Free plan.** Everything runs on Free: Workers, D1, Durable Objects (SQLite), Workflows, Workers AI, Turnstile and Rate Limiting. The tight limits and how Ditto stays under them:

| Limit | How Ditto stays under it |
| --- | --- |
| 50 subrequests per invocation, shared across Workflow steps | Smart-HTTP for HEAD; each lockfile parsed once per commit; one OSV `/v1/query` per vulnerable package instead of one call per advisory |
| 10 ms CPU | Lockfile parsing is linear, and each step does one small thing |
| 3,000 Workflow steps per day | About 10 steps per sync, once a day by default (`SYNC_EVERY`) |
| 10k Neurons per day | Buttons for the common paths, a regex for vulnerability IDs, no LLM call for inventory |

## Running it

This repo uses the new `cf` CLI with a typed [`cloudflare.config.ts`](cloudflare.config.ts). The demo apps use `pywrangler` and `wrangler pages deploy` instead, because `cf` doesn't do Python Workers or Pages direct upload yet.

```sh
npm install
npx cf auth activate <profile> .     # cf login profile for the Ditto account
npm run typecheck && npm test        # lockfile parsers, version compare, SBOM
npm run db:migrate                   # D1 schema
scripts/env.sh up                    # deploy Ditto and start a sync
```

[`scripts/env.sh`](scripts/env.sh) and the matching Claude Code slash commands in [`.claude/commands/`](.claude/commands/) handle operations:

| Command | Effect |
| --- | --- |
| `up` | Deploy live and start a sync |
| `showcase` | Freeze on the last snapshot: no cron, no free text, demo deploys disabled |
| `down` | Showcase, then delete the Worker (D1 is kept) |
| `free-text on\|off` | Set the free-text flag |
| `sync-every 24h\|10m\|5m\|2m` | Set the sync interval |
| `sync-now` | Start a sync now |
| `status` | Show mode, flags and last sync |

Secrets (`DEMO_READ_TOKEN`, `TURNSTILE_SECRET`, `ADMIN_TOKEN`) live outside the repo and go in with `cf deploy --secrets-file`.

## Limits and what's next

- **A tag is a label, not proof.** Ditto trusts the SHA that CI writes on the deployment, so anyone with deploy rights could write a false one. The next step is GitHub artifact attestations (Sigstore). CI would attest the bundle, and Ditto would verify the attestation against the deployed version, so `ditto` would mean *proven built from main*.
- **Patch requests.** A Durable Object per incident, with a Workflow that drafts the bump PR behind a human approval and then rechecks until 100% of traffic is on a fixed version.
- **Webhooks instead of cron.** Deployment events and GitHub push events would trigger a sync straight away.
- **More inputs.** Point Ditto at any account with its own read-only token. Add more ecosystems, and VEX (OpenVEX) export.
- **Beyond Workers.** On Workers, Cloudflare owns the runtime. For VM hosts (PHP, for example), the runtime itself is a component and needs a host collector. A WAF rule is the stopgap while a fix rolls out.

**Related tools:**
- Dependency-Track and GUAC (SBOM inventory)
- Argo CD and Flux (desired vs actual)
- Sigstore, in-toto and SLSA (provenance)
- OSV and the GitHub Advisory Database (advisories)
- Renovate and Dependabot (fixing)

The short pitch: *Argo CD-style drift detection plus Dependency-Track, for Cloudflare deployments.*

## License

Apache-2.0
