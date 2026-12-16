# Ditto: does what's live match main?

Two small apps in a demo account. One Ditto app in its own account that reads where they came from, publishes a CycloneDX SBOM for each commit, checks the packages against OSV, and shows which vulnerable packages are live even though main already fixed them.

*Draft architecture for discussion · nothing built yet · open questions at the end*

```mermaid
flowchart LR
  subgraph GH["GitHub org · ditto-acme"]
    web["acme-web<br/>React · package-lock.json"]
    api["acme-api<br/>FastAPI · pinned requirements"]
    gha["GitHub Actions on push to main<br/>build → deploy → tag the version with the commit SHA"]
    web --> gha
    api --> gha
  end

  subgraph DEMO["Cloudflare · DEMO account"]
    dweb["acme-web<br/>Pages project<br/>live = main ✓"]
    dapi["acme-api<br/>Python Worker<br/>live ≠ main"]
  end

  subgraph DITTO["Cloudflare · DITTO account"]
    ui["ditto-ui · static assets<br/>chat · menu buttons · Turnstile widget"]
    subgraph W["ditto-api · Worker (TypeScript) · GET /sbom/{app}/{sha} → CycloneDX"]
      router["Chat router<br/>Turnstile + rate limit → handler"]
      session["ChatSession · DO<br/>history, current focus"]
      ai["Workers AI<br/>Llama 3.3 · words only"]
      cron["Cron trigger<br/>SYNC_EVERY, default 24 h"]
      sync["SyncWorkflow<br/>cron starts it · steps"]
      matcher["Matcher<br/>SQL + OSV"]
      d1[("D1<br/>apps · commits · components<br/>deployments · advisories")]
    end
  end

  user(["You / reviewer"])
  osv["OSV.dev<br/>vulns by package"]

  gha -- "wrangler deploy" --> dweb
  gha -- "wrangler deploy" --> dapi
  user --> ui
  ui -- "POST /chat" --> router
  router --> session
  router --> ai
  cron -- starts --> sync
  sync --> matcher
  sync -- writes --> d1
  matcher <-- reads --> d1
  matcher --> osv
  GH -- "cron: main HEAD + lockfile @ SHA" --> sync
  DEMO -- "cron poll · read-only token" --> sync

  style dapi stroke:#ff4f00,stroke-width:2px
  linkStyle 14 stroke:#ff4f00,stroke-width:2px
```

Ditto never deploys anything. It reads commits from GitHub and live deployments from the DEMO account, saves both to D1, and matches the packages against OSV. A cron trigger starts SyncWorkflow, which does each fetch, parse and match as its own retryable step. The orange poll of the DEMO account is the source of truth for what's live.

The Deployments API answers which commit is live, since when, and its traffic %. A deploy from a laptop has no SHA tag: Ditto reports it as "unknown origin".

**Contents:** [Code vs. live](#where-ditto-gets-code-and-live-for-each-app) · [Chat menu](#chat-menu-three-buttons-plus-free-text) · [Sync](#background-sync-one-workflow) · [Data](#data) · [Demo script](#demo-script-about-3-minutes) · [Up / down](#environments-live-until-february-then-down) · [Open questions](#open-questions) · [Future](#future-possibilities) · [Out of scope](#out-of-scope-for-now)

## Where Ditto gets "code" and "live" for each app

"Ditto" means the live commit equals main's HEAD. Otherwise Ditto shows the gap and which vulnerable packages are in it.

| App | Code (main) | Live | Packages |
| --- | --- | --- | --- |
| **acme-web**<br>React on Pages | HEAD of main, from the GitHub API | Pages deployments API: the production deployment's commit hash and branch | Parse `package-lock.json` at that commit |
| **acme-api**<br>FastAPI on Workers | HEAD of main, from the GitHub API | Workers deployments API: active versions and their traffic %. The commit comes from the version tag set by CI | Parse pinned `requirements.txt` (or `uv.lock`) at that commit |

Packages come from the lockfile at the exact commit, so main and live each get their own package list. Comparing the two lists shows what the deploy gap leaves exposed.

### CycloneDX SBOM for every commit

`GET /sbom/{app}/{sha}` returns a CycloneDX 1.6 JSON SBOM built from the `components` rows for that commit. Each component carries a purl (`pkg:npm/axios@1.5.1`, `pkg:pypi/starlette@0.38.6`). The metadata names the app, the repo and the commit SHA, plus a property marking whether that SHA is main, live, or both. It's generated on request rather than stored, so it adds no work or storage to the sync. `/sbom/{app}/live` and `/sbom/{app}/main` redirect to the current SHA.

## Chat menu: three buttons, plus free text

Every answer comes from SQL or OSV. Llama 3.3 maps free text to one of these buttons and puts the result into words. It never decides whether something is vulnerable.

| Button | What it does | Source |
| --- | --- | --- |
| **Search package or CVE** | "lodash", "CVE-2024-47874", "GHSA-…". Lists each app that contains the package, main vs. live version, and whether that version is affected. | SQL + OSV · LLM summarizes the advisory |
| **Ditto or not?** | For each app: live commit vs. main HEAD, how long it has lagged, package differences, and any CVE that's live but already fixed on main. | SQL diff · LLM explains the gap |
| **What's running?** | Inventory: each app, its URL, live commit, deployed at, traffic split, package count, open CVE count, and links to the CycloneDX SBOMs for live and main. | SQL only |

Free text that matches no button gets a polite "I can do these three things" and the menu again. Free text is on by default. Cloudflare Turnstile and a per-IP rate limit protect it (question 7). The `FREE_TEXT` flag is the kill switch: with it off, the text input is hidden and the chat opens with a saved history, free-text questions included.

## Background sync: one Workflow

A cron trigger in ditto-api starts one `SyncWorkflow` instance per run, every 24 h by default (`env.sh sync-every`). This is the Workflow the take-home asks for. Splitting the work into steps also keeps each step under the Free plan's per-invocation limits: 10 ms CPU and 50 outside calls.

| Step | What it does |
| --- | --- |
| **Main** | Per app: main HEAD SHA from GitHub |
| **Live** | Per app: Pages or Workers deployments API, read-only token. Commit, traffic % |
| **Lockfiles** | Per new SHA: fetch the lockfile. Skipped if that SHA is already in D1 |
| **Parse** | Per lockfile, one step each: name, version and purl rows, the source for the CycloneDX SBOM |
| **Match** | OSV batch query for new versions, then details for any new vuln IDs (cached in `advisories`) |
| **Write** | Commits, components, deployments to D1. Record sync time |

About 12 steps per run for two apps. Free allows 3,000 steps a day, so on Free keep `sync-every` at 10 min or slower (about 1,700 steps a day). A 2-minute interval needs Paid. Every step is idempotent, so a failed run simply runs again next time.

## Data

### D1 (queryable facts)

- `apps`: name, repo, platform, CF project/script
- `commits`: app, sha, on_main, seen_at
- `components`: app, sha, ecosystem, name, version, purl. CycloneDX is built from these
- `deployments`: app, version_id, sha, traffic_pct, seen_at
- `advisories`: id, ecosystem, name, affected ranges, fixed (OSV cache)

### Durable Object + Workflow (state)

- `ChatSession` DO: message history, the app or CVE being discussed
- `SyncWorkflow`: step progress and retries for each sync run. Its results go to D1
- Flag: `FREE_TEXT` Worker variable, `on` by default. Kill switch that shows or hides the text input
- `ChatSession` also records whether the session passed Turnstile, so the check runs once per session, not per message
- Rate limit: a Workers Rate Limiting binding, keyed by client IP
- History: a saved conversation in a static JSON file, loaded into each new `ChatSession` while `FREE_TEXT` is off (showcase mode, or after a kill)
- Secrets: Cloudflare read-only API token (DEMO account), GitHub token or App key, Turnstile secret key

## Demo script (about 3 minutes)

1. "What's running?" shows two apps, both "ditto". Open the live CycloneDX SBOM for acme-api.
2. "Search CVE-…" shows acme-api is affected, live and on main.
3. Merge the version bump on GitHub, but don't deploy. Git looks clean.
4. **"Ditto or not?" shows acme-api: live ≠ main, still vulnerable.**
5. Deploy. After the next sync both apps are "ditto" again and the CVE is gone from live.
6. **Optional: roll back in the Cloudflare dashboard. Ditto flags the CVE as live again.**

## Environments: live until February, then down

**Decided:** keep everything live through February. At this scale it costs $0 to $5 a month (see the last open question). Showcase mode is the fallback if usage or abuse becomes a problem, and `down` turns it all off after February. One command switches modes.

| Piece | Live (full demo) | Showcase (for sharing) | Off |
| --- | --- | --- | --- |
| Ditto page + Worker | Up, `--env live` | Up, `--env showcase`, `DITTO_MODE=showcase` | Deleted |
| Cron sync | Every 24 h by default, configurable | Removed (`crons = []` in the showcase env) | Gone |
| D1 | Updated by sync | Frozen snapshot, labeled with its date | Kept (exported first) |
| Workers AI | On | Canned answers for the 3 buttons; `FREE_TEXT` off | None |
| acme-web, acme-api (DEMO) | Deployed | Unreachable or deleted | Deleted |
| GitHub Actions | On | Disabled, so a push can't redeploy | Disabled |

### Commands

One script, `scripts/env.sh`, so the same steps work by hand, in CI, or from Claude Code. Each Claude Code slash command in `.claude/commands/` just runs the script and then checks the result.

| Command | What it does |
| --- | --- |
| `env.sh up` · `/env-up` | Enable the Actions workflows, redeploy acme-web and acme-api, deploy Ditto with `--env live`, run one sync, reset the demo state |
| `env.sh showcase` · `/env-showcase` | Export a D1 snapshot, deploy Ditto with `--env showcase`, disable the Actions workflows, take the DEMO apps offline |
| `env.sh down` · `/env-down` | Showcase, then delete the Ditto Worker too. Keeps the D1 export so `up` can restore it |
| `env.sh free-text on\|off` · `/free-text` | Sets the `FREE_TEXT` flag and redeploys the Ditto Worker. Off hides the text input. Nothing else changes |
| `env.sh sync-every 24h\|10m\|2m` · `/sync-every` | Sets the cron interval (`SYNC_EVERY`, default `24h`) and redeploys the Ditto Worker. Nothing else changes. On Free, 10 min is the fastest that stays under the daily Workflow step limit |
| `env.sh status` · `/env-status` | Current mode, free-text flag, which URLs answer, cron interval, last sync time |

To confirm when building: how to take acme-api offline without losing its deployment history (turn off `workers_dev` and routes, or delete), and whether a Pages project can be paused or must be deleted or put behind Cloudflare Access. Deleting is safe in showcase mode, because Ditto answers from the snapshot.

## Open questions

Each has a suggested default so they don't block a start.

1. **Flask or FastAPI on Python Workers?**
   Python Workers run on Pyodide, and the documented web framework is FastAPI (ASGI). Flask is WSGI, so it would need a WSGI-to-ASGI adapter, which may or may not work.
   **Decided:** use FastAPI. No time spent testing Flask. The demo works the same either way.

2. **Ditto UI on Pages plus a separate Worker, or one Worker with static assets?**
   Pages Functions can't define Durable Object classes, so Ditto needs a Worker anyway. Pages adds a second deploy unit.
   **Decided:** one Worker that serves the React chat as static assets. Keep Pages in DEMO, because Pages deployments report their commit, which helps the demo.

3. **How does Ditto learn the live commit of a Worker?**
   CI sets the version tag to the commit SHA when it uploads. A deploy with no tag shows as "unknown origin".
   **Decided:** trust the CI tag. Confirm which wrangler command sets it.

4. **Webhooks or polling?**
   I don't know of a Cloudflare notification for Workers deploys. Pages has deploy notifications.
   **Decided:** only the cron, which starts SyncWorkflow every 24 hours by default and every 10 minutes while demoing on Free. Webhooks are in Future possibilities.

5. **Where do the package lists come from?**
   Options: parse lockfiles from GitHub at a commit; use GitHub's SBOM export (default branch only, so it can't describe the live commit); or have CI upload CycloneDX files.
   **Decided:** parse lockfiles ourselves. It's the only option that handles any commit, and it needs no CI changes. Ditto publishes the result as CycloneDX, so Ditto produces a standard SBOM instead of only consuming lockfiles.

6. **Buttons only, or buttons plus free text?**
   **Suggest:** both, with free text behind the `FREE_TEXT` flag (question 7). The LLM maps free text to a button, and anything else gets the menu back. That still counts as chat input for the take-home.

7. **Who can use the live Ditto URL?**
   Ditto only reads, so the main cost of an open URL is Workers AI use from free text.
   **Decided:** keep it open to anyone, protected by Cloudflare's own security tools. The protection is part of the pitch.
   - **Turnstile:** a usually invisible challenge when the chat opens. ditto-api checks the token with Turnstile's siteverify API before the session's first LLM call, then stores the result in `ChatSession`. Stops bots
   - **Workers Rate Limiting binding:** for example 10 free-text messages a minute per IP. Over the limit, the chat returns the menu. Stops one person sending a lot
   - **`FREE_TEXT` flag, on by default:** the kill switch. Off hides the text input, ditto-api rejects free text, and each chat opens with a saved history so the free text can still be shown. Showcase mode turns it off

   Worst case on Free: Workers AI uses up its 10,000 Neurons and the LLM stops answering for the rest of the day, never billed. The buttons keep working from SQL. To check first: whether the rate-limiting binding is available on Free, and whether a Turnstile widget accepts a `workers.dev` hostname.

8. **Which CVEs to plant?**
   Possible picks (check each in OSV first): `axios` < 1.6.0 (CVE-2023-45857) in acme-web, and `starlette` < 0.40.0 (CVE-2024-47874) in acme-api. Starlette already ships with FastAPI, so it needs no extra package, but it means pinning an older FastAPI. Confirm in OSV that 0.40.0 is the fixed version, and that the older FastAPI + starlette pair installs under Pyodide.
   **Suggest:** one per app, each with a known fixed version.

9. **Plan and limits (checked Dec 16)**
   The free plan includes everything Ditto uses: SQLite-backed Durable Objects, D1 (500 MB per database), cron (5 per account), Workflows and Workers AI (10,000 Neurons a day). Demo traffic stays well under 100,000 requests a day. The tight limits on Free:
   - **10 ms CPU** per invocation, cron and Workflow steps included. A FastAPI request on Pyodide, or parsing a large `package-lock.json`, can go over
   - **50 outside calls** per invocation. SyncWorkflow's steps keep each one small
   - **3,000 Workflow steps** a day, so sync every 10 min or slower
   - **Some large Workers AI models are blocked** on Free (403, error 5035). Make one test call to Llama 3.3 before building on it

   **Decided:** try Free first, everything live. If any of these limits blocks the build, stop and tell the owner, who adds a card for Workers Paid ($5/month, about $10–15 through February). On Free, too much LLM use just fails for the rest of the day and is never billed. Turnstile and the rate limit keep usage down, and turning `FREE_TEXT` off is the kill switch (question 7).

## Future possibilities

Not part of the first build. Each can be added later without changing anything above.

### Patch requests: close only when the fix is live

One Cloudflare Workflow instance per request. It's "virtual": Ditto shows the diff it would make, and a human ships the real change. Would add a `patch_requests` table in D1 and a PatchRequest Workflow in ditto-api.

| Button | What it does | Source |
| --- | --- | --- |
| **Start patch request** | Shown when the current answer has a fixable CVE. Opens a virtual request for package X to version Y in app Z. Nothing is pushed to GitHub. | Workflow · LLM drafts the plan |
| **Patch request status** | Open requests and their step: waiting for approval, waiting for deploy, rolled back, done. | D1 + Workflow state |

| Step | What it does |
| --- | --- |
| **Open** | From chat: app, package, CVE, target version |
| **Plan** | LLM writes the one-line bump and a short note on risk |
| **Approve** | `waitForEvent`: human clicks approve or reject in chat |
| **Virtual PR** | Diff shown in chat, saved in D1. Not pushed |
| **Wait for deploy** | Recheck after each sync: does the live commit's lockfile have the fix? |
| **Done** | Fixed on 100% of traffic. A rollback reopens it |

If added: push the fix by hand rather than with a "simulate fix" button, since the point is that merging alone isn't enough. In showcase mode it would replay a recorded run.

### Webhooks for faster updates

A GitHub push webhook would record a new main HEAD and fetch its lockfile right away, and a Pages deploy notification would refresh acme-web right away. Neither is needed while the cron runs every 2 or 5 minutes during a demo.

### More Cloudflare protection

AI Gateway in front of Workers AI would add a second rate limit, caching, and a log of every LLM call. With a custom domain (a zone), WAF rate-limiting rules and Bot Fight Mode could stop abuse at the edge, before it reaches the Worker.

### Traffic split demo

Workers gradual deployments can hold acme-api at 90% old / 10% new, and Ditto would show "fixed on 10%". It's cheap to add if the deployments API already returns the percentages.

## Out of scope for now

Each is a sentence in the README, not code.

- Signed build attestations and SLSA provenance
- Real PRs, a GitHub App with write access
- Multiple tenants or accounts, PHP and other runtimes, CASB signals
- VEX export, reachability, an extraction-accuracy eval
