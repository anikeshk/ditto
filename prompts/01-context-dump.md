# 01 · Context dump

The first message of the session (Claude Code, Opus 5.5). It was a brain dump to discuss, not a build request. Section 3 is redacted.

````markdown
# CONTEXT DUMP: Cloudflare Zero Day Engineer + "Ditto" idea

THIS IS AN INFORMATION DUMP ONLY. DO NOT START CODING.
Do not scaffold a repo, write files, plan build steps or propose a repo layout.
The idea is still being worked out. Read this, ask questions, and discuss.

---

## 1. Job description

- Role: Zero Day Engineer, Cloudflare (Greenhouse job 8435199)

  https://job-boards.greenhouse.io/cloudflare/jobs/8435199
- Hybrid: Austin, Denver, NYC or SF. SF/Bay Area pay $157k to $216k.
- Applications close Feb 20, 2027.
- Focus areas:
  - Vulnerability investigation and remediation
  - SBOMs and build attestations connected to deployment inventory
  - Provenance services
  - AI-assisted response with human approval gates
- Key line (bolded in the JD):

  "Connect artifact records to deployment inventory so the team can answer:
   What contains this component, where is it running, and what still needs fixing?"
- Nice-to-haves mentioned: CycloneDX, signed attestations, pipeline design,

  AI with approval gates, GUAC.

## 2. Take-home (optional, but it fast-tracks you)

Build an AI app on Cloudflare that has:
1. An LLM (Llama 3.3 on Workers AI suggested)
2. Workflow coordination
3. Chat or voice input
4. Memory or state

Submit: a GitHub repo plus prompt history (keep a prompts/ folder from day one).

## 3. My background (why I fit)

[Redacted for the public repo: personal employment details.]

---

## 4. Ideas that led to Ditto (in order)

1. First idea: a dependency resolution scanner
   - Import Python GitHub repos, run a first vulnerability scan, keep it updated with Workers.
   - Do real package resolution in a chosen environment (uv/pip dry-run in a Cloudflare Container).
   - Flag manifests where a package resolves differently than expected.
   - D1 for data, Cron for rechecks. OSV-Scanner + zizmor (+ Scorecard), SLSA provenance as a stretch.
   - Gap: no LLM, no chat, no state, so it does not meet the take-home rules.

2. Fix for the gap: add a chat agent ("are my repos hit by this CVE?"),

   run the scan as a Cloudflare Workflow, keep state per user in a Durable Object.

3. "Blast radius" tracker (aimed at the bolded JD line)
   - Each CI build uploads a CycloneDX SBOM + signed SLSA attestation to a Worker.

     D1 maps artifact digest -> components.
   - A deploy webhook maps digest -> service/environment.
   - OSV fixed-version check. A service counts as fixed only when a new digest is

     actually deployed, not when a PR merges.
   - Llama 3.3 pulls the package and affected range out of the advisory. Plain SQL does

     the matching. The LLM explains results and drafts fix PRs behind an approval gate.
   - Workflow: triage -> match -> PR -> recheck. One Durable Object per incident.
   - Backtest on 3 or 4 real past CVEs planted in sample repos, report the hit rate.

4. Track inside Cloudflare's own deployments
   - Use a real Cloudflare account as the deployment inventory.
   - Workers Deployments API gives live versions and gradual rollout traffic splits

     ("version A serves 90%, version B serves 10%").
   - CI SBOM is tagged with the Worker version id that wrangler deploy returns.
   - Fixed only when 100% of traffic is on a patched version. A rollout stuck halfway

     still shows as exposed.

5. Ditto: what is supposed to be deployed vs what is actually deployed (my idea)
   - Keep the vulnerability angle so it reads as zero-day work, not config drift.

6. Runtime / PHP
   - For PHP the runtime is a component: PHP version, extensions, composer installed.json,

     OS packages. Needs a host collector (for example osquery).
   - Typical PHP drift: hand-edited files, WordPress plugins from the admin page, hosts on old PHP.
   - Runtime CVEs like CVE-2024-4577 (PHP-CGI).
   - On Workers, Cloudflare owns the runtime, so the compatibility date is the only runtime

     piece I own. Workers is the clean demo. PHP hosts go in the README as the next target,
     with a WAF rule as the stopgap.

7. Two Cloudflare accounts
   - Control account: Ditto itself (chat, Workflow, Durable Objects, D1).
   - Fleet account: 3 or 4 demo Workers with vulnerable packages.
   - Read-only, scoped API token stored as a Worker secret (least privilege).
   - A reviewer can point Ditto at their own account. Supports multiple accounts.
   - Fixes go through GitHub. Ditto only verifies they reached production.

8. GitHub org in the demo tenant
   - Tenant = one GitHub org + one Cloudflare fleet account.
   - Install as a GitHub App: read code and Actions, write PRs only.
   - GitHub artifact attestations prove a live Worker was built by the org's workflow on main.
   - GitHub dependency graph SBOM export as a second SBOM source to compare.
   - New drift types: live version built from a commit not on main, from a deleted branch,

     or from a changed workflow file.
   - Cross-check Dependabot alerts against what is actually running.
   - Give it a story: a fake company with 3 or 4 repos.

9. Does Cloudflare already do this?
   - Pieces exist: Workers versions/deployments, Page Shield (client-side script inventory),

     Security Center (posture), WAF managed rules, internal PR scanning (2024 CISA pledge blog post).
   - Found no product that maps a CVE to which live Worker versions contain it.
   - Framing: Ditto is a prototype of the platform the role describes, on their own stack.

     Mention Page Shield as the browser-side counterpart.

10. Cloudflare One / CASB
    - Zero trust suite (Access, Gateway, WARP device posture, CASB). No overlap with Ditto.
    - Optional: put Ditto's dashboard behind Cloudflare Access.
    - CASB GitHub findings: branch protection gaps, default write permission,

      repos stale 12+ months, 2FA off. Use them as a trust signal:
      "attested, but from a repo with weak branch protection", and flag stale repos still serving traffic.

11. Industry equivalents (for the README)
    - SBOM inventory: OWASP Dependency-Track, GUAC
    - Desired vs actual: Argo CD, Flux, Terraform drift
    - Signing and policy: Sigstore cosign, in-toto, SLSA, GitHub attestations, Kyverno
    - Runtime inventory and reachability: Wiz, Sysdig, Upwind, Snyk, Endor Labs, Socket
    - Advisory data: OSV, GitHub Advisory Database, NVD, CISA KEV, VEX (OpenVEX, CSAF)
    - Fixing: Renovate, Dependabot
    - Cheap wins: export results as OpenVEX. README framing:

      "Argo CD-style drift detection plus Dependency-Track, for Workers."

---

## 5. Ditto at a high level

Ditto answers, from what is actually live and not from what git says:
what contains this component, where is it running, and what still needs fixing.

- Supposed to be deployed: main's latest build, with its SBOM and signed attestation.
- Actually deployed: what the Cloudflare Deployments API says is serving traffic, version by version.
- Drift it catches: unattested deploys (for example from a laptop), rollouts stuck partway,

  rollbacks that bring back a fixed CVE, builds from commits not on main.
- AI: Llama 3.3 reads advisories and explains results. SQL does the matching.

  Fix PRs are drafted only behind human approval.
- Workflow: triage -> match -> PR -> recheck until every Worker is fixed.
- State: one Durable Object per incident (status, chat history, approvals), D1 for SBOMs and deployments.
- Demo story: the fix is merged and git looks clean, but Ditto shows one Worker still

  serving the vulnerable version.
- Proof: backtest on 3 or 4 past CVEs.

How it maps to the take-home: LLM (Llama 3.3), workflow (Cloudflare Workflow),
chat input, state (Durable Objects + D1), prompt history (prompts/ folder).

Left out on purpose: kernel backports, exploit reproduction, host forensics.

---

## 6. Dev setup

Coding on a Linux box (an AWS EC2 Ubuntu t3.medium) through T3 Code / Claude Code,
from a Windows machine. Ditto itself runs on Cloudflare.

---

REMINDER: THIS IS A DUMP. DO NOT START CODING. The idea is not settled yet.
````
