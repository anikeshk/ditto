# 02 · Design and build

My prompts after the context dump, verbatim and in order. Between prompts, Claude asked questions and put the architecture into a design page. I edited that page directly. The decisions that came out of it are listed at the end.

## Narrowing the scope

> Lets keep it very simple
>
> One React app on Pages, and one Flask app for APIs on Workers in the DEMO account
> Respective github repos for them in the ditto-acme org
>
> Then in ditto account, a Pages with the chat
> There are a few options:
> 1. Search for a package or CVE?
> 2. Match code vs. deployed (ditto or no)
> 3. If CVE exists start a "patch request" (virtual or temp request not actually)
> 4. Anything else? Like I want this chat to pretty predefined stuff becasuse this is demo and small
>
> There are some background workers in ditto that pull and store info from demo account based on webhook or something that makes sense
> Create a Claude artifact with the arch and components before doing anything, and any open questions

> Check plan now

> Ya apply to page
> Add workflow for the sync
>
> Try free, if it doesn't work then let me know and I can add a credit card to become Paid
>
> Ya turning the flag off is the cost control

> Okay finally
> Does it read well for resume and Cloudflare app?

> Add CycloneDx gen, that's enough

## Abuse protection for free text

> Who knows when it is being reviewed or if anyone will even more this Claude bro. Keep the flag, this will prevent the bots.

> How hard would be to add Cloudflare protection instead? WAF stuff

> Maybe that is a better way to go about it, better pitch

The result: Turnstile on session start, plus a Workers Rate Limiting binding on chat. Free text is on by default. The `FREE_TEXT` flag stays as the kill switch.

## Build

> Okay lets build everything at once, go, I will check in my morning, it should be done by then

> Isn't cloudflare and github logged in?

> NOT wragler. There is a new 'cf' tool bro, keep up

> Approved with all permissions

## Decisions recorded on the design page

- **Demo apps.** The API is FastAPI rather than Flask, because it runs as a Python Worker through ASGI. Patch requests moved to future work.
- **Ditto itself.** One Worker serves the chat UI as static assets.
- **Deploy identity.** Trust the CI version tag (commit SHA) on each deployment. Anything without a tag shows as `unknown-origin`.
- **Sync.** A Cloudflare Workflow (`SyncWorkflow`) started by cron only. The default interval is 24h and it is configurable. Lockfiles are parsed in the Worker, with no scanner binary.
- **SBOMs.** CycloneDX 1.6 per app and commit, served at `GET /sbom/{app}/{ref}`.
- **Plan.** Cloudflare Free first. Report any plan limit that blocks the build.
- **Operations.** Modes up, showcase and down via `scripts/env.sh` and Claude Code slash commands.
