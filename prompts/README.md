# Prompt history

Ditto was built with Claude Code (Opus 5.5). These are my prompts, verbatim, typos included.

| File | What |
| --- | --- |
| [01-context-dump.md](01-context-dump.md) | The opening brain dump: the role, the take-home rules, the ideas that led to Ditto. One personal section is redacted. |
| [02-design-and-build.md](02-design-and-build.md) | Scope cuts, design decisions and the build. |

## Prompts inside the app

Llama 3.3 gets two kinds of prompt at runtime, both in [`src/worker/ai.ts`](../src/worker/ai.ts):

- **Router** (`ROUTER_PROMPT`). It turns free text into one of the fixed actions (`search`, `ditto`, `inventory`) and returns JSON. CVE, GHSA and PYSEC IDs skip the LLM and go through a regex.
- **Explainer** (`EXPLAIN_PROMPT` plus per-action `GUIDANCE`). It writes a short summary from facts already computed in SQL. It never decides whether something is vulnerable or deployed, it only explains.

How those prompts got there: the first versions echoed JSON field names, miscounted CVEs, and called the first fixed version "main". Two changes fixed it:

- The facts are now passed with plain-English keys and explicit counts (`factsForLlm` in [`src/worker/index.ts`](../src/worker/index.ts)).
- Each action gets its own guidance.

[`history/saved-chat.json`](../history/saved-chat.json) is a recorded real session. It is replayed when free text is turned off.
