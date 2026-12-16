---
description: Run `scripts/env.sh sync-every` for Ditto and check the result
argument-hint: 24h|10m|5m|2m
---

Run `scripts/env.sh sync-every $ARGUMENTS` from the repository root and show its output.

Then run `scripts/env.sh status` and confirm the result matches what the command was meant to do (mode, free-text flag, sync interval, which URLs answer). If anything failed because of a Cloudflare Free plan limit, stop and say which limit; do not work around it.
