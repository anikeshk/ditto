---
description: Run `scripts/env.sh free-text` for Ditto and check the result
argument-hint: on|off
---

Run `scripts/env.sh free-text $ARGUMENTS` from the repository root and show its output.

Then run `scripts/env.sh status` and confirm the result matches what the command was meant to do (mode, free-text flag, sync interval, which URLs answer). If anything failed because of a Cloudflare Free plan limit, stop and say which limit; do not work around it.
