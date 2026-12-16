#!/usr/bin/env bash
# Ditto environment control. The same commands work by hand, in CI, or from the
# Claude Code slash commands in .claude/commands/.
#
#   scripts/env.sh up                  enable demo deploys, deploy Ditto (live), run a sync
#   scripts/env.sh showcase            freeze: Ditto answers from the last snapshot, no cron, no free text,
#                                      demo deploy workflows disabled, acme-api taken off workers.dev
#   scripts/env.sh down                showcase, then delete the Ditto Worker (D1 is kept)
#   scripts/env.sh deploy              redeploy Ditto with the current settings
#   scripts/env.sh free-text on|off    set the FREE_TEXT flag and redeploy
#   scripts/env.sh sync-every 24h|10m|5m|2m   set the cron interval and redeploy
#   scripts/env.sh sync-now            start a SyncWorkflow run now
#   scripts/env.sh status              mode, flags, URLs, last sync
#
# Needs: Node + cf (npx cf), gh (logged in), python3, and the cf auth profile bound
# to this directory (cf auth activate ditto .). Secrets live outside the repo in
# ~/.config/ditto/secrets.json (DEMO_READ_TOKEN, TURNSTILE_SECRET, ADMIN_TOKEN).

set -euo pipefail
cd "$(dirname "$0")/.."

DITTO_URL="${DITTO_URL:-https://ditto.ditto-zeroday.workers.dev}"
SECRETS="${DITTO_SECRETS:-$HOME/.config/ditto/secrets.json}"
DEMO_TOKEN_FILE="${DEMO_TOKEN_FILE:-$HOME/.config/ditto/demo-deploy-token.json}"
DEMO_ACCOUNT_ID="da4c9a0bf0baf667e3c68a29122bec8b"
DEMO_REPOS=(ditto-acme/acme-web ditto-acme/acme-api)
SETTINGS=config/settings.json

if [ -s "${NVM_DIR:-$HOME/.nvm}/nvm.sh" ]; then . "${NVM_DIR:-$HOME/.nvm}/nvm.sh" >/dev/null 2>&1; fi
export WRANGLER_HIDE_BANNER=true

say() { printf '\033[1m%s\033[0m\n' "$*"; }
json_get() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }
admin_token() { json_get "$SECRETS" ADMIN_TOKEN; }

set_setting() {
  python3 - "$SETTINGS" "$1" "$2" <<'EOF'
import json, sys
path, key, value = sys.argv[1:]
d = json.load(open(path))
d[key] = value
json.dump(d, open(path, "w"), indent=2)
open(path, "a").write("\n")
EOF
}

deploy() {
  local mode="${1:-}"
  local args=(--tag "$(git rev-parse HEAD)" --message "env.sh deploy${mode:+ ($mode)}")
  [ -f "$SECRETS" ] && args+=(--secrets-file "$SECRETS")
  [ -n "$mode" ] && args+=(--mode "$mode")
  say "Deploying Ditto${mode:+ in $mode mode}"
  npx cf deploy "${args[@]}"
}

sync_now() {
  say "Starting a sync"
  curl -fsS -X POST "$DITTO_URL/api/sync" -H "Authorization: Bearer $(admin_token)"
  echo
}

demo_workflows() { # enable|disable
  for r in "${DEMO_REPOS[@]}"; do
    gh workflow "$1" deploy.yml -R "$r" && echo "  $r deploy workflow: $1d"
  done
}

acme_api_workers_dev() { # true|false
  local token
  token=$(json_get "$DEMO_TOKEN_FILE" CLOUDFLARE_API_TOKEN)
  curl -fsS -X POST "https://api.cloudflare.com/client/v4/accounts/$DEMO_ACCOUNT_ID/workers/scripts/acme-api/subdomain" \
    -H "Authorization: Bearer $token" -H "Content-Type: application/json" \
    --data "{\"enabled\": $1}" >/dev/null && echo "  acme-api workers.dev enabled=$1"
}

cmd="${1:-status}"
case "$cmd" in
  up)
    say "Enabling demo deploy workflows"
    demo_workflows enable
    acme_api_workers_dev true
    for r in "${DEMO_REPOS[@]}"; do gh workflow run deploy.yml -R "$r" --ref main && echo "  $r: deploy started"; done
    deploy
    sync_now
    ;;
  showcase)
    say "Switching to showcase mode"
    deploy showcase
    demo_workflows disable
    acme_api_workers_dev false
    echo "  acme-web stays on Pages (static, no cost). Ditto answers from the last snapshot in D1."
    ;;
  down)
    "$0" showcase
    say "Deleting the Ditto Worker (D1 database ditto-db is kept, so 'up' restores everything)"
    npx cf workers delete ditto
    ;;
  deploy)
    deploy
    ;;
  free-text)
    v="${2:-}"; [[ "$v" == on || "$v" == off ]] || { echo "usage: $0 free-text on|off"; exit 2; }
    set_setting freeText "$v"
    deploy
    ;;
  sync-every)
    v="${2:-}"; [[ "$v" =~ ^(24h|10m|5m|2m)$ ]] || { echo "usage: $0 sync-every 24h|10m|5m|2m"; exit 2; }
    if [[ "$v" == 5m || "$v" == 2m ]]; then
      echo "Note: on Workers Free (3,000 Workflow steps a day) a sync every $v can run out of steps. 10m is the safe minimum."
    fi
    set_setting syncEvery "$v"
    deploy
    ;;
  sync-now)
    sync_now
    ;;
  status)
    say "Ditto at $DITTO_URL"
    curl -fsS "$DITTO_URL/api/config" | python3 -c '
import json, sys
c = json.load(sys.stdin)
s = c.get("lastSync") or {}
print(f"  mode:       {c[\"mode\"]}")
print(f"  free text:  {\"on\" if c[\"freeText\"] else \"off\"}")
print(f"  sync every: {c[\"syncEvery\"]}")
print(f"  last sync:  {s.get(\"finished_at\") or s.get(\"started_at\") or \"never\"} ({s.get(\"status\", \"-\")}, {s.get(\"trigger\", \"-\")})")
for a in c["apps"]:
    print(f"  app:        {a[\"name\"]:9} {a[\"url\"]}")
'
    for u in https://acme-web-40b.pages.dev https://acme-api.ditto-acme.workers.dev/api/orders; do
      printf '  %-55s HTTP %s\n' "$u" "$(curl -s -o /dev/null -m 15 -w '%{http_code}' "$u")"
    done
    ;;
  *)
    sed -n '2,20p' "$0"; exit 2 ;;
esac
