#!/usr/bin/env bash
# Regenerates the documentation screenshots in docs/images/.
#
#   scripts/docs-screenshots/run.sh              # Docker Compose (default)
#   scripts/docs-screenshots/run.sh --local      # no Docker: see below
#
# Compose mode builds this checkout's image, starts the lab stack
# (deploy/compose.yaml) with throwaway secrets, loads the demo data
# (seed.mjs + seed.sql), takes the screenshots with Playwright and removes
# the stack again (including its volumes).
#
# --local mode is for machines without Docker. It starts `bin/patchwright`
# (make web build) against an EMPTY Postgres database you provide:
#   DOCS_DATABASE_URL=postgres://user@host:5432/patchwright_docs?sslmode=disable
# The database is wiped first, so its name must contain "docs".
#
# Needs: Node 22, and Chromium for Playwright (`npx playwright install
# chromium`, or PW_CHROMIUM=/path/to/chromium to use one you have).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
mode=compose; [ "${1:-}" = "--local" ] && mode=local
out=${DOCS_IMAGES_DIR:-$root/docs/images}
port=${DOCS_HTTP_PORT:-18444}
work=$(mktemp -d)
admin_pw="demo-admin-pw-$RANDOM$RANDOM"
export PW_URL="https://127.0.0.1:$port" PW_ADMIN_PASSWORD="$admin_pw"
server_pid=

dc() { docker compose -p pwdocs -f "$root/deploy/compose.yaml" -f "$here/compose.docs.yaml" "$@"; }
cleanup() {
  [ -n "$server_pid" ] && kill "$server_pid" 2>/dev/null || true
  [ "$mode" = compose ] && DOCS_SECRETS=$work dc down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

gen() { head -c 32 /dev/urandom | base64; }

if [ ! -d "$here/node_modules/playwright" ]; then
  (cd "$here" && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci --silent)
fi

if [ "$mode" = compose ]; then
  export DOCS_SECRETS=$work DOCS_HTTP_PORT=$port
  gen > "$work/patchwright_master_key"; : > "$work/patchwright_master_key_previous"
  gen > "$work/patchwright_cookie_key"; gen | tr -d '/+=' > "$work/patchwright_db_password"
  printf '%s' "$admin_pw" > "$work/patchwright_admin_password"
  # Compose bind-mounts secrets with their host owner; the containers run
  # as other users (deploy/compose.yaml explains).
  chmod 755 "$work"; chmod 644 "$work"/patchwright_*
  dc up -d --build --wait
  psql_cmd=(docker compose -p pwdocs -f "$root/deploy/compose.yaml" -f "$here/compose.docs.yaml" exec -T postgres psql -q -v ON_ERROR_STOP=1 -U patchwright patchwright)
else
  : "${DOCS_DATABASE_URL:?set DOCS_DATABASE_URL to an empty database whose name contains docs}"
  case "$DOCS_DATABASE_URL" in *docs*) ;; *) echo "refusing: database name must contain 'docs'" >&2; exit 1;; esac
  psql "$DOCS_DATABASE_URL" -q -c 'DROP SCHEMA public CASCADE; CREATE SCHEMA public'
  bin=${PATCHWRIGHT_BIN:-$root/bin/patchwright}
  mkdir -p "$work/artifacts" "$work/agents"
  # Stand-ins for the agent binaries the image ships, so the Agents page
  # knows the latest version ("dev", like the image's VERSION).
  for n in patchwright-agent-linux-amd64 patchwright-agent-windows-amd64.exe; do
    echo stand-in > "$work/agents/$n"; echo dev > "$work/agents/$n.version"
  done
  PATCHWRIGHT_DATABASE_URL=$DOCS_DATABASE_URL PATCHWRIGHT_MASTER_KEY=$("$bin" gen-key) \
  PATCHWRIGHT_COOKIE_KEY=$("$bin" gen-key) PATCHWRIGHT_ADMIN_PASSWORD=$admin_pw \
  PATCHWRIGHT_LISTEN=127.0.0.1:$port PATCHWRIGHT_GATEWAY_LISTEN=127.0.0.1:$((port+1)) \
  PATCHWRIGHT_PUBLIC_URL=https://patchwright.lab.example:8444 PATCHWRIGHT_TLS_DIR=$work/tls \
  PATCHWRIGHT_GATEWAY_PUBLIC_ADDR=patchwright.lab.example:8443 \
  PATCHWRIGHT_ARTIFACT_DIR=$work/artifacts PATCHWRIGHT_AGENT_DOWNLOAD_DIR=$work/agents \
    "$bin" serve >"$work/server.log" 2>&1 &
  server_pid=$!
  psql_cmd=(psql "$DOCS_DATABASE_URL" -q -v ON_ERROR_STOP=1)
fi

for _ in $(seq 60); do curl -ksf "$PW_URL/healthz" >/dev/null && break; sleep 1; done
curl -ksf "$PW_URL/healthz" >/dev/null || { echo "Patchwright did not become healthy" >&2; [ -f "$work/server.log" ] && tail -20 "$work/server.log"; exit 1; }

NODE_TLS_REJECT_UNAUTHORIZED=0 node "$here/seed.mjs"
"${psql_cmd[@]}" < "$here/seed.sql"

mkdir -p "$out"
node "$here/capture.mjs" "$out"
echo "Screenshots written to $out"
