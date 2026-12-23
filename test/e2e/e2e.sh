#!/usr/bin/env bash
# e2e.sh - end-to-end API test against a running Patchwright stack with the
# targets from compose.e2e.yaml. Normally started by run.sh.
#
# What it checks, in order:
#   1. /healthz answers {"status":"ok"}
#   2. admin can log in with the password from the Docker secret
#   3. an ssh_key credential can be created
#   4. both targets can be added and scanned; the scan jobs succeed
#   5. OS detection: ubuntu/apt, almalinux/dnf, amzn 2027/dnf and opensuse-leap/zypper
#   6. packages and updates endpoints return data
#   7. /api/v1/reports/software lists the targets' software
# Reboots are not tested: containers cannot reboot.
#
# Environment: BASE_URL, ADMIN_PASSWORD_FILE, SSH_KEY_FILE (see run.sh).
set -euo pipefail

BASE_URL="${BASE_URL:-https://localhost:8444}"
API="$BASE_URL/api/v1"
: "${ADMIN_PASSWORD_FILE:?}" "${SSH_KEY_FILE:?}"
SCAN_TIMEOUT="${SCAN_TIMEOUT:-600}"   # seconds; apt/dnf metadata downloads are slow

JAR="$(mktemp)"            # curl cookie jar holding the pw_session cookie
trap 'rm -f "$JAR"' EXIT

log()  { printf '\n\033[1m--- %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL:\033[0m %s\n' "$*" >&2; exit 1; }
pass() { printf '\033[32mok\033[0m  %s\n' "$*"; }

# api METHOD PATH [JSON]: call the API with the session cookie, print the
# response body, and fail (showing the body) on any non-2xx status.
# Non-GET requests carry X-Requested-With: patchwright, the API's CSRF guard.
api() {
  local method="$1" path="$2" body="${3:-}" out code
  local args=(-sSk -b "$JAR" -c "$JAR" -X "$method" -o - -w '\n%{http_code}')
  [[ "$method" != GET ]] && args+=(-H 'X-Requested-With: patchwright')
  [[ -n "$body" ]] && args+=(-H 'Content-Type: application/json' --data-binary "$body")
  out="$(curl "${args[@]}" "$API$path")" || fail "$method $path: curl error"
  code="${out##*$'\n'}"
  out="${out%$'\n'*}"
  [[ "$code" == 2?? ]] || fail "$method $path -> HTTP $code: $out"
  printf '%s' "$out"
}

# 1. Health --------------------------------------------------------------------
log "Waiting for $BASE_URL/healthz"
for i in $(seq 1 90); do
  if curl -kfsS "$BASE_URL/healthz" 2>/dev/null | jq -e '.status == "ok"' >/dev/null; then
    pass "healthz ok ($(curl -kfsS "$BASE_URL/healthz" | jq -r .version))"
    break
  fi
  [[ $i -eq 90 ]] && fail "healthz did not return ok within 180s"
  sleep 2
done

# 2. Login ---------------------------------------------------------------------
log "Logging in as admin"
login_body="$(jq -n --rawfile p "$ADMIN_PASSWORD_FILE" '{username: "admin", password: $p}')"
user="$(api POST /auth/login "$login_body")"
grep -q pw_session "$JAR" || fail "login did not set the pw_session cookie"
pass "logged in as $(jq -r .username <<<"$user")"
api GET /auth/me >/dev/null && pass "session cookie works"

# 3. Credential ------------------------------------------------------------------
log "Creating the SSH key credential"
cred_body="$(jq -n --rawfile k "$SSH_KEY_FILE" '{
  name: "e2e-key", account_type: "linux_local", ssh_auth: "key", username: "patchwright", sudo: true,
  secret: {private_key: $k, passphrase: ""}}')"
cred_id="$(api POST /credentials "$cred_body" | jq -r .id)"
[[ "$cred_id" =~ ^[0-9]+$ ]] || fail "credential id missing"
pass "credential $cred_id"

# 4-6. Servers, scans, results -------------------------------------------------------
# add_server NAME ADDRESS: prints the new server's id.
add_server() {
  local body
  body="$(jq -n --arg n "$1" --arg a "$2" --argjson c "$cred_id" \
    '{name: $n, address: $a, port: 22, transports: ["ssh"], credential_id: $c, tags: ["e2e"]}')"
  api POST /servers "$body" | jq -r .id
}

# wait_job ID: poll until the job finishes; fail unless it succeeded.
wait_job() {
  local id="$1" start=$SECONDS job status
  while :; do
    job="$(api GET "/jobs/$id")"
    status="$(jq -r .status <<<"$job")"
    case "$status" in
      succeeded) return 0 ;;
      incomplete | failed | cancelled)
        echo "$job" | jq . >&2
        fail "job $id $status" ;;
    esac
    ((SECONDS - start > SCAN_TIMEOUT)) && { echo "$job" | jq . >&2; fail "job $id still $status after ${SCAN_TIMEOUT}s"; }
    sleep 5
  done
}

declare -A SERVER_ID JOB_ID
# name -> "address expected_os_id expected_driver"
declare -A TARGETS=(
  [e2e-ubuntu]="target-ubuntu ubuntu apt"
  [e2e-alma]="target-alma almalinux dnf"
  [e2e-al2027]="target-al2027 amzn dnf"
  [e2e-leap]="target-leap opensuse-leap zypper"
)

log "Adding servers and starting scans"
for name in "${!TARGETS[@]}"; do
  read -r addr _ _ <<<"${TARGETS[$name]}"
  SERVER_ID[$name]="$(add_server "$name" "$addr")"
  [[ "${SERVER_ID[$name]}" =~ ^[0-9]+$ ]] || fail "no id for server $name"
  JOB_ID[$name]="$(api POST "/servers/${SERVER_ID[$name]}/scan" | jq -r .id)"
  pass "$name: server ${SERVER_ID[$name]}, scan job ${JOB_ID[$name]}"
done

log "Waiting for scans (up to ${SCAN_TIMEOUT}s each)"
for name in "${!TARGETS[@]}"; do
  wait_job "${JOB_ID[$name]}"
  pass "$name: scan succeeded"
done

log "Checking results"
for name in "${!TARGETS[@]}"; do
  read -r _ want_os want_driver <<<"${TARGETS[$name]}"
  id="${SERVER_ID[$name]}"

  srv="$(api GET "/servers/$id")"
  [[ "$(jq -r .os_family <<<"$srv")" == linux ]] || fail "$name: os_family $(jq -r .os_family <<<"$srv"), want linux"
  [[ "$(jq -r .os_id <<<"$srv")" == "$want_os" ]] || fail "$name: os_id $(jq -r .os_id <<<"$srv"), want $want_os"
  [[ "$(jq -r .driver <<<"$srv")" == "$want_driver" ]] || fail "$name: driver $(jq -r .driver <<<"$srv"), want $want_driver"
  [[ "$(jq -r .last_scan_status <<<"$srv")" == ok ]] || fail "$name: last_scan_status not ok"
  pass "$name: $(jq -r '.os_name + " " + .os_version' <<<"$srv"), driver $want_driver"

  if [[ "$want_os" == amzn ]]; then
    jq -e '.support_notice | test("preview")' <<<"$srv" >/dev/null || fail "$name: no preview notice (support_notice: $(jq -r .support_notice <<<"$srv"))"
    pass "$name: preview notice shown"
  fi

  npkg="$(api GET "/servers/$id/packages" | jq '.items | length')"
  ((npkg > 50)) || fail "$name: only $npkg packages reported"
  pass "$name: $npkg packages"

  # A freshly pulled base image is usually behind, but not always, so an
  # empty list is allowed; the endpoint must still return a list.
  nupd="$(api GET "/servers/$id/updates" | jq -e '.items | length')" || fail "$name: updates has no items list"
  pass "$name: $nupd updates available"

  nsw="$(api GET "/reports/software?server_id=$id&limit=5000" | jq '.items | length')"
  ((nsw > 0)) || fail "$name: software report is empty"
  pass "$name: software report has $nsw rows"
done

nall="$(api GET "/reports/software?q=bash" | jq '.items | length')"
((nall >= 2)) || fail "software report for q=bash: $nall rows, want one per target"
pass "software report search finds bash on both targets"

log "All e2e checks passed"
