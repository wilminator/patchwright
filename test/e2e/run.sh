#!/usr/bin/env bash
# run.sh - bring up Patchwright + two SSH test targets and run e2e.sh.
#
# Usage (from anywhere):
#   test/e2e/run.sh
#
# Environment:
#   PATCHWRIGHT_E2E_IMAGE  image to test (default ghcr.io/wilminator/patchwright:e2e).
#                          Pulled if it is not already loaded locally.
#   KEEP_STACK=1           leave the containers running afterwards (debugging)
#
# Needs Docker with Compose v2, curl, jq and ssh-keygen. If deploy/secrets/
# does not exist yet it runs scripts/setup.sh --ci first.
# shellcheck source=../../scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../../scripts/lib.sh"

E2E_DIR="$REPO_ROOT/test/e2e"
WORK="$E2E_DIR/.work"
export PATCHWRIGHT_E2E_IMAGE="${PATCHWRIGHT_E2E_IMAGE:-ghcr.io/wilminator/patchwright:e2e}"
export PW_COMPOSE_FILES="test/e2e/compose.e2e.yaml"
# A separate compose project name, so the test's containers and volumes
# (removed with `down -v` at the end) can never be a real deployment's.
export COMPOSE_PROJECT_NAME=patchwright-e2e

check_docker
require_cmd curl "Install curl."
require_cmd jq "Install jq."
require_cmd ssh-keygen "Install openssh-client."

# 1. Secrets and .env (CI starts from a fresh clone).
if [[ ! -f "$SECRETS_DIR/patchwright_master_key" ]]; then
  "$REPO_ROOT/scripts/setup.sh" --ci
fi

# 2. A throwaway SSH key pair. The targets trust the public half; the test
#    uploads the private half to Patchwright as an ssh_key credential.
mkdir -p "$WORK"
if [[ ! -f "$WORK/id_ed25519" ]]; then
  ssh-keygen -q -t ed25519 -N '' -C patchwright-e2e -f "$WORK/id_ed25519"
fi

# 3. The image under test must exist locally (compose.e2e.yaml says
#    pull_policy: never so it never silently runs some other image).
if ! docker image inspect "$PATCHWRIGHT_E2E_IMAGE" >/dev/null 2>&1; then
  info "Pulling $PATCHWRIGHT_E2E_IMAGE"
  docker pull "$PATCHWRIGHT_E2E_IMAGE"
fi

# 4. On exit: on failure dump everything useful, then tear down.
cleanup() {
  local rc=$?
  if [[ $rc -ne 0 ]]; then
    warn "e2e FAILED (exit $rc); dumping container state and logs"
    compose ps -a || true
    compose logs --no-color --timestamps >"$WORK/compose.log" 2>&1 || true
    tail -n 300 "$WORK/compose.log" || true
    echo "Full logs: $WORK/compose.log"
  fi
  if [[ "${KEEP_STACK:-0}" != 1 ]]; then
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  exit $rc
}
trap cleanup EXIT

# 5. Build only the target images, then start everything without building,
#    so the app is always the image under test even if deploy/compose.yaml
#    also has a build: section for it.
info "Building test targets"
compose build target-ubuntu target-alma target-al2027 target-leap
info "Starting the stack with $PATCHWRIGHT_E2E_IMAGE"
compose up -d --no-build

# 6. The published port comes from deploy/.env (default 8444).
port="$(grep -E '^PATCHWRIGHT_HTTP_PORT=' "$ENV_FILE" | cut -d= -f2- || true)"
BASE_URL="https://localhost:${port:-8444}" \
  ADMIN_PASSWORD_FILE="$SECRETS_DIR/patchwright_admin_password" \
  SSH_KEY_FILE="$WORK/id_ed25519" \
  "$E2E_DIR/e2e.sh"
