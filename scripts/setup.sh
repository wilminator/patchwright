#!/usr/bin/env bash
# setup.sh - prepare a fresh clone of Patchwright for deployment.
#
# It creates:
#   deploy/secrets/            (0700) one file per Docker secret:
#     patchwright_master_key           32 random bytes, base64
#     patchwright_master_key_previous  empty (only used while rotating)
#     patchwright_cookie_key           32 random bytes, base64
#     patchwright_admin_password       random 32-character password
#     patchwright_db_password          random 32-character password
#   deploy/.env                non-secret settings, from deploy/.env.example
#
# Usage:
#   scripts/setup.sh [options]
#
# Options:
#   --public-url URL        URL users browse to (asked for in a terminal;
#                           default https://localhost:8444)
#   --gateway-addr H:P      address agents dial (default <host of URL>:8443)
#   --image-tag TAG         image tag to run (asked for in a terminal;
#                           default main)
#   --force                 overwrite existing secrets and .env. DANGEROUS on a
#                           deployment with data: a new master key makes every
#                           stored credential unreadable. Use rotate-keys.sh.
#   --ci                    non-interactive mode for CI: no prompts, no colour
#                           assumptions, prints nothing secret
#   --skip-docker-check     only write files; do not look for Docker
#   -h, --help              show this help
#
# Running it twice is safe: without --force it refuses to touch anything
# that already exists.
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

PUBLIC_URL=""
GATEWAY_ADDR=""
IMAGE_TAG=""
FORCE=0
CI_MODE=0
CHECK_DOCKER=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --public-url) PUBLIC_URL="${2:?--public-url needs a value}"; shift 2 ;;
    --gateway-addr) GATEWAY_ADDR="${2:?--gateway-addr needs a value}"; shift 2 ;;
    --image-tag) IMAGE_TAG="${2:?--image-tag needs a value}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --ci) CI_MODE=1; shift ;;
    --skip-docker-check) CHECK_DOCKER=0; shift ;;
    -h | --help) usage 0 ;;
    *) warn "unknown option: $1"; usage 1 ;;
  esac
done

# Anything not given on the command line is asked for when run in a terminal.
if [[ -z "$PUBLIC_URL" && "$CI_MODE" != 1 && -t 0 && -t 1 ]]; then
  read -r -p "DNS name (or IP) users and agents use to reach this server [localhost]: " ans
  PUBLIC_URL="https://${ans:-localhost}:8444"
fi
if [[ -z "$IMAGE_TAG" && "$CI_MODE" != 1 && -t 0 && -t 1 ]]; then
  read -r -p "Image tag to run (a version such as 0.1.0, or main for the newest) [main]: " IMAGE_TAG
fi
PUBLIC_URL="${PUBLIC_URL:-https://localhost:8444}"
IMAGE_TAG="${IMAGE_TAG:-main}"

# Default gateway address: same host as the public URL, port 8443.
if [[ -z "$GATEWAY_ADDR" ]]; then
  host="${PUBLIC_URL#*://}"   # strip scheme
  host="${host%%/*}"          # strip path
  host="${host%:*}"           # strip port
  GATEWAY_ADDR="$host:8443"
fi

# --- 1. Prerequisites --------------------------------------------------------
info "Checking prerequisites"
require_cmd base64 "It is part of coreutils."
command -v openssl >/dev/null 2>&1 || warn "openssl not found; using /dev/urandom + base64 for keys (equally secure)."
[[ -r /dev/urandom ]] || die "/dev/urandom is not readable; cannot generate keys."
if [[ "$CHECK_DOCKER" == 1 ]]; then
  check_docker
fi
[[ -f "$DEPLOY_DIR/.env.example" ]] || die "missing $DEPLOY_DIR/.env.example"

# --- 2. Refuse to overwrite unless --force -----------------------------------
existing=()
for n in "${SECRET_NAMES[@]}"; do
  [[ -e "$SECRETS_DIR/$n" ]] && existing+=("deploy/secrets/$n")
done
[[ -e "$ENV_FILE" ]] && existing+=("deploy/.env")
if [[ ${#existing[@]} -gt 0 ]]; then
  if [[ "$FORCE" != 1 ]]; then
    die "already set up; these exist: ${existing[*]}
       To change keys on a running system use scripts/rotate-keys.sh.
       To start over on a system with NO data, re-run with --force."
  fi
  warn "--force: overwriting ${existing[*]}"
  # Keep what we overwrite, just in case.
  bdir="$(backup_secret_files "${SECRET_NAMES[@]}")"
  [[ -f "$ENV_FILE" ]] && cp "$ENV_FILE" "$bdir/env"
  warn "previous files saved in $bdir"
fi

# --- 3. Secrets ---------------------------------------------------------------
info "Generating secrets in deploy/secrets/"
ensure_secrets_dir
write_secret patchwright_master_key "$(gen_key)"
write_secret patchwright_master_key_previous ""   # must exist, may be empty
write_secret patchwright_cookie_key "$(gen_key)"
write_secret patchwright_admin_password "$(gen_password)"
write_secret patchwright_db_password "$(gen_password)"
# Placeholders for deploy/compose.kms.yaml (enterprise KMS); empty = unused.
for n in patchwright_kms_transit_token patchwright_kms_transit_secret_id patchwright_kms_azure_client_secret; do
  [[ -e "$SECRETS_DIR/$n" ]] || write_secret "$n" ""
done

# --- 4. deploy/.env -----------------------------------------------------------
# Copy the example and replace the values of the keys we know. Every other
# line (comments, OIDC settings) is kept as written.
info "Writing deploy/.env"
set_env() { # set_env KEY VALUE: replace "KEY=..." in deploy/.env
  local key="$1" val="$2" tmp
  tmp="$(mktemp)"
  awk -v k="$key" -v v="$val" 'BEGIN{done=0}
    $0 ~ "^"k"=" {print k"="v; done=1; next} {print}
    END{if(!done) print k"="v}' "$ENV_FILE" >"$tmp"
  mv "$tmp" "$ENV_FILE"
}
cp "$DEPLOY_DIR/.env.example" "$ENV_FILE"
chmod 0600 "$ENV_FILE"
set_env PATCHWRIGHT_IMAGE_TAG "$IMAGE_TAG"
set_env PATCHWRIGHT_PUBLIC_URL "$PUBLIC_URL"
set_env PATCHWRIGHT_GATEWAY_PUBLIC_ADDR "$GATEWAY_ADDR"

# --- 5. Next steps ------------------------------------------------------------
if [[ "$CI_MODE" == 1 ]]; then
  info "Setup complete (CI mode)."
  exit 0
fi

cat <<EOF

${C_BLD}Patchwright is ready to deploy.${C_OFF}

  Settings:        deploy/.env   (public URL $PUBLIC_URL, image tag $IMAGE_TAG)
  Secrets:         deploy/secrets/   (never commit these; git ignores them)
  Admin login:     user "admin", password in deploy/secrets/patchwright_admin_password
                     cat deploy/secrets/patchwright_admin_password

Next steps:
  1. Review deploy/.env (public URL, gateway address, SSO).
  2. Start it:     docker compose -f deploy/compose.yaml up -d
  3. Check it:     curl ${PUBLIC_URL%/}/healthz
  4. Log in, then change the admin password or set up SSO.
  5. ${C_YEL}Back up deploy/secrets/ somewhere safe and separate from your
     database backups.${C_OFF} Without patchwright_master_key, the stored
     server credentials cannot be decrypted, even from a backup.

Later: scripts/rotate-keys.sh rotates keys and passwords,
       scripts/backup.sh / scripts/restore.sh back up and restore data.
EOF
