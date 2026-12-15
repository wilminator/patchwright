# shellcheck shell=bash disable=SC2034  # variables here are used by the scripts that source it
# lib.sh - helpers shared by setup.sh, rotate-keys.sh, backup.sh and
# restore.sh. It is sourced, not run: `. "$(dirname "$0")/lib.sh"`.
#
# Everything here works on Linux and under WSL (Windows Subsystem for Linux)
# with bash 4+, coreutils and Docker with the Compose v2 plugin.

# Stop on errors (-e), on unset variables (-u) and on a failure anywhere in
# a pipeline (pipefail). Every script that sources this file gets them.
set -euo pipefail

# REPO_ROOT is the repository checkout, whatever directory we are run from.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_DIR="$REPO_ROOT/deploy"
SECRETS_DIR="$DEPLOY_DIR/secrets"
ENV_FILE="$DEPLOY_DIR/.env"

# The Docker secrets the stack expects. Each is a file in deploy/secrets/
# with the same name; compose mounts it at /run/secrets/<name>.
SECRET_NAMES=(
  patchwright_master_key           # current master key (wraps every data key)
  patchwright_master_key_previous  # old master key during rotation; usually empty
  patchwright_cookie_key           # signs short-lived SSO login cookies
  patchwright_admin_password       # first admin's password (user "admin")
  patchwright_db_password          # Postgres password for role "patchwright"
)

# Secret file permissions. The directory is 0700 so no other host user can
# even list it. The files themselves are 0644 because Docker (outside Swarm)
# bind-mounts them with their host owner and mode: the Patchwright container
# runs as uid 65532 and Postgres as uid 999, and neither is the host user who
# ran setup.sh. With 0600 they could not read their own secrets. Inside a
# 0700 directory, 0644 exposes nothing to other host users. Set
# PW_SECRET_MODE=0600 if your compose file maps uids some other way.
SECRET_DIR_MODE=0700
SECRET_FILE_MODE="${PW_SECRET_MODE:-0644}"

# Colours only when writing to a terminal (not in CI logs or files).
if [[ -t 1 ]]; then
  C_RED=$'\e[31m' C_YEL=$'\e[33m' C_GRN=$'\e[32m' C_BLD=$'\e[1m' C_OFF=$'\e[0m'
else
  C_RED='' C_YEL='' C_GRN='' C_BLD='' C_OFF=''
fi
info() { printf '%s==>%s %s\n' "$C_GRN" "$C_OFF" "$*"; }
warn() { printf '%sWARNING:%s %s\n' "$C_YEL" "$C_OFF" "$*" >&2; }
die()  { printf '%sERROR:%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; exit 1; }

# DRY_RUN=1 makes `run` print commands instead of running them. Scripts that
# offer --dry-run set it; everything that changes state goes through `run`
# or checks DRY_RUN itself.
DRY_RUN="${DRY_RUN:-0}"
run() {
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

# compose runs `docker compose` against deploy/compose.yaml and deploy/.env
# from any working directory. PW_COMPOSE_FILES (space separated, relative to
# the repo root) adds override files; the e2e tests use it to add targets.
compose() {
  local args=(-f "$DEPLOY_DIR/compose.yaml")
  local f
  # A production install (scripts/install-production.sh) adds TLS mounts and
  # log rotation here; leaving it out would silently drop them on restart.
  if [[ -f "$DEPLOY_DIR/compose.production.yaml" ]]; then
    args+=(-f "$DEPLOY_DIR/compose.production.yaml")
  fi
  # Single sign-on (scripts/configure-sso.sh) is on once its secret exists.
  if [[ -s "$SECRETS_DIR/patchwright_oidc_client_secret" ]]; then
    args+=(-f "$DEPLOY_DIR/compose.sso.yaml")
  fi
  for f in ${PW_COMPOSE_FILES:-}; do
    args+=(-f "$REPO_ROOT/$f")
  done
  if [[ -f "$ENV_FILE" ]]; then
    args+=(--env-file "$ENV_FILE")
  fi
  docker compose "${args[@]}" "$@"
}

# require_cmd fails with a hint when a program is missing.
require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "'$1' is not installed. $2"
}

# check_docker makes sure Docker and the Compose v2 plugin are usable.
check_docker() {
  # A dry run changes nothing, so it does not need Docker at all.
  [[ "$DRY_RUN" == 1 ]] && return 0
  require_cmd docker "Install Docker Engine (Linux) or Docker Desktop with WSL integration (Windows)."
  docker compose version >/dev/null 2>&1 ||
    die "'docker compose' (Compose v2) is not available. Install the docker-compose-plugin package; the old 'docker-compose' v1 is not supported."
  docker info >/dev/null 2>&1 ||
    die "Cannot talk to the Docker daemon. Is it running, and are you in the 'docker' group (or using sudo)?"
}

# gen_key prints a new random 32-byte key, base64 encoded (44 characters).
# openssl is preferred; plain /dev/urandom + base64 (coreutils) is the same
# quality of randomness and is always there on Linux and WSL.
gen_key() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32
  else
    head -c 32 /dev/urandom | base64
  fi
}

# gen_password prints a random 32-character password of letters and digits.
# Letters and digits only, so it never needs quoting in SQL, URLs or YAML.
# 32 characters from 62 symbols is about 190 bits of entropy.
gen_password() {
  local p=''
  while [[ ${#p} -lt 32 ]]; do
    p+="$(head -c 64 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
  done
  printf '%s\n' "${p:0:32}"
}

# ensure_secrets_dir creates deploy/secrets with private permissions.
ensure_secrets_dir() {
  run mkdir -p "$SECRETS_DIR"
  run chmod "$SECRET_DIR_MODE" "$SECRETS_DIR"
}

# write_secret NAME VALUE writes deploy/secrets/NAME without a trailing
# newline. The file is written next to its final name and then renamed, so a
# crash never leaves a half-written secret. umask 077 keeps it private while
# it is being written.
write_secret() {
  local name="$1" value="$2" dest="$SECRETS_DIR/$1"
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] write %s (%d bytes)\n' "$dest" "${#value}"
    return
  fi
  local tmp
  tmp="$(umask 077 && mktemp "$SECRETS_DIR/.$name.XXXXXX")"
  printf '%s' "$value" >"$tmp"
  chmod "$SECRET_FILE_MODE" "$tmp"
  mv -f "$tmp" "$dest"
}

# read_secret NAME prints the content of deploy/secrets/NAME.
read_secret() {
  local f="$SECRETS_DIR/$1"
  [[ -f "$f" ]] || die "missing secret file $f (run scripts/setup.sh first)"
  cat "$f"
}

# backup_secret_files NAME... copies secret files into
# deploy/secrets/backup/<timestamp>/ (0700 dir, 0600 files) and prints that
# directory. Old keys must be kept until you are sure every backup made with
# them is either restored-and-rotated or destroyed.
backup_secret_files() {
  local dir
  dir="$SECRETS_DIR/backup/$(date -u +%Y%m%dT%H%M%SZ)"
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] back up %s to %s\n' "$*" "$dir" >&2
    printf '%s\n' "$dir"
    return
  fi
  (umask 077 && mkdir -p "$dir")
  chmod 0700 "$SECRETS_DIR/backup" "$dir"
  local n
  for n in "$@"; do
    if [[ -f "$SECRETS_DIR/$n" ]]; then
      cp "$SECRETS_DIR/$n" "$dir/$n"
      chmod 0600 "$dir/$n"
    fi
  done
  printf '%s\n' "$dir"
}

# restart_app recreates the patchwright container so it re-reads its secret
# files. --force-recreate is needed because compose cannot see that a
# secret's *content* changed; --no-deps leaves Postgres running.
restart_app() {
  run compose up -d --no-deps --force-recreate patchwright
}

# wait_healthy waits up to $1 seconds (default 120) for the app container's
# health status to become "healthy" (or for it to be running when the image
# defines no healthcheck).
wait_healthy() {
  local timeout="${1:-120}" waited=0 id state
  [[ "$DRY_RUN" == 1 ]] && { echo '[dry-run] wait for patchwright to be healthy'; return; }
  while ((waited < timeout)); do
    id="$(compose ps -q patchwright 2>/dev/null || true)"
    if [[ -n "$id" ]]; then
      state="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$id" 2>/dev/null || true)"
      case "$state" in
        healthy | running) return 0 ;;
      esac
    fi
    sleep 3
    waited=$((waited + 3))
  done
  compose logs --tail 50 patchwright >&2 || true
  die "patchwright did not become healthy within ${timeout}s (logs above)"
}

# pw runs a patchwright subcommand in a one-off container of the app service
# (same image, same secrets, same network). `run` rather than `exec` because
# it works even while the app container is stopped or crash-looping, and it
# does not depend on where the binary lives inside the image.
pw() {
  run compose run --rm --no-deps -T patchwright "$@"
}
