#!/usr/bin/env bash
# upgrade.sh - move a Patchwright install to another image version.
#
# Backs up (database and secrets), sets the image tag in deploy/.env, pulls
# the image, restarts Patchwright and waits until it is healthy. Database
# migrations run on start. If the new version does not become healthy it
# tells you how to go back; the backup stays in backups/.
#
# Usage:
#   scripts/upgrade.sh [options]
#
# Options (anything not given is asked for in a terminal):
#   --image-tag TAG     version to run, e.g. 0.1.1 or sha-1a2b3c4
#   --no-backup         skip the backup (not recommended)
#   --allow-moving-tag  accept a moving tag such as main
#   -y, --yes           do not ask for confirmation
#   -h, --help          show this help
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

TAG="" BACKUP=1 MOVING=0 YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --image-tag) TAG="${2:?--image-tag needs a value}"; shift 2 ;;
    --no-backup) BACKUP=0; shift ;;
    --allow-moving-tag) MOVING=1; shift ;;
    -y | --yes) YES=1; shift ;;
    -h | --help) usage 0 ;;
    *) warn "unknown option: $1"; usage 1 ;;
  esac
done

[[ -f "$ENV_FILE" ]] || die "deploy/.env not found: nothing to upgrade (run scripts/setup.sh first)"
check_docker
current="$(awk -F= '$1=="PATCHWRIGHT_IMAGE_TAG"{print $2}' "$ENV_FILE")"
info "Running version tag: ${current:-unknown}"
if [[ -z "$TAG" && "$YES" != 1 && -t 0 ]]; then
  read -r -p "New image tag: " TAG
fi
[[ -n "$TAG" ]] || die "--image-tag is required"
if [[ "$MOVING" != 1 && ( "$TAG" == main || "$TAG" == latest ) ]]; then
  die "'$TAG' moves with every build. Use a version or sha- tag, or pass --allow-moving-tag."
fi
if [[ "$YES" != 1 ]]; then
  read -r -p "Upgrade ${current:-?} -> $TAG? Patchwright restarts; running jobs finish first. [y/N] " a
  [[ "$a" =~ ^[yY] ]] || die "cancelled"
fi

if [[ "$BACKUP" == 1 ]]; then
  info "Backing up"
  "$REPO_ROOT/scripts/backup.sh"
fi

info "Pulling ghcr.io/wilminator/patchwright:$TAG"
tmp="$(mktemp)"
awk -v v="$TAG" 'BEGIN{d=0} /^PATCHWRIGHT_IMAGE_TAG=/{print "PATCHWRIGHT_IMAGE_TAG=" v; d=1; next} {print} END{if(!d) print "PATCHWRIGHT_IMAGE_TAG=" v}' "$ENV_FILE" >"$tmp"
cp "$ENV_FILE" "$ENV_FILE.before-upgrade"
cat "$tmp" >"$ENV_FILE"; rm -f "$tmp"
if ! compose pull patchwright; then
  cp "$ENV_FILE.before-upgrade" "$ENV_FILE"
  die "could not pull tag $TAG; deploy/.env is unchanged. \"unauthorized\" can also mean the tag is not published yet or the image package is private"
fi
echo "To go back: copy deploy/.env.before-upgrade over deploy/.env, then: cd deploy && docker compose up -d"
info "Restarting"
compose up -d --no-deps patchwright
wait_healthy 180
info "Upgraded to $TAG and healthy"
