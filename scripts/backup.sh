#!/usr/bin/env bash
# backup.sh - back up a running Patchwright deployment.
#
# Usage:
#   scripts/backup.sh [--dry-run] [OUTPUT_DIR]
#
# Writes OUTPUT_DIR (default backups/<UTC timestamp>/) containing:
#   db.dump              pg_dump of the "patchwright" database (custom format,
#                        restore with scripts/restore.sh or pg_restore)
#   artifacts.tar.gz     the uploaded artifacts (installers) volume
#   manifest.txt         when, which image, and a FINGERPRINT of the master
#                        key (not the key) so restore.sh can check it matches
#
# It does NOT copy deploy/secrets/. Stored credentials in the dump are
# encrypted with the master key, so a dump is useless without that key, and
# the key must never sit next to the dump. Back up deploy/secrets/
# separately (e.g. a password manager or an offline encrypted drive).
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# Where the app keeps artifacts inside its container (PATCHWRIGHT_ARTIFACT_DIR).
ARTIFACT_DIR="${PW_ARTIFACT_DIR:-/var/lib/patchwright/artifacts}"
# Small image used to read the artifacts volume (the app image has no shell).
HELPER_IMAGE="${PW_HELPER_IMAGE:-alpine:3.20}"

OUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) [[ -z "$OUT" ]] || die "only one output directory"; OUT="$1"; shift ;;
  esac
done
OUT="${OUT:-$REPO_ROOT/backups/$(date -u +%Y%m%dT%H%M%SZ)}"

check_docker
info "Backing up to $OUT"
run mkdir -p "$OUT"
run chmod 0700 "$OUT"

# 1. Database. pg_dump runs inside the postgres container (local socket, no
#    password needed) and streams to a file on the host. -Fc = custom
#    format: compressed, and pg_restore can restore it selectively.
info "Dumping the database"
if [[ "$DRY_RUN" == 1 ]]; then
  echo "[dry-run] compose exec postgres pg_dump -Fc > $OUT/db.dump"
else
  compose exec -T postgres pg_dump -U patchwright -d patchwright -Fc >"$OUT/db.dump" ||
    die "pg_dump failed (is the stack running?)"
  chmod 0600 "$OUT/db.dump"
fi

# 2. Artifacts. A throwaway container borrows the app container's volumes
#    (--volumes-from) and streams a tarball to stdout.
info "Archiving artifacts"
app_id="$(compose ps -a -q patchwright || true)"
if [[ -z "$app_id" ]]; then
  warn "no patchwright container found; skipping artifacts"
elif [[ "$DRY_RUN" == 1 ]]; then
  echo "[dry-run] tar $ARTIFACT_DIR from container $app_id > $OUT/artifacts.tar.gz"
else
  docker run --rm --volumes-from "$app_id" "$HELPER_IMAGE" \
    sh -c "if [ -d '$ARTIFACT_DIR' ]; then tar czf - -C '$(dirname "$ARTIFACT_DIR")' '$(basename "$ARTIFACT_DIR")'; fi" \
    >"$OUT/artifacts.tar.gz" || die "artifact archive failed"
  chmod 0600 "$OUT/artifacts.tar.gz"
fi

# 3. Manifest.
if [[ "$DRY_RUN" != 1 ]]; then
  {
    echo "created=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "image_tag=$(grep -E '^PATCHWRIGHT_IMAGE_TAG=' "$ENV_FILE" 2>/dev/null | cut -d= -f2-)"
    # A short hash of the key identifies it without revealing it.
    echo "master_key_sha256_12=$(read_secret patchwright_master_key | sha256sum | cut -c1-12)"
  } >"$OUT/manifest.txt"
fi

info "Backup complete: $OUT"
warn "This backup does NOT contain deploy/secrets/. Keep a separate, safe copy
         of the master key that was current now; without it the stored
         credentials in this backup cannot be decrypted."
