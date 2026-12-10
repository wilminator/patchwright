#!/usr/bin/env bash
# restore.sh - restore a backup made by scripts/backup.sh.
#
# Usage:
#   scripts/restore.sh [--dry-run] [--yes] BACKUP_DIR
#
# Steps: stop the app, restore the database (pg_restore --clean: existing
# tables are dropped and re-created from the dump), replace the artifacts
# volume's content, start the app.
#
# deploy/secrets/patchwright_master_key must be the key that was current
# when the backup was made (or, right after a rotation, put that old key in
# patchwright_master_key_previous and run `rotate-keys.sh master` after the
# restore). restore.sh compares the key's fingerprint with the manifest and
# stops if they differ.
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

ARTIFACT_DIR="${PW_ARTIFACT_DIR:-/var/lib/patchwright/artifacts}"
HELPER_IMAGE="${PW_HELPER_IMAGE:-alpine:3.20}"

ASSUME_YES=0
SRC=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --yes | -y) ASSUME_YES=1; shift ;;
    -h | --help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) [[ -z "$SRC" ]] || die "only one backup directory"; SRC="$1"; shift ;;
  esac
done
[[ -n "$SRC" ]] || die "usage: scripts/restore.sh [--dry-run] [--yes] BACKUP_DIR"
[[ -f "$SRC/db.dump" ]] || die "$SRC/db.dump not found"

check_docker

# Does the current master key match the one used for the backup? Checking
# both current and previous covers the "restore, then rotate" case.
if [[ -f "$SRC/manifest.txt" ]]; then
  want="$(grep -E '^master_key_sha256_12=' "$SRC/manifest.txt" | cut -d= -f2-)"
  cur="$(read_secret patchwright_master_key | sha256sum | cut -c1-12)"
  prev="$(read_secret patchwright_master_key_previous | sha256sum | cut -c1-12)"
  if [[ -n "$want" && "$want" != "$cur" && "$want" != "$prev" ]]; then
    die "the backup was made with a different master key (fingerprint $want).
       Put that key in deploy/secrets/patchwright_master_key (check
       deploy/secrets/backup/ for old keys) and run restore.sh again."
  fi
fi

warn "This REPLACES the current database and artifacts with $SRC."
if [[ "$ASSUME_YES" != 1 && "$DRY_RUN" != 1 ]]; then
  read -r -p "Continue? [y/N] " answer
  [[ "$answer" == [yY]* ]] || die "cancelled"
fi

# 1. Stop the app so nothing writes while we restore; Postgres stays up.
info "Stopping the app"
run compose up -d postgres
run compose stop patchwright

# 2. Database. --clean --if-exists drops each object before re-creating it;
#    --no-owner avoids errors if role names differ; one transaction means
#    all or nothing.
info "Restoring the database"
if [[ "$DRY_RUN" == 1 ]]; then
  echo "[dry-run] compose exec postgres pg_restore --clean --if-exists < $SRC/db.dump"
else
  compose exec -T postgres pg_restore -U patchwright -d patchwright \
    --clean --if-exists --no-owner --single-transaction <"$SRC/db.dump" ||
    die "pg_restore failed; the database was left unchanged (single transaction)."
fi

# 3. Artifacts: empty the directory in the volume, then untar into it. tar
#    runs as root in the helper and keeps the files' original owner.
if [[ -s "$SRC/artifacts.tar.gz" ]]; then
  info "Restoring artifacts"
  run compose create patchwright   # make sure the container (and volume) exist
  app_id="$(compose ps -a -q patchwright)"
  if [[ "$DRY_RUN" == 1 ]]; then
    echo "[dry-run] replace $ARTIFACT_DIR in container ${app_id:-<app>} from $SRC/artifacts.tar.gz"
  else
    docker run --rm -i --volumes-from "$app_id" "$HELPER_IMAGE" \
      sh -c "mkdir -p '$ARTIFACT_DIR' && find '$ARTIFACT_DIR' -mindepth 1 -delete && tar xzf - -C '$(dirname "$ARTIFACT_DIR")'" \
      <"$SRC/artifacts.tar.gz" || die "artifact restore failed"
  fi
fi

# 4. Start the app again. It runs any newer migrations on start.
info "Starting the app"
run compose up -d patchwright
wait_healthy 180
info "Restore complete."
