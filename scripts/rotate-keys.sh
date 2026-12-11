#!/usr/bin/env bash
# rotate-keys.sh - rotate Patchwright's keys and passwords on a running
# deployment created with scripts/setup.sh.
#
# Usage:
#   scripts/rotate-keys.sh [--dry-run] [--yes] <what>
#
# What to rotate:
#   master          the master key that wraps every stored secret's data key.
#                   Steps: back up old key files, new key -> current, old key
#                   -> previous, restart app, run `patchwright rewrap-secrets`
#                   (re-wraps every data key with the new key), then empty
#                   previous and restart again. Take a database backup first.
#   cookie          the key that signs short-lived SSO login cookies.
#                   Effect: SSO logins that are in progress at that moment
#                   fail and must be started again. Logged-in sessions are
#                   NOT affected (they are stored in the database).
#   db-password     the Postgres password of role "patchwright". Changes it
#                   in Postgres (ALTER ROLE), then in the secret file, then
#                   restarts the app.
#   rewrap          only run `patchwright rewrap-secrets`: after rotating a
#                   KMS key (Vault/AWS/Azure), after moving onto a KMS, or
#                   to finish an interrupted master rotation.
#   admin-password  the local "admin" user's password: new random password,
#                   written to deploy/secrets/patchwright_admin_password and
#                   set with `patchwright reset-admin-password`. Also unlocks
#                   the account; use it when the admin password is lost.
#
# Options:
#   --dry-run   print what would happen; change nothing
#   --yes       do not ask for confirmation (for automation)
#   -h, --help  show this help
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

ASSUME_YES=0
WHAT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --yes | -y) ASSUME_YES=1; shift ;;
    -h | --help) usage 0 ;;
    master | cookie | db-password | admin-password | rewrap)
      [[ -z "$WHAT" ]] || die "rotate one thing at a time"
      WHAT="$1"; shift ;;
    *) warn "unknown argument: $1"; usage 1 ;;
  esac
done
[[ -n "$WHAT" ]] || usage 1

# confirm asks a yes/no question unless --yes or --dry-run was given.
confirm() {
  [[ "$ASSUME_YES" == 1 || "$DRY_RUN" == 1 ]] && return 0
  local answer
  read -r -p "$1 [y/N] " answer
  [[ "$answer" == [yY]* ]] || die "cancelled"
}

check_docker
[[ -d "$SECRETS_DIR" ]] || die "no deploy/secrets/; run scripts/setup.sh first"
[[ "$DRY_RUN" == 1 ]] && info "DRY RUN: nothing will be changed"

# kms_provider prints PATCHWRIGHT_KMS as compose resolves it ("" = none).
kms_provider() {
  compose config --format json 2>/dev/null |
    sed -n 's/.*"PATCHWRIGHT_KMS": *"\([^"]*\)".*/\1/p' | head -n1
}

# --- master key ---------------------------------------------------------------
rotate_master() {
  local kms
  kms="$(kms_provider)"
  if [[ -n "$kms" ]]; then
    die "PATCHWRIGHT_KMS=$kms: data keys are wrapped by the KMS, not by the master key file.
       Rotate the key in the KMS instead (docs/maintenance/keys-and-rotation.md,
       \"Rotating a KMS key\"), then run:  scripts/rotate-keys.sh rewrap"
  fi
  local prev_content
  prev_content="$(read_secret patchwright_master_key_previous)"
  if [[ -n "$prev_content" ]]; then
    die "patchwright_master_key_previous is not empty: an earlier rotation did not finish.
       Finish it first:  docker compose -f deploy/compose.yaml run --rm --no-deps patchwright rewrap-secrets
       and when that succeeds, empty the file and restart the app."
  fi

  cat <<EOF
${C_BLD}Before rotating the master key, take a database backup:${C_OFF}
    scripts/backup.sh
  (it runs pg_dump through compose). If the rotation fails half-way, that
  backup plus the old key files saved below get you back.
EOF
  confirm "Do you have a current backup and want to rotate the master key?"

  # 1. Save the old key files. Keep them until no backup needs them.
  local bdir
  bdir="$(backup_secret_files patchwright_master_key patchwright_master_key_previous)"
  info "Old key files saved in $bdir"

  # 2. old current -> previous, new key -> current. The app unwraps with
  #    either key and wraps new data with the current one.
  local old_key
  old_key="$(read_secret patchwright_master_key)"
  write_secret patchwright_master_key_previous "$old_key"
  write_secret patchwright_master_key "$(gen_key)"
  info "New master key written; old key moved to patchwright_master_key_previous"

  # 3. Restart so the app loads both keys.
  restart_app
  wait_healthy 180

  # 4. Re-wrap every data key with the new key. Until this succeeds the old
  #    key is still needed, so on failure we stop and leave previous in place.
  info "Re-wrapping all sealed data keys with the new master key"
  if ! pw rewrap-secrets; then
    die "rewrap-secrets failed. The app is running with BOTH keys, so nothing is lost.
       Fix the cause (see: docker compose -f deploy/compose.yaml logs patchwright)
       and run:  docker compose -f deploy/compose.yaml run --rm --no-deps patchwright rewrap-secrets
       Then empty deploy/secrets/patchwright_master_key_previous and restart the app.
       Old keys are in $bdir."
  fi

  # 5. Nothing is wrapped with the old key any more: forget it and restart.
  write_secret patchwright_master_key_previous ""
  restart_app
  wait_healthy 180

  cat <<EOF

${C_GRN}Master key rotated.${C_OFF}
${C_YEL}IMPORTANT:${C_OFF} the old key is still in $bdir
  Database backups made BEFORE this rotation can only be read with it.
  - Store it with those backups (offline, encrypted), or
  - destroy it (shred -u $bdir/*) once those backups are deleted.
  Also replace your off-site copy of deploy/secrets/ with the new key.
EOF
}

# --- cookie key ---------------------------------------------------------------
rotate_cookie() {
  cat <<EOF
Rotating the cookie key: SSO (OIDC) logins in progress right now will fail
and the user has to click "Sign in" again. Existing sessions stay logged in.
EOF
  confirm "Rotate the cookie key?"
  backup_secret_files patchwright_cookie_key >/dev/null
  write_secret patchwright_cookie_key "$(gen_key)"
  restart_app
  wait_healthy 180
  info "Cookie key rotated."
}

# --- database password ----------------------------------------------------------
rotate_db_password() {
  confirm "Change the Postgres password for role 'patchwright' and restart the app?"
  local newpw bdir
  newpw="$(gen_password)"
  bdir="$(backup_secret_files patchwright_db_password)"

  # 1. Change it in Postgres first. psql inside the postgres container
  #    connects over the local socket, which the official image trusts, so
  #    it needs no password. The SQL goes in on stdin so the password never
  #    appears in a process list. gen_password only makes [A-Za-z0-9], so it
  #    is safe inside the quotes.
  info "Changing the password in Postgres"
  if [[ "$DRY_RUN" == 1 ]]; then
    echo "[dry-run] compose exec postgres psql: ALTER ROLE patchwright PASSWORD '***'"
  else
    printf "ALTER ROLE patchwright PASSWORD '%s';\n" "$newpw" |
      compose exec -T postgres psql -v ON_ERROR_STOP=1 -q -U patchwright -d patchwright >/dev/null ||
      die "ALTER ROLE failed; nothing was changed."
  fi

  # 2. Then the secret file, which the app (and Postgres on a fresh volume)
  #    read. From here until the restart, new app connections would fail;
  #    existing pooled connections keep working.
  write_secret patchwright_db_password "$newpw"
  restart_app
  wait_healthy 180
  info "Database password rotated (old one saved in $bdir)."
}

# --- admin password ---------------------------------------------------------------
rotate_admin_password() {
  confirm "Set a new random password for the local 'admin' user?"
  local bdir
  bdir="$(backup_secret_files patchwright_admin_password)"
  write_secret patchwright_admin_password "$(gen_password)"
  # reset-admin-password reads the new password from the same secret file
  # (/run/secrets/patchwright_admin_password) in the one-off container.
  pw reset-admin-password --username admin ||
    die "reset-admin-password failed; old password file is in $bdir"
  info "Admin password changed. It is in deploy/secrets/patchwright_admin_password"
}

# --- rewrap only -----------------------------------------------------------------
rewrap_only() {
  local kms
  kms="$(kms_provider || true)"
  info "Re-wrapping every stored data key with the current key (${kms:-local master key})"
  pw rewrap-secrets || die "rewrap-secrets failed; nothing was lost, fix the cause and run it again"
  info "Done. Every stored secret now uses the current key."
}

case "$WHAT" in
  master) rotate_master ;;
  rewrap) rewrap_only ;;
  cookie) rotate_cookie ;;
  db-password) rotate_db_password ;;
  admin-password) rotate_admin_password ;;
esac
