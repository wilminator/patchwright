#!/usr/bin/env bash
# configure-sso.sh - guided setup of single sign-on (OpenID Connect).
#
# Asks for the values your identity provider (IdP) gave you, checks that the
# IdP answers and that its issuer matches, then:
#   1. stores the client secret as deploy/secrets/patchwright_oidc_client_secret,
#   2. writes the PATCHWRIGHT_OIDC_* settings to deploy/.env,
#   3. adds deploy/compose.sso.yaml to COMPOSE_FILE in deploy/.env,
#   4. offers to restart Patchwright so the settings take effect.
# Run it again to change a setting; existing values are offered as defaults.
#
# Usage:
#   scripts/configure-sso.sh [options]
#
# Options (anything not given is asked for):
#   --issuer URL          OIDC issuer URL, exactly as the IdP reports it
#   --client-id ID        client (application) ID
#   --secret-file FILE    read the client secret from FILE instead of asking
#   --role-claim NAME     ID-token claim holding group/role names (default groups)
#   --display-name TEXT   text on the login button (default SSO)
#   --skip-check          do not contact the IdP
#   --no-restart          write the files, do not restart
#   -y, --yes             do not ask for confirmation (needs the options above)
#   --insecure-check      with the IdP check: accept an untrusted certificate
#   -h, --help            show this help
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

ISSUER="" CLIENT_ID="" SECRET_FILE="" ROLE_CLAIM="" DISPLAY_NAME=""
CHECK=1 RESTART=1 YES=0 INSECURE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --issuer) ISSUER="${2:?--issuer needs a value}"; shift 2 ;;
    --client-id) CLIENT_ID="${2:?--client-id needs a value}"; shift 2 ;;
    --secret-file) SECRET_FILE="${2:?--secret-file needs a file}"; shift 2 ;;
    --role-claim) ROLE_CLAIM="${2:?--role-claim needs a value}"; shift 2 ;;
    --display-name) DISPLAY_NAME="${2:?--display-name needs a value}"; shift 2 ;;
    --skip-check) CHECK=0; shift ;;
    --no-restart) RESTART=0; shift ;;
    --insecure-check) INSECURE=1; shift ;;
    -y | --yes) YES=1; shift ;;
    -h | --help) usage 0 ;;
    *) warn "unknown option: $1"; usage 1 ;;
  esac
done

[[ -f "$ENV_FILE" ]] || die "deploy/.env not found: run scripts/setup.sh (or install-production.sh) first"
[[ -d "$SECRETS_DIR" ]] || die "deploy/secrets not found: run scripts/setup.sh first"

# env_get KEY prints the current value of KEY in deploy/.env (empty if unset).
env_get() { awk -F= -v k="$1" '$1==k{sub(/^[^=]*=/,""); v=$0} END{print v}' "$ENV_FILE"; }
# set_env KEY VALUE replaces "KEY=..." in deploy/.env, or appends it.
set_env() {
  local key="$1" val="$2" tmp
  tmp="$(mktemp)"
  awk -v k="$key" -v v="$val" 'BEGIN{done=0}
    $0 ~ "^"k"=" {print k"="v; done=1; next} {print}
    END{if(!done) print k"="v}' "$ENV_FILE" >"$tmp"
  cat "$tmp" >"$ENV_FILE"
  rm -f "$tmp"
}
# ask VAR "Question" DEFAULT: prompt with a default; empty answer keeps it.
ask() {
  local var="$1" q="$2" def="${3:-}" ans
  [[ -n "${!var}" ]] && return 0
  if [[ "$YES" == 1 ]]; then printf -v "$var" '%s' "$def"; return 0; fi
  read -r -p "$q${def:+ [$def]}: " ans
  printf -v "$var" '%s' "${ans:-$def}"
}

PUBLIC_URL="$(env_get PATCHWRIGHT_PUBLIC_URL)"
info "Single sign-on setup"
cat <<EOF
Register Patchwright at your IdP first, with this redirect URI:
  ${PUBLIC_URL:-<PATCHWRIGHT_PUBLIC_URL>}/api/v1/auth/oidc/callback
(authorization code flow with PKCE; scopes openid profile email;
ID tokens signed with RS256).

EOF
ask ISSUER "Issuer URL (the \"issuer\" value of the IdP's discovery document)" "$(env_get PATCHWRIGHT_OIDC_ISSUER)"
ask CLIENT_ID "Client ID" "$(env_get PATCHWRIGHT_OIDC_CLIENT_ID)"
cur="$(env_get PATCHWRIGHT_OIDC_ROLE_CLAIM)"
ask ROLE_CLAIM "ID-token claim with group names" "${cur:-groups}"
cur="$(env_get PATCHWRIGHT_OIDC_DISPLAY_NAME)"
ask DISPLAY_NAME "Text on the login button" "${cur:-SSO}"

[[ "$ISSUER" == https://* ]] || die "the issuer must start with https://"
[[ -n "$CLIENT_ID" ]] || die "a client ID is required"

# Client secret: from a file, or typed without echo, or kept if one exists.
SECRET=""
if [[ -n "$SECRET_FILE" ]]; then
  [[ -r "$SECRET_FILE" ]] || die "cannot read $SECRET_FILE"
  SECRET="$(cat "$SECRET_FILE")"
elif [[ "$YES" != 1 ]]; then
  if [[ -s "$SECRETS_DIR/patchwright_oidc_client_secret" ]]; then
    read -r -s -p "Client secret (Enter keeps the stored one): " SECRET; echo
  else
    read -r -s -p "Client secret: " SECRET; echo
  fi
fi
if [[ -z "$SECRET" && ! -s "$SECRETS_DIR/patchwright_oidc_client_secret" ]]; then
  die "a client secret is required"
fi

# Check the IdP: discovery document reachable, issuer identical.
if [[ "$CHECK" == 1 ]]; then
  require_cmd curl "Install curl, or pass --skip-check."
  info "Checking ${ISSUER%/}/.well-known/openid-configuration"
  curl_args=(-fsS --max-time 15)
  [[ "$INSECURE" == 1 ]] && curl_args+=(-k)
  if doc="$(curl "${curl_args[@]}" "${ISSUER%/}/.well-known/openid-configuration" 2>&1)"; then
    reported="$(printf '%s' "$doc" | tr -d '\n' | grep -o '"issuer"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*:[[:space:]]*"\(.*\)"/\1/')"
    if [[ -z "$reported" ]]; then
      warn "the answer has no \"issuer\": is this really an OpenID Connect discovery URL?"
    elif [[ "$reported" != "$ISSUER" ]]; then
      die "issuer mismatch: you entered '$ISSUER' but the IdP reports '$reported'. Use the reported value exactly."
    else
      info "IdP reachable, issuer matches"
    fi
  else
    warn "could not reach the IdP from this machine: $doc"
    warn "(for an internal CA use --insecure-check for this test; the container itself must still trust the certificate)"
    if [[ "$YES" != 1 ]]; then
      read -r -p "Continue anyway? [y/N] " a; [[ "$a" =~ ^[yY] ]] || die "cancelled"
    fi
  fi
fi

if [[ "$YES" != 1 ]]; then
  echo
  echo "About to write: issuer $ISSUER, client $CLIENT_ID, claim $ROLE_CLAIM, button \"$DISPLAY_NAME\"."
  read -r -p "Write these settings? [y/N] " a; [[ "$a" =~ ^[yY] ]] || die "cancelled"
fi

[[ -z "$SECRET" ]] || write_secret patchwright_oidc_client_secret "$SECRET"
[[ -e "$SECRETS_DIR/patchwright_oidc_client_secret" ]] || die "client secret file missing"
set_env PATCHWRIGHT_OIDC_ISSUER "$ISSUER"
set_env PATCHWRIGHT_OIDC_CLIENT_ID "$CLIENT_ID"
set_env PATCHWRIGHT_OIDC_ROLE_CLAIM "$ROLE_CLAIM"
set_env PATCHWRIGHT_OIDC_DISPLAY_NAME "$DISPLAY_NAME"
cf="$(env_get COMPOSE_FILE)"
if [[ -z "$cf" ]]; then
  cf="compose.yaml"
  [[ -f "$DEPLOY_DIR/compose.production.yaml" ]] && cf="$cf:compose.production.yaml"
fi
[[ ":$cf:" == *":compose.sso.yaml:"* ]] || cf="$cf:compose.sso.yaml"
set_env COMPOSE_FILE "$cf"
info "SSO settings written to deploy/.env"

if [[ "$RESTART" == 1 ]]; then
  if [[ "$YES" != 1 ]]; then
    read -r -p "Restart Patchwright now? Users stay signed in; running jobs finish first. [y/N] " a
    [[ "$a" =~ ^[yY] ]] || RESTART=0
  fi
fi
if [[ "$RESTART" == 1 ]]; then
  check_docker
  restart_app
  wait_healthy 120
  info "Patchwright restarted"
else
  echo "Apply later with: cd deploy && docker compose up -d --force-recreate patchwright"
fi

cat <<EOF

Next:
  1. Open ${PUBLIC_URL:-your Patchwright URL}/api/v1/auth/providers: "oidc" should be enabled.
  2. Sign in with the "$DISPLAY_NAME" button in a private window.
  3. Give your IdP groups roles under Administration > Role mappings.
EOF
