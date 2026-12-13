#!/usr/bin/env bash
# deploy-cert.sh - install a certificate in Patchwright's web UI without
# restarting it. Run it anywhere that can reach Patchwright, for example as
# a certbot deploy hook or the "script" step of another CA's tool.
#
#   scripts/deploy-cert.sh --url https://patchwright.example.com:8444 \
#       --cert fullchain.pem --key privkey.pem --token-file /etc/patchwright/deploy-token
#
# Options:
#   --url URL          Patchwright's public URL (or set PATCHWRIGHT_URL)
#   --cert FILE        PEM certificate, leaf first, then intermediates
#   --key FILE         PEM private key
#   --token-file FILE  file holding the deploy token (or set PATCHWRIGHT_CERT_DEPLOY_TOKEN)
#   --cacert FILE      CA (or the current self-signed certificate) to trust when
#                      talking to Patchwright
#   --insecure         do not verify Patchwright's current certificate (first
#                      installation over the generated self-signed certificate)
#
# certbot: RENEWED_LINEAGE is set, so the hook can be just
#   scripts/deploy-cert.sh --url ... --token-file ...   (cert/key default to it)
set -euo pipefail

url="${PATCHWRIGHT_URL:-}" cert="" key="" tokfile="" cacert="" insecure=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) url="${2:?}"; shift 2 ;;
    --cert) cert="${2:?}"; shift 2 ;;
    --key) key="${2:?}"; shift 2 ;;
    --token-file) tokfile="${2:?}"; shift 2 ;;
    --cacert) cacert="${2:?}"; shift 2 ;;
    --insecure) insecure=1; shift ;;
    -h | --help) sed -n '2,/^set /p' "$0" | sed 's/^# \{0,1\}//' | sed '$d'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [[ -n "${RENEWED_LINEAGE:-}" ]]; then
  cert="${cert:-$RENEWED_LINEAGE/fullchain.pem}"; key="${key:-$RENEWED_LINEAGE/privkey.pem}"
fi
[[ -n "$url" && -r "$cert" && -r "$key" ]] || { echo "need --url, --cert and --key (readable files)" >&2; exit 2; }
token="${PATCHWRIGHT_CERT_DEPLOY_TOKEN:-}"
[[ -z "$token" && -n "$tokfile" ]] && token="$(tr -d '\r\n' <"$tokfile")"
[[ -n "$token" ]] || { echo "need --token-file or PATCHWRIGHT_CERT_DEPLOY_TOKEN" >&2; exit 2; }
command -v curl >/dev/null || { echo "curl is required" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

opts=(-sS --fail-with-body)
[[ -n "$cacert" ]] && opts+=(--cacert "$cacert")
[[ "$insecure" == 1 ]] && opts+=(-k)
# The token goes in a header file so it never appears in the process list.
hdr="$(mktemp)"; trap 'rm -f "$hdr"' EXIT
chmod 600 "$hdr"; printf 'Authorization: Bearer %s\n' "$token" >"$hdr"
jq -n --rawfile c "$cert" --rawfile k "$key" '{certificate_pem:$c, private_key_pem:$k}' |
  curl "${opts[@]}" -X POST -H @"$hdr" -H 'Content-Type: application/json' \
    --data-binary @- "${url%/}/api/v1/tls/certificate" | jq -r '"Patchwright now serves \(.subject), valid until \(.not_after)"'
