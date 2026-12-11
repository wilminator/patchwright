#!/usr/bin/env bash
# Runs the WinRM Kerberos integration test against a real MIT Kerberos KDC.
#
# There is no Active Directory in CI, but Kerberos itself is a standard
# (RFC 4120) and AD's KDC speaks the same protocol as MIT's. This script
# starts a throwaway MIT KDC for realm PATCHWRIGHT.TEST on a high port,
# creates a user and an HTTP/localhost service key, and runs
# TestKerberosAgainstKDC: Patchwright's real WinRM Kerberos code
# authenticates to a fake WinRM endpoint that verifies the ticket with
# the service key, exactly like Windows does.
#
# Needs: krb5-kdc and krb5-admin-server (Debian/Ubuntu packages); no root.
set -euo pipefail

command -v krb5kdc >/dev/null && command -v kdb5_util >/dev/null || {
  echo "krb5kdc not found: apt-get install krb5-kdc krb5-admin-server" >&2
  exit 1
}

repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
port=${KDC_PORT:-18888}
realm=PATCHWRIGHT.TEST
pid=
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT

cat >"$work/kdc.conf" <<CONF
[kdcdefaults]
    kdc_ports = $port
    kdc_tcp_ports = $port
[realms]
    $realm = {
        database_name = $work/principal
        key_stash_file = $work/stash
        acl_file = $work/kadm5.acl
        supported_enctypes = aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal
    }
[logging]
    kdc = FILE:$work/kdc.log
CONF
# Client side: the same shape of file an operator would supply with
# PATCHWRIGHT_KRB5_CONF, but pointing at our KDC instead of DNS SRV.
cat >"$work/krb5.conf" <<CONF
[libdefaults]
    default_realm = $realm
    dns_lookup_kdc = false
    dns_lookup_realm = false
    udp_preference_limit = 1
[realms]
    $realm = {
        kdc = 127.0.0.1:$port
    }
[domain_realm]
    localhost = $realm
CONF
: >"$work/kadm5.acl"

export KRB5_KDC_PROFILE="$work/kdc.conf" KRB5_CONFIG="$work/krb5.conf"
kdb5_util create -s -r "$realm" -P masterpw >/dev/null
kadmin.local -r "$realm" -q "addprinc -pw Passw0rd! alice" >/dev/null
kadmin.local -r "$realm" -q "addprinc -randkey HTTP/localhost" >/dev/null
kadmin.local -r "$realm" -q "ktadd -k $work/http.keytab HTTP/localhost" >/dev/null

krb5kdc -n -r "$realm" &
pid=$!
sleep 1

cd "$repo"
PATCHWRIGHT_TEST_KRB5_CONF="$work/krb5.conf" \
PATCHWRIGHT_TEST_KRB5_KEYTAB="$work/http.keytab" \
PATCHWRIGHT_TEST_KRB5_USER="alice@patchwright.test" \
PATCHWRIGHT_TEST_KRB5_PASSWORD='Passw0rd!' \
GOTOOLCHAIN=local go test -count=1 -run 'TestKerberosAgainstKDC' -v ./internal/transport/winrm/
