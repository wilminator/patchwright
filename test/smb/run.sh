#!/usr/bin/env bash
# Runs the RPC transport's integration test against a real SMB server.
#
# There is no Windows in CI, but Samba speaks the same SMB 3 protocol
# (including signing and AES encryption) and serves the same \pipe\svcctl
# RPC endpoint, so it can prove everything except running a command:
# logon, the SMB 3 encryption check, ADMIN$ and C$ file transfer, binding
# the Service Control Manager RPC interface, and error advice. Samba does
# not implement CreateService, so the test expects Run to fail cleanly at
# that step and to leave no files behind.
#
# A second Samba limited to SMB 2.1 without encryption checks that
# Patchwright refuses to talk to it.
#
# Needs: samba (Debian/Ubuntu package) and root, because smbd switches to
# the logged-on user's Unix account. Usage: sudo test/smb/run.sh
#
# To keep root out of your Go build cache, compile the test first and pass
# the binary in (this is what CI does):
#   go test -c -o /tmp/winrpc.test ./internal/transport/winrpc
#   sudo PATCHWRIGHT_SMB_TEST_BIN=/tmp/winrpc.test test/smb/run.sh
set -euo pipefail

command -v smbd >/dev/null || { echo "smbd not found: apt-get install samba" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run as root (sudo $0)" >&2; exit 1; }

repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
port=${SMB_PORT:-14455}
port2=$((port + 1))
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  pkill -f "smbd.*$work" 2>/dev/null || true
  userdel pwsmbuser 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# instance NAME PORT EXTRA-GLOBAL-LINES
instance() {
  local name=$1 p=$2 extra=$3 d="$work/$1"
  mkdir -p "$d"/{lock,state,cache,pid,priv,ncalrpc,admin/Temp,c}
  cat >"$d/smb.conf" <<CONF
[global]
  workgroup = PWTEST
  netbios name = PW$name
  security = user
  map to guest = never
  smb ports = $p
  bind interfaces only = yes
  interfaces = lo
  lock directory = $d/lock
  state directory = $d/state
  cache directory = $d/cache
  pid directory = $d/pid
  private dir = $d/priv
  ncalrpc dir = $d/ncalrpc
  passdb backend = tdbsam:$d/priv/passdb.tdb
  log file = $d/log.%m
  disable spoolss = yes
  load printers = no
$extra
[ADMIN\$]
  path = $d/admin
  read only = no
[C\$]
  path = $d/c
  read only = no
CONF
  # root plays the administrator; pwsmbuser is an ordinary user who may
  # log on but has no right to create services.
  printf 'Adm1n!pw\nAdm1n!pw\n' | smbpasswd -c "$d/smb.conf" -s -a root >/dev/null
  printf 'Us3r!pw\nUs3r!pw\n' | smbpasswd -c "$d/smb.conf" -s -a pwsmbuser >/dev/null
  smbd -s "$d/smb.conf" -D
}

id pwsmbuser >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin pwsmbuser
instance SMB3 "$port" "  server min protocol = SMB3
  server signing = mandatory
  smb encrypt = required"
instance SMB2 "$port2" "  server max protocol = SMB2_10
  smb encrypt = off"

for p in "$port" "$port2"; do
  for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && break; sleep 0.2; done
done

export PATCHWRIGHT_TEST_SMB_ADDR=127.0.0.1
export PATCHWRIGHT_TEST_SMB_PORT=$port
export PATCHWRIGHT_TEST_SMB2_PORT=$port2
export PATCHWRIGHT_TEST_SMB_ADMIN_DIR=$work/SMB3/admin
export PATCHWRIGHT_TEST_SMB_C_DIR=$work/SMB3/c
cd "$repo"
if [ -n "${PATCHWRIGHT_SMB_TEST_BIN:-}" ]; then
  "$PATCHWRIGHT_SMB_TEST_BIN" -test.count=1 -test.run TestAgainstSamba -test.v
else
  GOTOOLCHAIN=local go test -count=1 -run TestAgainstSamba -v ./internal/transport/winrpc/
fi
