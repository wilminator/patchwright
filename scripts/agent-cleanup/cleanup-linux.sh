#!/bin/sh
# cleanup-linux.sh - remove patchwright-agent from a Linux host WITHOUT the
# agent binary. Use it for orphaned or broken installs (binary deleted,
# install.json lost, agent revoked on the server, ...). Patchwright's server
# runs this same text over SSH when it removes an agent that is offline.
#
# Usage (as root):  sh cleanup-linux.sh [--purge] [--keep-account]
#
#   --purge         also delete /etc/patchwright-agent (identity, install.json)
#   --keep-account  keep the "patchwright" account (its sudo rules are still
#                   removed, so it can no longer elevate)
#
# Safe to run several times: every step ignores "already gone".
#
# The account is deleted only if it is ours: install.json says install
# created it, or (with no install.json) its home directory is
# /var/lib/patchwright-agent, which is what install sets. A same-named
# account someone created for another purpose is left alone.
set -u

PURGE=0
KEEP_ACCOUNT=0
for a in "$@"; do
  case "$a" in
    --purge) PURGE=1 ;;
    --keep-account) KEEP_ACCOUNT=1 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

if [ "$(id -u)" != 0 ]; then
  echo "cleanup-linux.sh must run as root" >&2
  exit 1
fi

ACCOUNT=patchwright
UNIT=patchwright-agent.service
CONFIG_DIR=/etc/patchwright-agent
STATE_DIR=/var/lib/patchwright-agent
RECORD=$CONFIG_DIR/install.json

say() { echo "patchwright-cleanup: $*"; }

# 1. Stop and remove the service. "|| true": fine if it never existed.
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
fi
# Any agent still running (started by hand, or no systemd).
if command -v pkill >/dev/null 2>&1; then
  pkill -x patchwright-agent >/dev/null 2>&1 || true
fi
rm -f "/etc/systemd/system/$UNIT"
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
fi
say "service removed"

# 2. Sudo rules and the restricted-mode shims. The ".tmp" name is the file
# install writes before visudo checks it; remove it in case install died
# half way.
rm -f /etc/sudoers.d/patchwright /etc/sudoers.d/.patchwright.tmp
SHIM_DIR=""
if [ -f "$RECORD" ]; then
  SHIM_DIR=$(sed -n 's/.*"shim_dir": *"\([^"]*\)".*/\1/p' "$RECORD")
fi
case "$SHIM_DIR" in
  /usr/local/lib/patchwright-agent/*|"") ;;
  /*) rm -rf "$SHIM_DIR" ;;
esac
rm -rf /usr/local/lib/patchwright-agent
say "sudo rules and shims removed"

# 3. Binary.
rm -f /usr/local/bin/patchwright-agent /usr/local/bin/patchwright-agent.new \
    /usr/local/bin/patchwright-agent.update
say "binary removed"

# 4. Account.
ours=0
if [ -f "$RECORD" ]; then
  if grep -q '"created": *true' "$RECORD" && grep -q '"run_as": *"service"' "$RECORD"; then
    ours=1
  fi
elif getent passwd "$ACCOUNT" >/dev/null 2>&1; then
  home=$(getent passwd "$ACCOUNT" | cut -d: -f6)
  if [ "$home" = "$STATE_DIR" ]; then
    ours=1
  else
    say "account $ACCOUNT has home $home, not $STATE_DIR: not ours, leaving it"
  fi
fi
if [ "$KEEP_ACCOUNT" = 1 ]; then
  say "keeping account $ACCOUNT (--keep-account)"
elif [ "$ours" = 1 ] && getent passwd "$ACCOUNT" >/dev/null 2>&1; then
  if command -v pkill >/dev/null 2>&1; then
    pkill -KILL -u "$ACCOUNT" >/dev/null 2>&1 || true
  fi
  if command -v userdel >/dev/null 2>&1; then
    userdel "$ACCOUNT" || say "userdel $ACCOUNT failed"
    if getent group "$ACCOUNT" >/dev/null 2>&1 && command -v groupdel >/dev/null 2>&1; then
      groupdel "$ACCOUNT" || true
    fi
  else
    deluser "$ACCOUNT" || say "deluser $ACCOUNT failed"
    if getent group "$ACCOUNT" >/dev/null 2>&1; then
      delgroup "$ACCOUNT" || true
    fi
  fi
  rm -rf "$STATE_DIR"
  say "account $ACCOUNT removed"
fi

# 5. Identity and config.
if [ "$PURGE" = 1 ]; then
  rm -rf "$CONFIG_DIR"
  say "config directory $CONFIG_DIR removed"
fi

say "done"
exit 0
