#!/bin/sh
# Patchwright built-in: Linux - capture state before reboot
# Records the active systemd services, failed units and listening TCP/UDP
# ports in a baseline directory on this host. "Linux - validate against
# captured state" compares the host to it after the reboot.
# Run it as a deployment plan's capture script (before the install) or just
# before a reboot. Needs no edits.

STATE_DIR=/var/lib/patchwright
FALLBACK_DIR=/var/tmp/patchwright-$(id -u)   # survives a reboot, unlike /tmp

command -v systemctl >/dev/null 2>&1 || { echo "systemctl not found: this host does not use systemd" >&2; exit 1; }

SUDO=""
[ "$(id -u)" = 0 ] || SUDO="sudo -n"
# Use the state directory when we can write to it, creating it with sudo
# (and handing it to this login) if needed; otherwise fall back.
if [ ! -d "$STATE_DIR" ]; then
  mkdir -p "$STATE_DIR" 2>/dev/null || { $SUDO mkdir -p "$STATE_DIR" 2>/dev/null && $SUDO chown "$(id -u)" "$STATE_DIR" 2>/dev/null; }
fi
if [ -d "$STATE_DIR" ] && [ -w "$STATE_DIR" ]; then
  DIR=$STATE_DIR
else
  DIR=$FALLBACK_DIR
  mkdir -p "$DIR" || { echo "cannot create $DIR" >&2; exit 1; }
fi

listening() {
  # prints "proto port" per listening socket, v4/v6 duplicates removed
  if command -v ss >/dev/null 2>&1; then
    ss -H -tuln 2>/dev/null | awk '{n=split($5,a,":"); print $1, a[n]}'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tuln 2>/dev/null | awk '$1 ~ /^(tcp|udp)/ {n=split($4,a,":"); p=$1; sub(/6$/,"",p); print p, a[n]}'
  else
    echo "neither ss nor netstat found" >&2; return 1
  fi | sort -u
}

TMP=$DIR/baseline.tmp.$$
mkdir -p "$TMP" || exit 1
systemctl list-units --type=service --state=active --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u > "$TMP/services"
systemctl list-units --type=service --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u > "$TMP/failed"
listening > "$TMP/ports" || exit 1
date -u +%Y-%m-%dT%H:%M:%SZ > "$TMP/captured_at"
uptime_since=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
echo "$uptime_since" > "$TMP/boot_id"
rm -rf "$DIR/baseline"
mv "$TMP" "$DIR/baseline" || exit 1

echo "baseline saved in $DIR/baseline"
echo "active services: $(wc -l < "$DIR/baseline/services")"
echo "failed units:    $(wc -l < "$DIR/baseline/failed")"
echo "listening ports: $(wc -l < "$DIR/baseline/ports")"
