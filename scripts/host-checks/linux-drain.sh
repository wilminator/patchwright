#!/bin/sh
# Patchwright host check: DRAIN (Linux, POSIX sh). Use as a group's drain
# script, or as a validation script that runs before the reboot.
#
# Records what this host runs right now (running systemd services and
# listening TCP ports) so linux-validate.sh can check that all of it came
# back after the reboot. Then, if DRAIN_CMD is set, runs it to take the host
# out of service (cluster standby, load balancer, ...). Exit 0 = drained.
#
# Settings: edit these lines when you add the script to Patchwright.
DRAIN_CMD=""            # e.g. "pcs node standby" or "systemctl stop haproxy"
STATE_DIR=/var/tmp/patchwright-host-checks-$(id -un)   # survives a reboot, unlike /tmp

set -u
mkdir -p "$STATE_DIR" || { echo "cannot create $STATE_DIR"; exit 1; }

systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null \
    | awk '{print $1}' | grep -v -e '^user@' -e '^user-runtime-dir@' | sort -u > "$STATE_DIR/services.running"
# (per-login user@UID services come and go with logins, so they are left out)
systemctl list-units --state=failed --no-legend --plain 2>/dev/null \
    | awk '{print $1}' | sort -u > "$STATE_DIR/units.failed"
# Ports from the ephemeral range (32768 and up) change with every start, so
# only fixed ports are recorded.
if command -v ss >/dev/null 2>&1; then
    ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*://' | awk '$1 < 32768' | sort -un > "$STATE_DIR/ports.tcp"
else
    netstat -ltn 2>/dev/null | awk 'NR>2 {print $4}' | sed 's/.*://' | awk '$1 < 32768' | sort -un > "$STATE_DIR/ports.tcp"
fi
date +%s > "$STATE_DIR/recorded.at"

echo "recorded $(wc -l < "$STATE_DIR/services.running") running services and $(wc -l < "$STATE_DIR/ports.tcp") listening TCP ports in $STATE_DIR"
if [ -n "$(cat "$STATE_DIR/units.failed")" ]; then
    echo "already failed before the reboot (not held against the host): $(tr '\n' ' ' < "$STATE_DIR/units.failed")"
fi

if [ -n "$DRAIN_CMD" ]; then
    echo "draining: $DRAIN_CMD"
    sh -c "$DRAIN_CMD" || { echo "drain command failed"; exit 1; }
fi
exit 0
