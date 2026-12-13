#!/bin/sh
# Patchwright host check: VALIDATE (Linux, POSIX sh). Use as a validation
# script (deployment plan or cluster group) after the reboot.
#
# Passes (exit 0) when, within WAIT_SECONDS:
#   - systemd finished booting and no unit failed that had not already
#     failed before the reboot;
#   - every service that was running when linux-drain.sh ran runs again;
#   - every TCP port that was listening then listens again.
# Without a recording from linux-drain.sh only the first check runs.
# Give the script a Patchwright timeout longer than WAIT_SECONDS.
#
# Settings: edit these lines when you add the script to Patchwright.
WAIT_SECONDS=300
IGNORE_SERVICES=""      # space-separated, e.g. "packagekit.service fwupd.service"
IGNORE_PORTS=""         # space-separated, e.g. "631 5353"
STATE_DIR=/var/tmp/patchwright-host-checks-$(id -un)   # same as in linux-drain.sh

set -u
ignored() { for i in $2; do [ "$i" = "$1" ] && return 0; done; return 1; }

check() {
    problems=""
    state=$(systemctl is-system-running 2>/dev/null)
    case "$state" in
        initializing|starting) problems="$problems
systemd is still $state" ;;
    esac
    for u in $(systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}'); do
        ignored "$u" "$IGNORE_SERVICES" && continue
        [ -f "$STATE_DIR/units.failed" ] && grep -qx "$u" "$STATE_DIR/units.failed" && continue
        problems="$problems
failed unit: $u"
    done
    if [ -f "$STATE_DIR/services.running" ]; then
        while read -r s; do
            [ -z "$s" ] && continue
            ignored "$s" "$IGNORE_SERVICES" && continue
            systemctl is-active --quiet "$s" || problems="$problems
service not running again: $s"
        done < "$STATE_DIR/services.running"
    fi
    if [ -f "$STATE_DIR/ports.tcp" ]; then
        if command -v ss >/dev/null 2>&1; then
            now=$(ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un)
        else
            now=$(netstat -ltn 2>/dev/null | awk 'NR>2 {print $4}' | sed 's/.*://' | sort -un)
        fi
        while read -r p; do
            [ -z "$p" ] && continue
            ignored "$p" "$IGNORE_PORTS" && continue
            echo "$now" | grep -qx "$p" || problems="$problems
port not listening again: tcp/$p"
        done < "$STATE_DIR/ports.tcp"
    fi
    [ -z "$problems" ]
}

[ -f "$STATE_DIR/services.running" ] || echo "no recording from linux-drain.sh in $STATE_DIR: checking failed units only"
deadline=$(( $(date +%s) + WAIT_SECONDS ))
while :; do
    if check; then
        echo "ok: services and ports are back"
        exit 0
    fi
    [ "$(date +%s)" -ge "$deadline" ] && break
    sleep 10
done
echo "not healthy after ${WAIT_SECONDS}s:$problems"
exit 1
