#!/bin/sh
# Patchwright host check: EXPECT (Linux, POSIX sh). Use as a validation
# script (deployment plan or cluster group) after the reboot.
#
# Passes (exit 0) when, within WAIT_SECONDS, every service you list below is
# active and every port you list is listening. Needs no drain step.
#
# Settings: edit these lines when you add the script to Patchwright.
REQUIRED_SERVICES=""    # space-separated, e.g. "sshd nginx postgresql"
REQUIRED_PORTS=""       # space-separated; TCP by default, "udp/53" for UDP, e.g. "22 443 udp/53"
WAIT_SECONDS=300        # give the script a Patchwright timeout longer than this

set -u
if [ -z "$REQUIRED_SERVICES$REQUIRED_PORTS" ]; then
    echo "nothing to check: set REQUIRED_SERVICES and/or REQUIRED_PORTS at the top of the script"
    exit 1
fi

listening() {   # $1 = tcp|udp, $2 = port
    if command -v ss >/dev/null 2>&1; then
        if [ "$1" = udp ]; then ss -lunH 2>/dev/null; else ss -ltnH 2>/dev/null; fi | awk '{print $4}'
    else
        if [ "$1" = udp ]; then netstat -lun 2>/dev/null; else netstat -ltn 2>/dev/null; fi | awk 'NR>2 {print $4}'
    fi | sed 's/.*://' | grep -qx "$2"
}

check() {
    problems=""
    for s in $REQUIRED_SERVICES; do
        systemctl is-active --quiet "$s" || problems="$problems
service not active: $s ($(systemctl is-active "$s" 2>/dev/null))"
    done
    for p in $REQUIRED_PORTS; do
        case "$p" in
            udp/*) proto=udp; port=${p#udp/} ;;
            tcp/*) proto=tcp; port=${p#tcp/} ;;
            *) proto=tcp; port=$p ;;
        esac
        listening "$proto" "$port" || problems="$problems
port not listening: $proto/$port"
    done
    [ -z "$problems" ]
}

deadline=$(( $(date +%s) + WAIT_SECONDS ))
while :; do
    if check; then
        echo "ok: services [$REQUIRED_SERVICES] active, ports [$REQUIRED_PORTS] listening"
        exit 0
    fi
    [ "$(date +%s)" -ge "$deadline" ] && break
    sleep 10
done
echo "not healthy after ${WAIT_SECONDS}s:$problems"
exit 1
